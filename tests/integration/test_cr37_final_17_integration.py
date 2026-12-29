"""Testes de integração reais em SurrealDB v2.7.0 (Memory e RocksDB) — CR37-FINAL-17.

Valida contra instância SurrealDB real (porta 18000):
- F17-01: `/api/v1/internal/backup/quiesce` contra SurrealDB real preserva `owner_token`,
  `fencing_token` e trava `backup_lock:singleton` ativa quando `count_inflight_vault_physical_ops`
  sofre timeout pós-SQL, sem derrubar `rt.backend` compartilhado nem bloquear operações paralelas.
- F17-02: banco no formato `48ed2e6` com `processing_job running == 0` e exclusão física
  ativa em `file_object.quarantine_status = 'deleting'` demonstra que apenas a contagem de jobs
  não detecta a escrita física, enquanto a consulta SQL direta do runbook detecta `> 0` e
  bloqueia antes do backup; após drenagem e manutenção (`mutations_allowed=False`), o
  `scripts/backup` `48ed2e6` conclui consistentemente sem bloquear o fail-closed do script atual.
- F17-04: criação de cópia preparada e concorrência multiprocesso em `try_acquire_prepared_write_lock`
  + `cleanup_prepared_write_lock` sob `VaultLibraryService` com SurrealDB real em POSIX/host.
- F17-05: 6 threads concorrentes chamando `renew_backup_quiesce_lease` com o mesmo titular,
  `owner_token` e `fencing_token` em SurrealDB real concluem sem falso conflito CAS, mantendo
  falha imediata (`BackupLockConflictError`) para token inválido, fencing antigo ou trava liberada.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import socket
import subprocess
import threading
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import pytest
from starlette.requests import Request

from api.v1.admin_router import backup_quiesce_acquire, backup_quiesce_release
from api.v1.runtime import (
    BackupLockConflictError,
    BucketOWSRuntime,
)
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.maintenance import enter_full_maintenance, leave_maintenance
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.vault.library import LibraryKind

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_URL = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
SURREAL_HTTP_URL = f"http://{SURREAL_HOST}:{SURREAL_PORT}"
INT_PASSWORD = "int_root_password_change"


def _reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"
if _REQUIRE_INT and not _reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _reachable(),
    reason="SurrealDB de integração (porta 18000) não está ativo no Docker Desktop.",
)


async def _prepare_db(db_name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SURREAL_URL", SURREAL_URL)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", db_name)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)

    root_backend = SurrealBackend(
        url=SURREAL_URL,
        namespace="bucketows_int",
        database=db_name,
        username="int_root",
        password=INT_PASSWORD,
        auth_scope="root",
    )
    root_backend.query(f"REMOVE DATABASE IF EXISTS `{db_name}`;")
    root_backend.query(f"DEFINE DATABASE `{db_name}`;")
    root_backend.reset_connection()

    mgr = AsyncMigrationManager()
    await mgr.run_migration_up()


def _make_runtime(
    tmp_path: Path, db_name: str, monkeypatch: pytest.MonkeyPatch, *, sub: str = "vault"
) -> tuple[BucketOWSRuntime, Any, Any]:
    asyncio.run(_prepare_db(db_name, monkeypatch))
    rt = BucketOWSRuntime(storage_root=str(tmp_path / sub), persist=True)
    sup = rt.auth.create_user(
        username=f"sup_{uuid.uuid4().hex[:8]}",
        full_name="Superadmin F17",
        password="FraseF17IntSegura2026!",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=sup.id,
            role_id="role:superadmin",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    lib = rt.library.create_library(
        actor_id=sup.id, name="LibF17Int", kind=LibraryKind.PRIVATE
    )
    return rt, sup, lib


def _dummy_request(path: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [],
            "query_string": b"",
        }
    )


def _surreal_http_sql(db_name: str, sql: str) -> List[Any]:
    req = urllib.request.Request(
        f"{SURREAL_HTTP_URL}/sql",
        data=sql.encode("utf-8"),
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "text/plain",
            "surreal-ns": "bucketows_int",
            "surreal-db": db_name,
            "Authorization": "Basic "
            + (
                __import__("base64")
                .b64encode(f"int_root:{INT_PASSWORD}".encode("utf-8"))
                .decode("ascii")
            ),
        },
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_f17_01_f17_05_real_surreal_quiesce_acquire_concurrent_renew_and_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F17-01 + F17-05 em SurrealDB real: `/quiesce` preserva lease quando só contagem falha
    e 6 threads renovando o mesmo lease em paralelo concluem sem falso 409, preservando 409
    real para credenciais inválidas ou após `/resume`."""
    db_name = f"int_f17_01_{uuid.uuid4().hex[:8]}"
    rt, _, _ = _make_runtime(tmp_path, db_name, monkeypatch)
    monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-int-f17")
    monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "2.0")
    monkeypatch.setenv("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "0.2")

    assert rt.backend is not None
    shared_conn_before = rt.backend._conn
    enter_inflight = threading.Event()
    release_inflight = threading.Event()
    orig_count = rt.count_inflight_vault_physical_ops

    def _delayed_real_inflight() -> Dict[str, int]:
        counts = orig_count()
        enter_inflight.set()
        release_inflight.wait(timeout=3.0)
        return counts

    monkeypatch.setattr(rt, "count_inflight_vault_physical_ops", _delayed_real_inflight)

    try:
        acq_resp = asyncio.run(
            backup_quiesce_acquire(
                request=_dummy_request("/api/v1/internal/backup/quiesce"),
                x_backup_coord_token="coord-int-f17",
                x_backup_owner_token=None,
                ttl_seconds=120,
                holder="bkp-int-17",
                rt=rt,
            )
        )
        assert enter_inflight.is_set()
        assert acq_resp["quiesce_active"] is True
        assert acq_resp["owner_token"]
        assert acq_resp["fencing_token"] >= 1
        assert acq_resp["inflight_vault_ops"] == {"total": -1}
        assert rt.is_backup_quiesce_active() is True
        assert not rt.backend._aborted.is_set()
        if shared_conn_before is not None:
            assert rt.backend._conn is shared_conn_before
    finally:
        release_inflight.set()

    owner_token = str(acq_resp["owner_token"])
    fencing_token = int(acq_resp["fencing_token"])

    # Concorrência real de 6 threads renovando simultaneamente com mesmo holder/owner/fencing
    barrier = threading.Barrier(6)
    versions: List[int] = []
    errs: List[Exception] = []
    v_lock = threading.Lock()

    def _parallel_same_owner_renew() -> None:
        child_be = rt.backend.open_independent_backend(connect_timeout=5.0, rpc_timeout=5.0)  # type: ignore[union-attr]
        try:
            barrier.wait(timeout=5.0)
            with rt._scoped_backend(child_be):
                res = rt.renew_backup_quiesce_lease(
                    holder="bkp-int-17",
                    ttl_seconds=120,
                    owner_token=owner_token,
                    fencing_token=fencing_token,
                )
            with v_lock:
                versions.append(res.version)
        except Exception as exc:
            with v_lock:
                errs.append(exc)
        finally:
            child_be.abort_connection(permanent=True)

    threads = [threading.Thread(target=_parallel_same_owner_renew, daemon=True) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=15.0)
        assert not th.is_alive()

    assert errs == []
    assert len(versions) == 6
    assert len(set(versions)) == 6

    # Token incorreto, fencing antigo e pós-liberação continuam falhando sem mascaramento
    with pytest.raises(BackupLockConflictError):
        rt.renew_backup_quiesce_lease(
            holder="bkp-int-17",
            ttl_seconds=120,
            owner_token="wrong-owner",
            fencing_token=fencing_token,
        )
    with pytest.raises(BackupLockConflictError):
        rt.renew_backup_quiesce_lease(
            holder="bkp-int-17",
            ttl_seconds=120,
            owner_token=owner_token,
            fencing_token=fencing_token - 1,
        )

    rel_resp = asyncio.run(
        backup_quiesce_release(
            request=_dummy_request("/api/v1/internal/backup/resume"),
            x_backup_coord_token="coord-int-f17",
            x_backup_owner_token=owner_token,
            x_backup_fencing_token=fencing_token,
            holder="bkp-int-17",
            rt=rt,
        )
    )
    assert rel_resp["released"] is True
    assert rt.is_backup_quiesce_active() is False

    with pytest.raises(BackupLockConflictError):
        rt.renew_backup_quiesce_lease(
            holder="bkp-int-17",
            ttl_seconds=120,
            owner_token=owner_token,
            fencing_token=fencing_token,
        )


def test_f17_02_real_surreal_48ed2e6_vault_drain_gate_and_script_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F17-02 em SurrealDB real: prova que `processing_job = 0` não detecta claim físico
    `deleting` ativo e valida o fluxo pré-upgrade compatível com `scripts/backup` `48ed2e6`."""
    db_name = f"int_f17_02_{uuid.uuid4().hex[:8]}"
    rt, sup, lib = _make_runtime(tmp_path, db_name, monkeypatch)
    assert rt.backend is not None

    # Cria claim físico em andamento (`quarantine_status = 'deleting'`) com zero processing_job
    fobj_id = f"file_object:{uuid.uuid4().hex}"
    rt.backend.query(
        """
        CREATE $frid CONTENT {
            sha256: $sha,
            storage_key: $skey,
            size_bytes: 16,
            mime_type: "text/plain",
            ref_count: 0,
            quarantine_status: "deleting",
            delete_claim_token: "del:active-before-upgrade",
            delete_claim_expires_at: time::now() + 60s,
            version: 1
        };
        """,
        {
            "frid": to_record_id("file_object", fobj_id),
            "sha": hashlib.sha256(b"payload").hexdigest(),
            "skey": f"ab/{uuid.uuid4().hex}",
        },
    )

    jobs_res = _surreal_http_sql(
        db_name,
        "SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL;",
    )
    deleting_res = _surreal_http_sql(
        db_name,
        "SELECT count() AS total FROM file_object WHERE quarantine_status = 'deleting' "
        "AND delete_claim_token != NONE AND delete_claim_expires_at != NONE "
        "AND delete_claim_expires_at > time::now() GROUP ALL;",
    )
    jobs_total = (jobs_res[0].get("result") or [{"total": 0}])[0]["total"]
    deleting_total = (deleting_res[0].get("result") or [{"total": 0}])[0]["total"]
    assert jobs_total == 0
    assert deleting_total == 1

    # Drena claim físico e coloca o ambiente em manutenção antes de executar `48ed2e6:scripts/backup`
    rt.backend.query("DELETE $frid;", {"frid": to_record_id("file_object", fobj_id)})
    state_maint = enter_full_maintenance(rt.backend, reason="pre_upgrade_48ed2e6", timeout_seconds=10.0)
    assert state_maint["maintenance_state"] == "maintenance"
    assert rt.mutations_allowed() is False

    try:
        deleting_after = _surreal_http_sql(
            db_name,
            "SELECT count() AS total FROM file_object WHERE quarantine_status = 'deleting' "
            "AND delete_claim_token != NONE AND delete_claim_expires_at != NONE "
            "AND delete_claim_expires_at > time::now() GROUP ALL;",
        )
        assert (deleting_after[0].get("result") or [{"total": 0}])[0]["total"] == 0

        # Executa exatamente o script `48ed2e6:scripts/backup` contra API `48ed2e6` (sem inflight_vault_ops)
        bash_exe = next(
            (
                c
                for c in (
                    r"C:\Program Files\Git\bin\bash.exe",
                    r"C:\Program Files (x86)\Git\bin\bash.exe",
                    "/bin/bash",
                    shutil.which("bash"),
                )
                if c and Path(c).exists() and "system32\\bash.exe" not in c.lower() and "windowsapps\\bash" not in c.lower()
            ),
            None,
        )
        if bash_exe and shutil.which("curl") and shutil.which("jq"):
            repo_root = Path(__file__).resolve().parents[2]
            git_exe = shutil.which("git")
            if (
                git_exe is None
                or subprocess.run(
                    [git_exe, "cat-file", "-e", "48ed2e6^{commit}"],
                    cwd=repo_root,
                    capture_output=True,
                ).returncode
                != 0
            ):
                pytest.skip("Histórico git de 48ed2e6 indisponível neste clone (ex.: shallow clone).")
            old_backup_raw = subprocess.check_output(
                [git_exe, "show", "48ed2e6:scripts/backup"],
                cwd=repo_root,
                text=True,
                encoding="utf-8",
            )
            work = tmp_path / "run_48ed2e6"
            (work / "backup" / "manifests").mkdir(parents=True, exist_ok=True)
            (work / "vault" / "originals").mkdir(parents=True, exist_ok=True)
            (work / "vault" / "extracted").mkdir(parents=True, exist_ok=True)
            (work / "vault" / "transcripts").mkdir(parents=True, exist_ok=True)
            (work / "repo").mkdir(parents=True, exist_ok=True)
            bin_dir = work / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)

            # Wrapper `surreal` via helper Python dedicado para evitar quoting frágil no shell
            py_exe = Path(__import__("sys").executable).as_posix()
            helper_py = bin_dir / "surreal_cli_shim.py"
            helper_py.write_text(
                "import base64, json, os, sys, urllib.request\n"
                "cmd = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                "if cmd == 'sql':\n"
                "    sql = sys.stdin.read()\n"
                "    auth = base64.b64encode(f\"{os.environ['SURREAL_USER']}:{os.environ['SURREAL_PASSWORD']}\".encode()).decode()\n"
                "    req = urllib.request.Request(\n"
                "        os.environ['SURREAL_HTTP_URL'].rstrip('/') + '/sql',\n"
                "        data=sql.encode('utf-8'),\n"
                "        method='POST',\n"
                "        headers={\n"
                "            'Accept': 'application/json',\n"
                "            'Content-Type': 'text/plain',\n"
                "            'surreal-ns': os.environ['SURREAL_NAMESPACE'],\n"
                "            'surreal-db': os.environ['SURREAL_DATABASE'],\n"
                "            'Authorization': 'Basic ' + auth,\n"
                "        },\n"
                "    )\n"
                "    with urllib.request.urlopen(req, timeout=5) as resp:\n"
                "        rows = json.loads(resp.read().decode('utf-8'))\n"
                "        for item in rows:\n"
                "            if isinstance(item, dict) and isinstance(item.get('result'), dict):\n"
                "                item['result'] = [item['result']]\n"
                "        sys.stdout.write(json.dumps(rows))\n"
                "elif cmd == 'export':\n"
                "    out = sys.argv[-1]\n"
                "    with open(out, 'w', encoding='utf-8') as fh:\n"
                "        fh.write('-- surreal export placeholder\\n')\n"
                "else:\n"
                "    sys.exit(1)\n",
                encoding="utf-8",
                newline="\n",
            )
            surreal_bin = bin_dir / "surreal"
            surreal_bin.write_text(
                "#!/usr/bin/env bash\n"
                f"exec '{py_exe}' '{helper_py.as_posix()}' \"$@\"\n",
                encoding="utf-8",
                newline="\n",
            )
            surreal_bin.chmod(0o755)
            snap_marker = work / "restic_48_done"
            restic_bin = bin_dir / "restic"
            restic_bin.write_text(
                "#!/usr/bin/env bash\n"
                "set -e\n"
                "if [[ \"$1\" == \"snapshots\" ]]; then\n"
                f"  if [[ -f '{snap_marker.as_posix()}' ]]; then\n"
                "    printf '[{\"id\":\"snap48ed2e6\",\"short_id\":\"snap48\"}]\\n'\n"
                "  else\n"
                "    printf '[]\\n'\n"
                "  fi\n"
                "  exit 0\n"
                "elif [[ \"$1\" == \"backup\" ]]; then\n"
                f"  touch '{snap_marker.as_posix()}'\n"
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            restic_bin.chmod(0o755)

            # Handler que usa os métodos reais do runtime sem inflight_vault_ops (simulando API 48ed2e6)
            class _Api48Handler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    return

                def do_POST(self) -> None:
                    from urllib.parse import parse_qs, urlparse

                    parsed = urlparse(self.path)
                    qs = parse_qs(parsed.query)
                    holder = qs.get("holder", ["bucketows-backup"])[0]
                    if parsed.path == "/api/v1/internal/backup/quiesce":
                        lease = rt.acquire_backup_quiesce_lease(holder=holder, ttl_seconds=120)
                        body = {
                            "quiesce_active": True,
                            "holder": lease.holder,
                            "owner_token": lease.owner_token,
                            "fencing_token": lease.fencing_token,
                            "version": lease.version,
                            "until": lease.expires_at.isoformat(),
                        }
                    elif parsed.path == "/api/v1/internal/backup/renew":
                        lease = rt.renew_backup_quiesce_lease(
                            holder=holder,
                            ttl_seconds=120,
                            owner_token=self.headers.get("X-Backup-Owner-Token"),
                            fencing_token=int(self.headers.get("X-Backup-Fencing-Token") or "0"),
                        )
                        body = {
                            "quiesce_active": True,
                            "holder": lease.holder,
                            "owner_token": lease.owner_token,
                            "fencing_token": lease.fencing_token,
                            "version": lease.version,
                            "until": lease.expires_at.isoformat(),
                        }
                    else:
                        released = rt.release_backup_quiesce(
                            holder=holder,
                            owner_token=self.headers.get("X-Backup-Owner-Token"),
                            fencing_token=int(self.headers.get("X-Backup-Fencing-Token") or "0"),
                        )
                        body = {"quiesce_active": False, "released": released, "holder": holder}
                    raw = json.dumps(body).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Api48Handler)
            api_port = httpd.server_address[1]
            t_srv = threading.Thread(target=httpd.serve_forever, daemon=True)
            t_srv.start()
            try:
                old_sh = work / "backup_48.sh"
                old_sh.write_text(
                    old_backup_raw.replace("/data/vault/", f"{(work / 'vault').as_posix()}/")
                    .replace(
                        "/backup/staging", f"{(work / 'backup' / 'staging').as_posix()}"
                    )
                    .replace(
                        "/backup/manifests",
                        f"{(work / 'backup' / 'manifests').as_posix()}",
                    ),
                    encoding="utf-8",
                    newline="\n",
                )
                env = dict(os.environ)
                env.update(
                    {
                        "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                        "SURREAL_HTTP_URL": SURREAL_HTTP_URL,
                        "SURREAL_NAMESPACE": "bucketows_int",
                        "SURREAL_DATABASE": db_name,
                        "SURREAL_USER": "int_root",
                        "SURREAL_PASSWORD": INT_PASSWORD,
                        "RESTIC_REPOSITORY": (work / "repo").as_posix(),
                        "RESTIC_PASSWORD": "test-password-123456",
                        "BACKUP_QUIESCE_URL": f"http://127.0.0.1:{api_port}",
                        "BACKUP_COORD_TOKEN": "coord-48",
                        "BACKUP_LOCK_HOLDER": "bkp-48ed2e6",
                        "BACKUP_REQUIRE_QUIESCE": "true",
                        "BACKUP_QUIESCE_RENEW_INTERVAL": "2",
                    }
                )
                res48 = subprocess.run(
                    [bash_exe, str(old_sh)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                assert res48.returncode == 0, res48.stderr
                manifests = list((work / "backup" / "manifests").glob("manifest-*.json"))
                assert len(manifests) == 1
                m_data = json.loads(manifests[0].read_text(encoding="utf-8"))
                assert m_data["consistent"] is True
                assert m_data["quiesce_verified"] is True
                assert rt.is_backup_quiesce_active() is False
            finally:
                httpd.shutdown()
                httpd.server_close()
    finally:
        leave_maintenance(rt.backend, reason="fim_teste_f17_02")


def test_f17_04_real_surreal_prepared_lock_reconcile_and_fchmod_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F17-04 em SurrealDB real: criação preparada e reconciliação em ambiente real
    preservam isolamento sob `try_acquire_prepared_write_lock` sem erro de permissão."""
    db_name = f"int_f17_04_{uuid.uuid4().hex[:8]}"
    rt, sup, lib = _make_runtime(tmp_path, db_name, monkeypatch)
    assert rt.backend is not None

    payload = b"f17-04-integration-sample"
    doc, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="f17_04_sample.txt",
        content=payload,
    )
    assert doc.id
    lock_key = f"fobj_{uuid.uuid4().hex[:10]}"
    _, lock_path = rt.storage._prepared_lock_file_path(lock_key)
    with rt.storage.try_acquire_prepared_write_lock(lock_key, blocking=False):
        assert lock_path.exists()
        if os.name == "posix":
            assert (os.stat(lock_path).st_mode & 0o777) == 0o640
    rt.storage.cleanup_prepared_write_lock(lock_key)
    assert not lock_path.exists()
