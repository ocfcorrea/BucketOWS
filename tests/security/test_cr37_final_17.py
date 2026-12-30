"""Regressões determinísticas de segurança, concorrência e runbook — CR37-FINAL-17.

Cobre de forma reprodutível os cinco achados da revisão remota de 29/12/2026:
- F17-01 (`api/v1/admin_router.py`): `/internal/backup/quiesce` isola conexão e limita
  timeout também na aquisição e em `count_inflight_vault_physical_ops`, preservando
  `owner_token`, `fencing_token` e a trava já adquirida quando apenas a contagem falha,
  sem bloquear o event loop nem abortar conexões de outras operações.
- F17-02 (`docs/RUNBOOK-UPDATE.md`): procedimento pré-upgrade compatível com `48ed2e6`
  exige bloqueio de writers/workers, reinício isolado da API em manutenção e
  verificação explícita de drenagem física do Vault (`file_object.quarantine_status = 'deleting'`),
  rejeitando prova apenas por `processing_job` e mantendo compatibilidade fail-closed.
- F17-03 (`open_notebook/database/state_store.py`): verificação de aborto e publicação de
  `db.socket` ocorrem atomicamente sob `_socket_ref_lock`, com fechamento fora da seção
  crítica, sem deadlocks e preservando operações com outro `op_token`.
- F17-04 (`open_notebook/vault/storage.py`): permissões em POSIX são aplicadas pelo
  descritor aberto (`os.fchmod`) em `try_acquire_prepared_write_lock` e gravações de
  quarentena/originais, evitando `FileNotFoundError` antes da checagem de inode durante
  corrida `flock`/`unlink` entre processos.
- F17-05 (`scripts/backup` + `DistributedLeaseLock.renew`): serialização e retry estritamente
  limitado para conflitos transitórios `409`/CAS entre heartbeat e confirmação de drenagem,
  sem jamais mascarar perda real de lease, troca de owner, fencing inválido, expiração ou
  falha de drenagem.
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import HTTPException
from starlette.requests import Request
from surrealdb.data.cbor import decode as cbor_decode  # type: ignore
from surrealdb.data.cbor import encode as cbor_encode  # type: ignore
from websockets.sync import server as ws_server_sync
from websockets.typing import Subprotocol

from api.v1.admin_router import (
    backup_quiesce_acquire,
    backup_quiesce_release,
    backup_quiesce_renew,
)
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.state_store import (
    DistributedLeaseLock,
    DistributedLockConflictError,
    DistributedLockResult,
    SurrealBackend,
    SurrealTransportAbortedError,
)
from open_notebook.vault.library import LibraryKind
from open_notebook.vault.storage import PreparedWriteLockBusyError, VaultStorage


class _ScriptedCborServer:
    """Servidor WebSocket/CBOR local com suporte a bloqueio em signin ou query."""

    def __init__(self, *, stall_signin: bool = False) -> None:
        self.stall_signin = stall_signin
        self.signin_entered = threading.Event()
        self.unblock = threading.Event()
        self.queries: List[str] = []
        self.methods: List[str] = []
        self._server: Any = None
        self.port: int = 0
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        def _handler(ws: Any) -> None:
            for raw_msg in ws:
                req = cbor_decode(
                    raw_msg if isinstance(raw_msg, bytes) else raw_msg.encode()
                )
                rid = req.get("id")
                method = str(req.get("method") or "")
                self.methods.append(method)
                if method in ("signin", "authenticate"):
                    if self.stall_signin:
                        self.signin_entered.set()
                        self.unblock.wait(timeout=10.0)
                        return
                    ws.send(cbor_encode({"id": rid, "result": "jwt-local-f17"}))
                elif method == "use":
                    ws.send(cbor_encode({"id": rid, "result": None}))
                elif method == "query":
                    params = req.get("params") or []
                    sql = str(params[0] if params else "")
                    self.queries.append(sql)
                    ws.send(
                        cbor_encode(
                            {
                                "id": rid,
                                "result": [
                                    {"status": "OK", "result": [{"ok": True, "sql": sql}]}
                                ],
                            }
                        )
                    )
                else:
                    ws.send(cbor_encode({"id": rid, "result": None}))

        self._server = ws_server_sync.serve(
            _handler,
            "127.0.0.1",
            0,
            subprotocols=[Subprotocol("cbor")],
        )
        self.port = self._server.socket.getsockname()[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self.unblock.set()
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:
                pass


def _make_memory_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[BucketOWSRuntime, Any, Any]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    sup = rt.auth.create_user(
        username="cr3717_sup",
        full_name="Superadmin CR37-17",
        password="FraseCR3717Segura2026!",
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
        actor_id=sup.id,
        name="LibCR3717",
        kind=LibraryKind.PRIVATE,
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


def _find_native_bash() -> str | None:
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        "/bin/bash",
        shutil.which("bash"),
    ]
    return next(
        (
            c
            for c in candidates
            if c
            and Path(c).exists()
            and "system32\\bash.exe" not in c.lower()
            and "windowsapps\\bash" not in c.lower()
        ),
        None,
    )


def _mp_worker_acquire_and_release(
    root_str: str, key: str, loops: int, stop_flag_str: str
) -> List[str]:
    errors: List[str] = []
    storage = VaultStorage(root=root_str)
    stop_flag = Path(stop_flag_str)
    for idx in range(loops):
        if stop_flag.exists():
            break
        try:
            with storage.try_acquire_prepared_write_lock(key, blocking=False):
                time.sleep(0.002)
        except PreparedWriteLockBusyError:
            pass
        except BaseException as exc:
            errors.append(f"acquire[{idx}]: {type(exc).__name__}: {exc}")
        time.sleep(0.001)
    return errors


def _mp_worker_cleanup(
    root_str: str, key: str, loops: int, stop_flag_str: str
) -> List[str]:
    errors: List[str] = []
    storage = VaultStorage(root=root_str)
    stop_flag = Path(stop_flag_str)
    for idx in range(loops):
        if stop_flag.exists():
            break
        try:
            storage.cleanup_prepared_write_lock(key)
        except BaseException as exc:
            errors.append(f"cleanup[{idx}]: {type(exc).__name__}: {exc}")
        time.sleep(0.001)
    return errors


@pytest.mark.asyncio
async def test_f17_01_quiesce_acquire_isolates_inflight_preserves_tokens_and_event_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F17-01: `/internal/backup/quiesce` isola conexão + timeout na aquisição e contagem,
    preserva `owner_token`/`fencing_token` quando só `count_inflight` falha/expira, não bloqueia
    o event loop e nunca derruba conexões de outras operações."""
    srv = _ScriptedCborServer()
    port = srv.start()
    try:
        monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f17-secret")
        monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.4")
        monkeypatch.setenv("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "0.15")

        rt, _, _ = _make_memory_runtime(tmp_path, monkeypatch)
        shared_be = SurrealBackend(
            url=f"ws://127.0.0.1:{port}/rpc",
            namespace="ns",
            database="db",
            username="u",
            password="p",
            connect_timeout=1.0,
            rpc_timeout=1.0,
        )
        assert shared_be.query("RETURN 1;") == [{"ok": True, "sql": "RETURN 1;"}]
        shared_conn_before = shared_be._conn
        assert shared_conn_before is not None

        opened_dedicated: List[SurrealBackend] = []
        orig_open = shared_be.open_independent_backend

        def _spy_open_independent(*, connect_timeout=None, rpc_timeout=None):
            child = orig_open(connect_timeout=connect_timeout, rpc_timeout=rpc_timeout)
            opened_dedicated.append(child)
            return child

        shared_be.open_independent_backend = _spy_open_independent  # type: ignore[method-assign]
        rt.backend = shared_be  # type: ignore[assignment]

        expected_lease = DistributedLockResult(
            holder="bucketows-backup",
            owner_token="own-tok-f17-preserved",
            fencing_token=19,
            version=19,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
        )
        acquire_backends_seen: List[Any] = []

        def _fake_acquire(**_kw: Any) -> DistributedLockResult:
            eff = rt._effective_backend()
            acquire_backends_seen.append(eff)
            assert eff is not None
            eff.query("RETURN 1;")
            return expected_lease

        rt.acquire_backup_quiesce_lease = _fake_acquire  # type: ignore[method-assign]
        rt.audit._backend = None  # registra auditoria sem competir pelo socket mock

        enter_inflight = threading.Event()
        release_inflight = threading.Event()
        inflight_backends_seen: List[Any] = []

        def _slow_inflight() -> Dict[str, int]:
            eff = rt._effective_backend()
            inflight_backends_seen.append(eff)
            assert eff is not None
            eff.query("RETURN 1;")
            enter_inflight.set()
            release_inflight.wait(timeout=3.0)
            return {"total": 2}

        rt.count_inflight_vault_physical_ops = _slow_inflight  # type: ignore[method-assign]

        loop_ticks: List[float] = []
        stop_loop_probe = threading.Event()

        async def _probe_event_loop() -> None:
            while not stop_loop_probe.is_set():
                t_a = time.monotonic()
                await asyncio.sleep(0.02)
                loop_ticks.append(time.monotonic() - t_a)

        stop_bg = threading.Event()
        bg_errors: List[Exception] = []
        bg_ok_count = 0

        def _shared_worker() -> None:
            nonlocal bg_ok_count
            while not stop_bg.is_set():
                try:
                    shared_be.query("RETURN 1;")
                    bg_ok_count += 1
                except Exception as exc:
                    bg_errors.append(exc)
                    return
                time.sleep(0.01)

        bg_thread = threading.Thread(target=_shared_worker, daemon=True)
        bg_thread.start()
        probe_task = asyncio.create_task(_probe_event_loop())
        try:
            t0 = time.monotonic()
            resp = await backup_quiesce_acquire(
                request=_dummy_request("/api/v1/internal/backup/quiesce"),
                x_backup_coord_token="coord-f17-secret",
                x_backup_owner_token=None,
                ttl_seconds=120,
                holder="bucketows-backup",
                rt=rt,
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 1.2
            # A trava adquirida e os tokens permanecem intactos quando só a contagem falha
            assert resp["quiesce_active"] is True
            assert resp["holder"] == "bucketows-backup"
            assert resp["owner_token"] == "own-tok-f17-preserved"
            assert resp["fencing_token"] == 19
            assert resp["inflight_vault_ops"] == {"total": -1}
            assert enter_inflight.is_set()
            assert len(opened_dedicated) == 2
            assert acquire_backends_seen[0] is opened_dedicated[0]
            assert inflight_backends_seen[0] is opened_dedicated[1]
            assert all(c is not shared_be for c in opened_dedicated)
            assert all(c._aborted.is_set() for c in opened_dedicated)
            assert not shared_be._aborted.is_set()
            assert shared_be._conn is shared_conn_before
            assert bg_errors == []
            assert bg_ok_count >= 5
            # Event loop permaneceu responsivo durante a espera limitada de count_inflight
            assert max(loop_ticks or [0.0]) < 0.25

            # Subcaso 2: exceção na contagem também preserva tokens e retorna {"total": -1}
            def _boom_inflight() -> Dict[str, int]:
                raise RuntimeError("falha simulada na contagem")

            rt.count_inflight_vault_physical_ops = _boom_inflight  # type: ignore[method-assign]
            resp_err = await backup_quiesce_acquire(
                request=_dummy_request("/api/v1/internal/backup/quiesce"),
                x_backup_coord_token="coord-f17-secret",
                x_backup_owner_token=None,
                ttl_seconds=120,
                holder="bucketows-backup",
                rt=rt,
            )
            assert resp_err["quiesce_active"] is True
            assert resp_err["owner_token"] == "own-tok-f17-preserved"
            assert resp_err["fencing_token"] == 19
            assert resp_err["inflight_vault_ops"] == {"total": -1}

            # Subcaso 3: timeout na própria aquisição e no /resume devolve 503 sem matar shared_be
            release_inflight.set()

            def _slow_acquire(**_kw: Any) -> DistributedLockResult:
                time.sleep(4.1)
                return expected_lease

            rt.acquire_backup_quiesce_lease = _slow_acquire  # type: ignore[method-assign]
            with pytest.raises(HTTPException) as exc_acq:
                await backup_quiesce_acquire(
                    request=_dummy_request("/api/v1/internal/backup/quiesce"),
                    x_backup_coord_token="coord-f17-secret",
                    x_backup_owner_token=None,
                    ttl_seconds=120,
                    holder="bucketows-backup",
                    rt=rt,
                )
            assert exc_acq.value.status_code == 503

            # Subcaso 3B: sequência saudável com connect/signin/use + 5 ops (7 etapas * 0.34s = 2.38s)
            # conclui 200 OK sem aborto prematuro nem lease órfão
            def _multistep_acquire(**kw: Any) -> DistributedLockResult:
                eff = rt._effective_backend()
                assert eff is not None
                for _ in range(7):
                    eff.query("RETURN 1;")
                    time.sleep(0.34)
                return DistributedLockResult(
                    holder=str(kw.get("holder") or "bucketows-backup"),
                    owner_token=str(kw.get("owner_token") or "own-multistep"),
                    fencing_token=20,
                    version=20,
                    expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
                )

            rt.acquire_backup_quiesce_lease = _multistep_acquire  # type: ignore[method-assign]
            rt.count_inflight_vault_physical_ops = lambda: {"total": 0}  # type: ignore[method-assign]
            resp_ms = await backup_quiesce_acquire(
                request=_dummy_request("/api/v1/internal/backup/quiesce"),
                x_backup_coord_token="coord-f17-secret",
                x_backup_owner_token="client-tok-f17",
                ttl_seconds=120,
                holder="bucketows-backup",
                rt=rt,
            )
            assert resp_ms["quiesce_active"] is True
            assert resp_ms["owner_token"] == "client-tok-f17"

            # Liberação multi-etapa (5 etapas * 0.34s = 1.70s < release_outer_timeout 2.5s) conclui OK
            def _multistep_release(**_kw: Any) -> bool:
                eff = rt._effective_backend()
                assert eff is not None
                for _ in range(5):
                    eff.query("RETURN 1;")
                    time.sleep(0.34)
                return True

            rt.release_backup_quiesce = _multistep_release  # type: ignore[method-assign]
            resp_ms_rel = await backup_quiesce_release(
                request=_dummy_request("/api/v1/internal/backup/resume"),
                x_backup_coord_token="coord-f17-secret",
                x_backup_owner_token="client-tok-f17",
                x_backup_fencing_token=20,
                holder="bucketows-backup",
                rt=rt,
            )
            assert resp_ms_rel["released"] is True

            # Subcaso 3C: env de timeout inválido falha explicitamente com 500 (nunca 400 de chamador)
            monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "abc")
            with pytest.raises(HTTPException) as exc_cfg:
                await backup_quiesce_acquire(
                    request=_dummy_request("/api/v1/internal/backup/quiesce"),
                    x_backup_coord_token="coord-f17-secret",
                    x_backup_owner_token=None,
                    ttl_seconds=120,
                    holder="bucketows-backup",
                    rt=rt,
                )
            assert exc_cfg.value.status_code == 500
            with pytest.raises(HTTPException) as exc_cfg_rel:
                await backup_quiesce_release(
                    request=_dummy_request("/api/v1/internal/backup/resume"),
                    x_backup_coord_token="coord-f17-secret",
                    x_backup_owner_token="client-tok-f17",
                    x_backup_fencing_token=20,
                    holder="bucketows-backup",
                    rt=rt,
                )
            assert exc_cfg_rel.value.status_code == 500
            with pytest.raises(HTTPException) as exc_cfg_ren:
                await backup_quiesce_renew(
                    request=_dummy_request("/api/v1/internal/backup/renew"),
                    x_backup_coord_token="coord-f17-secret",
                    x_backup_owner_token="client-tok-f17",
                    x_backup_fencing_token=20,
                    ttl_seconds=120,
                    holder="bucketows-backup",
                    include_inflight=False,
                    rt=rt,
                )
            assert exc_cfg_ren.value.status_code == 500
            monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.4")
            del rt.acquire_backup_quiesce_lease
            with pytest.raises(HTTPException) as exc_bad_holder:
                await backup_quiesce_acquire(
                    request=_dummy_request("/api/v1/internal/backup/quiesce"),
                    x_backup_coord_token="coord-f17-secret",
                    x_backup_owner_token=None,
                    ttl_seconds=120,
                    holder="   ",
                    rt=rt,
                )
            assert exc_bad_holder.value.status_code == 400

            def _slow_release(**_kw: Any) -> bool:
                time.sleep(2.9)
                return True

            rt.release_backup_quiesce = _slow_release  # type: ignore[method-assign]
            with pytest.raises(HTTPException) as exc_rel:
                await backup_quiesce_release(
                    request=_dummy_request("/api/v1/internal/backup/resume"),
                    x_backup_coord_token="coord-f17-secret",
                    x_backup_owner_token=expected_lease.owner_token,
                    x_backup_fencing_token=expected_lease.fencing_token,
                    holder="bucketows-backup",
                    rt=rt,
                )
            assert exc_rel.value.status_code == 503
            assert not shared_be._aborted.is_set()
            assert shared_be._conn is shared_conn_before
            assert bg_errors == []

            # Subcaso 4: caminho fallback operation_scope aborta apenas o token da operação falha
            shared_be.open_independent_backend = None  # type: ignore[method-assign]
            release_fallback = threading.Event()

            def _slow_inflight_fallback() -> Dict[str, int]:
                release_fallback.wait(timeout=2.0)
                return {"total": 0}

            rt.acquire_backup_quiesce_lease = lambda **_kw: expected_lease  # type: ignore[method-assign]
            rt.count_inflight_vault_physical_ops = _slow_inflight_fallback  # type: ignore[method-assign]
            resp_fb = await backup_quiesce_acquire(
                request=_dummy_request("/api/v1/internal/backup/quiesce"),
                x_backup_coord_token="coord-f17-secret",
                x_backup_owner_token=None,
                ttl_seconds=120,
                holder="bucketows-backup",
                rt=rt,
            )
            release_fallback.set()
            assert resp_fb["owner_token"] == "own-tok-f17-preserved"
            assert resp_fb["inflight_vault_ops"] == {"total": -1}
            assert shared_be.query("RETURN 9;") == [{"ok": True, "sql": "RETURN 9;"}]
        finally:
            stop_loop_probe.set()
            await probe_task
            release_inflight.set()
            stop_bg.set()
            bg_thread.join(timeout=2.0)
            shared_be.abort_connection(permanent=True)
    finally:
        srv.stop()


def test_f17_02_runbook_48ed2e6_pre_upgrade_contract_blocks_insufficient_job_count(
    tmp_path: Path,
) -> None:
    """F17-02: `RUNBOOK-UPDATE.md` exige bloqueio de writers/workers, restart da API isolada
    e verificação física direta (`file_object.quarantine_status = 'deleting'`) na `48ed2e6`,
    proibindo aceitar contagem de jobs isolada e mantendo `scripts/backup` fail-closed."""
    repo_root = Path(__file__).resolve().parents[2]
    runbook = (repo_root / "docs" / "RUNBOOK-UPDATE.md").read_text(encoding="utf-8")

    # Contrato normativo no Runbook (executa sempre, inclusive em checkout raso)
    assert "48ed2e6" in runbook
    assert "bucketows-worker" in runbook and "bucketows-transcriber" in runbook
    assert "bucketows-web" in runbook
    assert "reiniciar `bucketows-api`" in runbook.lower()
    assert "file_object WHERE quarantine_status = 'deleting'" in runbook
    assert "**nunca** execute `bucketows-backup` novo contra API antiga em modo live-quiesce" in runbook
    assert "processing_job running == 0` **não** comprova consistência" in runbook
    assert "abortar o upgrade e bloquear o procedimento" in runbook

    # Novo `scripts/backup` continua falhando fechado contra API estilo `48ed2e6` sem `inflight_vault_ops`
    bash_exe = _find_native_bash()
    if bash_exe and shutil.which("curl") and shutil.which("jq"):
        class _OldApiHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path == "/api/v1/internal/backup/quiesce":
                    body = json.dumps(
                        {
                            "quiesce_active": True,
                            "holder": "h48",
                            "owner_token": "tok-old",
                            "fencing_token": 1,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                elif parsed.path == "/api/v1/internal/backup/renew":
                    body = json.dumps(
                        {
                            "quiesce_active": True,
                            "holder": "h48",
                            "owner_token": "tok-old",
                            "fencing_token": 1,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                else:
                    body = json.dumps({"quiesce_active": False, "released": True}).encode("utf-8")
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _OldApiHandler)
        api_port = httpd.server_address[1]
        t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
        t_http.start()
        try:
            work_root = tmp_path / "mixed_ver_root"
            bin_dir = work_root / "bin"
            (work_root / "backup" / "manifests").mkdir(parents=True, exist_ok=True)
            (work_root / "vault" / "originals").mkdir(parents=True, exist_ok=True)
            (work_root / "repo").mkdir(parents=True, exist_ok=True)
            bin_dir.mkdir(parents=True, exist_ok=True)

            surreal_bin = bin_dir / "surreal"
            surreal_bin.write_text(
                "#!/usr/bin/env bash\n"
                "if [[ \"$1\" == \"sql\" ]]; then\n"
                "  q=\"$(cat)\"\n"
                "  if [[ \"$q\" == *\"backup_lock:singleton\"* ]]; then\n"
                "    printf '[{\"status\":\"OK\",\"result\":[{\"lock_state\":\"active\",\"holder\":\"h48\",\"fencing_token\":1}]}]\\n'\n"
                "  elif [[ \"$q\" == *\"VAULT_OPS_SQL\"* || \"$q\" == *\"file_object_deleting\"* ]]; then\n"
                "    printf '[{\"status\":\"OK\",\"result\":[{\"file_object_deleting\":0,\"physical_unlink_inflight\":0,\"replaced_original_deleting\":0,\"prepared_original_deleting\":0,\"prepared_original_publishing\":0,\"rag_index_cleaning\":0}]}]\\n'\n"
                "  else\n"
                "    printf '[{\"status\":\"OK\",\"result\":[{\"total\":0}]}]\\n'\n"
                "  fi\n"
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            surreal_bin.chmod(0o755)
            script_copy = work_root / "backup.sh"
            raw_script = (repo_root / "scripts" / "backup").read_text(encoding="utf-8")
            script_copy.write_text(
                raw_script.replace(
                    "/data/vault/", f"{(work_root / 'vault').as_posix()}/"
                )
                .replace(
                    "/backup/staging", f"{(work_root / 'backup' / 'staging').as_posix()}"
                )
                .replace(
                    "/backup/manifests",
                    f"{(work_root / 'backup' / 'manifests').as_posix()}",
                ),
                encoding="utf-8",
                newline="\n",
            )
            env = dict(os.environ)
            env.update(
                {
                    "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                    "SURREAL_HTTP_URL": "http://127.0.0.1:9",
                    "SURREAL_NAMESPACE": "ns",
                    "SURREAL_DATABASE": "db",
                    "SURREAL_USER": "u",
                    "SURREAL_PASSWORD": "p",
                    "RESTIC_REPOSITORY": (work_root / "repo").as_posix(),
                    "RESTIC_PASSWORD": "test-password-123456",
                    "BACKUP_QUIESCE_URL": f"http://127.0.0.1:{api_port}",
                    "BACKUP_COORD_TOKEN": "tok-f17",
                    "BACKUP_LOCK_HOLDER": "h48",
                    "BACKUP_REQUIRE_QUIESCE": "true",
                    "BACKUP_QUIESCE_WAIT_SECONDS": "2",
                }
            )
            res = subprocess.run(
                [bash_exe, str(script_copy)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert res.returncode != 0
            assert "inflight_vault_ops" in (res.stderr + res.stdout)
        finally:
            httpd.shutdown()
            httpd.server_close()

    # Evidência histórica adicional em `48ed2e6` quando o histórico git completo estiver presente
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

    old_backup = subprocess.check_output(
        [git_exe, "show", "48ed2e6:scripts/backup"],
        cwd=repo_root,
        text=True,
        encoding="utf-8",
    )
    old_library = subprocess.check_output(
        [git_exe, "show", "48ed2e6:open_notebook/vault/library.py"],
        cwd=repo_root,
        text=True,
        encoding="utf-8",
    )
    assert "FROM processing_job WHERE status = 'running'" in old_backup
    assert "delete_claim_expires_at" not in old_backup
    assert "cleanup_pending_unlinks" in old_library


def test_f17_03_atomic_abort_check_and_socket_publish_prevents_race_and_deadlock() -> None:
    """F17-03: aborto imediatamente após `ws_sync.connect` não permite publicar `db.socket`,
    fecha o socket fora da seção crítica e não causa deadlock sob contenção repetida."""
    import open_notebook.database.state_store as _ss_mod

    srv = _ScriptedCborServer(stall_signin=False)
    port = srv.start()
    try:
        be = SurrealBackend(
            url=f"ws://127.0.0.1:{port}/rpc",
            namespace="ns",
            database="db",
            username="u",
            password="p",
            connect_timeout=2.0,
            rpc_timeout=2.0,
        )

        # 1. Corrida determinística exatamente na janela entre checagem de aborto e publicação de `db.socket`:
        #    em código sem seção crítica única (c6a2f779), `_is_op_or_backend_aborted()` liberava `_socket_ref_lock`
        #    antes de `db.socket = ws_conn`; disparar `abort_connection` na saída da primeira aquisição pós-connect
        #    faz o código antigo publicar socket já abortado (falhando o teste), enquanto a seção crítica única
        #    atual checa e publica atomicamente sob o mesmo lock e fecha o socket após o aborto.
        orig_ws_connect = _ss_mod.ws_sync.connect
        created_sockets: List[Any] = []

        class _PostConnectLockSpy:
            def __init__(self, real_lock: threading.Lock, on_first_exit: Callable[[], None]) -> None:
                self._real = real_lock
                self._armed = threading.Event()
                self._fired = False
                self._on_first_exit = on_first_exit

            def arm(self) -> None:
                self._armed.set()

            def __enter__(self) -> None:
                self._real.acquire()

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                self._real.release()
                if self._armed.is_set() and not self._fired:
                    self._fired = True
                    self._on_first_exit()

        real_lock = be._socket_ref_lock
        abort_err: List[BaseException] = []

        def _trigger_window_abort() -> None:
            def _do_abort() -> None:
                try:
                    be.abort_connection(permanent=False, expected_op_token="op-f17-race")
                except BaseException as exc:
                    abort_err.append(exc)

            t_ab = threading.Thread(target=_do_abort, daemon=True)
            t_ab.start()
            t_ab.join(timeout=2.0)
            assert not t_ab.is_alive()

        lock_spy = _PostConnectLockSpy(real_lock, _trigger_window_abort)
        be._socket_ref_lock = lock_spy  # type: ignore[assignment]

        def _raced_connect(*args: Any, **kwargs: Any) -> Any:
            ws_conn = orig_ws_connect(*args, **kwargs)
            created_sockets.append(ws_conn)
            lock_spy.arm()
            return ws_conn

        errors: List[BaseException] = []
        try:
            with patch.object(_ss_mod.ws_sync, "connect", side_effect=_raced_connect):
                try:
                    with be.operation_scope("op-f17-race"):
                        be.query("RETURN 123;")
                except BaseException as exc:
                    errors.append(exc)
        finally:
            be._socket_ref_lock = real_lock

        assert abort_err == []
        assert errors and isinstance(errors[0], SurrealTransportAbortedError)
        assert srv.methods == []
        assert srv.queries == []
        assert be._conn is None
        assert len(created_sockets) == 1
        raw_sock = getattr(created_sockets[0], "socket", None)
        assert created_sockets[0].state.name == "CLOSED" or (
            raw_sock is not None and raw_sock.fileno() == -1
        )

        # 2. Operação com outro token após aborto seletivo continua funcionando e sem deadlock
        assert be.query("RETURN 456;") == [{"ok": True, "sql": "RETURN 456;"}]

        # 3. Contenção repetida disputando a mesma janela entre check e publicação (aborts + connects + queries paralelas)
        deadlock_errs: List[BaseException] = []
        stop_stress = threading.Event()

        def _unrelated_loop() -> None:
            while not stop_stress.is_set():
                try:
                    with be.operation_scope("op-unrelated"):
                        be.query("RETURN 777;")
                except Exception as exc:
                    deadlock_errs.append(exc)
                    return

        def _raced_connect_multi(
            iter_spy: _PostConnectLockSpy, iter_sockets: List[Any]
        ) -> Callable[..., Any]:
            def _inner(*args: Any, **kwargs: Any) -> Any:
                ws_conn = orig_ws_connect(*args, **kwargs)
                iter_sockets.append(ws_conn)
                iter_spy.arm()
                return ws_conn

            return _inner

        t_unrel = threading.Thread(target=_unrelated_loop, daemon=True)
        t_unrel.start()
        try:
            for round_idx in range(10):
                tok = f"op-f17-stress-{round_idx}"
                be_iter = SurrealBackend(
                    url=f"ws://127.0.0.1:{port}/rpc",
                    namespace="ns",
                    database="db",
                    username="u",
                    password="p",
                    connect_timeout=2.0,
                    rpc_timeout=2.0,
                )
                iter_real_lock = be_iter._socket_ref_lock
                iter_sockets: List[Any] = []
                def _make_iter_abort(b: SurrealBackend, t: str) -> Callable[[], None]:
                    def _abort() -> None:
                        b.abort_connection(permanent=False, expected_op_token=t)

                    return _abort

                iter_spy = _PostConnectLockSpy(
                    iter_real_lock,
                    _make_iter_abort(be_iter, tok),
                )
                be_iter._socket_ref_lock = iter_spy  # type: ignore[assignment]
                try:
                    with patch.object(
                        _ss_mod.ws_sync,
                        "connect",
                        side_effect=_raced_connect_multi(iter_spy, iter_sockets),
                    ):
                        with pytest.raises(SurrealTransportAbortedError):
                            with be_iter.operation_scope(tok):
                                be_iter.query("RETURN 888;")
                    assert len(iter_sockets) == 1
                    iter_raw = getattr(iter_sockets[0], "socket", None)
                    assert iter_sockets[0].state.name == "CLOSED" or (
                        iter_raw is not None and iter_raw.fileno() == -1
                    )
                    assert be_iter._conn is None
                finally:
                    be_iter._socket_ref_lock = iter_real_lock
                    be_iter.abort_connection(permanent=True)
        finally:
            stop_stress.set()
            t_unrel.join(timeout=3.0)
            assert not t_unrel.is_alive()
            assert deadlock_errs == []
            be.abort_connection(permanent=True)
    finally:
        srv.stop()


def test_f17_04_prepared_write_lock_uses_fchmod_under_posix_and_survives_unlink_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F17-04: aplica permissões (0o640) pelo descritor aberto (`os.fchmod`) em POSIX,
    eliminando `FileNotFoundError` em remoção concorrente entre `os.open` e verificação de inode,
    preservando concorrência `flock`/`unlink` entre processos OS reais."""
    storage = VaultStorage(root=tmp_path / "vault")
    key = "fobj_f17_04_race"
    _, lock_path = storage._prepared_lock_file_path(key)

    # 1. Simula remoção do caminho imediatamente após `os.open`, garantindo chamada a `os.fchmod`
    orig_open = os.open
    orig_chmod = os.chmod
    fchmod_calls: List[tuple[int, int]] = []
    chmod_calls_on_lock: List[Path] = []
    unlink_triggered = [False]

    def _race_open(path_arg: Any, flags: int, mode: int = 0o777) -> int:
        fd = orig_open(path_arg, flags, mode)
        if os.fspath(path_arg) == str(lock_path) and not unlink_triggered[0]:
            unlink_triggered[0] = True
            # No Linux pode remover enquanto `fd` segue aberto; no Windows remove se o
            # arquivo estiver liberado ou recria caminho novo para disparar checagem de inode.
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass
        return fd

    _real_fchmod = getattr(os, "fchmod", None)

    def _fake_fchmod(fd: int, mode: int) -> None:
        fchmod_calls.append((fd, mode))
        if callable(_real_fchmod) and os.name == "posix":
            _real_fchmod(fd, mode)

    def _spy_chmod(path_arg: Any, mode: int, *args: Any, **kwargs: Any) -> Any:
        if os.fspath(path_arg) == str(lock_path):
            chmod_calls_on_lock.append(lock_path)
            raise FileNotFoundError(f"Caminho '{path_arg}' já removido antes de chmod.")
        return orig_chmod(path_arg, mode, *args, **kwargs)

    # Em Linux real sem monkeypatch de os.name/fchmod, validamos o modo real em disco também
    if os.name == "posix" and callable(_real_fchmod):
        orig_posix_fchmod = _real_fchmod

        def _wrapped_real_fchmod(fd: int, mode: int) -> None:
            fchmod_calls.append((fd, mode))
            orig_posix_fchmod(fd, mode)

        monkeypatch.setattr(os, "fchmod", _wrapped_real_fchmod)
        monkeypatch.setattr(os, "open", _race_open)
        monkeypatch.setattr(os, "chmod", _spy_chmod)
        with storage.try_acquire_prepared_write_lock(key, blocking=False):
            assert lock_path.exists()
            assert (os.stat(lock_path).st_mode & 0o777) == 0o640
        assert len(fchmod_calls) >= 2  # tentativa 1 (unlink detectado) + tentativa 2 bem-sucedida
        assert chmod_calls_on_lock == []
    else:
        monkeypatch.setattr(os, "name", "posix")
        monkeypatch.setattr(os, "fchmod", _fake_fchmod, raising=False)
        monkeypatch.setattr(os, "open", _race_open)
        monkeypatch.setattr(os, "chmod", _spy_chmod)
        with storage.try_acquire_prepared_write_lock(key, blocking=False):
            assert lock_path.exists()
        assert len(fchmod_calls) >= 1
        assert all(mode == 0o640 for _fd, mode in fchmod_calls)
        assert chmod_calls_on_lock == []

    monkeypatch.undo()
    storage.cleanup_prepared_write_lock(key)
    assert not lock_path.exists()

    # 2. POSIX O_NOFOLLOW impede seguir symlink no diretório prep_locks
    if os.name == "posix":
        secret_target = tmp_path / "sensitive_target.txt"
        secret_target.write_text("KEEP", encoding="utf-8")
        sym_key = "fobj_f17_04_sym"
        _, sym_lock = storage._prepared_lock_file_path(sym_key)
        sym_lock.symlink_to(secret_target)
        with pytest.raises(OSError):
            with storage.try_acquire_prepared_write_lock(sym_key, blocking=False):
                pass
        assert secret_target.read_text(encoding="utf-8") == "KEEP"
        sym_lock.unlink(missing_ok=True)

    # 3. Estresse multiprocesso real entre acquire/release e cleanup_prepared_write_lock
    ctx = multiprocessing.get_context("spawn")
    stop_flag = tmp_path / "stop_mp.flag"
    mp_key = "fobj_f17_mp_stress"
    with ctx.Pool(processes=2) as pool:
        r_acq = pool.apply_async(
            _mp_worker_acquire_and_release,
            (str(storage.root), mp_key, 40, str(stop_flag)),
        )
        r_cln = pool.apply_async(
            _mp_worker_cleanup,
            (str(storage.root), mp_key, 40, str(stop_flag)),
        )
        parent_errs: List[str] = []
        for idx in range(30):
            try:
                with storage.try_acquire_prepared_write_lock(mp_key, blocking=False):
                    time.sleep(0.001)
            except PreparedWriteLockBusyError:
                pass
            except BaseException as exc:
                parent_errs.append(f"parent[{idx}]: {type(exc).__name__}: {exc}")
        acq_errs = r_acq.get(timeout=30)
        stop_flag.write_text("1", encoding="utf-8")
        cln_errs = r_cln.get(timeout=30)
        assert parent_errs == []
        assert acq_errs == []
        assert cln_errs == []

    storage.cleanup_prepared_write_lock(mp_key)


def test_f17_05_distributed_lease_renew_cas_retry_preserves_loss_and_owner_checks() -> None:
    """F17-05 (camada Python CAS): `DistributedLeaseLock.renew` tolera avanço CAS do mesmo titular
    ativo sem mascarar perda de lease, expiração, troca de owner ou fencing inválido."""
    now = datetime.now(timezone.utc)
    state: Dict[str, Any] = {
        "id": "backup_lock:singleton",
        "lock_state": "active",
        "holder": "bkp-1",
        "owner_token": "tok-1",
        "fencing_token": 5,
        "version": 1,
        "expires_at": now + timedelta(seconds=120),
    }

    class _FakeCASBackend:
        def __init__(self) -> None:
            self.mode = "same_owner_bump"
            self.queries = 0

        def get_by_id(self, full_id: str, *, table: str | None = None) -> Dict[str, Any]:
            return dict(state)

        def query(self, sql: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
            self.queries += 1
            if self.mode == "same_owner_bump" and self.queries == 1:
                # Simula renovação concorrente do MESMO dono avançando version 1 -> 2
                state["version"] = 2
                state["expires_at"] = datetime.now(timezone.utc) + timedelta(seconds=120)
                return []
            if self.mode == "owner_stolen":
                state["holder"] = "bkp-2"
                state["owner_token"] = "tok-2"
                state["fencing_token"] = 6
                state["version"] = 3
                return []
            if params["v_cur"] != state["version"]:
                return []
            if state["lock_state"] != "active" or state["owner_token"] != params["tok"]:
                return []
            state["version"] = params["v_next"]
            state["expires_at"] = params["exp"]
            return [dict(state)]

    be = _FakeCASBackend()
    lock = DistributedLeaseLock(
        backend=be,  # type: ignore[arg-type]
        table="backup_lock",
        record_key="singleton",
        storage_engine="rocksdb",
    )
    res = lock.renew(holder="bkp-1", ttl_seconds=90, owner_token="tok-1", fencing_token=5)
    assert res.version == 3
    assert be.queries == 2

    # Se outro operador assumiu a trava ou alterou fencing, falha imediatamente (sem mascarar)
    be.mode = "owner_stolen"
    with pytest.raises(DistributedLockConflictError):
        lock.renew(holder="bkp-1", ttl_seconds=90, owner_token="tok-1", fencing_token=5)


def test_f17_05_scripts_backup_serializes_and_retries_409_safely(tmp_path: Path) -> None:
    """F17-05 (`scripts/backup`): serializa heartbeat e confirmação de drenagem, recupera
    de 409 transitório em ambos os caminhos e falha fechado em perda real, erro HTTP e drenagem."""
    bash_exe = _find_native_bash()
    if bash_exe is None or not shutil.which("curl") or not shutil.which("jq"):
        pytest.skip("bash, curl ou jq indisponíveis neste host.")

    repo_root = Path(__file__).resolve().parents[2]
    raw_script = (repo_root / "scripts" / "backup").read_text(encoding="utf-8")

    def _run_backup_scenario(
        scenario_dir: Path,
        *,
        renew_outcomes: Dict[str, List[tuple[int, Dict[str, Any] | None]]],
        slow_renew_sec: float = 0.0,
        active_jobs_sequence: List[int] | None = None,
        renew_interval: int = 40,
    ) -> tuple[subprocess.CompletedProcess[str], Dict[str, Any]]:
        scenario_dir.mkdir(parents=True, exist_ok=True)
        work = scenario_dir
        (work / "backup" / "manifests").mkdir(parents=True, exist_ok=True)
        (work / "vault" / "originals").mkdir(parents=True, exist_ok=True)
        (work / "vault" / "extracted").mkdir(parents=True, exist_ok=True)
        (work / "vault" / "transcripts").mkdir(parents=True, exist_ok=True)
        (work / "repo").mkdir(parents=True, exist_ok=True)
        bin_dir = work / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)

        jobs_file = work / "jobs_seq.json"
        jobs_file.write_text(json.dumps(active_jobs_sequence or [0]), encoding="utf-8")

        surreal_bin = bin_dir / "surreal"
        surreal_bin.write_text(
            "#!/usr/bin/env bash\n"
            "set -e\n"
            "cmd=\"$1\"\n"
            "if [[ \"$cmd\" == \"sql\" ]]; then\n"
            "  q=\"$(cat)\"\n"
            "  if [[ \"$q\" == *\"backup_lock:singleton\"* ]]; then\n"
            "    printf '[{\"status\":\"OK\",\"result\":[{\"lock_state\":\"active\",\"holder\":\"h17\",\"fencing_token\":11}]}]\\n'\n"
            "  elif [[ \"$q\" == *\"FROM processing_job\"* ]]; then\n"
            f"    val=\"$(jq -r 'if length > 1 then .[0] else .[0] end' '{jobs_file.as_posix()}')\"\n"
            f"    jq 'if length > 1 then .[1:] else . end' '{jobs_file.as_posix()}' > '{jobs_file.as_posix()}.tmp' && mv '{jobs_file.as_posix()}.tmp' '{jobs_file.as_posix()}'\n"
            "    printf '[{\"status\":\"OK\",\"result\":[{\"total\":%s}]}]\\n' \"$val\"\n"
            "  elif [[ \"$q\" == *\"file_object_deleting\"* ]]; then\n"
            "    printf '[{\"status\":\"OK\",\"result\":[{\"file_object_deleting\":0,\"physical_unlink_inflight\":0,\"replaced_original_deleting\":0,\"prepared_original_deleting\":0,\"prepared_original_publishing\":0,\"rag_index_cleaning\":0}]}]\\n'\n"
            "  elif [[ \"$q\" == *\"system_state:runtime\"* ]]; then\n"
            "    printf '[{\"status\":\"OK\",\"result\":[{\"restore_epoch\":1,\"operation_revision\":2}]}]\\n'\n"
            "  elif [[ \"$q\" == *\"FROM file_object\"* ]]; then\n"
            "    printf '[{\"status\":\"OK\",\"result\":[]}]\\n'\n"
            "  else\n"
            "    printf '[{\"status\":\"OK\",\"result\":[{\"schema_version\":40,\"users\":1,\"roles\":1,\"libraries\":0,\"folders\":0,\"documents\":0,\"document_versions\":0,\"transcripts\":0,\"chat_sessions\":0,\"chat_messages\":0,\"audit_events\":0,\"ai_credentials\":0,\"egress_policies\":0}]}]\\n'\n"
            "  fi\n"
            "  exit 0\n"
            "elif [[ \"$cmd\" == \"export\" ]]; then\n"
            "  out=\"${@: -1}\"\n"
            "  printf -- '-- dummy surql\\n' > \"$out\"\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
            newline="\n",
        )
        surreal_bin.chmod(0o755)
        snap_marker = work / "restic_done"
        restic_bin = bin_dir / "restic"
        restic_bin.write_text(
            "#!/usr/bin/env bash\n"
            "set -e\n"
            "if [[ \"$1\" == \"snapshots\" ]]; then\n"
            f"  if [[ -f '{snap_marker.as_posix()}' ]]; then\n"
            "    printf '[{\"id\":\"snapf1705\",\"short_id\":\"snapf1705\"}]\\n'\n"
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

        stats: Dict[str, Any] = {
            "heartbeat_calls": 0,
            "drain_calls": 0,
            "active_renews": 0,
            "max_concurrent_renews": 0,
        }
        stats_lock = threading.Lock()

        class _ScenarioHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                if parsed.path == "/api/v1/internal/backup/quiesce":
                    code = 200
                    body_obj: Dict[str, Any] = {
                        "quiesce_active": True,
                        "holder": "h17",
                        "owner_token": "own-17",
                        "fencing_token": 11,
                        "inflight_vault_ops": {"total": 0},
                    }
                elif parsed.path == "/api/v1/internal/backup/renew":
                    is_hb = qs.get("include_inflight", ["true"])[0].lower() == "false"
                    kind = "heartbeat" if is_hb else "drain"
                    with stats_lock:
                        stats["active_renews"] += 1
                        stats["max_concurrent_renews"] = max(
                            stats["max_concurrent_renews"], stats["active_renews"]
                        )
                    try:
                        if slow_renew_sec > 0:
                            time.sleep(slow_renew_sec)
                        with stats_lock:
                            key_calls = f"{kind}_calls"
                            idx = stats[key_calls]
                            stats[key_calls] += 1
                            seq = renew_outcomes.get(kind, [])
                            if idx < len(seq):
                                code, custom_body = seq[idx]
                            elif seq:
                                code, custom_body = seq[-1]
                            else:
                                code, custom_body = (
                                    200,
                                    {
                                        "quiesce_active": True,
                                        "holder": "h17",
                                        "fencing_token": 11,
                                        "inflight_vault_ops": {"total": 0},
                                    },
                                )
                            # Erro se houve sobreposição simultânea (serialização quebrada)
                            if stats["max_concurrent_renews"] > 1:
                                code = 409
                                custom_body = {"detail": "Concurrent overlap detected"}
                        if custom_body is not None:
                            body_obj = custom_body
                        elif code == 200:
                            body_obj = {
                                "quiesce_active": True,
                                "holder": "h17",
                                "fencing_token": 11,
                                "inflight_vault_ops": {"total": 0},
                            }
                        else:
                            body_obj = {"detail": f"Simulated HTTP {code}"}
                    finally:
                        with stats_lock:
                            stats["active_renews"] -= 1
                else:
                    code = 200
                    body_obj = {"quiesce_active": False, "released": True}
                raw = json.dumps(body_obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ScenarioHandler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            script_copy = work / "backup.sh"
            script_copy.write_text(
                raw_script.replace("/data/vault/", f"{(work / 'vault').as_posix()}/")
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
                    "SURREAL_HTTP_URL": "http://127.0.0.1:9",
                    "SURREAL_NAMESPACE": "ns",
                    "SURREAL_DATABASE": "db",
                    "SURREAL_USER": "u",
                    "SURREAL_PASSWORD": "p",
                    "RESTIC_REPOSITORY": (work / "repo").as_posix(),
                    "RESTIC_PASSWORD": "test-password-123456",
                    "BACKUP_QUIESCE_URL": f"http://127.0.0.1:{port}",
                    "BACKUP_COORD_TOKEN": "tok-f17",
                    "BACKUP_LOCK_HOLDER": "h17",
                    "BACKUP_REQUIRE_QUIESCE": "true",
                    "BACKUP_QUIESCE_WAIT_SECONDS": "10",
                    "BACKUP_QUIESCE_RENEW_INTERVAL": str(renew_interval),
                }
            )
            res = subprocess.run(
                [bash_exe, str(script_copy)],
                env=env,
                capture_output=True,
                text=True,
                timeout=25,
            )
            return res, stats
        finally:
            httpd.shutdown()
            httpd.server_close()

    # 1. Drain check recupera de 409 transitório na primeira tentativa e conclui
    res_drain_rec, st_drain_rec = _run_backup_scenario(
        tmp_path / "drain_409_ok",
        renew_outcomes={"drain": [(409, None), (200, None)]},
    )
    assert res_drain_rec.returncode == 0, res_drain_rec.stderr
    assert st_drain_rec["drain_calls"] == 2
    assert list((tmp_path / "drain_409_ok" / "backup" / "manifests").glob("manifest-*.json"))

    # 2. Heartbeat recupera de 409 transitório E serializa sem sobrepor com drain check
    res_hb_rec, st_hb_rec = _run_backup_scenario(
        tmp_path / "hb_409_ok",
        renew_outcomes={
            "heartbeat": [(409, None), (200, None), (200, None)],
            "drain": [(200, None)],
        },
        active_jobs_sequence=[1, 1, 0],
        renew_interval=1,
        slow_renew_sec=0.35,
    )
    assert res_hb_rec.returncode == 0, res_hb_rec.stderr
    assert st_hb_rec["heartbeat_calls"] >= 2
    assert st_hb_rec["max_concurrent_renews"] == 1

    # 3. Perda real / sustentada (409 >= 3x) aborta no heartbeat sem mascarar
    res_hb_lost, st_hb_lost = _run_backup_scenario(
        tmp_path / "hb_409_lost",
        renew_outcomes={"heartbeat": [(409, None), (409, None), (409, None)]},
        active_jobs_sequence=[1, 1, 1, 1, 1],
        renew_interval=1,
    )
    assert res_hb_lost.returncode != 0
    assert st_hb_lost["heartbeat_calls"] == 3
    assert "409" in (res_hb_lost.stderr + res_hb_lost.stdout)

    # 4. Perda real / sustentada (409 >= 3x) na confirmação de drenagem também aborta
    res_drain_lost, st_drain_lost = _run_backup_scenario(
        tmp_path / "drain_409_lost",
        renew_outcomes={"drain": [(409, None), (409, None), (409, None)]},
    )
    assert res_drain_lost.returncode != 0
    assert st_drain_lost["drain_calls"] == 3

    # 5. Erros definitivos (403/500) não fazem retry e contagem inválida (-1) aborta
    res_403, st_403 = _run_backup_scenario(
        tmp_path / "drain_403",
        renew_outcomes={"drain": [(403, {"detail": "Ownership perdido"})]},
    )
    assert res_403.returncode != 0
    assert st_403["drain_calls"] == 1

    res_bad_inflight, _ = _run_backup_scenario(
        tmp_path / "drain_bad_inflight",
        renew_outcomes={
            "drain": [
                (
                    200,
                    {
                        "quiesce_active": True,
                        "holder": "h17",
                        "fencing_token": 11,
                        "inflight_vault_ops": {"total": -1},
                    },
                )
            ]
        },
    )
    assert res_bad_inflight.returncode != 0


def test_f17_05_scripts_backup_owner_token_and_orphan_resume_on_quiesce_failure(
    tmp_path: Path,
) -> None:
    """CR-R1-02 / F17-05: `scripts/backup` envia `X-Backup-Owner-Token` no `/quiesce`
    e limpa possível lease órfão via `/resume` quando recebe 503/000, sem tocar 409."""
    bash_exe = _find_native_bash()
    if bash_exe is None or not shutil.which("curl") or not shutil.which("jq"):
        pytest.skip("bash, curl ou jq indisponíveis neste host.")

    repo_root = Path(__file__).resolve().parents[2]
    raw_script = (repo_root / "scripts" / "backup").read_text(encoding="utf-8")

    def _run_acquire_failure(name: str, mode: str) -> tuple[subprocess.CompletedProcess[str], Dict[str, Any]]:
        work = tmp_path / name
        (work / "backup" / "manifests").mkdir(parents=True, exist_ok=True)
        (work / "vault" / "originals").mkdir(parents=True, exist_ok=True)
        (work / "repo").mkdir(parents=True, exist_ok=True)
        bin_dir = work / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        for tool in ("surreal", "restic"):
            tpath = bin_dir / tool
            tpath.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8", newline="\n")
            tpath.chmod(0o755)

        rec: Dict[str, Any] = {
            "acquire_owner_header": None,
            "resume_calls": [],
        }

        class _QuiesceFailHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path == "/api/v1/internal/backup/quiesce":
                    rec["acquire_owner_header"] = self.headers.get("X-Backup-Owner-Token")
                    if mode == "drop":
                        self.connection.close()
                        return
                    code = 409 if mode == "409" else 503
                    raw = json.dumps({"detail": f"Simulado {mode}"}).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path == "/api/v1/internal/backup/resume":
                    rec["resume_calls"].append(
                        {
                            "owner": self.headers.get("X-Backup-Owner-Token"),
                            "has_fencing": "X-Backup-Fencing-Token" in self.headers,
                        }
                    )
                    raw = json.dumps({"quiesce_active": False, "released": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _QuiesceFailHandler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            script_copy = work / "backup.sh"
            script_copy.write_text(
                raw_script.replace("/data/vault/", f"{(work / 'vault').as_posix()}/")
                .replace("/backup/staging", f"{(work / 'backup' / 'staging').as_posix()}")
                .replace("/backup/manifests", f"{(work / 'backup' / 'manifests').as_posix()}"),
                encoding="utf-8",
                newline="\n",
            )
            env = dict(os.environ)
            env.update(
                {
                    "PATH": f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                    "SURREAL_HTTP_URL": "http://127.0.0.1:9",
                    "SURREAL_NAMESPACE": "ns",
                    "SURREAL_DATABASE": "db",
                    "SURREAL_USER": "u",
                    "SURREAL_PASSWORD": "p",
                    "RESTIC_REPOSITORY": (work / "repo").as_posix(),
                    "RESTIC_PASSWORD": "test-password-123456",
                    "BACKUP_QUIESCE_URL": f"http://127.0.0.1:{port}",
                    "BACKUP_COORD_TOKEN": "tok-f17",
                    "BACKUP_LOCK_HOLDER": "h17-own",
                    "BACKUP_REQUIRE_QUIESCE": "true",
                    "BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS": "2",
                    "BACKUP_HTTP_MAX_TIME_SECONDS": "5",
                    "BACKUP_RESUME_MAX_TIME_SECONDS": "3",
                }
            )
            res = subprocess.run(
                [bash_exe, str(script_copy)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            return res, rec
        finally:
            httpd.shutdown()
            httpd.server_close()

    res_503, rec_503 = _run_acquire_failure("acq_503", "503")
    assert res_503.returncode != 0
    assert rec_503["acquire_owner_header"] and rec_503["acquire_owner_header"].startswith("h17-own:")
    assert rec_503["resume_calls"] == [
        {"owner": rec_503["acquire_owner_header"], "has_fencing": False}
    ]

    res_drop, rec_drop = _run_acquire_failure("acq_drop", "drop")
    assert res_drop.returncode != 0
    assert rec_drop["acquire_owner_header"] and rec_drop["acquire_owner_header"].startswith("h17-own:")
    assert rec_drop["resume_calls"] == [
        {"owner": rec_drop["acquire_owner_header"], "has_fencing": False}
    ]

    res_409, rec_409 = _run_acquire_failure("acq_409", "409")
    assert res_409.returncode != 0
    assert rec_409["acquire_owner_header"] and rec_409["acquire_owner_header"].startswith("h17-own:")
    assert rec_409["resume_calls"] == []


def test_f17_05_distributed_lease_renew_cas_respects_deadline_under_persistent_bumps() -> None:
    """CR-R1-02 / F17-05: `DistributedLeaseLock.renew` limita retentativas CAS por prazo total."""
    now = datetime.now(timezone.utc)
    state: Dict[str, Any] = {
        "id": "backup_lock:singleton",
        "lock_state": "active",
        "holder": "bkp-1",
        "owner_token": "tok-1",
        "fencing_token": 5,
        "version": 1,
        "expires_at": now + timedelta(seconds=120),
    }

    class _SlowCASLoopBackend:
        def __init__(self) -> None:
            self.queries = 0

        def effective_rpc_timeout(self) -> float:
            return 0.15

        def get_by_id(self, full_id: str, *, table: str | None = None) -> Dict[str, Any]:
            return dict(state)

        def query(self, sql: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
            self.queries += 1
            time.sleep(0.16)
            state["version"] += 1
            state["expires_at"] = datetime.now(timezone.utc) + timedelta(seconds=120)
            return []

    be = _SlowCASLoopBackend()
    lock = DistributedLeaseLock(
        backend=be,  # type: ignore[arg-type]
        table="backup_lock",
        record_key="singleton",
        storage_engine="rocksdb",
    )
    t0 = time.monotonic()
    with pytest.raises(DistributedLockConflictError):
        lock.renew(holder="bkp-1", ttl_seconds=90, owner_token="tok-1", fencing_token=5)
    elapsed = time.monotonic() - t0
    assert be.queries < 8
    assert elapsed < 1.0


def test_f17_05_distributed_lease_renew_pins_first_generation_when_tokens_omitted() -> None:
    """CR-R2-02: quando `owner_token` e `fencing_token` são omitidos (caso de `renew_gpu_lease`),
    `DistributedLeaseLock.renew` fixa a identidade da primeira leitura entre tentativas CAS."""
    now = datetime.now(timezone.utc)
    state: Dict[str, Any] = {
        "id": "gpu_lease:t1000",
        "lock_state": "active",
        "holder": "gpu-worker-1",
        "owner_token": "tok-gen-A",
        "fencing_token": 5,
        "version": 1,
        "expires_at": now + timedelta(seconds=120),
    }

    class _GenerationSwapBackend:
        def __init__(self) -> None:
            self.queries = 0

        def get_by_id(self, full_id: str, *, table: str | None = None) -> Dict[str, Any]:
            return dict(state)

        def query(self, sql: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
            self.queries += 1
            if self.queries == 1:
                # Primeiro avança versão na mesma geração (permite retentativa CAS),
                # mas outro fluxo troca para nova geração B / fence 6 antes do próximo ciclo.
                state["owner_token"] = "tok-gen-B"
                state["fencing_token"] = 6
                state["version"] = 4
                state["expires_at"] = datetime.now(timezone.utc) + timedelta(seconds=120)
                return []
            raise AssertionError("Não deveria executar novo UPDATE após troca de geração!")

    be = _GenerationSwapBackend()
    lock = DistributedLeaseLock(
        backend=be,  # type: ignore[arg-type]
        table="gpu_lease",
        record_key="t1000",
        storage_engine="rocksdb",
    )
    with pytest.raises(DistributedLockConflictError):
        lock.renew(holder="gpu-worker-1", ttl_seconds=90)
    assert be.queries == 1

    # Mesmo cenário quando `tok-gen-A` só avança versão e a troca acontece na leitura da iteração 1
    state2: Dict[str, Any] = {
        "id": "gpu_lease:t1000",
        "lock_state": "active",
        "holder": "gpu-worker-1",
        "owner_token": "tok-gen-A",
        "fencing_token": 5,
        "version": 1,
        "expires_at": now + timedelta(seconds=120),
    }

    class _MidRetrySwapBackend:
        def __init__(self) -> None:
            self.reads = 0
            self.queries = 0

        def get_by_id(self, full_id: str, *, table: str | None = None) -> Dict[str, Any]:
            self.reads += 1
            if self.reads == 3:
                # Na terceira leitura (início da iteração CAS #2), outro fluxo adquiriu nova geração
                state2["owner_token"] = "tok-gen-B"
                state2["fencing_token"] = 6
                state2["version"] = 7
            return dict(state2)

        def query(self, sql: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
            self.queries += 1
            if self.queries == 1:
                state2["version"] = 2
                state2["expires_at"] = datetime.now(timezone.utc) + timedelta(seconds=120)
                return []
            raise AssertionError("Não deveria aceitar geração B/6 na iteração seguinte!")

    be2 = _MidRetrySwapBackend()
    lock2 = DistributedLeaseLock(
        backend=be2,  # type: ignore[arg-type]
        table="gpu_lease",
        record_key="t1000",
        storage_engine="rocksdb",
    )
    with pytest.raises(DistributedLockConflictError):
        lock2.renew(holder="gpu-worker-1", ttl_seconds=90)
    assert be2.queries == 1
