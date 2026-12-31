"""Regressões determinísticas de encerramento da PR #37 — CR37-FINAL-18.

Cobre os três achados de código da revisão remota `6544175520` (`7921aec`):
- F18-01 (`api/v1/admin_router.py`, `api/v1/runtime.py`, `open_notebook/security/audit.py`):
  escrita pendente de `rt.audit.record` após timeout de `wait_for` no `/internal/backup/quiesce`
  preserva os tokens retornados, mas bloqueia a confirmação de drenagem em `/renew` e
  `wait_for_backup_quiesce_drain` (`pending_backup_audit_writes > 0`) até a escrita concluir
  ou ser efetivamente abortada, sem derrubar o backend compartilhado.
- F18-02 (`api/v1/runtime.py`): `wait_for_backup_quiesce_drain` fixa `holder`, `owner_token`
  e `fencing_token` da primeira leitura quando omitidos pelo chamador e rejeita substituição
  por nova lease (`BackupNotQuiescedError`) entre os polls.
- F18-03 (`scripts/backup`): `/quiesce` envia `include_inflight=false` (preservando a
  confirmação obrigatória de drenagem em `/renew`) e `BACKUP_HTTP_MAX_TIME_SECONDS=55` cobre
  todas as etapas sequenciais de `/quiesce` (`connect + acquire + audit`) e `/renew`.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.requests import Request
from surrealdb.data.cbor import decode as cbor_decode  # type: ignore
from surrealdb.data.cbor import encode as cbor_encode  # type: ignore
from websockets.sync import server as ws_server_sync
from websockets.typing import Subprotocol

from api.v1.admin_router import backup_quiesce_acquire, backup_quiesce_renew
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.backup.service import BackupNotQuiescedError
from open_notebook.database.state_store import DistributedLockResult, SurrealBackend
from open_notebook.vault.library import LibraryKind


class _ControllableAuditCborServer:
    """Servidor WebSocket/CBOR local que permite segurar uma consulta de auditoria."""

    def __init__(self) -> None:
        self.hold_audit_create = threading.Event()
        self.audit_create_entered = threading.Event()
        self.release_audit_create = threading.Event()
        self.create_audit_count = 0
        self.guard_states: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._server: Any = None
        self.port = 0
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        def _handler(ws: Any) -> None:
            for raw_msg in ws:
                req = cbor_decode(
                    raw_msg if isinstance(raw_msg, bytes) else raw_msg.encode()
                )
                rid = req.get("id")
                method = str(req.get("method") or "")
                if method in ("signin", "authenticate"):
                    ws.send(cbor_encode({"id": rid, "result": "jwt-f18"}))
                elif method == "use":
                    ws.send(cbor_encode({"id": rid, "result": None}))
                elif method == "query":
                    params = req.get("params") or []
                    sql = str(params[0] if params else "")
                    vars_map = params[1] if len(params) > 1 and isinstance(params[1], dict) else {}
                    rid_val = vars_map.get("rid")
                    rid_table = getattr(rid_val, "table_name", None)
                    gk = str(vars_map.get("gk") or "")
                    is_audit_create = "CREATE" in sql and (
                        "audit_event" in sql
                        or rid_table == "audit_event"
                        or str(rid_val or "").startswith("audit_event:")
                    )
                    if is_audit_create:
                        if self.hold_audit_create.is_set():
                            self.audit_create_entered.set()
                            self.release_audit_create.wait(timeout=10.0)
                        with self._lock:
                            if gk and self.guard_states.get(gk) == "aborted":
                                ws.send(
                                    cbor_encode(
                                        {
                                            "id": rid,
                                            "result": [
                                                {"status": "ERR", "result": "BACKUP_AUDIT_ABORTED"}
                                            ],
                                        }
                                    )
                                )
                                continue
                            if gk:
                                self.guard_states[gk] = "committed"
                            self.create_audit_count += 1
                    elif "UPSERT $guard_rid" in sql and gk:
                        with self._lock:
                            cur = self.guard_states.get(gk)
                            new_state = "committed" if cur == "committed" else "aborted"
                            self.guard_states[gk] = new_state
                        ws.send(
                            cbor_encode(
                                {
                                    "id": rid,
                                    "result": [
                                        {"status": "OK", "result": [{"key": gk, "state": new_state}]}
                                    ],
                                }
                            )
                        )
                        continue
                    elif "audit_event" in sql and "ORDER BY seq DESC" in sql:
                        if self.hold_audit_create.is_set():
                            self.audit_create_entered.set()
                            self.release_audit_create.wait(timeout=10.0)
                        ws.send(cbor_encode({"id": rid, "result": [{"status": "OK", "result": []}]}))
                        continue
                    elif "system_state:maintenance" in sql:
                        ws.send(
                            cbor_encode(
                                {
                                    "id": rid,
                                    "result": [{"status": "OK", "result": [{"schema_version": 40}]}],
                                }
                            )
                        )
                        continue
                    ws.send(
                        cbor_encode(
                            {
                                "id": rid,
                                "result": [{"status": "OK", "result": []}],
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
        self.release_audit_create.set()
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:
                pass


def _make_memory_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> BucketOWSRuntime:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    sup = rt.auth.create_user(
        username="cr3718_sup",
        full_name="Superadmin CR37-18",
        password="FraseCR3718Segura2026!",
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
    rt.library.create_library(
        actor_id=sup.id,
        name="LibCR3718",
        kind=LibraryKind.PRIVATE,
    )
    return rt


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


@pytest.mark.asyncio
async def test_f18_01_pending_audit_write_blocks_drain_until_completion_and_preserves_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F18-01A: se `rt.audit.record` excede `audit_timeout` no `/quiesce`, os tokens são
    preservados, mas `/renew` e `wait_for_backup_quiesce_drain` bloqueiam confirmação da
    drenagem enquanto a escrita de auditoria ainda estiver pendente em sua thread."""
    monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f18-secret")
    monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.2")
    rt = _make_memory_runtime(tmp_path, monkeypatch)

    active_lease = DistributedLockResult(
        holder="bkp-f18",
        owner_token="own-f18",
        fencing_token=7,
        version=7,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
    )

    def _acquire(**_kw: Any) -> DistributedLockResult:
        with rt._flag_lock:
            rt._backup_quiesce_until = active_lease.expires_at
            rt._backup_quiesce_holder = active_lease.holder
            rt._backup_owner_token = active_lease.owner_token
            rt._backup_fencing_token = active_lease.fencing_token
        return active_lease

    def _renew(**_kw: Any) -> DistributedLockResult:
        return active_lease

    rt.acquire_backup_quiesce_lease = _acquire  # type: ignore[method-assign]
    rt.renew_backup_quiesce_lease = _renew  # type: ignore[method-assign]

    audit_started = threading.Event()
    audit_release = threading.Event()
    audit_committed = threading.Event()
    orig_record = rt.audit.record

    def _slow_audit_record(**kwargs: Any) -> Any:
        audit_started.set()
        audit_release.wait(timeout=5.0)
        ev = orig_record(**kwargs)
        audit_committed.set()
        return ev

    rt.audit.record = _slow_audit_record  # type: ignore[method-assign]

    acq_resp = await backup_quiesce_acquire(
        request=_dummy_request("/api/v1/internal/backup/quiesce"),
        x_backup_coord_token="coord-f18-secret",
        x_backup_owner_token="own-f18",
        ttl_seconds=120,
        holder="bkp-f18",
        include_inflight=False,
        rt=rt,
    )
    assert acq_resp["quiesce_active"] is True
    assert acq_resp["owner_token"] == "own-f18"
    assert acq_resp["fencing_token"] == 7
    assert "inflight_vault_ops" not in acq_resp
    assert audit_started.wait(timeout=2.0)

    # Enquanto a escrita de auditoria segue pendente, `/renew` e `wait_for_backup_quiesce_drain`
    # NÃO podem confirmar drenagem (`total >= 1` / `BackupNotQuiescedError`).
    renew_mid = await backup_quiesce_renew(
        request=_dummy_request("/api/v1/internal/backup/renew"),
        x_backup_coord_token="coord-f18-secret",
        x_backup_owner_token="own-f18",
        x_backup_fencing_token=7,
        ttl_seconds=120,
        holder="bkp-f18",
        include_inflight=True,
        rt=rt,
    )
    assert renew_mid["inflight_vault_ops"]["pending_backup_audit_writes"] == 1
    assert renew_mid["inflight_vault_ops"]["total"] >= 1

    with pytest.raises(BackupNotQuiescedError):
        rt.wait_for_backup_quiesce_drain(
            timeout_seconds=0.15,
            poll_interval=0.03,
            holder="bkp-f18",
            owner_token="own-f18",
            fencing_token=7,
        )

    # Libera a escrita de auditoria e confirma término antes de zerar a drenagem
    audit_release.set()
    assert audit_committed.wait(timeout=2.0)
    deadline = time.monotonic() + 2.0
    while rt.pending_backup_audit_writes_count() > 0 and time.monotonic() < deadline:
        await asyncio.sleep(0.02)

    renew_after = await backup_quiesce_renew(
        request=_dummy_request("/api/v1/internal/backup/renew"),
        x_backup_coord_token="coord-f18-secret",
        x_backup_owner_token="own-f18",
        x_backup_fencing_token=7,
        ttl_seconds=120,
        holder="bkp-f18",
        include_inflight=True,
        rt=rt,
    )
    assert renew_after["inflight_vault_ops"]["pending_backup_audit_writes"] == 0
    assert renew_after["inflight_vault_ops"]["total"] == 0
    assert any(ev.action == "backup.quiesce.acquire" for ev in rt.audit.events)


@pytest.mark.asyncio
async def test_f18_01_hung_audit_backend_is_aborted_on_timeout_without_breaking_shared_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F18-01B: quando `AuditLogger` usa `SurrealBackend` e o servidor trava antes do `CREATE`,
    o timeout aborta a conexão dedicada de auditoria, impede gravação tardia e preserva `rt.backend`."""
    srv = _ControllableAuditCborServer()
    port = srv.start()
    try:
        monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f18-secret")
        monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.2")
        rt = _make_memory_runtime(tmp_path, monkeypatch)

        shared_be = SurrealBackend(
            url=f"ws://127.0.0.1:{port}/rpc",
            namespace="ns",
            database="db",
            username="u",
            password="p",
            connect_timeout=1.0,
            rpc_timeout=2.0,
        )
        assert shared_be.query("RETURN 1;") == []
        shared_conn = shared_be._conn
        rt.backend = shared_be  # type: ignore[assignment]
        rt.audit._backend = shared_be  # type: ignore[assignment]

        active_lease = DistributedLockResult(
            holder="bkp-f18-ws",
            owner_token="own-f18-ws",
            fencing_token=9,
            version=9,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
        )
        rt.acquire_backup_quiesce_lease = lambda **_kw: active_lease  # type: ignore[method-assign]

        # Primeiro confirma que o servidor isolado contabiliza uma gravação normal de auditoria
        rt.audit.record(
            action="backup.quiesce.probe",
            resource_type="backup_lock",
            resource_id="backup_lock:singleton",
            outcome="success",
            actor_id="probe",
        )
        assert srv.create_audit_count == 1

        srv.hold_audit_create.set()
        acq_resp = await backup_quiesce_acquire(
            request=_dummy_request("/api/v1/internal/backup/quiesce"),
            x_backup_coord_token="coord-f18-secret",
            x_backup_owner_token="own-f18-ws",
            ttl_seconds=120,
            holder="bkp-f18-ws",
            include_inflight=False,
            rt=rt,
        )
        assert acq_resp["owner_token"] == "own-f18-ws"
        assert acq_resp["fencing_token"] == 9
        assert srv.audit_create_entered.is_set()

        # A conexão dedicada abortada deve encerrar rapidamente a thread pendente sem gravar CREATE
        deadline = time.monotonic() + 2.0
        while rt.pending_backup_audit_writes_count() > 0 and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        assert rt.pending_backup_audit_writes_count() == 0
        # Mesmo após liberar o servidor simulado, o CREATE atrasado é barrado pela cerca ('aborted')
        srv.release_audit_create.set()
        time.sleep(0.05)
        assert srv.create_audit_count == 1
        assert shared_be._conn is shared_conn
        assert not shared_be._aborted.is_set()
        assert shared_be.query("RETURN 2;") == []
    finally:
        srv.stop()


def test_f18_01_count_inflight_reads_pending_audit_after_blocking_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR18-R2-02: `count_inflight_vault_physical_ops` lê `pending_backup_audit_writes` após o
    trabalho bloqueante para impedir falso zero quando auditoria inicia durante a consulta."""
    rt = _make_memory_runtime(tmp_path, monkeypatch)
    orig_local_count = rt.library.inflight_physical_ops_count

    def _start_audit_during_count() -> int:
        res = orig_local_count()
        rt.begin_backup_audit_write()
        return res

    monkeypatch.setattr(rt.library, "inflight_physical_ops_count", _start_audit_during_count)
    try:
        counts = rt.count_inflight_vault_physical_ops()
        assert counts["pending_backup_audit_writes"] == 1
        assert counts["total"] >= 1
    finally:
        rt.end_backup_audit_write()


def test_f18_02_wait_for_backup_quiesce_drain_pins_initial_lease_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F18-02: quando `owner_token`/`fencing_token`/`holder` são omitidos pelo chamador,
    `wait_for_backup_quiesce_drain` fixa a identidade inicial no 1º poll e falha se uma
    lease substituta assumir entre polls ou antes da rechecagem final."""
    rt = _make_memory_runtime(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)

    # Caso 1: Lease A (fencing=1) substituída por Lease B (fencing=2) com mesmo holder entre polls
    statuses_swap = [
        {
            "active": True,
            "holder": "bkp-a",
            "owner_token": "tok-A",
            "fencing_token": 1,
            "until": now + timedelta(seconds=60),
        },
        {
            "active": True,
            "holder": "bkp-a",
            "owner_token": "tok-B",
            "fencing_token": 2,
            "until": now + timedelta(seconds=60),
        },
    ]
    idx = [0]

    def _status_swap() -> Dict[str, Any]:
        pos = min(idx[0], len(statuses_swap) - 1)
        idx[0] += 1
        return dict(statuses_swap[pos])

    rt.get_backup_quiesce_status = _status_swap  # type: ignore[method-assign]
    inflight_seq = [{"total": 1}, {"total": 0}]
    rt.count_inflight_vault_physical_ops = lambda: inflight_seq.pop(0) if inflight_seq else {"total": 0}  # type: ignore[method-assign]

    with pytest.raises(BackupNotQuiescedError, match="divergente"):
        rt.wait_for_backup_quiesce_drain(timeout_seconds=1.0, poll_interval=0.02)

    # Caso 2: Mesmo quando apenas `owner_token` foi substituído (ou `fencing_token` mudou antes
    # da checagem pós-contagem `status_after`), não aceita a nova lease
    statuses_post = [
        {
            "active": True,
            "holder": "bkp-a",
            "owner_token": "tok-A",
            "fencing_token": 3,
            "until": now + timedelta(seconds=60),
        },
        {
            "active": True,
            "holder": "bkp-a",
            "owner_token": "tok-B",
            "fencing_token": 4,
            "until": now + timedelta(seconds=60),
        },
    ]
    idx2 = [0]
    rt.get_backup_quiesce_status = lambda: dict(statuses_post[min(idx2.__setitem__(0, idx2[0] + 1) or (idx2[0] - 1), len(statuses_post) - 1)])  # type: ignore[method-assign]
    rt.count_inflight_vault_physical_ops = lambda: {"total": 0}  # type: ignore[method-assign]

    with pytest.raises(BackupNotQuiescedError):
        rt.wait_for_backup_quiesce_drain(timeout_seconds=1.0, poll_interval=0.02)

    # Caso 3: Mesma lease preservada em todos os polls conclui normalmente com fencing=5
    rt.get_backup_quiesce_status = lambda: {  # type: ignore[method-assign]
        "active": True,
        "holder": "bkp-ok",
        "owner_token": "tok-ok",
        "fencing_token": 5,
        "until": now + timedelta(seconds=60),
    }
    inflight_ok = [{"total": 1}, {"total": 0}]
    rt.count_inflight_vault_physical_ops = lambda: inflight_ok.pop(0) if inflight_ok else {"total": 0}  # type: ignore[method-assign]

    res = rt.wait_for_backup_quiesce_drain(timeout_seconds=1.0, poll_interval=0.02)
    assert res["drained"] is True
    assert res["fencing_token"] == 5


def test_f18_03_scripts_backup_quiesce_uses_include_inflight_false_and_compatible_http_timeout(
    tmp_path: Path,
) -> None:
    """F18-03: `scripts/backup` envia `include_inflight=false` em `/quiesce`, mantém
    confirmação de drenagem em `/renew` e define default `BACKUP_HTTP_MAX_TIME_SECONDS=55`
    compatível com todas as etapas sequenciais de `/quiesce`."""
    repo_root = Path(__file__).resolve().parents[2]
    script_text = (repo_root / "scripts" / "backup").read_text(encoding="utf-8")

    m_max = re.search(
        r'BACKUP_HTTP_MAX_TIME_SECONDS="\$\{BACKUP_HTTP_MAX_TIME_SECONDS:-([0-9]+)\}"',
        script_text,
    )
    m_conn = re.search(
        r'BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS="\$\{BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS:-([0-9]+)\}"',
        script_text,
    )
    m_res = re.search(
        r'BACKUP_RESUME_MAX_TIME_SECONDS="\$\{BACKUP_RESUME_MAX_TIME_SECONDS:-([0-9]+)\}"',
        script_text,
    )
    assert m_max and m_conn and m_res
    default_max = int(m_max.group(1))
    default_conn = int(m_conn.group(1))
    default_res = int(m_res.group(1))
    # Default coord_timeout=5.0s: /quiesce (include_inflight=false) = conn(5) + 40.5 + audit(2.0) = 47.5s
    assert default_max >= default_conn + (5.0 * 8.0 + 0.5) + 2.0 + 1.0
    # /resume = conn(5) + 25.5 + audit(1.0) = 31.5s
    assert default_res >= default_conn + (5.0 * 5.0 + 0.5) + 1.0 + 1.0
    assert "/api/v1/internal/backup/quiesce?ttl_seconds=${BACKUP_QUIESCE_TTL_SECONDS}&holder=${HOLDER_ID}&include_inflight=false" in script_text

    bash_exe = _find_native_bash()
    if bash_exe is None or not shutil.which("curl") or not shutil.which("jq"):
        pytest.skip("bash, curl ou jq indisponíveis neste host.")

    work = tmp_path / "f18_03"
    (work / "backup" / "manifests").mkdir(parents=True, exist_ok=True)
    (work / "vault" / "originals").mkdir(parents=True, exist_ok=True)
    (work / "repo").mkdir(parents=True, exist_ok=True)
    bin_dir = work / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    (bin_dir / "surreal").write_text(
        "#!/usr/bin/env bash\n"
        'query="$(cat)"\n'
        'if [[ "${1:-}" == "export" ]]; then\n'
        '  out="${@: -1}"\n'
        '  printf -- "-- export ok\\n" > "$out"\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "$query" == *"SELECT lock_state"* ]]; then\n'
        '  printf \'[{"status":"OK","result":[{"lock_state":"active","holder":"h18","fencing_token":15}]}]\\n\'\n'
        'elif [[ "$query" == *"FROM processing_job"* ]]; then\n'
        '  printf \'[{"status":"OK","result":[{"total":0}]}]\\n\'\n'
        'elif [[ "$query" == *"file_object_deleting"* ]]; then\n'
        '  printf \'[{"status":"OK","result":[{"file_object_deleting":0,"physical_unlink_inflight":0,"replaced_original_deleting":0,"prepared_original_deleting":0,"prepared_original_publishing":0,"rag_index_cleaning":0}]}]\\n\'\n'
        'elif [[ "$query" == *"system_state:runtime"* ]]; then\n'
        '  printf \'[{"status":"OK","result":[{"restore_epoch":1,"operation_revision":2}]}]\\n\'\n'
        'elif [[ "$query" == *"FROM file_object"* ]]; then\n'
        '  printf \'[{"status":"OK","result":[]}]\\n\'\n'
        'elif [[ "$query" == *"schema_version"* ]]; then\n'
        '  printf \'[{"status":"OK","result":[{"schema_version":40,"users":1,"roles":1,"libraries":1,"folders":0,"documents":0,"document_versions":0,"transcripts":0,"chat_sessions":0,"chat_messages":0,"audit_events":1,"ai_credentials":0,"egress_policies":0}]}]\\n\'\n'
        "else\n"
        '  printf \'[{"status":"OK","result":[]}]\\n\'\n'
        "fi\n",
        encoding="utf-8",
        newline="\n",
    )
    (bin_dir / "surreal").chmod(0o755)
    (bin_dir / "restic").write_text(
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == "snapshots" && "${2:-}" == "--tag" ]]; then\n'
        '  printf \'[{"short_id":"snapf18"}]\\n\'\n'
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
        newline="\n",
    )
    (bin_dir / "restic").chmod(0o755)

    seen_calls: List[tuple[str, Dict[str, List[str]]]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            seen_calls.append((parsed.path, qs))
            if parsed.path == "/api/v1/internal/backup/quiesce":
                body = {
                    "quiesce_active": True,
                    "holder": "h18",
                    "owner_token": "own-18",
                    "fencing_token": 15,
                }
            elif parsed.path == "/api/v1/internal/backup/renew":
                body = {
                    "quiesce_active": True,
                    "holder": "h18",
                    "fencing_token": 15,
                    "inflight_vault_ops": {"total": 0},
                }
            else:
                body = {"quiesce_active": False, "released": True}
            raw = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        script_copy = work / "backup.sh"
        script_copy.write_text(
            script_text.replace("/data/vault/", f"{(work / 'vault').as_posix()}/")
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
                "BACKUP_COORD_TOKEN": "tok-f18",
                "BACKUP_LOCK_HOLDER": "h18",
                "BACKUP_REQUIRE_QUIESCE": "true",
                "BACKUP_QUIESCE_WAIT_SECONDS": "5",
                "BACKUP_QUIESCE_RENEW_INTERVAL": "40",
            }
        )
        res = subprocess.run(
            [bash_exe, str(script_copy)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert res.returncode == 0, res.stderr
        quiesce_calls = [qs for path, qs in seen_calls if path == "/api/v1/internal/backup/quiesce"]
        renew_calls = [qs for path, qs in seen_calls if path == "/api/v1/internal/backup/renew"]
        assert len(quiesce_calls) == 1
        assert quiesce_calls[0].get("include_inflight") == ["false"]
        assert len(renew_calls) >= 1
        assert renew_calls[0].get("include_inflight") is None
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.asyncio
async def test_f18_04_backup_quiesce_renew_cold_connect_multi_rpc_succeeds_without_premature_503(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR18-F01 (`5094909864`): renovação em conexão fria com múltiplas etapas abaixo de
    `coord_timeout` (`5 * 0.28s = 1.40s > coord_timeout * 2.0 = 0.8s`) conclui sem 503 prematuro."""
    monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f18-renew")
    monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.4")
    rt = _make_memory_runtime(tmp_path, monkeypatch)

    def _multistep_cold_renew(**kw: Any) -> DistributedLockResult:
        # Simula connect/authenticate/use + get_by_id + UPDATE + get_by_id dentro de coord_timeout cada
        for _ in range(5):
            time.sleep(0.28)
        return DistributedLockResult(
            holder=str(kw.get("holder") or "bucketows-backup"),
            owner_token=str(kw.get("owner_token") or "own-renew-cold"),
            fencing_token=int(kw.get("fencing_token") or 12),
            version=14,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
        )

    rt.renew_backup_quiesce_lease = _multistep_cold_renew  # type: ignore[method-assign]
    resp = await backup_quiesce_renew(
        request=_dummy_request("/api/v1/internal/backup/renew"),
        x_backup_coord_token="coord-f18-renew",
        x_backup_owner_token="own-renew-cold",
        x_backup_fencing_token=12,
        ttl_seconds=120,
        holder="bucketows-backup",
        include_inflight=False,
        rt=rt,
    )
    assert resp["quiesce_active"] is True
    assert resp["fencing_token"] == 12
    assert resp["version"] == 14
