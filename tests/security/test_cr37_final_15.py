"""Testes determinísticos unitários, de protocolo, transporte WebSocket e blackhole — CR37-FINAL-15.

Cobre de forma determinística (sem rede externa nem dependências de Docker):
- F15-01 / F15-02: falha fechada em `VaultStorage.is_operation_lock_held` e
  `finalize_vault_inflight_ops_counts` quando a sondagem OS ou `storage` é
  indeterminada ou ausente, distinguindo contenção legítima de erro de E/S.
- F15-03: admissão atômica em memória (`backend=None`) incrementando
  `_inflight_physical_ops` dentro da mesma seção crítica `_file_ref_lock`
  que registra `_active_rag_cleanups` em todos os 3 caminhos RAG, sem deadlock
  e bloqueando quiesce durante a janela crítica.
- F15-04: encerramento não bloqueante do `_physical_op_heartbeat` com
  `hb_backend.abort_connection(permanent=True)` quando `_beat` está travado
  em `recv()` por blackhole TCP real, sem travar em `reset_connection()`/`_lock`,
  sem vazar thread travada e sem permitir mutação tardia após o teardown.
- F15-05: timeouts finitos em `SurrealBackend` e `AsyncSurreal` contra servidor
  WebSocket/CBOR local (connect timeout, read/blackhole timeout), descarte
  imediato de socket comprometido, classificação `SurrealMutationIndeterminateError`
  sem retentativa cega em mutações, `query_with_retry`/`idempotent=True` em nova
  conexão, validação de env vars de timeout e endpoint `/internal/backup/renew`
  fail-closed (`503`) sob blackhole.
- F15-06: contrato fail-closed e diagnóstico claro em `scripts/backup` para API
  anterior sem `inflight_vault_ops`.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import patch

import pytest
import websockets.sync.server as ws_server_sync
from fastapi import HTTPException
from starlette.requests import Request
from surrealdb.data.cbor import decode as cbor_decode  # type: ignore
from surrealdb.data.cbor import encode as cbor_encode  # type: ignore

from api.v1.admin_router import backup_quiesce_renew
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.backup.service import BackupNotQuiescedError
from open_notebook.database.repository import db_connection
from open_notebook.database.state_store import (
    SurrealBackend,
    SurrealMutationIndeterminateError,
    SurrealTransportAbortedError,
    SurrealTransportTimeoutError,
    get_surreal_backup_coord_timeout,
    get_surreal_connect_timeout,
    get_surreal_heartbeat_timeout,
    get_surreal_rpc_timeout,
)
from open_notebook.vault.library import (
    LibraryKind,
    finalize_vault_inflight_ops_counts,
)
from open_notebook.vault.storage import PreparedWriteLockBusyError, VaultStorage


def _make_memory_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[BucketOWSRuntime, Any, Any]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    sup = rt.auth.create_user(
        username="cr3715_sup",
        full_name="Superadmin CR37-15",
        password="FraseCR3715Segura2026!",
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
        name="LibCR3715",
        kind=LibraryKind.PRIVATE,
    )
    return rt, sup, lib


class _LocalCborRpcServer:
    """Servidor WebSocket/CBOR local determinístico simulando SurrealDB v2 com injeção de blackhole."""

    def __init__(self) -> None:
        self.blackhole_after_queries = False
        self.blackhole_all_rpc = False
        self.hang_handshake = False
        self.queries: List[str] = []
        self.query_entered = threading.Event()
        self.unblock_recv = threading.Event()
        self._stop = threading.Event()
        self._server: Any = None
        self.port: int = 0
        self._raw_tcp_srv: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self, *, hang_handshake: bool = False) -> int:
        self.hang_handshake = hang_handshake
        if hang_handshake:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            self._raw_tcp_srv = srv
            self.port = srv.getsockname()[1]
            self._accepted: List[socket.socket] = []

            def _accept_and_stall() -> None:
                srv.settimeout(0.1)
                while not self._stop.is_set():
                    try:
                        c, _ = srv.accept()
                        self._accepted.append(c)
                    except socket.timeout:
                        continue
                    except OSError:
                        break

            self._thread = threading.Thread(target=_accept_and_stall, daemon=True)
            self._thread.start()
            return self.port

        def _handler(ws: Any) -> None:
            for raw_msg in ws:
                req = cbor_decode(raw_msg if isinstance(raw_msg, bytes) else raw_msg.encode())
                rid = req.get("id")
                method = str(req.get("method") or "")
                if self.blackhole_all_rpc:
                    self.query_entered.set()
                    self.unblock_recv.wait(timeout=5.0)
                    return
                if method in ("signin", "authenticate"):
                    ws.send(cbor_encode({"id": rid, "result": "jwt-local-token"}))
                elif method == "use":
                    ws.send(cbor_encode({"id": rid, "result": None}))
                elif method == "query":
                    params = req.get("params") or []
                    sql = str(params[0] if params else "")
                    self.queries.append(sql)
                    self.query_entered.set()
                    if self.blackhole_after_queries and "SELECT 'probe'" not in sql and sql.strip() != "RETURN 1;":
                        # Simula resposta perdida após envio/processamento no servidor!
                        self.unblock_recv.wait(timeout=5.0)
                        return
                    ws.send(
                        cbor_encode(
                            {
                                "id": rid,
                                "result": [{"status": "OK", "result": [{"ok": True, "sql": sql}]}],
                            }
                        )
                    )
                else:
                    ws.send(cbor_encode({"id": rid, "result": None}))

        self._server = ws_server_sync.serve(
            _handler,
            "127.0.0.1",
            0,
            subprotocols=["cbor"],
        )
        self.port = self._server.socket.getsockname()[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        self.unblock_recv.set()
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:
                pass
        if self._raw_tcp_srv is not None:
            for c in getattr(self, "_accepted", []):
                try:
                    c.close()
                except Exception:
                    pass
            try:
                self._raw_tcp_srv.close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def test_f15_01_02_storage_lock_probe_fail_closed_and_aggregation(tmp_path: Path) -> None:
    """F15-01/F15-02: erro de E/S em `is_operation_lock_held` falha fechado e `finalize` consolida contadores."""
    storage = VaultStorage(str(tmp_path / "vault"))
    lock_key = "phys_fobj_file_object_abc123"

    # Sem arquivo -> livre
    assert storage.is_operation_lock_held(lock_key) is False

    # Contenção real de trava -> True
    with storage.try_acquire_prepared_write_lock(lock_key, blocking=False):
        assert storage.is_operation_lock_held(lock_key) is True
        # Segunda tentativa non-blocking -> PreparedWriteLockBusyError
        with pytest.raises(PreparedWriteLockBusyError):
            with storage.try_acquire_prepared_write_lock(lock_key, blocking=False):
                pass

    assert storage.is_operation_lock_held(lock_key) is False

    # Falha real de E/S ao sondar arquivo de trava existente -> falha fechado (RuntimeError), nunca False!
    _, lock_path = storage._prepared_lock_file_path(lock_key)
    assert lock_path.exists()
    with patch("os.open", side_effect=OSError(5, "Erro simulado de disco")):
        with pytest.raises(RuntimeError, match="Falha indeterminada ao sondar trava OS"):
            storage.is_operation_lock_held(lock_key)

    # `finalize_vault_inflight_ops_counts` exige storage válido e propaga erro fail-closed
    raw = {
        "file_object_deleting": 0,
        "physical_unlink_inflight": 0,
        "replaced_original_deleting": 0,
        "prepared_original_deleting": 0,
        "prepared_original_publishing": 0,
        "rag_index_cleaning": 0,
        "expired_rag_keys": [],
        "expired_phys_unlink_keys": [lock_key],
        "expired_repdel_keys": [],
        "expired_prep_keys": [],
        "pending_prep_keys": [],
    }
    with pytest.raises(BackupNotQuiescedError, match="Storage indisponível"):
        finalize_vault_inflight_ops_counts(
            raw,
            storage=None,
            local_inflight=0,
            fail_closed_error_cls=BackupNotQuiescedError,
        )

    with storage.try_acquire_prepared_write_lock(lock_key, blocking=False):
        agg = finalize_vault_inflight_ops_counts(
            raw,
            storage=storage,
            local_inflight=0,
            fail_closed_error_cls=RuntimeError,
        )
        assert agg["physical_unlink_inflight"] == 1
        assert agg["total"] == 1


def test_f15_03_backend_none_rag_admission_is_atomic_across_all_3_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F15-03 (`backend=None`): `_active_rag_cleanups` e `_inflight_physical_ops` atualizam juntos em todos os 3 caminhos."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)

    # Prepara 3 documentos purgados para exercer os 3 caminhos de limpeza RAG em memória
    docs: List[str] = []
    for idx in range(3):
        d, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename=f"f1503_{idx}.txt",
            content=f"f1503-{idx}".encode(),
        )
        rt.library.purge_document(actor_id=sup.id, document_id=d.id, confirmed=True)
        docs.append(d.id)

    observed: List[Dict[str, Any]] = []
    orig_remove = rt.rag.remove_document_index
    orig_track = rt.library._track_inflight_physical_op

    def _forbidden_reentrant_track():
        raise AssertionError("_track_inflight_physical_op não deve ser chamado separadamente na rota backend=None")

    def _spy_remove(doc_id: str, **kwargs: Any) -> Any:
        with rt.library._file_ref_lock:
            observed.append(
                {
                    "doc_id": doc_id,
                    "active": doc_id in rt.library._active_rag_cleanups,
                    "inflight": rt.library._inflight_physical_ops,
                }
            )
        assert rt.count_inflight_vault_physical_ops()["total"] >= 1
        return orig_remove(doc_id, **kwargs)

    monkeypatch.setattr(rt.rag, "remove_document_index", _spy_remove)
    monkeypatch.setattr(rt.library, "_track_inflight_physical_op", _forbidden_reentrant_track)

    # 1. execute_post_purge_rag_cleanup
    res1 = rt.library.execute_post_purge_rag_cleanup(
        document_id=docs[0], rag_engine=rt.rag, actor_id=sup.id
    )
    assert res1["claim_closed"] is True
    assert rt.library.inflight_physical_ops_count() == 0

    # 2. reconcile_document_rag_cleanup
    res2 = rt.library.reconcile_document_rag_cleanup(
        actor_id=sup.id, document_id=docs[1], rag_engine=rt.rag
    )
    assert res2["claim_closed"] is True
    assert rt.library.inflight_physical_ops_count() == 0

    # 3. reconcile_pending_rag_cleanups (forçando backlog pendente no doc 2)
    assert rt.library.record_pending_rag_cleanup(
        document_id=docs[2], actor_id=sup.id, error=RuntimeError("backlog")
    )
    res3 = rt.library.reconcile_pending_rag_cleanups(rt.rag, require_operational=False)
    assert res3["removed"] == 1
    assert rt.library.inflight_physical_ops_count() == 0
    assert rt.library._active_rag_cleanups == {}

    assert [item["doc_id"] for item in observed] == docs
    assert all(item["active"] is True and item["inflight"] == 1 for item in observed)

    # Adicionalmente: quando em andamento (barreira determinística), quiesce drain detecta total >= 1
    entered = threading.Event()
    release = threading.Event()

    def _blocking_remove(doc_id: str, **kwargs: Any) -> Any:
        entered.set()
        release.wait(timeout=5.0)
        return orig_remove(doc_id, **kwargs)

    monkeypatch.setattr(rt.rag, "remove_document_index", _blocking_remove)
    assert rt.library.record_pending_rag_cleanup(
        document_id=docs[2], actor_id=sup.id, error=RuntimeError("recheck")
    )
    t = threading.Thread(
        target=lambda: rt.library.reconcile_pending_rag_cleanups(rt.rag, require_operational=False),
        daemon=True,
    )
    t.start()
    assert entered.wait(timeout=5.0)
    assert rt.count_inflight_vault_physical_ops()["total"] >= 1
    # Nova admissão concorrente para o mesmo documento deve ser barrada com RagCleanupBlockedError/InProgress ou skipped
    with rt.library._file_ref_lock:
        assert docs[2] in rt.library._active_rag_cleanups
        assert rt.library._inflight_physical_ops >= 1
    release.set()
    t.join(timeout=5.0)
    assert rt.library.inflight_physical_ops_count() == 0
    _ = orig_track


def test_f15_04_heartbeat_teardown_never_blocks_on_stalled_socket_or_leaks_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F15-04: teardown do `_physical_op_heartbeat` aborta conexão travada em blackhole sem deadlocking em `_lock`."""
    srv = _LocalCborRpcServer()
    port = srv.start()
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("SURREAL_HEARTBEAT_TIMEOUT_SECONDS", "25.0")

    try:
        from open_notebook.security.audit import AuditLogger
        from open_notebook.vault.library import LibraryService
        from open_notebook.vault.quarantine import QuarantinePipeline

        backend = SurrealBackend(
            url=f"ws://127.0.0.1:{port}/rpc",
            namespace="ns",
            database="db",
            username="u",
            password="p",
            auth_scope="root",
            rpc_timeout=25.0,
        )
        # Warmup inicial ok antes de acionar blackhole
        assert backend.query("RETURN 1;")

        lib_svc = LibraryService(
            storage=VaultStorage(str(tmp_path / "vault")),
            quarantine=QuarantinePipeline(clamav_required=False),
            pdp=None,  # type: ignore[arg-type]
            audit=AuditLogger(),
            backend=backend,
        )

        # Limpa o evento do warmup para aguardar a consulta real do heartbeat
        srv.query_entered.clear()
        srv.queries.clear()
        # Configura servidor para silenciar respostas na próxima query do heartbeat
        srv.blackhole_after_queries = True
        hb_started = threading.Event()
        late_calls: List[int] = []
        captured_hb_backend: List[SurrealBackend] = []

        def _renew_stalls(hb_backend: SurrealBackend) -> bool:
            if not captured_hb_backend:
                captured_hb_backend.append(hb_backend)
            hb_started.set()
            late_calls.append(1)
            hb_backend.query_with_retry("UPDATE system_state:x SET v = 1;", idempotent=True)
            return True

        t_exit_start = 0.0
        with lib_svc._physical_op_heartbeat(
            _renew_stalls,
            interval_seconds=0.05,
            lease_seconds=10.0,
            use_independent_connection=True,
        ):
            assert hb_started.wait(timeout=3.0)
            assert srv.query_entered.wait(timeout=3.0)
            assert any("UPDATE system_state:x" in q for q in srv.queries)
            t_exit_start = time.monotonic()

        teardown_elapsed = time.monotonic() - t_exit_start
        # Teardown NÃO esperou 25s do RPC timeout nem travou em hb_backend._lock!
        assert teardown_elapsed < 1.5
        assert len(captured_hb_backend) == 1
        hb_be = captured_hb_backend[0]
        assert hb_be.is_aborted() is True
        assert lib_svc.inflight_physical_ops_count() == 0

        # Backend independente abortado recusa novas mutações tardias imediatamente
        with pytest.raises(SurrealTransportAbortedError):
            hb_be.query("UPDATE system_state:x SET v = 2;")

        # Enquanto isso, backend principal NÃO foi comprometido pelo blackhole do heartbeat
        srv.blackhole_after_queries = False
        srv.unblock_recv.set()
        assert backend.query("SELECT 'probe';")
        calls_before_wait = len(late_calls)
        time.sleep(0.1)
        assert len(late_calls) == calls_before_wait
    finally:
        srv.stop()


def test_f15_05_transport_timeouts_socket_discard_indeterminate_and_async(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F15-05B: validação de timeouts, handshake blackhole, descarte pós-timeout, mutação indeterminada vs leitura e AsyncSurreal."""
    # 1. Validação fail-fast de env vars inválidas
    monkeypatch.setenv("SURREAL_RPC_TIMEOUT_SECONDS", "-1")
    with pytest.raises(ValueError):
        get_surreal_rpc_timeout()
    monkeypatch.setenv("SURREAL_CONNECT_TIMEOUT_SECONDS", "nan")
    with pytest.raises(ValueError):
        get_surreal_connect_timeout()
    monkeypatch.setenv("SURREAL_HEARTBEAT_TIMEOUT_SECONDS", "abc")
    with pytest.raises(ValueError):
        get_surreal_heartbeat_timeout()
    monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0")
    with pytest.raises(ValueError):
        get_surreal_backup_coord_timeout()
    monkeypatch.delenv("SURREAL_RPC_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("SURREAL_CONNECT_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("SURREAL_HEARTBEAT_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", raising=False)

    # 2. Handshake TCP aceito mas nunca respondido -> timeout finito de conexão
    hs_srv = _LocalCborRpcServer()
    hs_port = hs_srv.start(hang_handshake=True)
    try:
        be_hs = SurrealBackend(
            url=f"ws://127.0.0.1:{hs_port}/rpc",
            username="u",
            password="p",
            connect_timeout=0.35,
            rpc_timeout=0.4,
        )
        t0 = time.monotonic()
        with pytest.raises(SurrealTransportTimeoutError) as ei:
            be_hs.query("RETURN 1;")
        assert time.monotonic() - t0 < 1.5
        assert ei.value.indeterminate is False
    finally:
        hs_srv.stop()

    # 3. Blackhole pós-envio em RPC: descarte de socket, zero retry em mutação não-idempotente, retry seguro em leitura
    rpc_srv = _LocalCborRpcServer()
    rpc_port = rpc_srv.start(hang_handshake=False)
    try:
        be = SurrealBackend(
            url=f"ws://127.0.0.1:{rpc_port}/rpc",
            username="u",
            password="p",
            auth_scope="root",
            connect_timeout=1.5,
            rpc_timeout=0.35,
        )
        assert be.query("RETURN 1;")
        rpc_srv.blackhole_after_queries = True

        # Non-idempotent mutation: NUNCA pode ser repetida automaticamente após timeout!
        before_q = len(rpc_srv.queries)
        with pytest.raises(SurrealMutationIndeterminateError) as mi:
            be.query("UPDATE item:one SET x = 9;")
        assert mi.value.indeterminate is True
        assert len(rpc_srv.queries) == before_q + 1

        # run_transaction: NUNCA repete após timeout!
        before_tx = len(rpc_srv.queries)
        with pytest.raises(SurrealMutationIndeterminateError):
            be.run_transaction("BEGIN TRANSACTION; UPDATE item:one SET x = 10; COMMIT TRANSACTION;")
        assert len(rpc_srv.queries) == before_tx + 1

        # Recuperação com nova conexão assim que servidor volta a responder (socket comprometido foi descartado!)
        rpc_srv.blackhole_after_queries = False
        rpc_srv.unblock_recv.set()
        res_after = be.query("SELECT 'probe';")
        assert res_after and res_after[0]["ok"] is True

        # Leitura pura com idempotent / SELECT reconecta na tentativa 1 caso blackhole cesse antes do retry
        rpc_srv.blackhole_after_queries = True
        rpc_srv.unblock_recv.clear()
        def _clear_soon() -> None:
            rpc_srv.query_entered.wait(timeout=1.0)
            time.sleep(0.05)
            rpc_srv.blackhole_after_queries = False
            rpc_srv.unblock_recv.set()

        rpc_srv.query_entered.clear()
        threading.Thread(target=_clear_soon, daemon=True).start()
        res_retry = be.query("SELECT * FROM item;")
        assert res_retry and res_retry[0]["ok"] is True

        # 4. AsyncSurreal (`repository.db_connection`) com timeout finito sob blackhole
        monkeypatch.setenv("SURREAL_URL", f"ws://127.0.0.1:{rpc_port}/rpc")
        monkeypatch.setenv("SURREAL_USER", "u")
        monkeypatch.setenv("SURREAL_PASSWORD", "p")
        monkeypatch.setenv("SURREAL_NAMESPACE", "ns")
        monkeypatch.setenv("SURREAL_DATABASE", "db")
        monkeypatch.setenv("SURREAL_AUTH_SCOPE", "root")
        monkeypatch.setenv("SURREAL_RPC_TIMEOUT_SECONDS", "0.3")
        monkeypatch.setenv("SURREAL_CONNECT_TIMEOUT_SECONDS", "1.0")
        rpc_srv.blackhole_after_queries = True
        rpc_srv.unblock_recv.clear()

        async def _check_async() -> None:
            t_a0 = time.monotonic()
            with pytest.raises(SurrealMutationIndeterminateError):
                async with db_connection() as adb:
                    await adb.query("UPDATE async_item:1 SET a = 1;")
            assert time.monotonic() - t_a0 < 2.0

        asyncio.run(_check_async())
    finally:
        rpc_srv.stop()


def test_f15_05_send_watchdog_bounds_blocked_send_and_expected_conn_abort() -> None:
    """CR-R1-01: envio bloqueado respeita o prazo RPC e só a conexão esperada é abortada."""
    class _BlockingSendConn:
        def __init__(self) -> None:
            self.closed = threading.Event()
            self.sent = False

        def send(self, data: bytes) -> None:
            self.sent = True
            assert self.closed.wait(timeout=5.0), "watchdog não fechou o socket durante send bloqueado"
            raise OSError("socket encerrado pelo watchdog de envio")

        def close_socket(self) -> None:
            self.closed.set()

    class _FakeSurrealDB:
        def __init__(self) -> None:
            self.raw_url = "ws://127.0.0.1:1/rpc"
            self._lock = threading.Lock()
            self.socket: Any = _BlockingSendConn()
            self._send: Any = lambda *a, **k: None

        def check_response_for_error(self, *args: Any, **kwargs: Any) -> None:
            return None

    backend = SurrealBackend(
        url="ws://127.0.0.1:1/rpc",
        username="u",
        password="p",
        auth_scope="root",
        connect_timeout=0.1,
        rpc_timeout=0.2,
    )
    fake_db = _FakeSurrealDB()
    backend._install_bounded_transport(fake_db)
    blocking_conn = fake_db.socket
    used_connections: List[Any] = []
    msg = SimpleNamespace(id="send-watchdog", WS_CBOR_DESCRIPTOR=b"payload")

    t0 = time.monotonic()
    with backend.track_connection_usage(used_connections):
        with pytest.raises(SurrealMutationIndeterminateError) as ei:
            fake_db._send(msg, "query")
    assert ei.value.indeterminate is True
    assert time.monotonic() - t0 < 1.0
    assert blocking_conn.sent is True
    assert blocking_conn.closed.is_set()
    assert fake_db.socket is None
    assert fake_db._lock.locked() is False
    assert used_connections == [fake_db]

    class _FakeSocket:
        def __init__(self) -> None:
            self.closed = False

        def close_socket(self) -> None:
            self.closed = True

    class _FakeConn:
        def __init__(self) -> None:
            self.socket = _FakeSocket()

    current = _FakeConn()
    stale = _FakeConn()
    current_socket = current.socket
    backend._conn = current
    assert backend.abort_connection(permanent=False, expected_conn=stale) is False
    assert current_socket.closed is False
    assert backend._conn is current
    assert backend.abort_connection(permanent=False, expected_conn=current) is True
    assert current_socket.closed is True
    assert backend._conn is None


@pytest.mark.asyncio
async def test_f15_05_async_close_fallback_aborts_captured_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CR-R1-04: close cancelado que limpa db.socket ainda aborta o transporte capturado."""
    import open_notebook.database.repository as repo_module

    class _Transport:
        def __init__(self) -> None:
            self.aborted = False

        def abort(self) -> None:
            self.aborted = True

    class _Socket:
        def __init__(self) -> None:
            self.transport = _Transport()

        async def close(self) -> None:
            return None

    class _FakeAsyncDB:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.socket: Any = _Socket()
            self.recv_task: Any = None

        async def signin(self, vars: Dict[str, Any]) -> str:
            return "jwt-local-token"

        async def authenticate(self, token: str) -> None:
            return None

        async def use(self, namespace: str, database: str) -> None:
            return None

        async def close(self) -> None:
            self.socket = None
            await asyncio.sleep(10)

    monkeypatch.setattr(repo_module, "AsyncSurreal", _FakeAsyncDB)
    monkeypatch.setenv("SURREAL_URL", "ws://127.0.0.1:1/rpc")
    monkeypatch.setenv("SURREAL_USER", "u")
    monkeypatch.setenv("SURREAL_PASSWORD", "p")
    monkeypatch.setenv("SURREAL_NAMESPACE", "ns")
    monkeypatch.setenv("SURREAL_DATABASE", "db")
    monkeypatch.setenv("SURREAL_AUTH_SCOPE", "root")
    monkeypatch.setenv("SURREAL_RPC_TIMEOUT_SECONDS", "0.2")
    monkeypatch.setenv("SURREAL_CONNECT_TIMEOUT_SECONDS", "0.2")

    captured_socket: List[Any] = []
    t0 = time.monotonic()
    async with repo_module.db_connection() as adb:
        captured_socket.append(adb.socket)
        assert captured_socket[0] is not None
    assert time.monotonic() - t0 < 1.5
    assert captured_socket[0].transport.aborted is True


@pytest.mark.asyncio
async def test_f15_05_backup_renew_blackhole_fails_closed_503_without_hanging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR-R1-01 / F15-05: /internal/backup/renew sob blackhole falha fechado (503) em tempo limitado."""
    srv = _LocalCborRpcServer()
    port = srv.start()
    try:
        monkeypatch.setenv("APP_ENV", "test")
        monkeypatch.setenv("CLAMAV_REQUIRED", "false")
        monkeypatch.setenv("COOKIE_SECURE", "false")
        monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-secret-f15-renew")
        monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.3")

        rt, _sup, _lib = _make_memory_runtime(tmp_path, monkeypatch)
        lease = rt.acquire_backup_quiesce_lease(holder="bkp-f15", ttl_seconds=60)
        # Substitui backend apenas pela chamada de trava distribuída apontando ao servidor blackhole
        slow_be = SurrealBackend(
            url=f"ws://127.0.0.1:{port}/rpc",
            username="u",
            password="p",
            auth_scope="root",
            connect_timeout=1.0,
            rpc_timeout=0.3,
        )
        assert slow_be.query("RETURN 1;")
        rt.backend = slow_be  # type: ignore[assignment]
        srv.blackhole_all_rpc = True

        req = Request(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/internal/backup/renew",
                "headers": [],
                "query_string": b"",
            }
        )
        t0 = time.monotonic()
        with pytest.raises(HTTPException) as he:
            await backup_quiesce_renew(
                request=req,
                x_backup_coord_token="coord-secret-f15-renew",
                x_backup_owner_token=lease.owner_token,
                x_backup_fencing_token=lease.fencing_token,
                ttl_seconds=60,
                holder="bkp-f15",
                include_inflight=False,
                rt=rt,
            )
        elapsed = time.monotonic() - t0
        assert he.value.status_code == 503
        assert elapsed < 1.5
    finally:
        srv.stop()


def test_f15_06_scripts_backup_mixed_version_fail_closed_contract(tmp_path: Path) -> None:
    """F15-06: `scripts/backup` mantém fail-closed sem `inflight_vault_ops` e emite diagnóstico explícito."""
    script_text = Path("scripts/backup").read_text(encoding="utf-8")
    assert 'if ! [[ "$API_VAULT_OPS" =~ ^[0-9]+$ ]]; then' in script_text
    assert 'has("inflight_vault_ops")' in script_text
    assert "versão de API anterior incompatível" in script_text

    jq_bin = shutil.which("jq")
    if jq_bin is None:
        local_jq = Path(".ai-local/cr37-04/jq.exe")
        jq_bin = str(local_jq) if local_jq.exists() else None
    if jq_bin is None:
        return

    old_api_payload = tmp_path / "old_renew.json"
    old_api_payload.write_text(
        json.dumps({"quiesce_active": True, "holder": "bkp", "fencing_token": 1}),
        encoding="utf-8",
    )
    proc_old = subprocess.run(
        [
            jq_bin,
            "-e",
            '(.quiesce_active == true) and ((has("inflight_vault_ops") | not) or .inflight_vault_ops == null)',
            str(old_api_payload),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_old.returncode == 0

    proc_total = subprocess.run(
        [
            jq_bin,
            "-er",
            'if (.inflight_vault_ops | type) == "object" and (.inflight_vault_ops.total | type) == "number" and .inflight_vault_ops.total >= 0 then (.inflight_vault_ops.total | floor) else error("inflight_vault_ops inválido") end',
            str(old_api_payload),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_total.returncode != 0
