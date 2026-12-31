"""Testes determinísticos unitários, de concorrência, travas e contratos — CR37-FINAL-16.

Cobre de forma determinística:
- F16-01: isolamento por conexão dedicada e por token de operação em
  `/api/v1/internal/backup/renew` (sem interromper backend compartilhado em timeout
  pós-SQL de `count_inflight_vault_physical_ops`), retorno `503` em timeout de `renew`,
  `abort_connection` atingindo conexões em estabelecimento (`_connecting_conns` durante
  `signin`/`authenticate`), `operation_scope` impedindo aborto cruzado e classificação
  conservadora `SurrealMutationIndeterminateError` em timeout durante `send()` de
  `query` em `open_notebook/database/repository.py`.
- F16-02: limpeza segura de `phys_fobj_<id>.lock` e `storage._prep_locks` após
  `DELETE $frid` confirmado do `file_object` (e `DELETE $prid` em cópias preparadas),
  preservação da trava em falha pré-DELETE ou resposta perdida, proteção contra remoção
  sob retenção ativa ou troca concorrente de inode e ausência de vazamento em 20 ciclos.
- F16-03: remoção de referência a modo offline em `scripts/backup`, `docs/BACKUP-RESTORE.md`,
  `docs/RUNBOOK-UPDATE.md` e `docs/audits/CR37-FINAL-15.md`, aplicação e validação estrita
  de timeouts `--connect-timeout` / `--max-time` em todas as chamadas `curl` do script de
  backup (inclusive timeout real em socket blackhole), mantendo `BACKUP_REQUIRE_QUIESCE=true`
  e fail-closed com `jq`.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import pytest
import websockets.sync.server as ws_server_sync
from fastapi import HTTPException
from starlette.requests import Request
from surrealdb.data.cbor import decode as cbor_decode  # type: ignore
from surrealdb.data.cbor import encode as cbor_encode  # type: ignore
from websockets.typing import Subprotocol

from api.v1.admin_router import backup_quiesce_renew
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.repository import _install_async_bounded_transport
from open_notebook.database.state_store import (
    DistributedLockResult,
    SurrealBackend,
    SurrealMutationIndeterminateError,
    SurrealTransportAbortedError,
    SurrealTransportTimeoutError,
)
from open_notebook.vault.library import LibraryKind
from open_notebook.vault.storage import (
    PreparedWriteLockBusyError,
    StoredFileMetadata,
    VaultStorage,
)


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
                    ws.send(cbor_encode({"id": rid, "result": "jwt-local-f16"}))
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
        username="cr3716_sup",
        full_name="Superadmin CR37-16",
        password="FraseCR3716Segura2026!",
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
        name="LibCR3716",
        kind=LibraryKind.PRIVATE,
    )
    return rt, sup, lib


def _dummy_internal_request(path: str = "/api/v1/internal/backup/renew") -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [],
            "query_string": b"",
        }
    )


@pytest.mark.asyncio
async def test_f16_01_backup_renew_post_sql_timeout_uses_dedicated_conn_and_preserves_shared_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F16-01: timeout pós-SQL em `count_inflight_vault_physical_ops` aborta somente a conexão
    dedicada/isolada e nunca derruba `rt.backend` compartilhado nem operações concorrentes."""
    srv = _ScriptedCborServer()
    port = srv.start()
    try:
        monkeypatch.setenv("APP_ENV", "test")
        monkeypatch.setenv("CLAMAV_REQUIRED", "false")
        monkeypatch.setenv("COOKIE_SECURE", "false")
        monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f16-secret")
        monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.5")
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
            owner_token="own-tok-f16",
            fencing_token=7,
            version=7,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
        )
        renew_backends_seen: List[Any] = []

        def _fake_renew_on_dedicated(**_kw: Any) -> DistributedLockResult:
            eff = rt._effective_backend()
            renew_backends_seen.append(eff)
            assert eff is not None
            eff.query("RETURN 1;")
            return expected_lease

        rt.renew_backup_quiesce_lease = _fake_renew_on_dedicated  # type: ignore[method-assign]

        enter_inflight = threading.Event()
        release_inflight = threading.Event()
        inflight_backends_seen: List[Any] = []

        def _slow_post_sql_inflight() -> Dict[str, int]:
            eff = rt._effective_backend()
            inflight_backends_seen.append(eff)
            assert eff is not None
            eff.query("RETURN 1;")
            enter_inflight.set()
            release_inflight.wait(timeout=3.0)
            return {"total": 1}

        rt.count_inflight_vault_physical_ops = _slow_post_sql_inflight  # type: ignore[method-assign]

        stop_bg = threading.Event()
        bg_errors: List[Exception] = []
        bg_ok_count = 0

        def _concurrent_shared_worker() -> None:
            nonlocal bg_ok_count
            while not stop_bg.is_set():
                try:
                    shared_be.query("RETURN 1;")
                    bg_ok_count += 1
                except Exception as exc:
                    bg_errors.append(exc)
                    return
                time.sleep(0.01)

        bg_thread = threading.Thread(target=_concurrent_shared_worker, daemon=True)
        bg_thread.start()
        try:
            t0 = time.monotonic()
            resp = await backup_quiesce_renew(
                request=_dummy_internal_request(),
                x_backup_coord_token="coord-f16-secret",
                x_backup_owner_token=expected_lease.owner_token,
                x_backup_fencing_token=expected_lease.fencing_token,
                ttl_seconds=120,
                holder="bucketows-backup",
                include_inflight=True,
                rt=rt,
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 1.2
            assert resp["quiesce_active"] is True
            assert resp["inflight_vault_ops"] == {"total": -1}
            assert enter_inflight.is_set()
            assert len(opened_dedicated) == 2
            assert renew_backends_seen[0] is opened_dedicated[0]
            assert inflight_backends_seen[0] is opened_dedicated[1]
            assert all(c is not shared_be for c in opened_dedicated)
            assert all(c._aborted.is_set() for c in opened_dedicated)
            assert not shared_be._aborted.is_set()
            assert shared_be._conn is shared_conn_before
            assert bg_errors == []
            assert bg_ok_count >= 5

            # Caso 2: timeout na própria renovação devolve 503 sem derrubar `shared_be`
            release_inflight.set()
            slow_renew_release = threading.Event()

            def _slow_renew(**_kw: Any) -> DistributedLockResult:
                eff = rt._effective_backend()
                assert eff is not None and eff is not shared_be
                slow_renew_release.wait(timeout=5.0)
                return expected_lease

            rt.renew_backup_quiesce_lease = _slow_renew  # type: ignore[method-assign]
            try:
                with pytest.raises(HTTPException) as exc_info:
                    await backup_quiesce_renew(
                        request=_dummy_internal_request(),
                        x_backup_coord_token="coord-f16-secret",
                        x_backup_owner_token=expected_lease.owner_token,
                        x_backup_fencing_token=expected_lease.fencing_token,
                        ttl_seconds=120,
                        holder="bucketows-backup",
                        include_inflight=False,
                        rt=rt,
                    )
                assert exc_info.value.status_code == 503
                assert not shared_be._aborted.is_set()
                assert shared_be._conn is shared_conn_before
                assert opened_dedicated[-1]._aborted.is_set()
                assert bg_errors == []
            finally:
                slow_renew_release.set()
        finally:
            release_inflight.set()
            stop_bg.set()
            bg_thread.join(timeout=2.0)
            shared_be.abort_connection(permanent=True)
    finally:
        srv.stop()


def test_f16_01_operation_scope_prevents_cross_operation_abort_and_aborts_connecting_signin() -> None:
    """F16-01: `expected_op_token` impede aborto cruzado no fallback compartilhado e
    `abort_connection` fecha imediatamente conexão parada durante `signin` (`state_store.py:714`)."""
    srv = _ScriptedCborServer(stall_signin=True)
    port = srv.start()
    try:
        be_stall = SurrealBackend(
            url=f"ws://127.0.0.1:{port}/rpc",
            namespace="ns",
            database="db",
            username="u",
            password="p",
            connect_timeout=5.0,
            rpc_timeout=5.0,
        )
        errors: List[BaseException] = []

        def _worker_in_signin() -> None:
            try:
                with be_stall.operation_scope("op-signin-target"):
                    be_stall.query("RETURN 1;")
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=_worker_in_signin, daemon=True)
        t.start()
        assert srv.signin_entered.wait(timeout=3.0)

        # Outro token não pode abortar a conexão em estabelecimento
        assert (
            be_stall.abort_connection(
                permanent=False, expected_op_token="op-unrelated-other"
            )
            is False
        )
        assert not errors

        # Aborto direcionado pelo token dono fecha a conexão em signin imediatamente e bloqueia retry
        t0 = time.monotonic()
        assert (
            be_stall.abort_connection(
                permanent=False, expected_op_token="op-signin-target"
            )
            is True
        )
        t.join(timeout=1.5)
        assert not t.is_alive()
        assert (time.monotonic() - t0) < 1.2
        assert errors and isinstance(errors[0], SurrealTransportAbortedError)
    finally:
        srv.stop()

    # Verifica também que `expected_op_token` pós-SQL não mata conexão de outra operação ativa
    srv_ok = _ScriptedCborServer(stall_signin=False)
    port_ok = srv_ok.start()
    try:
        be_shared = SurrealBackend(
            url=f"ws://127.0.0.1:{port_ok}/rpc",
            namespace="ns",
            database="db",
            username="u",
            password="p",
            connect_timeout=2.0,
            rpc_timeout=2.0,
        )
        assert be_shared.query("RETURN 1;") == [{"ok": True, "sql": "RETURN 1;"}]
        conn_before = be_shared._conn
        assert conn_before is not None

        in_op_b = threading.Event()
        release_op_b = threading.Event()

        class _SlowSendSocket:
            def __init__(self, wrapped: Any) -> None:
                self._w = wrapped

            def __getattr__(self, item: str) -> Any:
                return getattr(self._w, item)

            def send(self, *args: Any, **kwargs: Any) -> Any:
                in_op_b.set()
                release_op_b.wait(timeout=2.0)
                return self._w.send(*args, **kwargs)

        be_shared._conn.socket = _SlowSendSocket(be_shared._conn.socket)

        op_b_errors: List[Exception] = []
        op_b_results: List[Any] = []

        def _run_op_b() -> None:
            try:
                with be_shared.operation_scope("op-b"):
                    op_b_results.append(be_shared.query("RETURN 2;"))
            except Exception as exc:
                op_b_errors.append(exc)

        tb = threading.Thread(target=_run_op_b, daemon=True)
        tb.start()
        assert in_op_b.wait(timeout=2.0)
        assert be_shared.abort_connection(permanent=False, expected_op_token="op-a") is False
        assert be_shared._conn is conn_before
        release_op_b.set()
        tb.join(timeout=2.0)
        assert not tb.is_alive()
        assert op_b_errors == []
        assert op_b_results == [[{"ok": True, "sql": "RETURN 2;"}]]

        # Caso 3 (R2-01): Operação esperando em `_lock` durante `operation_scope` é cancelada
        # sem interromper a operação detentora de `_lock`, e rejeita executar SQL depois.
        be_shared._conn.socket = _SlowSendSocket(be_shared._conn.socket)
        in_op_b.clear()
        release_op_b.clear()
        op_lock_holder_res: List[Any] = []
        op_waiter_errs: List[BaseException] = []
        queries_before_waiter = len(srv_ok.queries)

        def _hold_lock_a() -> None:
            with be_shared.operation_scope("op-hold-a"):
                op_lock_holder_res.append(be_shared.query("RETURN 10;"))

        ta = threading.Thread(target=_hold_lock_a, daemon=True)
        ta.start()
        assert in_op_b.wait(timeout=2.0)

        entered_waiter_scope = threading.Event()

        def _waiter_b() -> None:
            try:
                with be_shared.operation_scope("op-wait-b"):
                    entered_waiter_scope.set()
                    be_shared.query("RETURN 99;")
            except BaseException as exc:
                op_waiter_errs.append(exc)

        tb_wait = threading.Thread(target=_waiter_b, daemon=True)
        tb_wait.start()
        assert entered_waiter_scope.wait(timeout=2.0)
        time.sleep(0.05)  # garante que waiter atingiu `_lock` aguardando A

        assert be_shared.abort_connection(permanent=False, expected_op_token="op-wait-b") is True
        release_op_b.set()
        ta.join(timeout=2.0)
        tb_wait.join(timeout=2.0)
        assert not ta.is_alive() and not tb_wait.is_alive()
        assert op_lock_holder_res == [[{"ok": True, "sql": "RETURN 10;"}]]
        assert op_waiter_errs and isinstance(op_waiter_errs[0], SurrealTransportAbortedError)
        assert "RETURN 99;" not in srv_ok.queries[queries_before_waiter:]

        # Caso 4 (R2-02): Aborto por token logo após handshake WebSocket impede enviar `signin`/`use`.
        srv_hs = _ScriptedCborServer(stall_signin=False)
        hs_port = srv_hs.start()
        try:
            be_hs = SurrealBackend(
                url=f"ws://127.0.0.1:{hs_port}/rpc",
                namespace="ns",
                database="db",
                username="u",
                password="p",
                connect_timeout=2.0,
                rpc_timeout=2.0,
            )
            import open_notebook.database.state_store as _ss_mod

            orig_ws_connect = _ss_mod.ws_sync.connect

            def _connect_then_abort(*args: Any, **kwargs: Any) -> Any:
                ws_conn = orig_ws_connect(*args, **kwargs)
                be_hs.abort_connection(permanent=False, expected_op_token="op-hs-abort")
                return ws_conn

            hs_errors: List[BaseException] = []
            with patch.object(_ss_mod.ws_sync, "connect", side_effect=_connect_then_abort):
                try:
                    with be_hs.operation_scope("op-hs-abort"):
                        be_hs.query("RETURN 77;")
                except BaseException as exc:
                    hs_errors.append(exc)
            assert hs_errors and isinstance(hs_errors[0], SurrealTransportAbortedError)
            assert srv_hs.methods == []
            assert srv_hs.queries == []
        finally:
            srv_hs.stop()

        be_shared.abort_connection(permanent=True)
    finally:
        srv_ok.stop()


@pytest.mark.asyncio
async def test_f16_01_repository_send_phase_timeout_is_classified_indeterminate() -> None:
    """Comentário 1/4 da revisão 6532591763 (`repository.py:204`): timeout durante `send()` de
    `query` levanta `SurrealMutationIndeterminateError` enquanto timeout em `connect` permanece determinado."""
    loop = asyncio.get_running_loop()

    class _FakeHangingSendSocket:
        def __init__(self) -> None:
            self.send_called = asyncio.Event()
            self.closed = False

        async def send(self, _payload: Any) -> None:
            self.send_called.set()
            await asyncio.sleep(5.0)

        async def close(self) -> None:
            self.closed = True

    class _FakeAsyncConn:
        def __init__(self, *, hang_connect: bool) -> None:
            self.raw_url = "ws://127.0.0.1:18000/rpc"
            self.qry: Dict[Any, Any] = {}
            self.loop = loop
            self.recv_task = None
            self.socket = _FakeHangingSendSocket()
            self._hang_connect = hang_connect

        async def connect(self, _url: Any = None) -> None:
            if self._hang_connect:
                await asyncio.sleep(5.0)

        async def _send(
            self, _message: Any, _process: str, _bypass: bool = False
        ) -> Dict[str, Any]:
            return {}

        def check_response_for_error(self, _resp: Any, _proc: str) -> None:
            return None

    class _Msg:
        id = "msg-1"
        WS_CBOR_DESCRIPTOR = b"cbor-bytes"

    # 1. Timeout em `connect`: não indeterminado
    conn_connect = _install_async_bounded_transport(
        _FakeAsyncConn(hang_connect=True), connect_timeout=0.05, rpc_timeout=0.2
    )
    with pytest.raises(SurrealTransportTimeoutError) as err_conn:
        await conn_connect._send(_Msg(), "query")
    assert err_conn.value.indeterminate is False

    # 2. Timeout durante `socket.send()` para `query`: conservadoramente indeterminado
    conn_send = _install_async_bounded_transport(
        _FakeAsyncConn(hang_connect=False), connect_timeout=0.2, rpc_timeout=0.08
    )
    with pytest.raises(SurrealMutationIndeterminateError) as err_send:
        await conn_send._send(_Msg(), "query")
    assert err_send.value.indeterminate is True

    # 3. Timeout durante `socket.send()` para `signin`: indeterminate=True sem classificar como mutação query
    conn_signin = _install_async_bounded_transport(
        _FakeAsyncConn(hang_connect=False), connect_timeout=0.2, rpc_timeout=0.08
    )
    with pytest.raises(SurrealTransportTimeoutError) as err_signin:
        await conn_signin._send(_Msg(), "signin")
    assert not isinstance(err_signin.value, SurrealMutationIndeterminateError)
    assert err_signin.value.indeterminate is True


class _FobjScriptedBackend:
    """Backend em memória determinístico para simular fluxo de `_cleanup_single_pending_unlink_surreal` e `_cleanup_single_prepared_original_surreal`."""

    def __init__(
        self,
        *,
        fobj_row: Dict[str, Any] | None = None,
        prep_row: Dict[str, Any] | None = None,
    ) -> None:
        self.fobj_row = dict(fobj_row) if fobj_row is not None else None
        self.prep_row = dict(prep_row) if prep_row is not None else None
        self.fail_final_delete_exc: Exception | None = None
        self.return_empty_final_delete: bool = False
        self.delete_statements: List[str] = []

    def query_with_retry(
        self, sql: str, params: Dict[str, Any] | None = None, **_kw: Any
    ) -> Any:
        params = params or {}
        if "SELECT count() AS c FROM document_version" in sql:
            return [{"c": 0}]
        if (
            "UPDATE $frid SET" in sql
            and "delete_claim_token = $ctok" in sql
            and "quarantine_status = 'deleting'" in sql
        ):
            if self.fobj_row is not None:
                self.fobj_row["delete_claim_token"] = params.get("ctok")
                self.fobj_row["quarantine_status"] = "deleting"
            return [self.fobj_row] if self.fobj_row else []
        if "DELETE $frid" in sql:
            self.delete_statements.append(sql)
            if self.fail_final_delete_exc is not None:
                raise self.fail_final_delete_exc
            if self.return_empty_final_delete:
                return []
            row = self.fobj_row
            self.fobj_row = None
            return [row] if row is not None else []
        if "DELETE $prid" in sql:
            self.delete_statements.append(sql)
            if self.fail_final_delete_exc is not None:
                raise self.fail_final_delete_exc
            if self.return_empty_final_delete:
                return []
            row = self.prep_row
            self.prep_row = None
            return [row] if row is not None else []
        return []

    def run_transaction(
        self, sql: str, params: Dict[str, Any] | None = None, **_kw: Any
    ) -> Any:
        params = params or {}
        if (
            "SELECT count() AS c FROM file_object" in sql
            and "prepared_original_deleting" in sql
        ):
            if self.prep_row is not None:
                self.prep_row["state"] = "prepared_original_deleting"
                self.prep_row["owner"] = params.get("ctok")
            return [self.prep_row] if self.prep_row else []
        if "DELETE $frid" in sql:
            self.delete_statements.append(sql)
            if self.fail_final_delete_exc is not None:
                raise self.fail_final_delete_exc
            if self.return_empty_final_delete:
                return []
            row = self.fobj_row
            self.fobj_row = None
            return [row] if row is not None else []
        if "DELETE $prid" in sql:
            self.delete_statements.append(sql)
            if self.fail_final_delete_exc is not None:
                raise self.fail_final_delete_exc
            if self.return_empty_final_delete:
                return []
            row = self.prep_row
            self.prep_row = None
            return [row] if row is not None else []
        if "LET $claimed =" in sql and "UPDATE $frid SET" in sql:
            if self.fobj_row is not None:
                self.fobj_row["delete_claim_token"] = params.get("ctok")
                self.fobj_row["quarantine_status"] = "deleting"
            return [self.fobj_row] if self.fobj_row else []
        return []

    def get_by_id(self, rec_id: str, *, table: str = "") -> Any:
        if table == "file_object":
            return dict(self.fobj_row) if self.fobj_row is not None else None
        if table == "system_state":
            return dict(self.prep_row) if self.prep_row is not None else None
        return None


def test_f16_02_fobj_cleanup_lock_lifecycle_failures_and_20_cycles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F16-02: limpeza de `phys_fobj_<id>.lock` e `_prep_locks` só ocorre após DELETE confirmado,
    preserva trava em erro/resposta perdida e zera acumulação após 20 ciclos repetidos."""
    rt, _, _ = _make_memory_runtime(tmp_path, monkeypatch)
    monkeypatch.setattr(
        rt.library, "_file_sha_distributed_guard", lambda _sha: nullcontext(None)
    )
    monkeypatch.setattr(
        rt.library, "_prepared_record_distributed_guard", lambda _k: nullcontext(None)
    )

    payload = b"arquivo-f16-conteudo-teste"
    q_path, sha = rt.storage.write_quarantine_atomic(payload)
    storage_key, orig_file = rt.storage.copy_quarantine_to_original(q_path, sha)
    assert orig_file.exists()

    fobj_id = "fobj_f16_test_01"
    os_lock_key = f"phys_fobj_{fobj_id}"
    lock_file = rt.storage.subdir("tmp") / "prep_locks" / f"{os_lock_key}.lock"

    # 1. Falha pré-DELETE (erro ao remover arquivo em disco): trava `.lock` é preservada
    fake_be = _FobjScriptedBackend(
        fobj_row={
            "id": f"file_object:{fobj_id}",
            "sha256": sha,
            "storage_key": storage_key,
            "size_bytes": len(payload),
            "mime_type": "application/octet-stream",
            "ref_count": 0,
            "quarantine_status": "deleting",
        }
    )
    rt.library.backend = fake_be  # type: ignore[assignment]
    fobj_meta = StoredFileMetadata(
        id=fobj_id,
        sha256=sha,
        storage_key=storage_key,
        size_bytes=len(payload),
        mime_type="application/octet-stream",
        ref_count=0,
        quarantine_status="deleting",
    )
    with patch.object(
        rt.storage, "delete_original_if_unreferenced", side_effect=OSError("disk busy")
    ):
        res_unlink_fail = rt.library._cleanup_single_pending_unlink_surreal(
            fobj=fobj_meta, lease_seconds=30, raise_on_unlink_error=False
        )
    assert res_unlink_fail == 0
    assert lock_file.exists()
    assert orig_file.exists()

    # 2. Erro indeterminado / resposta perdida após DELETE: mantém `.lock` preservada de forma conservadora
    fake_be.fail_final_delete_exc = SurrealMutationIndeterminateError(
        "Resposta perdida no DELETE $frid", operation="query"
    )
    with pytest.raises(SurrealMutationIndeterminateError):
        rt.library._cleanup_single_pending_unlink_surreal(
            fobj=fobj_meta, lease_seconds=30, raise_on_unlink_error=False
        )
    assert not orig_file.exists()
    assert lock_file.exists()

    # 3. DELETE confirmado remove `.lock` e entrada `_prep_locks` após sair da trava OS
    q_path2, sha2 = rt.storage.write_quarantine_atomic(b"conteudo-2")
    storage_key2, _ = rt.storage.copy_quarantine_to_original(q_path2, sha2)
    fobj_id2 = "fobj_f16_ok_02"
    os_lock_key2 = f"phys_fobj_{fobj_id2}"
    lock_file2 = rt.storage.subdir("tmp") / "prep_locks" / f"{os_lock_key2}.lock"
    fake_be_ok = _FobjScriptedBackend(
        fobj_row={
            "id": f"file_object:{fobj_id2}",
            "sha256": sha2,
            "storage_key": storage_key2,
            "size_bytes": 10,
            "mime_type": "application/octet-stream",
            "ref_count": 0,
            "quarantine_status": "deleting",
        }
    )
    rt.library.backend = fake_be_ok  # type: ignore[assignment]
    fobj_meta2 = StoredFileMetadata(
        id=fobj_id2,
        sha256=sha2,
        storage_key=storage_key2,
        size_bytes=10,
        mime_type="application/octet-stream",
        ref_count=0,
        quarantine_status="deleting",
    )
    res_ok = rt.library._cleanup_single_pending_unlink_surreal(
        fobj=fobj_meta2, lease_seconds=30, raise_on_unlink_error=False
    )
    assert res_ok == 1
    assert not lock_file2.exists()
    assert os_lock_key2 not in rt.storage._prep_locks

    # 4. `_cleanup_single_prepared_original_surreal` também só limpa `.lock` se DELETE $prid retornar linha
    q_prep, sha_prep = rt.storage.write_quarantine_atomic(b"prep-bytes")
    prep_key_storage, _ = rt.storage.copy_quarantine_to_original(q_prep, sha_prep)
    prep_key = "prep_orig_f16_keep_lock"
    prep_lock = rt.storage.subdir("tmp") / "prep_locks" / f"{prep_key}.lock"
    fake_be_prep = _FobjScriptedBackend(
        prep_row={
            "id": f"system_state:{prep_key}",
            "key": prep_key,
            "value": prep_key_storage,
            "state": "prepared_original_pending_unlink",
            "details": {"sha256": sha_prep},
        }
    )
    fake_be_prep.return_empty_final_delete = True
    rt.library.backend = fake_be_prep  # type: ignore[assignment]
    assert (
        rt.library._cleanup_single_prepared_original_surreal(
            row=dict(fake_be_prep.prep_row or {}),
            lease_seconds=30,
            raise_on_unlink_error=False,
        )
        == 0
    )
    assert prep_lock.exists()

    # 5. Soak de 20 ciclos repetidos: nenhum `.lock` ou entrada `_prep_locks` acumulada
    for i in range(20):
        qi, shai = rt.storage.write_quarantine_atomic(f"cycle-{i}".encode())
        key_i, _ = rt.storage.copy_quarantine_to_original(qi, shai)
        fid = f"fobj_cycle_{i:02d}"
        be_i = _FobjScriptedBackend(
            fobj_row={
                "id": f"file_object:{fid}",
                "sha256": shai,
                "storage_key": key_i,
                "size_bytes": len(f"cycle-{i}"),
                "mime_type": "application/octet-stream",
                "ref_count": 0,
                "quarantine_status": "deleting",
            }
        )
        rt.library.backend = be_i  # type: ignore[assignment]
        assert (
            rt.library._cleanup_single_pending_unlink_surreal(
                fobj=StoredFileMetadata(
                    id=fid,
                    sha256=shai,
                    storage_key=key_i,
                    size_bytes=len(f"cycle-{i}"),
                    mime_type="application/octet-stream",
                    ref_count=0,
                    quarantine_status="deleting",
                ),
                lease_seconds=30,
                raise_on_unlink_error=False,
            )
            == 1
        )
    remaining_cycle_locks = list(
        (rt.storage.subdir("tmp") / "prep_locks").glob("phys_fobj_fobj_cycle_*.lock")
    )
    assert remaining_cycle_locks == []
    assert not any(k.startswith("phys_fobj_fobj_cycle_") for k in rt.storage._prep_locks)


def test_f16_02_cleanup_prepared_write_lock_concurrency_and_non_creation(tmp_path: Path) -> None:
    """F16-02: `cleanup_prepared_write_lock` não remove trava ativa nem recria arquivo ausente,
    e protege contra disputa entre instâncias concorrentes."""
    storage1 = VaultStorage(tmp_path / "vault")
    storage2 = VaultStorage(tmp_path / "vault")
    key = "phys_fobj_concurrent_01"
    lock_path = storage1.subdir("tmp") / "prep_locks" / f"{key}.lock"

    storage1.cleanup_prepared_write_lock(key)
    assert not lock_path.exists()
    assert key not in storage1._prep_locks

    entered = threading.Event()
    release = threading.Event()
    holder_err: List[Exception] = []

    def _hold_in_thread() -> None:
        try:
            with storage1.try_acquire_prepared_write_lock(key, blocking=False):
                entered.set()
                release.wait(timeout=3.0)
        except Exception as exc:
            holder_err.append(exc)

    th = threading.Thread(target=_hold_in_thread, daemon=True)
    th.start()
    assert entered.wait(timeout=2.0)
    storage1.cleanup_prepared_write_lock(key)
    storage2.cleanup_prepared_write_lock(key)
    assert lock_path.exists()
    assert key in storage1._prep_locks

    with pytest.raises(PreparedWriteLockBusyError):
        with storage2.try_acquire_prepared_write_lock(key, blocking=False):
            pass

    release.set()
    th.join(timeout=2.0)
    assert holder_err == []

    storage1.cleanup_prepared_write_lock(key)
    assert not lock_path.exists()
    assert key not in storage1._prep_locks


def test_f16_03_backup_script_curl_timeouts_positive_validation_and_doc_sync(
    tmp_path: Path,
) -> None:
    """F16-03 + Revisão 6532591763 (comentários #3 e #4): ausência de recomendação offline
    falsa, presença de timeouts `curl` em todas as invocações, falha em timeout inválido e
    aborta rapidamente quando endpoint HTTP trava em blackhole."""
    repo_root = Path(__file__).resolve().parents[2]
    backup_script = (repo_root / "scripts" / "backup").read_text(encoding="utf-8")
    backup_doc = (repo_root / "docs" / "BACKUP-RESTORE.md").read_text(encoding="utf-8")
    runbook_doc = (repo_root / "docs" / "RUNBOOK-UPDATE.md").read_text(encoding="utf-8")
    f15_doc = (repo_root / "docs" / "audits" / "CR37-FINAL-15.md").read_text(
        encoding="utf-8"
    )
    f14_doc = (repo_root / "docs" / "audits" / "CR37-FINAL-14.md").read_text(
        encoding="utf-8"
    )
    stab_doc = (repo_root / "docs" / "audits" / "RELEASE-STABILIZATION.md").read_text(
        encoding="utf-8"
    )
    changelog_doc = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")

    # 1. Nenhuma contradição offline restante na orientação de backup
    assert "com todos os writers parados" not in backup_script
    assert "offline com writers parados" not in backup_doc
    assert "procedimento offline equivalente" not in runbook_doc
    assert "**nunca** execute `bucketows-backup` novo contra API antiga em modo live-quiesce".lower() in runbook_doc.lower()
    assert "errata CR37-FINAL-16 / F16-03" in f15_doc

    # 2. Errata do stress em CR37-FINAL-14 / RELEASE-STABILIZATION e qualificação não-idempotente em CHANGELOG
    assert "4` testes aprovados de stress concorrente" in f14_doc
    assert "4` testes aprovados de stress concorrente" in stab_doc
    assert "mutações não idempotentes" in changelog_doc

    # 3. Todas as invocações de `curl` no scripts/backup possuem --connect-timeout e --max-time
    curl_blocks = re.findall(
        r"(?m)^[^\n#]*\bcurl\b(?:[^\n]*\\\n)*[^\n]*", backup_script
    )
    assert len(curl_blocks) >= 4
    for block in curl_blocks:
        assert "--connect-timeout" in block
        assert "--max-time" in block

    bash_candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        "/bin/bash",
        shutil.which("bash"),
    ]
    bash_exe = next(
        (
            c
            for c in bash_candidates
            if c
            and Path(c).exists()
            and "system32\\bash.exe" not in c.lower()
            and "windowsapps\\bash" not in c.lower()
        ),
        None,
    )
    if bash_exe is None:
        pytest.skip("Bash nativo/Git Bash não disponível neste host para execução do scripts/backup.")

    syntax_proc = subprocess.run(
        [bash_exe, "-n", str(repo_root / "scripts" / "backup")],
        capture_output=True,
        text=True,
    )
    assert syntax_proc.returncode == 0, syntax_proc.stderr

    bad_env = dict(os.environ)
    bad_env.update(
        {
            "SURREAL_HTTP_URL": "http://127.0.0.1:9",
            "SURREAL_NAMESPACE": "ns",
            "SURREAL_DATABASE": "db",
            "SURREAL_USER": "u",
            "SURREAL_PASSWORD": "p",
            "RESTIC_REPOSITORY": str(tmp_path / "repo"),
            "RESTIC_PASSWORD": "test-password-123456",
            "BACKUP_QUIESCE_URL": "http://127.0.0.1:9",
            "BACKUP_COORD_TOKEN": "tok-f16",
            "BACKUP_HTTP_MAX_TIME_SECONDS": "abc",
        }
    )
    res_bad = subprocess.run(
        [bash_exe, str(repo_root / "scripts" / "backup")],
        env=bad_env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res_bad.returncode != 0
    assert "BACKUP_HTTP_MAX_TIME_SECONDS" in (res_bad.stderr + res_bad.stdout)

    if shutil.which("curl") and shutil.which("jq"):
        bh_root = tmp_path / "bh_backup_root"
        bh_root.mkdir(parents=True, exist_ok=True)
        bh_script = tmp_path / "backup_bh.sh"
        bh_script.write_text(
            backup_script.replace("/backup/", f"{bh_root.as_posix()}/"),
            encoding="utf-8",
            newline="\n",
        )
        (tmp_path / "repo").mkdir(parents=True, exist_ok=True)
        blackhole = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blackhole.bind(("127.0.0.1", 0))
        blackhole.listen(4)
        bh_port = blackhole.getsockname()[1]
        accepted: List[socket.socket] = []
        stop_bh = threading.Event()

        def _accept_bh() -> None:
            blackhole.settimeout(0.2)
            while not stop_bh.is_set():
                try:
                    c, _ = blackhole.accept()
                    accepted.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        bh_thread = threading.Thread(target=_accept_bh, daemon=True)
        bh_thread.start()
        try:
            bh_env = dict(os.environ)
            bh_env.update(
                {
                    "SURREAL_HTTP_URL": f"http://127.0.0.1:{bh_port}",
                    "SURREAL_NAMESPACE": "ns",
                    "SURREAL_DATABASE": "db",
                    "SURREAL_USER": "u",
                    "SURREAL_PASSWORD": "p",
                    "RESTIC_REPOSITORY": str(tmp_path / "repo"),
                    "RESTIC_PASSWORD": "test-password-123456",
                    "BACKUP_QUIESCE_URL": f"http://127.0.0.1:{bh_port}",
                    "BACKUP_COORD_TOKEN": "tok-f16",
                    "BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS": "1",
                    "BACKUP_HTTP_MAX_TIME_SECONDS": "1",
                    "BACKUP_RESUME_MAX_TIME_SECONDS": "1",
                    "BACKUP_QUIESCE_WAIT_SECONDS": "2",
                    "BACKUP_REQUIRE_QUIESCE": "true",
                }
            )
            t0 = time.monotonic()
            res_bh = subprocess.run(
                [bash_exe, str(bh_script)],
                env=bh_env,
                capture_output=True,
                text=True,
                timeout=12,
            )
            elapsed = time.monotonic() - t0
            assert res_bh.returncode != 0
            assert elapsed < 7.0
            assert len(accepted) >= 1
            bh_out = (res_bh.stdout + "\n" + res_bh.stderr).lower()
            assert "adquirindo trava exclusiva de quiesce" in bh_out
            assert (
                "timed out" in bh_out
                or "timeout" in bh_out
                or "falha ao obter quiesce consistente" in bh_out
            )
        finally:
            stop_bh.set()
            for s in accepted:
                try:
                    s.close()
                except OSError:
                    pass
            blackhole.close()
            bh_thread.join(timeout=1.0)
