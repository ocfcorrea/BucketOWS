"""Testes de regressão unitários e de protocolo RAG/backup — CR37-FINAL-14.

Cobre de forma determinística (sem dependência de rede externa):
- F14-01: preservação da titularidade de claim RAG ativo em memória quando terceiro
  registra nova falha e retorno seguro ao estado pendente quando o próprio titular falha.
- F14-02: retry de heartbeat em erro transitório, detecção imediata de perda de autoridade,
  bloqueio de mutações RAG diretas/pós-purge durante quiesce e drenagem intra-processo.
- F14-03: diferenciação rigorosa entre índice removido, claim encerrado (`closed` e
  `closed_confirmed_by_probe`), encerramento pendente (`pending_recovery`) e indeterminado
  (`indeterminate`) com obrigação durável recuperável e mensagens HTTP consistentes.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi import HTTPException

from api.v1.library_router import (
    purge_document as api_purge_document,
)
from api.v1.library_router import (
    reconcile_document_rag_cleanup as api_reconcile_rag_cleanup,
)
from api.v1.runtime import AuthenticatedActor, BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.state_store import RagClaimAuthorityLostError
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import (
    LibraryKind,
    RagCleanupBlockedError,
    RagCleanupInProgressError,
)


def _make_memory_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[BucketOWSRuntime, Any, Any]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    sup = rt.auth.create_user(
        username="cr3714_sup",
        full_name="Superadmin CR37-14",
        password="FraseCR3714Segura2026!",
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
        name="LibCR3714",
        kind=LibraryKind.PRIVATE,
    )
    return rt, sup, lib


def test_f14_01_in_memory_record_pending_preserves_active_owner_and_reverts_own_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F14-01 (backend=None): terceiro não substitui titular ativo; falha do titular libera claim."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f1401.txt", content=b"f14-01-mem"
    )
    rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)

    # Simula titular ativo em andamento no modo em memória
    rt.library._active_rag_cleanups[doc.id] = "ragmem:owner-A"
    # Terceiro (expected_owner=None ou divergente) NÃO substitui owner-A
    assert (
        rt.library.record_pending_rag_cleanup(
            document_id=doc.id, actor_id=sup.id, error=RuntimeError("terceiro falhou")
        )
        is True
    )
    assert rt.library._active_rag_cleanups.get(doc.id) == "ragmem:owner-A"
    assert (
        rt.library.record_pending_rag_cleanup(
            document_id=doc.id,
            actor_id=sup.id,
            error=RuntimeError("outro falhou"),
            expected_owner="ragmem:owner-B",
        )
        is True
    )
    assert rt.library._active_rag_cleanups.get(doc.id) == "ragmem:owner-A"
    # clear_pending_rag_cleanup também não interfere no claim ativo
    assert rt.library.clear_pending_rag_cleanup(doc.id) is False
    assert rt.library._active_rag_cleanups.get(doc.id) == "ragmem:owner-A"

    # Falha do próprio titular libera o claim ativo e mantém pendência recuperável
    assert (
        rt.library.record_pending_rag_cleanup(
            document_id=doc.id,
            actor_id=sup.id,
            error=RuntimeError("owner-A falhou"),
            expected_owner="ragmem:owner-A",
        )
        is True
    )
    assert doc.id not in rt.library._active_rag_cleanups
    assert rt.library.has_pending_rag_cleanup(doc.id) is True


@pytest.mark.asyncio
async def test_f14_02_in_memory_post_purge_rag_respects_quiesce_and_drains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F14-02 (backend=None): caminho pós-purge RAG bloqueia em quiesce e drena se admitido antes."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f1402.txt", content=b"f14-02-mem"
    )
    rt.rag.index_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                document_version_id=doc.current_version_id or "v1",
                library_id=lib.id,
                document_title="f1402.txt",
                chunk_index=0,
                content="payload rag bloqueado por quiesce",
            )
        ],
    )

    # 1. Se quiesce é ativado antes da limpeza pós-purge, execute_post_purge_rag_cleanup bloqueia
    #    e a rota registra obrigação pendente sem executar remoção durante o backup.
    rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)
    lease = rt.acquire_backup_quiesce_lease(holder="bkp-f14-02-mem", ttl_seconds=60)
    with pytest.raises(RagCleanupBlockedError):
        rt.library.execute_post_purge_rag_cleanup(
            document_id=doc.id, rag_engine=rt.rag, actor_id=sup.id
        )
    assert doc.id in rt.rag.chunks_by_doc
    rt.release_backup_quiesce(
        holder="bkp-f14-02-mem",
        owner_token=lease.owner_token,
        fencing_token=lease.fencing_token,
    )

    # 2. Se uma limpeza RAG já foi admitida antes do quiesce, a drenagem aguarda seu término
    #    e uma tentativa concorrente para o mesmo documento recebe RagCleanupInProgressError.
    entered = threading.Event()
    release_op = threading.Event()
    orig_remove = rt.rag.remove_document_index

    def _slow_remove(did: str) -> None:
        entered.set()
        assert release_op.wait(timeout=5.0)
        orig_remove(did)

    monkeypatch.setattr(rt.rag, "remove_document_index", _slow_remove)
    op_errors: List[BaseException] = []

    def _run_post_purge() -> None:
        try:
            rt.library.execute_post_purge_rag_cleanup(
                document_id=doc.id, rag_engine=rt.rag, actor_id=sup.id
            )
        except BaseException as exc:  # noqa: BLE001
            op_errors.append(exc)

    t_op = threading.Thread(target=_run_post_purge)
    t_op.start()
    assert entered.wait(timeout=5.0)

    assert rt.count_inflight_vault_physical_ops()["total"] >= 1
    with pytest.raises(RagCleanupInProgressError):
        rt.library.execute_post_purge_rag_cleanup(
            document_id=doc.id, rag_engine=rt.rag, actor_id=sup.id
        )

    lease2 = rt.acquire_backup_quiesce_lease(holder="bkp-f14-02-drain", ttl_seconds=60)
    drain_out: Dict[str, Any] = {}
    drain_errors: List[BaseException] = []

    def _run_drain() -> None:
        try:
            drain_out["res"] = rt.wait_for_backup_quiesce_drain(
                timeout_seconds=5.0, poll_interval=0.05
            )
        except BaseException as exc:  # noqa: BLE001
            drain_errors.append(exc)

    t_drain = threading.Thread(target=_run_drain)
    t_drain.start()
    time.sleep(0.15)
    assert t_drain.is_alive()

    release_op.set()
    t_op.join(timeout=5.0)
    t_drain.join(timeout=5.0)
    assert not t_op.is_alive()
    assert not t_drain.is_alive()
    assert not op_errors, f"Exceção inesperada na thread de limpeza RAG: {op_errors!r}"
    assert not drain_errors, f"Exceção inesperada na thread de drenagem: {drain_errors!r}"
    assert drain_out["res"]["drained"] is True
    assert doc.id not in rt.rag.chunks_by_doc
    rt.release_backup_quiesce(
        holder="bkp-f14-02-drain",
        owner_token=lease2.owner_token,
        fencing_token=lease2.fencing_token,
    )

    # 3. API purge_document quando execute_post_purge_rag_cleanup é bloqueado por quiesce
    doc2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f1402b.txt", content=b"f14-02-api"
    )
    monkeypatch.setattr(rt.rag, "remove_document_index", orig_remove)
    monkeypatch.setattr(
        rt.library,
        "execute_post_purge_rag_cleanup",
        lambda **_kw: (_ for _ in ()).throw(RagCleanupBlockedError("quiesce ativo")),
    )
    with pytest.raises(HTTPException) as exc_api:
        await api_purge_document(
            document_id=doc2.id, confirmed=True, actor=sup_actor, rt=rt
        )
    assert exc_api.value.status_code == 500
    assert isinstance(exc_api.value.detail, dict)
    assert exc_api.value.detail["rag_index_deleted"] is False
    assert exc_api.value.detail["rag_reconciliation_queued"] is True


@pytest.mark.asyncio
async def test_f14_03_rag_cleanup_differentiates_closed_probe_pending_and_indeterminate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F14-03: distingue encerramento confirmado, confirmado via sonda, pendente e indeterminado."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f1403.txt", content=b"f14-03-states"
    )
    rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)
    rec_key = rt.library._rag_cleanup_record_key(doc.id)

    class _StubClaimBackend:
        def __init__(self) -> None:
            self.mode: str = "ok"
            self.delete_attempted: bool = False
            self.record: Any = {
                "id": f"system_state:{rec_key}",
                "key": rec_key,
                "state": "rag_index_pending_cleanup",
                "value": doc.id,
            }

        def get_by_id(self, record_id: str, table: str = "") -> Any:
            _ = (record_id, table)
            if self.mode == "delete_and_probe_fail" and self.delete_attempted:
                self.delete_attempted = False
                raise ConnectionError("banco indisponível na sonda pós-DELETE")
            return self.record

        def run_transaction(self, sql: str, params: Any = None, **_kw: Any) -> Any:
            if "state = 'rag_index_cleaning'" in sql:
                self.record = {
                    "id": f"system_state:{rec_key}",
                    "key": rec_key,
                    "state": "rag_index_cleaning",
                    "value": doc.id,
                    "owner": (params or {}).get("ctok"),
                }
            return [{"result": []}]

        def query_with_retry(self, sql: str, params: Any = None, **_kw: Any) -> Any:
            if "DELETE $rid WHERE key = $rkey AND state = 'rag_index_cleaning'" in sql:
                if self.mode == "ok":
                    deleted = self.record
                    self.record = None
                    return [deleted] if deleted is not None else []
                if self.mode == "empty_delete_still_pending":
                    # Simula expiração/reversão concorrente durante on_success_audit:
                    # DELETE não remove linha (retorna []), mas obrigação continua no banco!
                    self.record = {
                        "id": f"system_state:{rec_key}",
                        "key": rec_key,
                        "state": "rag_index_pending_cleanup",
                        "value": doc.id,
                    }
                    return []
                if self.mode == "fail_before_delete":
                    raise RuntimeError("falha simulada antes do DELETE")
                if self.mode == "lost_response_after_delete":
                    self.record = None  # DELETE comitou antes da queda
                    raise ConnectionError("resposta perdida após commit do DELETE")
                if self.mode == "delete_and_probe_fail":
                    self.delete_attempted = True
                    raise ConnectionError("falha de transporte no DELETE")
            return []

    stub = _StubClaimBackend()
    rt.library.backend = stub  # type: ignore[assignment]
    removed_calls: List[str] = []

    class _FakeRag:
        def remove_document_index(self, doc_id: str) -> None:
            removed_calls.append(doc_id)

    rt.rag = _FakeRag()  # type: ignore[assignment]

    # 1. Falha ANTES do DELETE -> índice removido, mas claim NÃO encerrado e obrigação recuperável
    stub.mode = "fail_before_delete"
    resp_pending = await api_reconcile_rag_cleanup(
        document_id=doc.id, actor=sup_actor, rt=rt
    )
    assert resp_pending["rag_index_deleted"] is True
    assert resp_pending["reconciliation_cleared"] is False
    assert resp_pending["claim_closed"] is False
    assert resp_pending["claim_close_status"] == "pending_recovery"
    assert resp_pending["obligation_recoverable"] is True
    assert "permanece recuperável" in resp_pending["message"]

    # 2. Perda de resposta APÓS commit do DELETE -> sonda confirma ausência -> encerrado!
    stub.mode = "lost_response_after_delete"
    resp_probe = await api_reconcile_rag_cleanup(
        document_id=doc.id, actor=sup_actor, rt=rt
    )
    assert resp_probe["rag_index_deleted"] is True
    assert resp_probe["reconciliation_cleared"] is True
    assert resp_probe["claim_closed"] is True
    assert resp_probe["claim_close_status"] == "closed_confirmed_by_probe"
    assert resp_probe["obligation_recoverable"] is False

    # 3. Falha no DELETE + falha na sonda -> encerramento indeterminado, obrigação recuperável!
    stub.mode = "delete_and_probe_fail"
    # Como get_by_id falha neste modo, o tombstone já existente autoriza a operação
    resp_indet = await api_reconcile_rag_cleanup(
        document_id=doc.id, actor=sup_actor, rt=rt
    )
    assert resp_indet["rag_index_deleted"] is True
    assert resp_indet["reconciliation_cleared"] is False
    assert resp_indet["claim_closed"] is False
    assert resp_indet["claim_close_status"] == "indeterminate"
    assert resp_indet["obligation_recoverable"] is True
    assert "indeterminada" in resp_indet["message"]

    # 4. DELETE retorna vazio enquanto registro foi revertido a pendente -> NÃO confirma encerramento! (CR-R1-03)
    stub.mode = "empty_delete_still_pending"
    resp_empty = await api_reconcile_rag_cleanup(
        document_id=doc.id, actor=sup_actor, rt=rt
    )
    assert resp_empty["rag_index_deleted"] is True
    assert resp_empty["reconciliation_cleared"] is False
    assert resp_empty["claim_closed"] is False
    assert resp_empty["claim_close_status"] == "pending_recovery"
    assert resp_empty["obligation_recoverable"] is True

    # 5. Caminho nominal -> DELETE RETURN BEFORE retorna linha removida -> encerrado diretamente
    stub.mode = "ok"
    resp_ok = await api_reconcile_rag_cleanup(
        document_id=doc.id, actor=sup_actor, rt=rt
    )
    assert resp_ok["rag_index_deleted"] is True
    assert resp_ok["reconciliation_cleared"] is True
    assert resp_ok["claim_closed"] is True
    assert resp_ok["claim_close_status"] == "closed"
    assert resp_ok["obligation_recoverable"] is False
    assert len(removed_calls) == 5


@pytest.mark.asyncio
async def test_f14_r1_01_backup_renew_offloads_inflight_and_respects_include_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR-R1-01: /internal/backup/renew suporta include_inflight=false e limita espera sem travar event loop."""
    import asyncio

    from starlette.requests import Request

    from api.v1.admin_router import backup_quiesce_renew

    rt, _sup, _lib = _make_memory_runtime(tmp_path, monkeypatch)
    monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-secret-f14-r1")
    monkeypatch.setenv("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "0.2")
    lease = rt.acquire_backup_quiesce_lease(holder="bkp-r1-01", ttl_seconds=60)
    req = Request({"type": "http", "method": "POST", "path": "/api/v1/internal/backup/renew", "headers": [], "query_string": b""})

    # 1. include_inflight=False não executa consulta extra de operações em andamento
    calls = [0]

    def _counting_inflight() -> Dict[str, int]:
        calls[0] += 1
        return {"total": 0}

    monkeypatch.setattr(rt, "count_inflight_vault_physical_ops", _counting_inflight)
    res_no_inflight = await backup_quiesce_renew(
        request=req,
        x_backup_coord_token="coord-secret-f14-r1",
        x_backup_owner_token=lease.owner_token,
        x_backup_fencing_token=lease.fencing_token,
        ttl_seconds=60,
        holder="bkp-r1-01",
        include_inflight=False,
        rt=rt,
    )
    assert res_no_inflight["quiesce_active"] is True
    assert "inflight_vault_ops" not in res_no_inflight
    assert calls[0] == 0

    # 2. include_inflight=True com consulta lenta retorna fail-closed em tempo limitado sem bloquear o event loop
    event_loop_tid = threading.get_ident()
    worker_tids: List[int] = []
    unblock = threading.Event()
    slow_finished = threading.Event()

    def _slow_inflight() -> Dict[str, int]:
        worker_tids.append(threading.get_ident())
        unblock.wait(timeout=2.0)
        slow_finished.set()
        return {"total": 0}

    monkeypatch.setattr(rt, "count_inflight_vault_physical_ops", _slow_inflight)
    loop_ticks = [0]

    async def _ticker() -> None:
        for _ in range(3):
            await asyncio.sleep(0.03)
            loop_ticks[0] += 1

    t0 = time.monotonic()
    returned_while_slow_still_running = False
    try:
        res_timeout, _ = await asyncio.gather(
            backup_quiesce_renew(
                request=req,
                x_backup_coord_token="coord-secret-f14-r1",
                x_backup_owner_token=lease.owner_token,
                x_backup_fencing_token=lease.fencing_token,
                ttl_seconds=60,
                holder="bkp-r1-01",
                include_inflight=True,
                rt=rt,
            ),
            _ticker(),
        )
        elapsed = time.monotonic() - t0
        returned_while_slow_still_running = not slow_finished.is_set()
    finally:
        unblock.set()
    assert res_timeout["inflight_vault_ops"] == {"total": -1}
    assert worker_tids and worker_tids[0] != event_loop_tid
    assert returned_while_slow_still_running is True
    assert elapsed < 1.0
    assert loop_ticks[0] == 3

    # 3. Valor inválido em BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS segue o fallback fail-closed (CR-R2-01)
    monkeypatch.setenv("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "invalido")
    res_bad_env = await backup_quiesce_renew(
        request=req,
        x_backup_coord_token="coord-secret-f14-r1",
        x_backup_owner_token=lease.owner_token,
        x_backup_fencing_token=lease.fencing_token,
        ttl_seconds=60,
        holder="bkp-r1-01",
        include_inflight=True,
        rt=rt,
    )
    assert res_bad_env["quiesce_active"] is True
    assert res_bad_env["inflight_vault_ops"] == {"total": -1}
    rt.release_backup_quiesce(
        holder="bkp-r1-01",
        owner_token=lease.owner_token,
        fencing_token=lease.fencing_token,
    )


def test_f14_02_heartbeat_monitor_assert_healthy_enforces_authority_and_deadline() -> None:
    """F14-02: monitor de heartbeat detecta perda de autoridade e expiração sem renovação."""
    from open_notebook.vault.library import _HeartbeatMonitor

    mon = _HeartbeatMonitor(last_confirmed_expiry_mono=time.monotonic() + 10.0)
    mon.assert_healthy()

    mon.authority_lost.set()
    with pytest.raises(RagClaimAuthorityLostError):
        mon.assert_healthy()

    mon2 = _HeartbeatMonitor(last_confirmed_expiry_mono=time.monotonic() + 0.1)
    with pytest.raises(RagClaimAuthorityLostError):
        mon2.assert_healthy(safety_margin_seconds=0.5)
    assert mon2.renewal_failed.is_set()


@pytest.mark.asyncio
async def test_snyk_pt_router_blocks_file_outside_originals_and_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Snyk Code (python/PT): download e stream rejeitam caminho fora de originals/ ou symlink no router."""
    from starlette.requests import Request

    from api.v1.library_router import download_document, stream_document

    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="sample.pdf", content=b"%PDF-1.4\nok"
    )
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("segredo-fora-do-cofre", encoding="utf-8")

    monkeypatch.setattr(
        rt.library,
        "resolve_document_file",
        lambda **_kw: (outside, doc),
    )
    with pytest.raises(HTTPException) as exc_dl:
        await download_document(document_id=doc.id, actor=sup_actor, rt=rt)
    assert exc_dl.value.status_code == 403

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": f"/api/v1/documents/{doc.id}/stream",
            "headers": [],
            "query_string": b"",
        }
    )
    with pytest.raises(HTTPException) as exc_st:
        await stream_document(document_id=doc.id, request=req, actor=sup_actor, rt=rt)
    assert exc_st.value.status_code == 403
