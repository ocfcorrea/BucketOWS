"""Regressões unitárias, de API e de worker para CR37-FINAL-12 (ciclo de vida físico do Vault).

Cobre:
- CR37-F12-02: isolamento entre purge_document estrito e obrigações de limpeza física de outros
  documentos (originais substituídos e file_objects não relacionados), preservação de falha
  estrita para o próprio documento e remoção consistente do índice RAG no endpoint HTTP.
- CR37-F12-04: reconciliação periódica limitada de obrigações físicas (`reconcile_pending_file_unlinks`),
  cursor rotativo sem starvation, isolamento de OSError por item, stop_event, orçamento temporal
  e coordenação com barreiras operacionais no loop do `BucketOWSWorker`.
- CR37-F12-05: inventário somente leitura (`dry_run`) em modo `backend=None`.
"""

from __future__ import annotations

import asyncio
import signal
import threading
import time
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from api.v1.library_router import purge_document as api_purge_document
from api.v1.runtime import AuthenticatedActor, BucketOWSRuntime
from commands.bucketows_worker import BucketOWSWorker
from open_notebook.auth.models import RoleAssignment
from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database.state_store import SurrealTransactionError
from open_notebook.rag.engine import IndexedChunk
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import (
    DEFAULT_RECONCILE_BATCH_SIZE,
    Document,
    DocumentVersion,
    LibraryKind,
    LibraryService,
)
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import StoredFileMetadata, VaultStorage


def _make_memory_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[BucketOWSRuntime, Any, Any]:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault_rt"), persist=False)
    sup = rt.auth.create_user(
        username="sup_f12_unit",
        full_name="Superadmin F12",
        password="SenhaForteCR37F12Unit!",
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
        name="Biblioteca F12 Unit",
        kind=LibraryKind.PRIVATE,
    )
    return rt, sup, lib


def _ver_of(rt: BucketOWSRuntime, doc: Document) -> DocumentVersion:
    assert doc.current_version_id is not None
    return rt.library.versions[doc.current_version_id]


def test_f12_02_in_memory_purge_isolates_unrelated_unlink_errors_and_preserves_strict_self_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-02: falha de unlink em A ou E não aborta purge de B; falha no próprio F continua estrita."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)

    content_a = b"documento-a-original-substituido-f12"
    content_b = b"documento-b-independente-purge-f12"
    content_shared = b"documento-compartilhado-preservado-f12"
    content_e = b"documento-e-pendente-falho-f12"
    content_f = b"documento-f-falha-propria-f12"

    doc_a1, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="a1.txt", content=content_a
    )
    ver_a1 = _ver_of(rt, doc_a1)
    fobj_a = rt.library.file_objects_by_id[ver_a1.file_object_id]
    old_key_a = fobj_a.storage_key
    old_path_a = rt.storage.resolve_safe_path("originals", old_key_a)
    old_path_a.unlink()
    doc_a2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="a2.txt", content=content_a
    )
    new_key_a = rt.library.file_objects_by_id[ver_a1.file_object_id].storage_key
    assert new_key_a != old_key_a
    assert old_key_a in rt.library._pending_replaced_unlinks
    old_path_a.parent.mkdir(parents=True, exist_ok=True)
    old_path_a.write_bytes(content_a)

    doc_b, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="b.txt", content=content_b
    )
    ver_b = _ver_of(rt, doc_b)
    key_b = rt.library.file_objects_by_id[ver_b.file_object_id].storage_key

    doc_c1, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="c1.txt", content=content_shared
    )
    ver_c1 = _ver_of(rt, doc_c1)
    doc_c2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="c2.txt", content=content_shared
    )
    shared_key = rt.library.file_objects_by_id[ver_c1.file_object_id].storage_key

    doc_e, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="e.txt", content=content_e
    )
    ver_e = _ver_of(rt, doc_e)
    key_e = rt.library.file_objects_by_id[ver_e.file_object_id].storage_key
    doc_f, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f.txt", content=content_f
    )
    ver_f = _ver_of(rt, doc_f)
    key_f = rt.library.file_objects_by_id[ver_f.file_object_id].storage_key

    failing_keys = {old_key_a, key_e, key_f}
    orig_del = rt.storage.delete_original_if_unreferenced

    def _selective_unlink(storage_key: str, ref_count: int) -> bool:
        if storage_key in failing_keys:
            raise OSError(f"EACCES simulado em '{storage_key}'")
        return orig_del(storage_key, ref_count)

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _selective_unlink)

    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_e.id)
    with pytest.raises(OSError, match="EACCES simulado"):
        rt.library.purge_document(actor_id=sup.id, document_id=doc_e.id, confirmed=True)
    assert rt.library.file_objects_by_id[ver_e.file_object_id].ref_count == 0

    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_b.id)
    rt.library.purge_document(actor_id=sup.id, document_id=doc_b.id, confirmed=True)

    assert doc_b.id not in rt.library.documents
    assert not rt.storage.resolve_safe_path("originals", key_b).exists()
    assert any(
        t.target_id == doc_b.id and t.target_type == "document"
        for t in rt.library.tombstones
    )
    assert any(
        ev.action == "documents.purge"
        and ev.resource_id == doc_b.id
        and ev.outcome == "success"
        for ev in rt.audit.events
    )
    assert old_key_a in rt.library._pending_replaced_unlinks
    assert ver_e.file_object_id in rt.library.file_objects_by_id
    assert rt.storage.resolve_safe_path("originals", shared_key).exists()
    assert rt.storage.resolve_safe_path("originals", new_key_a).exists()
    _ = (doc_a2, doc_c2)

    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_f.id)
    with pytest.raises(OSError, match="EACCES simulado"):
        rt.library.purge_document(actor_id=sup.id, document_id=doc_f.id, confirmed=True)
    assert any(
        ev.action == "documents.purge"
        and ev.resource_id == doc_f.id
        and ev.outcome == "failure"
        for ev in rt.audit.events
    )

    failing_keys.clear()
    rec = rt.library.reconcile_pending_file_unlinks(max_items=10)
    assert rec["removed"] == 3
    assert rec["failed"] == 0
    assert old_key_a not in rt.library._pending_replaced_unlinks
    assert not old_path_a.exists()
    assert not rt.storage.resolve_safe_path("originals", key_e).exists()
    assert not rt.storage.resolve_safe_path("originals", key_f).exists()
    assert rt.storage.resolve_safe_path("originals", shared_key).exists()
    assert rt.storage.resolve_safe_path("originals", new_key_a).exists()


@pytest.mark.asyncio
async def test_f12_02_api_router_purge_cleans_rag_index_on_cross_doc_and_self_unlink_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-02: endpoint purge remove índice RAG de B (sucesso) e também de D (mesmo se unlink próprio falhar)."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)

    doc_a, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="alpha.txt",
        content=b"conteudo exclusivo orquestra sinfonica alpha",
    )
    ver_a = _ver_of(rt, doc_a)
    doc_b, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="bravo.txt",
        content=b"conteudo exclusivo telescopio espacial bravo",
    )
    ver_b = _ver_of(rt, doc_b)
    doc_d, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="delta.txt",
        content=b"conteudo exclusivo reator fusao delta",
    )
    ver_d = _ver_of(rt, doc_d)

    for d_obj, v_obj, kw in (
        (doc_a, ver_a, "orquestra sinfonica alpha"),
        (doc_b, ver_b, "telescopio espacial bravo"),
        (doc_d, ver_d, "reator fusao delta"),
    ):
        rt.library.documents.patch(d_obj.id, {"status": "ready"})
        rt.rag.index_chunks(
            d_obj.id,
            [
                IndexedChunk(
                    document_id=d_obj.id,
                    document_version_id=v_obj.id,
                    library_id=lib.id,
                    document_title=d_obj.title,
                    chunk_index=0,
                    content=kw,
                    embedding=[0.25, 0.5, 0.75],
                )
            ],
        )

    fake_old_a = f"{ver_a.sha256[:2]}/old_replaced_alpha"
    fake_old_path = rt.storage.resolve_safe_path("originals", fake_old_a)
    fake_old_path.parent.mkdir(parents=True, exist_ok=True)
    fake_old_path.write_bytes(b"old-alpha")
    rt.library._pending_replaced_unlinks.add(fake_old_a)

    key_d = rt.library.file_objects_by_id[ver_d.file_object_id].storage_key
    orig_del = rt.storage.delete_original_if_unreferenced

    def _fail_a_and_d(storage_key: str, ref_count: int) -> bool:
        if storage_key in {fake_old_a, key_d}:
            raise OSError(f"EIO persistente em {storage_key}")
        return orig_del(storage_key, ref_count)

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _fail_a_and_d)

    # 1. Purge de B via handler HTTP conclui com 200 e limpa índice RAG de B
    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_b.id)
    resp_b = await api_purge_document(
        document_id=doc_b.id, confirmed=True, actor=actor, rt=rt
    )
    assert "tombstone" in resp_b["message"]
    assert doc_b.id not in rt.rag.chunks_by_doc
    hits_b = rt.rag.search(
        user_id=sup.id,
        permission_epoch=int(getattr(sup, "permission_epoch", 1)),
        query="telescopio espacial bravo",
    )
    assert all(h.document_id != doc_b.id for h in hits_b)
    hits_a = rt.rag.search(
        user_id=sup.id,
        permission_epoch=int(getattr(sup, "permission_epoch", 1)),
        query="orquestra sinfonica alpha",
    )
    assert any(h.document_id == doc_a.id for h in hits_a)

    # 2. Purge de D falha no unlink físico próprio -> erro propaga, MAS índice RAG de D é removido!
    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_d.id)
    with pytest.raises(OSError, match="EIO persistente"):
        await api_purge_document(
            document_id=doc_d.id, confirmed=True, actor=actor, rt=rt
        )
    assert doc_d.id not in rt.library.documents
    assert doc_d.id not in rt.rag.chunks_by_doc
    hits_d = rt.rag.search(
        user_id=sup.id,
        permission_epoch=int(getattr(sup, "permission_epoch", 1)),
        query="reator fusao delta",
    )
    assert all(h.document_id != doc_d.id for h in hits_d)

    # 3. Nova tentativa de purge em documento já removido retorna 404 determinístico
    with pytest.raises(HTTPException) as exc_404:
        await api_purge_document(
            document_id=doc_b.id, confirmed=True, actor=actor, rt=rt
        )
    assert exc_404.value.status_code == 404


def test_f12_04_reconcile_pending_file_unlinks_bounded_isolated_cursor_and_stop_event(
    tmp_path: Path,
) -> None:
    """CR37-F12-04: paginação limitada, cursor rotativo s:/f:, isolamento de OSError, barreiras e stop_event."""
    s_items: List[Dict[str, Any]] = [
        {
            "id": f"system_state:prep_orig_{i:02d}",
            "key": f"prep_orig_{i:02d}",
            "state": "prepared_original_pending_unlink"
            if i % 2 == 0
            else "replaced_original_pending_unlink",
            "value": f"aa/key_s_{i:02d}",
            "details": {"sha256": f"{'a' * 62}{i:02d}"},
            "owner": None,
        }
        for i in range(8)
    ]
    f_items: List[Dict[str, Any]] = [
        {
            "id": f"file_object:fobj_{i:02d}",
            "sha256": f"{'b' * 62}{i:02d}",
            "storage_key": f"bb/key_f_{i:02d}",
            "size_bytes": 32,
            "mime_type": "text/plain",
            "ref_count": 0,
            "quarantine_status": "pending_delete",
            "version": 1,
        }
        for i in range(7)
    ]
    gate_state: Dict[str, Any] = {"mt": "normal", "bl_active": False}
    backend = MagicMock()

    def _fake_query(sql: str, params: Dict[str, Any] | None = None) -> List[Dict[str, Any]]:
        p = params or {}
        if "system_state:maintenance" in sql and "RETURN {" in sql:
            return [
                {
                    "mt": [{"state": gate_state["mt"]}],
                    "bl": [
                        {
                            "lock_state": "active"
                            if gate_state["bl_active"]
                            else "idle"
                        }
                    ],
                }
            ]
        if "FROM backup_lock:singleton WHERE lock_state" in sql:
            return [{"id": "backup_lock:singleton"}] if gate_state["bl_active"] else []
        if "FROM system_state" in sql and "ORDER BY key ASC" in sql:
            after_s = p.get("after")
            lim_s = int(p["lim"])
            filtered_s = [
                r for r in s_items if after_s is None or str(r["key"]) > str(after_s)
            ]
            return filtered_s[:lim_s]
        if "FROM file_object" in sql and "ORDER BY sha256 ASC" in sql:
            lim_f = int(p.get("lim", 1))
            after_f = p.get("after")
            filtered_f = [
                r
                for r in f_items
                if after_f is None or str(r["sha256"]) > str(after_f)
            ]
            return filtered_f[:lim_f]
        raise AssertionError(f"SQL inesperado: {sql}")

    backend.query.side_effect = _fake_query
    storage = VaultStorage(root=tmp_path / "vault_f12_04")
    svc = LibraryService(
        pdp=PolicyDecisionPoint(),
        storage=storage,
        quarantine=QuarantinePipeline(),
        audit=AuditLogger(),
        backend=backend,
    )

    visited: List[str] = []

    def _fake_rep(
        *,
        row: Dict[str, Any],
        lease_seconds: int,
        raise_on_unlink_error: bool,
        require_operational: bool = False,
    ) -> int:
        _ = (lease_seconds, raise_on_unlink_error, require_operational)
        visited.append(str(row["key"]))
        if row["key"] == "prep_orig_01":
            raise OSError("EACCES simulado em replaced")
        return 1

    def _fake_prep(
        *,
        row: Dict[str, Any],
        lease_seconds: int,
        raise_on_unlink_error: bool = False,
        require_operational: bool = False,
    ) -> int:
        _ = (lease_seconds, raise_on_unlink_error, require_operational)
        visited.append(str(row["key"]))
        if row["key"] == "prep_orig_02":
            raise OSError("EIO simulado em prepared")
        return 1

    def _fake_fobj(
        *,
        fobj: StoredFileMetadata,
        lease_seconds: int,
        raise_on_unlink_error: bool,
        require_operational: bool = False,
    ) -> int:
        _ = (lease_seconds, raise_on_unlink_error, require_operational)
        visited.append(fobj.id)
        if fobj.id == "file_object:fobj_02":
            raise OSError("EROFS simulado em file_object")
        return 1

    svc._cleanup_single_replaced_original_surreal = _fake_rep  # type: ignore[method-assign]
    svc._cleanup_single_prepared_original_surreal = _fake_prep  # type: ignore[method-assign]
    svc._cleanup_single_pending_unlink_surreal = _fake_fobj  # type: ignore[method-assign]

    c1 = svc.reconcile_pending_file_unlinks(max_items=5, max_seconds=5.0)
    assert c1["scanned"] == 5
    assert c1["removed"] == 3
    assert c1["failed"] == 2
    assert c1["exhausted"] is False
    assert c1["next_cursor"] == "s:prep_orig_04"

    c2 = svc.reconcile_pending_file_unlinks(max_items=5, max_seconds=5.0)
    assert c2["scanned"] == 5
    assert c2["removed"] == 5
    assert c2["failed"] == 0
    assert c2["exhausted"] is False
    assert c2["next_cursor"] == f"f:{'b' * 62}01"

    c3 = svc.reconcile_pending_file_unlinks(max_items=5, max_seconds=5.0)
    assert c3["scanned"] == 5
    assert c3["removed"] == 4
    assert c3["failed"] == 1
    assert c3["exhausted"] is True
    assert c3["next_cursor"] is None
    assert len(visited) == 15

    svc._last_unlink_reconcile_cursor = "s:prep_orig_03"
    gate_state["mt"] = "draining"
    blocked_mt = svc.reconcile_pending_file_unlinks(max_items=5)
    assert blocked_mt["blocked"] is True
    assert blocked_mt["scanned"] == 0
    assert blocked_mt["next_cursor"] == "s:prep_orig_03"

    gate_state["mt"] = "normal"
    gate_state["bl_active"] = True
    blocked_bl = svc.reconcile_pending_file_unlinks(max_items=5)
    assert blocked_bl["blocked"] is True
    assert blocked_bl["scanned"] == 0
    assert blocked_bl["next_cursor"] == "s:prep_orig_03"
    gate_state["bl_active"] = False

    def _late_block_prep(**_kw: Any) -> int:
        raise SurrealTransactionError(["FILE_CLEANUP_BLOCKED"])

    svc._cleanup_single_prepared_original_surreal = _late_block_prep  # type: ignore[method-assign]
    late_res = svc.reconcile_pending_file_unlinks(max_items=5, after_cursor=None)
    assert late_res["blocked"] is True
    assert late_res["scanned"] == 0
    assert late_res["next_cursor"] is None
    svc._cleanup_single_prepared_original_surreal = _fake_prep  # type: ignore[method-assign]

    stop_ev = threading.Event()
    stop_ev.set()
    stopped = svc.reconcile_pending_file_unlinks(
        max_items=5, after_cursor=None, stop_event=stop_ev
    )
    assert stopped["stopped_early"] is True
    assert stopped["scanned"] == 0

    ticks = iter([0.0, 10.0])
    orig_mono = time.monotonic
    mp = pytest.MonkeyPatch()
    mp.setattr(time, "monotonic", lambda: next(ticks, 10.0))
    try:
        timed = svc.reconcile_pending_file_unlinks(
            max_items=5, max_seconds=0.1, after_cursor=None
        )
    finally:
        mp.setattr(time, "monotonic", orig_mono)
        mp.undo()
    assert timed["stopped_early"] is True
    assert timed["scanned"] == 1
    assert timed["next_cursor"] == "s:prep_orig_00"
    assert DEFAULT_RECONCILE_BATCH_SIZE == 10


@pytest.mark.asyncio
async def test_f12_04_worker_runs_periodic_unlink_reconciliation_preserving_job_priority_and_barriers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CR37-F12-04: worker prioriza fila, compartilha orçamento do ciclo e respeita barreiras."""
    worker = BucketOWSWorker.__new__(BucketOWSWorker)
    worker.worker_id = "worker-f12-04-test"
    worker.queue = MagicMock()
    worker.queue.recover_interrupted_on_startup.return_value = 0
    worker.library = MagicMock()
    worker._touch_healthcheck = lambda: None  # type: ignore[method-assign]

    registered_handlers: Dict[int, Any] = {}
    orig_signal = signal.signal

    def _capture_signal(sig: Any, handler: Any) -> Any:
        registered_handlers[int(sig)] = handler
        return None

    monkeypatch.setattr(signal, "signal", _capture_signal)
    try:
        call_order: List[str] = []
        observed_unlink_kwargs: List[Dict[str, Any]] = []

        async def _job_step() -> bool:
            call_order.append("job")
            if call_order.count("job") >= 2:
                registered_handlers[int(signal.SIGTERM)](signal.SIGTERM, None)
            return True

        def _res_step(*, stop_event: Any = None) -> Dict[str, Any]:
            assert stop_event is not None
            call_order.append("reconcile_reservations")
            return {
                "scanned": 4,
                "failed": 0,
                "next_cursor": None,
                "stopped_early": False,
            }

        def _unlink_step(**kwargs: Any) -> Dict[str, Any]:
            call_order.append("reconcile_unlinks")
            observed_unlink_kwargs.append(kwargs)
            raise RuntimeError("falha simulada na reconciliação de unlinks")

        worker.process_one_job = _job_step  # type: ignore[method-assign]
        worker._is_backup_quiesce_active = lambda: False  # type: ignore[method-assign]
        worker._mutations_blocked_by_maintenance = lambda: False  # type: ignore[method-assign]
        worker.library.reconcile_abandoned_upload_reservations.side_effect = _res_step
        worker.library.reconcile_pending_file_unlinks.side_effect = _unlink_step

        await worker.run_forever(poll_interval=0.01)
        assert call_order[:3] == [
            "job",
            "reconcile_reservations",
            "reconcile_unlinks",
        ]
        assert call_order.count("job") == 2
        assert observed_unlink_kwargs[0]["max_items"] == DEFAULT_RECONCILE_BATCH_SIZE - 4
        assert observed_unlink_kwargs[0]["stop_event"] is not None

        for b_active, m_active, should_run in (
            (True, False, False),
            (False, True, False),
            (False, False, True),
        ):
            worker.library.reconcile_abandoned_upload_reservations.reset_mock()
            worker.library.reconcile_abandoned_upload_reservations.side_effect = None
            worker.library.reconcile_abandoned_upload_reservations.return_value = {
                "scanned": 0,
                "failed": 0,
                "next_cursor": None,
                "stopped_early": False,
            }
            worker.library.reconcile_pending_file_unlinks.reset_mock()
            worker.library.reconcile_pending_file_unlinks.side_effect = None
            worker.library.reconcile_pending_file_unlinks.return_value = {
                "scanned": 1,
                "removed": 1,
                "failed": 0,
                "next_cursor": None,
                "stopped_early": False,
            }
            jobs_seen = 0

            async def _two_jobs() -> bool:
                nonlocal jobs_seen
                jobs_seen += 1
                if jobs_seen >= 2:
                    registered_handlers[int(signal.SIGTERM)](signal.SIGTERM, None)
                return True

            def _chk_backup(flag: bool = b_active) -> bool:
                return flag

            def _chk_maint(flag: bool = m_active) -> bool:
                return flag

            worker.process_one_job = _two_jobs  # type: ignore[method-assign]
            worker._is_backup_quiesce_active = _chk_backup  # type: ignore[method-assign]
            worker._mutations_blocked_by_maintenance = _chk_maint  # type: ignore[method-assign]
            await worker.run_forever(poll_interval=0.01)
            if should_run:
                worker.library.reconcile_pending_file_unlinks.assert_called_once()
            else:
                worker.library.reconcile_pending_file_unlinks.assert_not_called()
    finally:
        monkeypatch.setattr(signal, "signal", orig_signal)
    _ = asyncio


def test_f12_05_inventory_physical_originals_dry_run_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-05: inventário dry-run classifica arquivos sem remover órfãos históricos."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    doc_ref, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="ativo.txt",
        content=b"original-ativo-referenciado-f12-05",
    )
    ver_ref = _ver_of(rt, doc_ref)
    ref_key = rt.library.file_objects_by_id[ver_ref.file_object_id].storage_key

    rep_key = "cc/replaced_pending_key"
    rep_path = rt.storage.resolve_safe_path("originals", rep_key)
    rep_path.parent.mkdir(parents=True, exist_ok=True)
    rep_path.write_bytes(b"replaced-bytes")
    rt.library._pending_replaced_unlinks.add(rep_key)

    hist_key = "dd/historical_pre_final12_orphan"
    hist_path = rt.storage.resolve_safe_path("originals", hist_key)
    hist_path.parent.mkdir(parents=True, exist_ok=True)
    hist_path.write_bytes(b"historical-untracked-bytes")

    inv = rt.library.inventory_physical_originals()
    assert inv["dry_run"] is True
    assert inv["persistence_mode"] == "in_memory_non_persistent"
    assert inv["referenced_by_file_object"] == [ref_key]
    assert inv["recoverable_unlink_obligations"] == [rep_key]
    assert inv["untracked_historical_orphans"] == [hist_key]
    assert hist_path.exists()
    assert rep_path.exists()
