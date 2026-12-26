"""Testes de regressão unitários, de concorrência, API e worker — CR37-FINAL-13.

Cobre de forma determinística (sem dependência de rede externa):
- F13-01: captura imutável de (id, sha256, storage_key, claim_token) no modo `backend=None`
  em `reconcile_pending_file_unlinks` e `cleanup_pending_unlinks` sob corrida com upload.
- F13-03: bloqueio de admissão e rastreamento de operações físicas em andamento no modo
  em memória (`backend=None`) + contrato fail-closed de `VAULT_OPS_SQL`/`JQ_VAULT_OPS_TOTAL`
  em `scripts/backup`.
- F13-04: eliminação do descarte silencioso na limpeza RAG após purge, preservação de
  `__cause__`, auditoria explícita, obrigação durável, isolamento de busca e retry autorizado
  sem exigir que o documento ainda exista.
- F13-05 e F13-06: escalonamento justo (sem starvation sob latência/backlog contínuo) e
  respeito estrito ao orçamento compartilhado de itens e tempo no `BucketOWSWorker`.
- F13-07: equivalência integral de classificação e escalonamento linear O(N) em
  `inventory_physical_originals` (mantendo estritamente `dry_run=True`).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import signal
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from api.v1.library_router import (
    purge_document as api_purge_document,
)
from api.v1.library_router import (
    reconcile_document_rag_cleanup as api_reconcile_rag_cleanup,
)
from api.v1.runtime import AuthenticatedActor, BucketOWSRuntime
from commands.bucketows_worker import BucketOWSWorker
from open_notebook.auth.models import RoleAssignment
from open_notebook.backup.service import BackupNotQuiescedError
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import (
    DEFAULT_RECONCILE_BATCH_SIZE,
    LibraryKind,
)
from open_notebook.vault.quarantine import QuarantineStatus
from open_notebook.vault.storage import StoredFileMetadata


def _make_memory_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[BucketOWSRuntime, Any, Any]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    sup = rt.auth.create_user(
        username="cr3713_sup",
        full_name="Superadmin CR37-13",
        password="FraseCR3713Segura2026!",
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
        name="LibCR3713",
        kind=LibraryKind.PRIVATE,
    )
    return rt, sup, lib


def test_f13_01_in_memory_reconcile_and_cleanup_capture_immutable_storage_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-01: reconciliador e cleanup em memória jamais removem chave nova após upload concorrente."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    payload = b"conteudo-deterministico-f13-01-corrida-upload"
    expected_sha = hashlib.sha256(payload).hexdigest()

    doc1, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="v1.txt", content=payload
    )
    ver1 = rt.library.versions[doc1.current_version_id or ""]
    old_fobj = rt.library.file_objects_by_id[ver1.file_object_id]
    old_key = old_fobj.storage_key

    # Força falha única de unlink no purge para deixar file_object em pending_delete
    orig_del = rt.storage.delete_original_if_unreferenced

    def _fail_once(key: str, rc: int) -> bool:
        raise OSError(f"EIO inicial simulado para {key}")

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _fail_once)
    with pytest.raises(OSError, match="EIO inicial"):
        rt.library.purge_document(
            actor_id=sup.id, document_id=doc1.id, confirmed=True
        )
    assert rt.storage.resolve_safe_path("originals", old_key).exists()

    # Coordena determinísticamente reconciliador (claim de old_key) e upload concorrente (gera new_key)
    reconciler_entered_unlink = threading.Event()
    allow_reconciler_unlink = threading.Event()
    deleted_keys: List[str] = []

    def _gated_del(key: str, rc: int) -> bool:
        deleted_keys.append(key)
        reconciler_entered_unlink.set()
        assert allow_reconciler_unlink.wait(timeout=5.0)
        return orig_del(key, rc)

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _gated_del)

    reconcile_out: Dict[str, Any] = {}

    def _run_reconcile() -> None:
        reconcile_out["summary"] = rt.library.reconcile_pending_file_unlinks(
            require_operational=False
        )

    t_rec = threading.Thread(target=_run_reconcile)
    t_rec.start()
    assert reconciler_entered_unlink.wait(timeout=5.0)

    # Durante o unlink da cópia antiga, novo upload com mesmo SHA substitui storage_key em memória
    doc2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="v2.txt", content=payload
    )
    ver2 = rt.library.versions[doc2.current_version_id or ""]
    new_fobj = rt.library.file_objects_by_id[ver2.file_object_id]
    new_key = new_fobj.storage_key
    assert new_key != old_key

    allow_reconciler_unlink.set()
    t_rec.join(timeout=5.0)
    assert not t_rec.is_alive()

    # Apenas old_key foi passada para delete_original_if_unreferenced; new_key permanece íntegra!
    assert deleted_keys == [old_key]
    assert not rt.storage.resolve_safe_path("originals", old_key).exists()
    assert rt.storage.resolve_safe_path("originals", new_key).exists()
    assert rt.storage.verify_original_integrity(new_key, expected_sha) is True

    # Metadados e referências do novo upload permanecem intactos
    live = rt.library.file_objects_by_id[ver2.file_object_id]
    assert live.storage_key == new_key
    assert live.ref_count == 1
    assert live.quarantine_status == QuarantineStatus.APPROVED.value
    assert rt.library.file_objects_by_sha[expected_sha].storage_key == new_key

    # Verifica também que erro de E/S na chave antiga durante cleanup_pending_unlinks
    # não reverte o estado APPROVED da chave nova.
    doc3_payload = b"conteudo-f13-01-revert-guard"
    doc3, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="v3.txt", content=doc3_payload
    )
    ver3 = rt.library.versions[doc3.current_version_id or ""]
    old_key3 = rt.library.file_objects_by_id[ver3.file_object_id].storage_key
    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _fail_once)
    with pytest.raises(OSError):
        rt.library.purge_document(
            actor_id=sup.id, document_id=doc3.id, confirmed=True
        )

    entered2 = threading.Event()
    release2 = threading.Event()

    def _fail_after_race(key: str, rc: int) -> bool:
        entered2.set()
        assert release2.wait(timeout=5.0)
        raise OSError(f"EIO tardio em {key}")

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _fail_after_race)
    t_clean = threading.Thread(
        target=lambda: rt.library.cleanup_pending_unlinks(raise_on_unlink_error=False)
    )
    t_clean.start()
    assert entered2.wait(timeout=5.0)

    doc4, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="v4.txt", content=doc3_payload
    )
    ver4 = rt.library.versions[doc4.current_version_id or ""]
    new_key4 = rt.library.file_objects_by_id[ver4.file_object_id].storage_key
    assert new_key4 != old_key3

    release2.set()
    t_clean.join(timeout=5.0)
    live4 = rt.library.file_objects_by_id[ver4.file_object_id]
    assert live4.quarantine_status == QuarantineStatus.APPROVED.value
    assert live4.storage_key == new_key4
    assert live4.ref_count == 1
    assert rt.storage.resolve_safe_path("originals", new_key4).exists()


def test_f13_03_in_memory_quiesce_blocks_new_unlinks_and_drains_inflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-03 (modo backend=None): drenagem de unlink admitido e bloqueio após quiesce."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="q.txt", content=b"f13-03-mem"
    )
    ver = rt.library.versions[doc.current_version_id or ""]
    old_key = rt.library.file_objects_by_id[ver.file_object_id].storage_key

    orig_del = rt.storage.delete_original_if_unreferenced
    monkeypatch.setattr(
        rt.storage,
        "delete_original_if_unreferenced",
        lambda k, rc: (_ for _ in ()).throw(OSError("falha inicial")),
    )
    with pytest.raises(OSError):
        rt.library.purge_document(
            actor_id=sup.id, document_id=doc.id, confirmed=True
        )

    entered = threading.Event()
    release = threading.Event()

    def _slow_del(key: str, rc: int) -> bool:
        entered.set()
        assert release.wait(timeout=5.0)
        return orig_del(key, rc)

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _slow_del)
    t_rec = threading.Thread(
        target=lambda: rt.library.reconcile_pending_file_unlinks(require_operational=True)
    )
    t_rec.start()
    assert entered.wait(timeout=5.0)

    lease = rt.acquire_backup_quiesce_lease(holder="bkp-mem", ttl_seconds=60)
    assert rt.count_inflight_vault_physical_ops()["total"] == 1
    with pytest.raises(BackupNotQuiescedError):
        rt.backup._verified_quiesce_state()

    drain_out: Dict[str, Any] = {}
    t_drain = threading.Thread(
        target=lambda: drain_out.setdefault(
            "res",
            rt.wait_for_backup_quiesce_drain(timeout_seconds=5.0, poll_interval=0.05),
        )
    )
    t_drain.start()
    time.sleep(0.15)
    assert t_drain.is_alive()

    release.set()
    t_rec.join(timeout=5.0)
    t_drain.join(timeout=5.0)
    assert drain_out["res"]["drained"] is True
    assert drain_out["res"]["vault_physical_ops"]["total"] == 0
    assert not rt.storage.resolve_safe_path("originals", old_key).exists()

    # Novo unlink solicitado durante quiesce ativo é bloqueado
    rt.library._pending_replaced_unlinks.add("aa/blocked_during_quiesce")
    blocked_summary = rt.library.reconcile_pending_file_unlinks(require_operational=True)
    assert blocked_summary["blocked"] is True
    assert blocked_summary["removed"] == 0
    assert rt.library.cleanup_pending_unlinks(raise_on_unlink_error=False) == 0

    rt.release_backup_quiesce(
        holder="bkp-mem",
        owner_token=lease.owner_token,
        fencing_token=lease.fencing_token,
    )


def test_f13_03_scripts_backup_vault_ops_jq_fail_closed() -> None:
    """F13-03: contrato fail-closed de VAULT_OPS_SQL e JQ_VAULT_OPS_TOTAL em scripts/backup."""
    backup_script = Path("scripts/backup").read_text(encoding="utf-8")
    assert "VAULT_OPS_SQL=" in backup_script
    assert "JQ_VAULT_OPS_TOTAL=" in backup_script
    assert "ACTIVE_VAULT_OPS" in backup_script
    assert "RECHECK_VAULT_OPS" in backup_script

    # Extrai o filtro jq literal do script
    marker = "JQ_VAULT_OPS_TOTAL='"
    start = backup_script.index(marker) + len(marker)
    end = backup_script.index("\n'\n", start)
    jq_filter = backup_script[start:end]

    jq_bin = shutil.which("jq")
    if jq_bin is None:
        pytest.skip("Binário jq indisponível no PATH para validar filtro de scripts/backup.")

    def _run_jq(payload: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [jq_bin, "-er", jq_filter],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
        )

    # Zero operações ativas -> retorna "0"
    ok_zero = _run_jq(
        [
            {
                "status": "OK",
                "result": {
                    "file_object_deleting": 0,
                    "replaced_original_deleting": 0,
                    "prepared_original_deleting": 0,
                    "prepared_original_publishing": 0,
                },
            }
        ]
    )
    assert ok_zero.returncode == 0 and ok_zero.stdout.strip() == "0"

    # Operações ativas somadas corretamente -> retorna "4"
    ok_busy = _run_jq(
        [
            {
                "status": "OK",
                "result": {
                    "file_object_deleting": 1,
                    "replaced_original_deleting": 1,
                    "prepared_original_deleting": 1,
                    "prepared_original_publishing": 1,
                },
            }
        ]
    )
    assert ok_busy.returncode == 0 and ok_busy.stdout.strip() == "4"

    # Respostas inválidas/erro -> fail-closed (returncode != 0)
    for bad_payload in (
        [],
        [{"status": "ERR", "result": "query failed"}],
        [{"status": "OK", "result": {"file_object_deleting": -1, "replaced_original_deleting": 0, "prepared_original_deleting": 0, "prepared_original_publishing": 0}}],
        [{"status": "OK", "result": {"file_object_deleting": None, "replaced_original_deleting": 0, "prepared_original_deleting": 0, "prepared_original_publishing": 0}}],
        [{"status": "OK", "result": "unexpected"}],
    ):
        bad_res = _run_jq(bad_payload)
        assert bad_res.returncode != 0, f"Filtro jq aceitou payload inválido: {bad_payload}"


@pytest.mark.asyncio
async def test_f13_04_purge_rag_failures_no_silent_swallow_audit_and_authorized_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-04: sem descarte silencioso, preserva __cause__, audita e reconcilia sem documento ativo."""
    rt, sup, lib = _make_memory_runtime(tmp_path, monkeypatch)
    other = rt.auth.create_user(
        username="cr3713_other",
        full_name="Outro Usuário",
        password="FraseCR3713Outro2026!",
    )
    sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)
    other_actor = AuthenticatedActor(
        actor_id=other.id, username=other.username, user=other
    )

    orig_del = rt.storage.delete_original_if_unreferenced
    orig_rag_remove = rt.rag.remove_document_index

    # Cenário 1: purge lógico+físico bem-sucedido, mas limpeza RAG falha -> HTTP 500 + obrigação + auditoria
    doc1, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="r1.txt", content=b"rag-f13-04-doc1"
    )
    rt.rag.index_chunks(
        doc1.id,
        [
            IndexedChunk(
                document_id=doc1.id,
                document_version_id=doc1.current_version_id or "v1",
                library_id=lib.id,
                document_title="r1.txt",
                chunk_index=0,
                content="espectrometro quantico exclusivo alfa",
            )
        ],
    )
    monkeypatch.setattr(
        rt.rag,
        "remove_document_index",
        lambda did: (_ for _ in ()).throw(RuntimeError("falha simulada no índice RAG")),
    )
    with pytest.raises(HTTPException) as exc1:
        await api_purge_document(
            document_id=doc1.id, confirmed=True, actor=sup_actor, rt=rt
        )
    assert exc1.value.status_code == 500
    assert isinstance(exc1.value.__cause__, RuntimeError)
    detail1 = exc1.value.detail
    assert isinstance(detail1, dict)
    assert detail1["logical_deleted"] is True
    assert detail1["physical_deleted"] is True
    assert detail1["rag_index_deleted"] is False
    assert detail1["rag_reconciliation_queued"] is True
    assert rt.library.has_pending_rag_cleanup(doc1.id) is True

    # Busca não autorizada e autorizada NÃO retornam conteúdo residual do documento purgado
    assert (
        rt.rag.search(
            user_id=other.id,
            permission_epoch=1,
            query="espectrometro quantico exclusivo alfa",
        )
        == []
    )
    assert (
        rt.rag.search(
            user_id=sup.id,
            permission_epoch=1,
            query="espectrometro quantico exclusivo alfa",
        )
        == []
    )

    # Tentativa de retry sem permissão falha com 403 (fail-closed)
    with pytest.raises(HTTPException) as exc_403:
        await api_reconcile_rag_cleanup(
            document_id=doc1.id, actor=other_actor, rt=rt
        )
    assert exc_403.value.status_code == 403

    # Retry autorizado funciona mesmo sem o documento existir e preserva o tombstone
    monkeypatch.setattr(rt.rag, "remove_document_index", orig_rag_remove)
    retry_res = await api_reconcile_rag_cleanup(
        document_id=doc1.id, actor=sup_actor, rt=rt
    )
    assert retry_res["rag_index_deleted"] is True
    assert retry_res["tombstone_preserved"] is True
    assert doc1.id not in rt.rag.chunks_by_doc
    assert rt.library.has_pending_rag_cleanup(doc1.id) is False
    assert any(
        t.target_type == "document" and t.target_id == doc1.id
        for t in rt.library.tombstones
    )

    # Cenário 2: falha simultânea de unlink físico (OSError) E falha na limpeza RAG (RuntimeError)
    doc2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="r2.txt", content=b"rag-f13-04-doc2"
    )
    rt.rag.index_chunks(
        doc2.id,
        [
            IndexedChunk(
                document_id=doc2.id,
                document_version_id=doc2.current_version_id or "v1",
                library_id=lib.id,
                document_title="r2.txt",
                chunk_index=0,
                content="interferometro estelar exclusivo beta",
            )
        ],
    )
    monkeypatch.setattr(
        rt.storage,
        "delete_original_if_unreferenced",
        lambda k, rc: (_ for _ in ()).throw(OSError("EACCES simulado f13-04")),
    )
    monkeypatch.setattr(
        rt.rag,
        "remove_document_index",
        lambda did: (_ for _ in ()).throw(RuntimeError("RAG indisponível no purge")),
    )
    with pytest.raises(HTTPException) as exc2:
        await api_purge_document(
            document_id=doc2.id, confirmed=True, actor=sup_actor, rt=rt
        )
    assert exc2.value.status_code == 500
    # Preserva a causa primária original (OSError do unlink físico)
    assert isinstance(exc2.value.__cause__, OSError)
    detail2 = exc2.value.detail
    assert isinstance(detail2, dict)
    assert detail2["logical_deleted"] is True
    assert detail2["physical_deleted"] is False
    assert detail2["rag_index_deleted"] is False
    assert detail2["rag_reconciliation_queued"] is True
    assert "EACCES simulado f13-04" in detail2["original_error"]
    assert "RAG indisponível no purge" in detail2["rag_cleanup_error"]

    # Reconciliador periódico limpa a obrigação RAG assim que o índice volta a responder
    monkeypatch.setattr(rt.rag, "remove_document_index", orig_rag_remove)
    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", orig_del)
    rec_rag = rt.library.reconcile_pending_rag_cleanups(
        rt.rag, require_operational=True
    )
    assert rec_rag["removed"] == 1
    assert doc2.id not in rt.rag.chunks_by_doc
    assert rt.library.has_pending_rag_cleanup(doc2.id) is False

    # Auditoria contém falha e posterior recuperação para ambos os documentos
    rag_events_1 = [
        e for e in rt.audit.events if e.action == "rag.index.cleanup" and e.resource_id == doc1.id
    ]
    assert any(e.outcome == "failure" for e in rag_events_1)
    assert any(e.outcome == "success" for e in rag_events_1)
    assert any(
        e.action == "rag.index.cleanup.reconciled"
        and e.resource_id == doc2.id
        and e.outcome == "success"
        for e in rt.audit.events
    )

    # Documento ativo retorna 409 e documento inexistente sem tombstone retorna 404
    doc_live, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="live.txt", content=b"live-f13-04"
    )
    with pytest.raises(HTTPException) as exc_409:
        await api_reconcile_rag_cleanup(
            document_id=doc_live.id, actor=sup_actor, rt=rt
        )
    assert exc_409.value.status_code == 409
    with pytest.raises(HTTPException) as exc_404:
        await api_reconcile_rag_cleanup(
            document_id="document:inexistente_f13_04", actor=sup_actor, rt=rt
        )
    assert exc_404.value.status_code == 404


@pytest.mark.asyncio
async def test_f13_05_and_f13_06_worker_fair_rotation_and_strict_shared_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F13-05 e F13-06: progresso garantido sem starvation e respeito estrito ao limite compartilhado."""
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])

    handlers: Dict[int, Any] = {}
    orig_sig = signal.signal
    monkeypatch.setattr(signal, "signal", lambda s, h: handlers.__setitem__(int(s), h))

    try:
        worker = BucketOWSWorker.__new__(BucketOWSWorker)
        worker.worker_id = "worker-f13-05-06"
        worker.queue = MagicMock()
        worker.queue.recover_interrupted_on_startup.return_value = 0
        worker.library = MagicMock()
        worker.rag = MagicMock()
        worker._touch_healthcheck = lambda: None  # type: ignore[method-assign]
        worker._is_backup_quiesce_active = lambda: False  # type: ignore[method-assign]
        worker._mutations_blocked_by_maintenance = lambda: False  # type: ignore[method-assign]

        # 1. Backlog contínuo + latência elevada (> 5s) em TODAS as fases:
        #    cada fase recebe prioridade de liderança em rotação (0 -> res, 1 -> unlinks, 2 -> rag).
        seq: List[str] = []
        jobs_ran = [0]

        async def _job_step() -> bool:
            jobs_ran[0] += 1
            seq.append("job")
            if jobs_ran[0] >= 5:
                handlers[int(signal.SIGTERM)](signal.SIGTERM, None)
            else:
                clock[0] += 2.0
            return True

        def _slow_res(**kwargs: Any) -> Dict[str, Any]:
            seq.append("reservations")
            clock[0] += 6.0
            return {"scanned": 2, "next_cursor": "r_next", "stopped_early": True}

        def _slow_unlinks(**kwargs: Any) -> Dict[str, Any]:
            seq.append("unlinks")
            assert 1 <= kwargs["max_items"] <= DEFAULT_RECONCILE_BATCH_SIZE
            clock[0] += 6.0
            return {"scanned": 2, "removed": 2, "next_cursor": "u_next", "stopped_early": True}

        def _slow_rag(rag_engine: Any, **kwargs: Any) -> Dict[str, Any]:
            assert rag_engine is worker.rag
            seq.append("rag_cleanups")
            assert 1 <= kwargs["max_items"] <= DEFAULT_RECONCILE_BATCH_SIZE
            clock[0] += 6.0
            return {"scanned": 2, "removed": 2, "next_cursor": "g_next", "stopped_early": True}

        worker.process_one_job = _job_step  # type: ignore[method-assign]
        worker.library.reconcile_abandoned_upload_reservations.side_effect = _slow_res
        worker.library.reconcile_pending_file_unlinks.side_effect = _slow_unlinks
        worker.library.reconcile_pending_rag_cleanups.side_effect = _slow_rag

        await worker.run_forever(poll_interval=0.01)
        assert seq[:8] == [
            "job",
            "reservations",
            "job",
            "unlinks",
            "job",
            "rag_cleanups",
            "job",
            "reservations",
        ], seq

        # 2. Orçamento quantitativo compartilhado (F13-06):
        #    quando reservas consome 10/10 itens no ciclo 0, unlinks NÃO recebe item 11,
        #    mas executa como líder no ciclo 1 com exatamente 10 itens.
        del worker.rag
        clock[0] = 2000.0
        cycle_item_counts: List[int] = []
        current_cycle_items = [0]
        seq2: List[str] = []
        jobs2 = [0]

        async def _job_step2() -> bool:
            if jobs2[0] > 0:
                cycle_item_counts.append(current_cycle_items[0])
                current_cycle_items[0] = 0
            jobs2[0] += 1
            seq2.append("job")
            if jobs2[0] >= 3:
                handlers[int(signal.SIGTERM)](signal.SIGTERM, None)
            else:
                clock[0] += 2.0
            return True

        def _full_res(**kwargs: Any) -> Dict[str, Any]:
            seq2.append("reservations")
            current_cycle_items[0] += DEFAULT_RECONCILE_BATCH_SIZE
            return {
                "scanned": DEFAULT_RECONCILE_BATCH_SIZE,
                "next_cursor": "r_more",
                "stopped_early": False,
            }

        def _full_unlinks(**kwargs: Any) -> Dict[str, Any]:
            seq2.append("unlinks")
            assert kwargs["max_items"] == DEFAULT_RECONCILE_BATCH_SIZE
            current_cycle_items[0] += DEFAULT_RECONCILE_BATCH_SIZE
            return {
                "scanned": DEFAULT_RECONCILE_BATCH_SIZE,
                "removed": DEFAULT_RECONCILE_BATCH_SIZE,
                "next_cursor": None,
                "stopped_early": False,
            }

        worker.process_one_job = _job_step2  # type: ignore[method-assign]
        worker.library.reconcile_abandoned_upload_reservations.side_effect = _full_res
        worker.library.reconcile_pending_file_unlinks.side_effect = _full_unlinks

        await worker.run_forever(poll_interval=0.01)
        assert seq2 == ["job", "reservations", "job", "unlinks", "job"]
        assert cycle_item_counts == [
            DEFAULT_RECONCILE_BATCH_SIZE,
            DEFAULT_RECONCILE_BATCH_SIZE,
        ]
        assert all(c <= DEFAULT_RECONCILE_BATCH_SIZE for c in cycle_item_counts)
    finally:
        monkeypatch.setattr(signal, "signal", orig_sig)


def test_f13_07_inventory_physical_originals_exact_classification_and_linear_scale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-07: classificação idêntica, dry-run estrito e crescimento linear sem uniões quadráticas."""
    rt, _sup, _lib = _make_memory_runtime(tmp_path, monkeypatch)
    orig = rt.storage.subdir("originals")
    (orig / "aa").mkdir(parents=True, exist_ok=True)

    # Verifica todos os buckets de classificação no modo dry-run
    sha_ref = hashlib.sha256(b"ref-f13-07").hexdigest()
    key_ref = "aa/ref_active"
    (orig / key_ref).write_bytes(b"ref-f13-07")
    fo_ref = StoredFileMetadata(
        id="file_object:ref_1",
        sha256=sha_ref,
        storage_key=key_ref,
        size_bytes=10,
        mime_type="text/plain",
        ref_count=1,
        quarantine_status=QuarantineStatus.APPROVED.value,
    )
    rt.library.file_objects_by_id[fo_ref.id] = fo_ref
    rt.library.file_objects_by_sha[sha_ref] = fo_ref

    sha_pend = hashlib.sha256(b"pend-f13-07").hexdigest()
    key_pend = "aa/pend_delete"
    (orig / key_pend).write_bytes(b"pend-f13-07")
    fo_pend = StoredFileMetadata(
        id="file_object:pend_1",
        sha256=sha_pend,
        storage_key=key_pend,
        size_bytes=11,
        mime_type="text/plain",
        ref_count=0,
        quarantine_status=QuarantineStatus.PENDING_DELETE.value,
    )
    rt.library.file_objects_by_id[fo_pend.id] = fo_pend
    rt.library.file_objects_by_sha[sha_pend] = fo_pend

    sha_missing = hashlib.sha256(b"missing-f13-07").hexdigest()
    key_missing = "aa/missing_on_disk"
    fo_missing = StoredFileMetadata(
        id="file_object:missing_1",
        sha256=sha_missing,
        storage_key=key_missing,
        size_bytes=14,
        mime_type="text/plain",
        ref_count=1,
        quarantine_status=QuarantineStatus.APPROVED.value,
    )
    rt.library.file_objects_by_id[fo_missing.id] = fo_missing
    rt.library.file_objects_by_sha[sha_missing] = fo_missing

    key_rep = "aa/replaced_ob"
    (orig / key_rep).write_bytes(b"rep")
    rt.library._pending_replaced_unlinks.add(key_rep)

    key_orphan = "aa/historical_orphan_do_not_delete"
    (orig / key_orphan).write_bytes(b"orphan")

    inv = rt.library.inventory_physical_originals()
    assert inv["dry_run"] is True
    assert inv["referenced_by_file_object"] == [key_ref]
    assert inv["pending_file_object_unlink"] == [key_pend]
    assert inv["recoverable_unlink_obligations"] == [key_rep]
    assert inv["untracked_historical_orphans"] == [key_orphan]
    assert inv["missing_referenced_originals"] == [key_missing]
    # Dry-run nunca exclui arquivos físicos
    assert (orig / key_orphan).exists()
    assert (orig / key_rep).exists()

    # Escala representativa (N=1000 vs N=2000): crescimento deve permanecer linear (< 3.0x)
    times: Dict[int, float] = {}
    for n in (1000, 2000):
        sub_root = tmp_path / f"scale_{n}"
        rt_s = BucketOWSRuntime(storage_root=str(sub_root), persist=False)
        o_s = rt_s.storage.subdir("originals")
        (o_s / "bb").mkdir(parents=True, exist_ok=True)
        for i in range(n):
            sha_i = hashlib.sha256(f"scale-{n}-{i}".encode()).hexdigest()
            k_i = f"bb/item_{i:05d}"
            (o_s / k_i).write_bytes(b"z")
            fo_i = StoredFileMetadata(
                id=f"file_object:s_{i:05d}",
                sha256=sha_i,
                storage_key=k_i,
                size_bytes=1,
                mime_type="text/plain",
                ref_count=1,
                quarantine_status=QuarantineStatus.APPROVED.value,
            )
            rt_s.library.file_objects_by_id[fo_i.id] = fo_i
            rt_s.library.file_objects_by_sha[sha_i] = fo_i
        t0 = time.perf_counter()
        inv_s = rt_s.library.inventory_physical_originals()
        times[n] = time.perf_counter() - t0
        assert inv_s["dry_run"] is True
        assert len(inv_s["referenced_by_file_object"]) == n

    assert times[2000] < max(0.5, times[1000] * 3.0), times
    _ = (datetime, timedelta, timezone)
