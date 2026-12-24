"""Regressões unitárias CR37-FINAL-10 (integridade SHA no pré-check e reconciliação limitada no worker)."""

from __future__ import annotations

import asyncio
import hashlib
import signal
import threading
import time
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

from commands.bucketows_worker import BucketOWSWorker
from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database.state_store import SurrealTransactionError
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import (
    DEFAULT_RECONCILE_BATCH_SIZE,
    LibraryService,
    VaultIntegrityError,
)
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import VaultStorage


def _make_library(tmp_path: Path, backend: Any) -> tuple[LibraryService, VaultStorage]:
    storage = VaultStorage(root=tmp_path / "vault")
    svc = LibraryService(
        pdp=PolicyDecisionPoint(),
        storage=storage,
        quarantine=QuarantinePipeline(),
        audit=AuditLogger(),
        backend=backend,
    )
    return svc, storage


def test_f10_01_precheck_approved_validates_hash_existence_and_read_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F10-01: ramo approved só retorna chave validada após existência, leitura e SHA-256 exato."""
    backend = MagicMock()
    svc, storage = _make_library(tmp_path, backend)
    originals = storage.subdir("originals")
    content = b"conteudo-original-valido-f10-01"
    sha = hashlib.sha256(content).hexdigest()
    good_file = originals / "good.bin"
    good_file.write_bytes(content)
    bad_file = originals / "bad.bin"
    bad_file.write_bytes(b"bytes-corrompidos-f10-01")

    # 1. Original APPROVED íntegro
    backend.query_with_retry.return_value = [
        {
            "id": "file_object:f1",
            "sha256": sha,
            "storage_key": "good.bin",
            "size_bytes": len(content),
            "mime_type": "text/plain",
            "ref_count": 1,
            "quarantine_status": "approved",
            "version": 1,
        }
    ]
    assert svc._upload_original_precheck(sha) == (False, "good.bin")

    # 2. Original APPROVED com hash divergente
    backend.query_with_retry.return_value[0]["storage_key"] = "bad.bin"
    assert svc._upload_original_precheck(sha) == (True, None)

    # 3. Original APPROVED ausente
    backend.query_with_retry.return_value[0]["storage_key"] = "missing.bin"
    assert svc._upload_original_precheck(sha) == (True, None)

    # 4. Falha de leitura durante cálculo de SHA-256
    backend.query_with_retry.return_value[0]["storage_key"] = "good.bin"

    def _io_error(_path: Path) -> str:
        raise OSError("EIO leitura simulada")

    monkeypatch.setattr(storage, "compute_sha256", _io_error)
    assert svc._upload_original_precheck(sha) == (True, None)

    # 5. Caminho que escapa do Vault nunca é aceito silenciosamente
    backend.query_with_retry.return_value[0]["storage_key"] = "../outside.bin"
    with pytest.raises(ValueError, match="Path traversal|escapa|inválid"):
        svc._upload_original_precheck(sha)


def test_f10_01_precheck_pending_delete_rejects_corrupt_and_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F10-01: pending_delete exige integridade SHA-256 e trata falha de leitura."""
    backend = MagicMock()
    svc, storage = _make_library(tmp_path, backend)
    originals = storage.subdir("originals")
    content = b"conteudo-pending-delete-f10-01"
    sha = hashlib.sha256(content).hexdigest()
    (originals / "pd_good.bin").write_bytes(content)
    (originals / "pd_bad.bin").write_bytes(b"corrupt")

    base_row = {
        "id": "file_object:pd1",
        "sha256": sha,
        "storage_key": "pd_good.bin",
        "size_bytes": len(content),
        "mime_type": "text/plain",
        "ref_count": 0,
        "quarantine_status": "pending_delete",
        "version": 1,
    }
    backend.query_with_retry.return_value = [dict(base_row)]
    assert svc._upload_original_precheck(sha) == (False, "pd_good.bin")

    backend.query_with_retry.return_value = [{**base_row, "storage_key": "pd_bad.bin"}]
    assert svc._upload_original_precheck(sha) == (True, None)

    monkeypatch.setattr(
        storage, "compute_sha256", lambda _p: (_ for _ in ()).throw(OSError("EIO"))
    )
    backend.query_with_retry.return_value = [dict(base_row)]
    assert svc._upload_original_precheck(sha) == (True, None)


def test_f10_03_reconcile_abandoned_bounded_isolated_no_starvation_and_barriers(
    tmp_path: Path,
) -> None:
    """CR37-F10-03: lote limitado, isolamento de falhas, cursor sem starvation, barreiras e shutdown."""
    all_ids = [f"file_object:obj_{i:02d}" for i in range(15)]
    backend = MagicMock()

    def _fake_query(sql: str, params: Dict[str, Any] | None = None) -> List[Dict[str, str]]:
        assert "ORDER BY file_id ASC" in sql
        assert "LIMIT $lim" in sql
        p = params or {}
        after = p.get("after")
        lim = int(p["lim"])
        filtered = [fid for fid in all_ids if not after or fid > after]
        return [{"file_id": fid} for fid in filtered[:lim]]

    backend.query.side_effect = _fake_query
    svc, _storage = _make_library(tmp_path, backend)

    calls: List[str] = []

    def _fake_reconcile(fid: str, *, require_operational: bool = False) -> Dict[str, Any]:
        assert require_operational is True
        calls.append(fid)
        if fid == "file_object:obj_00":
            raise RuntimeError("falha transitória isolada")
        if fid == "file_object:obj_01":
            raise VaultIntegrityError("erro de integridade explícito")
        if fid == "file_object:obj_02":
            raise PermissionError("erro de autorização explícito")
        return {"status": "ok", "reconciled": True}

    svc.reconcile_file_object_references = _fake_reconcile  # type: ignore[method-assign]

    # Ciclo 1: limitado a 5 itens; falhas não interrompem o lote nem os demais itens.
    s1 = svc.reconcile_abandoned_upload_reservations(max_items=5, max_seconds=5.0)
    assert s1["scanned"] == 5
    assert s1["failed"] == 3
    assert s1["reconciled"] == 2
    assert s1["exhausted"] is False
    assert s1["next_cursor"] == "file_object:obj_04"
    assert [e["file_object_id"] for e in s1["errors"]] == [
        "file_object:obj_00",
        "file_object:obj_01",
        "file_object:obj_02",
    ]
    assert {e["error_type"] for e in s1["errors"]} == {
        "RuntimeError",
        "VaultIntegrityError",
        "PermissionError",
    }

    # Ciclos 2 e 3: avançam pelo cursor sem starvation dos objetos posteriores.
    s2 = svc.reconcile_abandoned_upload_reservations(max_items=5, max_seconds=5.0)
    assert s2["scanned"] == 5
    assert s2["reconciled"] == 5
    assert s2["failed"] == 0
    assert s2["next_cursor"] == "file_object:obj_09"

    s3 = svc.reconcile_abandoned_upload_reservations(max_items=5, max_seconds=5.0)
    assert s3["scanned"] == 5
    assert s3["reconciled"] == 5
    assert s3["exhausted"] is True
    assert s3["next_cursor"] is None
    assert calls == all_ids

    # Default conservador documentado
    assert DEFAULT_RECONCILE_BATCH_SIZE == 10

    # Barreira de manutenção/backup interrompe imediatamente e preserva cursor
    def _blocked_reconcile(fid: str, *, require_operational: bool = False) -> Dict[str, Any]:
        raise SurrealTransactionError(["FILE_RECONCILE_BLOCKED"])

    svc.reconcile_file_object_references = _blocked_reconcile  # type: ignore[method-assign]
    sb = svc.reconcile_abandoned_upload_reservations(max_items=5, max_seconds=5.0)
    assert sb["blocked"] is True
    assert sb["exhausted"] is False
    assert sb["scanned"] == 0
    assert sb["next_cursor"] is None

    # Shutdown cooperativo interrompe imediatamente sem processar nenhum item
    stop = threading.Event()
    stop.set()
    ss = svc.reconcile_abandoned_upload_reservations(
        max_items=5, max_seconds=5.0, after_file_id=None, stop_event=stop
    )
    assert ss["stopped_early"] is True
    assert ss["scanned"] == 0

    # Orçamento de tempo interrompe entre itens após o primeiro item
    ticks = iter([0.0, 10.0])
    orig_mono = time.monotonic
    svc.reconcile_file_object_references = lambda fid, require_operational=False: {  # type: ignore[method-assign]
        "status": "ok",
        "reconciled": True,
    }
    monkeypatch_time = pytest.MonkeyPatch()
    monkeypatch_time.setattr(time, "monotonic", lambda: next(ticks, 10.0))
    try:
        st = svc.reconcile_abandoned_upload_reservations(
            max_items=5, max_seconds=0.1, after_file_id=None
        )
    finally:
        monkeypatch_time.setattr(time, "monotonic", orig_mono)
        monkeypatch_time.undo()
    assert st["stopped_early"] is True
    assert st["scanned"] == 1
    assert st["next_cursor"] == "file_object:obj_00"


@pytest.mark.asyncio
async def test_f10_03_worker_processes_jobs_even_when_reconciliation_fails_or_skips_barriers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F10-03: worker prioriza jobs da fila, isola erro de reconciliação e respeita backup/maintenance."""
    worker = BucketOWSWorker.__new__(BucketOWSWorker)
    worker.worker_id = "worker-f10-03-test"
    worker.queue = MagicMock()
    worker.queue.recover_interrupted_on_startup.return_value = 0
    worker.library = MagicMock()
    worker._touch_healthcheck = lambda: None  # type: ignore[method-assign]

    events: List[str] = []
    registered_handlers: Dict[int, Any] = {}
    orig_signal = signal.signal

    def _capture_signal(sig: Any, handler: Any) -> Any:
        registered_handlers[int(sig)] = handler
        return None

    monkeypatch.setattr(signal, "signal", _capture_signal)

    # 1. Falha inesperada na reconciliação NÃO impede o processamento do job no mesmo ciclo.
    async def _process_one() -> bool:
        events.append("job")
        if len([e for e in events if e == "job"]) >= 2:
            registered_handlers[int(signal.SIGTERM)](signal.SIGTERM, None)
        return True

    def _boom_reconcile(*, stop_event: Any = None) -> Dict[str, Any]:
        events.append("reconcile_attempt")
        assert stop_event is not None
        raise RuntimeError("falha simulada no lote de reconciliação")

    worker.process_one_job = _process_one  # type: ignore[method-assign]
    worker._is_backup_quiesce_active = lambda: False  # type: ignore[method-assign]
    worker._mutations_blocked_by_maintenance = lambda: False  # type: ignore[method-assign]
    worker.library.reconcile_abandoned_upload_reservations.side_effect = _boom_reconcile

    await worker.run_forever(poll_interval=0.01)
    assert events[0] == "job"
    assert "reconcile_attempt" in events
    assert events.count("job") >= 2

    # 2. Backup quiesce e maintenance ativos impedem a execução da reconciliação
    for backup_active, maint_active in ((True, False), (False, True)):
        worker.library.reconcile_abandoned_upload_reservations.reset_mock()
        worker.library.reconcile_abandoned_upload_reservations.side_effect = None
        seen_jobs = 0

        async def _single_job() -> bool:
            nonlocal seen_jobs
            seen_jobs += 1
            registered_handlers[int(signal.SIGTERM)](signal.SIGTERM, None)
            return True

        worker.process_one_job = _single_job  # type: ignore[method-assign]
        worker._is_backup_quiesce_active = lambda b=backup_active: b  # type: ignore[method-assign]
        worker._mutations_blocked_by_maintenance = lambda m=maint_active: m  # type: ignore[method-assign]
        await worker.run_forever(poll_interval=0.01)
        assert seen_jobs == 1
        worker.library.reconcile_abandoned_upload_reservations.assert_not_called()

    monkeypatch.setattr(signal, "signal", orig_signal)
    _ = asyncio
