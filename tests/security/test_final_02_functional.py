"""Regressões funcionais FINAL-02 — B07/B08/B11 (sem banco externo).

Cobertura dirigida:
- Readiness limitada por executor/deadline/singleflight; liveness independente;
  resposta pública mínima sem vazar schema/estado/erro interno; saturação fail-closed.
- Backup: classificação distinta de manifesto sem quiesce e preservação de legado;
  contratos fail-closed de ``scripts/backup`` e da transação de ``scripts/restore``.
- Fila: cancelamento apenas pelo titular, recuperação respeitando ``max_attempts`` e
  contratos SQL de autoridade/draining/restore_epoch.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import httpx
import pytest

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook import availability
from open_notebook.availability import (
    ExecutorSaturatedError,
    public_readiness_payload,
    run_bounded,
)
from open_notebook.backup.service import BackupService
from open_notebook.processing.queue import (
    JobOwnershipError,
    JobStatus,
    ProcessingQueue,
)


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    monkeypatch.delenv("BUCKETOWS_STORAGE_WRITABLE_AREAS", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)


def _reset_pools() -> None:
    with availability._POOL_LOCK:
        pools = list(availability._POOLS.values())
        availability._POOLS.clear()
    for pool, _sem in pools:
        pool.shutdown(wait=False)


# ---------------------------------------------------------------------------
# B08 — Disponibilidade, executor limitado, singleflight e resposta pública
# ---------------------------------------------------------------------------
def test_final02_public_readiness_payload_is_minimal_and_never_leaks_internal_state():
    internal_ready = {
        "status": "ready",
        "ready": True,
        "liveness": "alive",
        "schema_version": 39,
        "maintenance_state": "normal",
        "migration_state": "idle",
        "outbox_pending_count": 0,
        "outbox_error": None,
        "reason": None,
        "operation_revision": 12,
        "restore_epoch": 3,
    }
    public_ready = public_readiness_payload(internal_ready)
    assert public_ready == {"status": "ready", "ready": True, "liveness": "alive"}
    assert not ({"schema_version", "maintenance_state", "outbox_error", "reason"} & set(public_ready))

    internal_blocked = {
        "status": "not_ready",
        "ready": False,
        "liveness": "alive",
        "schema_version": 39,
        "maintenance_state": "draining",
        "migration_state": "validating",
        "outbox_available": False,
        "outbox_error": "RuntimeError: segredo interno de conexão ws://10.0.0.5",
        "reason": "Manutenção em draining: stack trace interna",
        "reason_code": "maintenance_draining",
    }
    public_blocked = public_readiness_payload(internal_blocked)
    assert public_blocked == {
        "status": "not_ready",
        "ready": False,
        "liveness": "alive",
        "reason_code": "not_ready",
    }
    serialized = json.dumps(public_blocked)
    for leaked in ("draining", "validating", "39", "10.0.0.5", "RuntimeError", "stack"):
        assert leaked not in serialized

    assert public_readiness_payload(
        {"ready": False, "reason_code": "readiness_timeout"}
    )["reason_code"] == "timeout"
    assert public_readiness_payload(
        {"ready": False, "reason_code": "readiness_saturated"}
    )["reason_code"] == "saturated"


def test_final02_bounded_executor_timeout_and_saturation_fail_closed(monkeypatch: pytest.MonkeyPatch):
    _reset_pools()
    monkeypatch.setenv("HEALTH_EXECUTOR_MAX_WORKERS", "1")
    entered = threading.Event()
    release = threading.Event()

    def _blocking() -> str:
        entered.set()
        release.wait(timeout=5)
        return "ok"

    async def _scenario() -> None:
        with pytest.raises(availability.ExecutorDeadlineExceeded):
            await run_bounded("health", _blocking, timeout=0.05)
        assert entered.wait(timeout=1)

        # Enquanto o único slot está ocupado pelo bloqueio, nova chamada satura (não enfileira sem limite).
        with pytest.raises(ExecutorSaturatedError):
            await run_bounded("health", lambda: "x", timeout=0.5)
        release.set()

        # Após o bloqueio terminar, o slot é liberado e o pool responde novamente.
        for _ in range(100):
            try:
                assert await run_bounded("health", lambda: "livre", timeout=0.5) == "livre"
                break
            except ExecutorSaturatedError:
                await asyncio.sleep(0.01)
        else:  # pragma: no cover - watchdog
            raise AssertionError("Slot do executor não foi liberado após término do bloqueio.")

    try:
        asyncio.run(_scenario())
    finally:
        release.set()
        _reset_pools()


def test_final02_readiness_singleflight_coalesces_concurrent_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _reset_pools()
    monkeypatch.setenv("READINESS_TIMEOUT_SECONDS", "1.0")
    monkeypatch.setenv("READINESS_EXECUTOR_MAX_WORKERS", "2")
    rt = _runtime(tmp_path, monkeypatch)
    calls = 0
    lock = threading.Lock()

    def _fake_readiness() -> Dict[str, Any]:
        nonlocal calls
        with lock:
            calls += 1
        time.sleep(0.08)
        return {"status": "ready", "ready": True, "liveness": "alive", "schema_version": 39}

    rt.readiness_status = _fake_readiness  # type: ignore[method-assign]

    async def _scenario() -> None:
        results = await asyncio.gather(*(rt.readiness_status_bounded() for _ in range(5)))
        assert all(r.get("ready") is True for r in results)
        assert calls == 1

    try:
        asyncio.run(_scenario())
        assert calls == 1
    finally:
        _reset_pools()


@pytest.mark.asyncio
async def test_final02_liveness_remains_responsive_while_readiness_driver_is_stuck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _reset_pools()
    monkeypatch.setenv("READINESS_TIMEOUT_SECONDS", "0.15")
    rt = _runtime(tmp_path, monkeypatch)
    entered = threading.Event()
    release = threading.Event()

    def _hung_readiness() -> Dict[str, Any]:
        entered.set()
        release.wait(timeout=5)
        return {"ready": True, "schema_version": 39, "maintenance_state": "normal"}

    rt.readiness_status = _hung_readiness  # type: ignore[method-assign]
    app = create_bucketows_app(runtime=rt)
    transport = httpx.ASGITransport(app=app)

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ready_task = asyncio.create_task(client.get("/health/ready"))
            assert await asyncio.to_thread(entered.wait, 1.0)

            started = time.perf_counter()
            live = await client.get("/health/live")
            elapsed = time.perf_counter() - started
            assert live.status_code == 200
            assert live.json()["liveness"] == "alive"
            assert elapsed < 0.5, f"Liveness bloqueou atrás da readiness presa ({elapsed:.2f}s)."

            ready = await ready_task
            assert ready.status_code == 503
            body = ready.json()
            assert body["ready"] is False
            assert body["liveness"] == "alive"
            assert set(body) <= {"status", "ready", "liveness", "reason_code"}
            assert "schema_version" not in body and "maintenance_state" not in body
            assert "estado" not in json.dumps(body).lower()
    finally:
        release.set()
        _reset_pools()


# ---------------------------------------------------------------------------
# B07 — Backup: classificação explícita e scripts fail-closed
# ---------------------------------------------------------------------------
def _write_manifest(directory: Path, stamp: str, payload: Dict[str, Any]) -> None:
    data = {
        "timestamp_utc": stamp,
        "app": "BucketOWS",
        "schema_version": 39,
        "database_dump_sha256": "a" * 64,
        "file_hashes": {},
        "entity_counts": {"schema_version": 39},
        **payload,
    }
    (directory / f"manifest-{stamp}.json").write_text(json.dumps(data), encoding="utf-8")


def test_final02_backup_health_distinguishes_unquiesced_and_preserves_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("BACKUP_ENABLED", "true")
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    service = BackupService(library_service=None, auth_service=None, audit=None)  # type: ignore[arg-type]

    recent = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    # Manifesto legado sem campo quiesce_coordinated: continua compatível quando confirmado.
    _write_manifest(
        manifests,
        recent,
        {
            "consistent": True,
            "restic_snapshot_confirmed": True,
            "integrity_verified": True,
        },
    )
    legacy = service.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
    assert legacy["confirmed_snapshot_count"] == 1
    assert legacy["unquiesced_manifest_count"] == 0
    assert legacy["backup_stale"] is False

    # Manifesto novo sem quiescência comprovada: nunca conta como confirmado/consistente.
    unquiesced_dir = tmp_path / "manifests_unquiesced"
    unquiesced_dir.mkdir()
    _write_manifest(
        unquiesced_dir,
        recent,
        {
            "consistent": True,
            "quiesce_coordinated": False,
            "restic_snapshot_confirmed": True,
            "integrity_verified": True,
        },
    )
    unquiesced = service.evaluate_backup_health(manifests_dir=unquiesced_dir, max_age_hours=24)
    assert unquiesced["confirmed_snapshot_count"] == 0
    assert unquiesced["unquiesced_manifest_count"] == 1
    assert unquiesced["backup_stale"] is True
    listed = unquiesced["latest_disk_manifest"]
    assert listed["unquiesced"] is True
    assert listed["consistency_guaranteed"] is False
    assert listed["consistent"] is True  # valor bruto preservado, sem virar saúde verde

    # Manifesto legado sem restic_snapshot_confirmed explícito permanece não confirmado.
    legacy_unconfirmed = tmp_path / "manifests_legacy"
    legacy_unconfirmed.mkdir()
    _write_manifest(legacy_unconfirmed, recent, {"consistent": True})
    legacy_health = service.evaluate_backup_health(
        manifests_dir=legacy_unconfirmed, max_age_hours=24
    )
    assert legacy_health["confirmed_snapshot_count"] == 0
    assert legacy_health["unverified_legacy_count"] == 1
    assert legacy_health["backup_stale"] is True


def test_final02_backup_and_restore_scripts_contracts_fail_closed():
    repo = Path(__file__).resolve().parents[2]
    backup_src = (repo / "scripts" / "backup").read_text(encoding="utf-8")
    restore_src = (repo / "scripts" / "restore").read_text(encoding="utf-8")

    # Backup só declara consistência/quiesce após confirmar holder/fence reais e runtime.
    assert "SELECT lock_state, holder, fencing_token FROM backup_lock:singleton;" in backup_src
    assert '($lock.lock_state // "") == "active" or ($lock.lock_state // "") == "pending"' in backup_src
    assert '($lock.holder // "") == $holder' in backup_src
    assert '($lock.fencing_token // -1) == $fence' in backup_src
    assert "SELECT operation_revision, restore_epoch FROM system_state:runtime;" in backup_src
    assert 'consistent: ($quiesce_verified == "true")' in backup_src
    assert 'quiesce_coordinated: ($quiesce_verified == "true")' in backup_src
    assert "quiesce_fencing_token" in backup_src
    assert "restore_epoch: $restore_epoch" in backup_src
    assert "unquiesced_snapshot" in backup_src
    assert "JQ_SQL_ROWS" in backup_src and "JQ_RUNTIME_ROW" in backup_src
    assert "consistent: true," not in backup_src

    # Restore exige destino parado, transação em UMA linha (surreal sql é line-oriented),
    # incrementa restore_epoch/operation_revision e deixa manutenção obrigatória.
    assert "BUCKETOWS_RESTORE_DESTINATION_STOPPED" in restore_src
    assert 'tr \'\\n\' \' \'' in restore_src
    assert "restore_epoch = $new_epoch" in restore_src
    assert "operation_revision = $new_op" in restore_src
    assert "NEW_OPERATION_REVISION" in restore_src
    assert "state = 'maintenance'" in restore_src
    assert "restore_validation_required" in restore_src
    assert "UPDATE user_session SET revoked = true" in restore_src
    assert "type::record(target_id)" in restore_src
    assert "UPSERT backup_lock:singleton SET lock_state = 'released'" in restore_src
    assert "rollback" not in restore_src.lower()  # nunca mascara falha como sucesso


# ---------------------------------------------------------------------------
# B07 — Fila: ownership de cancelamento, recovery com max_attempts e contratos SQL
# ---------------------------------------------------------------------------
def test_final02_memory_queue_cancel_owned_and_recovery_respects_max_attempts():
    queue = ProcessingQueue(backend=None)
    job = queue.enqueue(
        job_type="ingest_document",
        document_id="document:mem",
        actor_id="user:mem",
        idempotency_key="final02-mem-cancel",
    )
    claimed = queue.claim_next_job(worker_id="w-owner", job_types=("ingest_document",), lease_seconds=60)
    assert claimed is not None and claimed.id == job.id
    assert claimed.status == JobStatus.RUNNING

    # Worker estranho (fence/claim inválidos) não cancela job de outro titular.
    with pytest.raises(JobOwnershipError):
        queue.cancel_owned(
            job.id,
            worker_id="w-zumbi",
            claim_token=claimed.claim_token or "",
            fencing_token=claimed.fencing_token,
        )
    with pytest.raises(JobOwnershipError):
        queue.cancel_owned(
            job.id,
            worker_id="w-owner",
            claim_token="token-errado",
            fencing_token=claimed.fencing_token,
        )
    assert queue.jobs[job.id].status == JobStatus.RUNNING

    cancelled = queue.cancel_owned(
        job.id,
        worker_id="w-owner",
        claim_token=claimed.claim_token or "",
        fencing_token=claimed.fencing_token,
    )
    assert cancelled.status == JobStatus.CANCELLED

    # Recovery: tentativas restantes -> pending; tentativas esgotadas -> error.
    job2 = queue.enqueue(
        job_type="ingest_document",
        document_id="document:mem2",
        actor_id="user:mem",
        idempotency_key="final02-mem-recover",
    )
    for attempt in range(1, 4):
        c = queue.claim_next_job(
            worker_id=f"w-{attempt}", job_types=("ingest_document",), lease_seconds=60
        )
        assert c is not None and c.id == job2.id
        assert c.attempts == attempt
        if attempt < 3:
            recovered = queue.recover_interrupted_on_startup()
            assert recovered == 1
            row = queue.jobs[job2.id]
            assert row.status == JobStatus.PENDING
            assert row.error_message == "recovered_after_lease_expiry"
            assert row.worker_id is None and row.claim_token is None
        else:
            recovered = queue.recover_interrupted_on_startup()
            assert recovered == 1
            row = queue.jobs[job2.id]
            assert row.status == JobStatus.ERROR
            assert row.error_message == "max_attempts_exceeded"
            assert queue.claim_next_job(
                worker_id="w-final", job_types=("ingest_document",), lease_seconds=60
            ) is None


def test_final02_queue_and_worker_source_contracts_are_fail_closed():
    repo = Path(__file__).resolve().parents[2]
    queue_src = (repo / "open_notebook" / "processing" / "queue.py").read_text(encoding="utf-8")
    for marker in (
        "QUEUE_AUTHORITY_UNAVAILABLE",
        "JOB_RESTORE_EPOCH_MISMATCH",
        "JOB_OPERATION_AUTHORITY_LOST",
        "CLAIM_BLOCKED_MAINTENANCE",
        "CLAIM_BLOCKED_BACKUP",
        "CLAIM_EPOCH_MISMATCH",
        "ADMISSION_BLOCKED_MAINTENANCE",
        "ADMISSION_BLOCKED_BACKUP",
        "drain_deadline_at",
    ):
        assert marker in queue_src
    # Schema 38 (compatibilidade mínima) não pode ser quebrado pelo gate de authority.
    assert "$schema_v < 39" in queue_src

    maintenance_src = (repo / "open_notebook" / "database" / "maintenance.py").read_text(
        encoding="utf-8"
    )
    assert "pause_reason = 'drain_deadline_exceeded'" in maintenance_src
    assert "drain_deadline_exceeded" in maintenance_src
    assert "_interrupt_jobs_past_drain_deadline" in maintenance_src
    assert "drain_deadline_at" in maintenance_src

    for worker_rel in ("commands/bucketows_worker.py", "commands/transcriber_worker.py"):
        worker_src = (repo / worker_rel).read_text(encoding="utf-8")
        assert "self.queue.cancel_owned(" in worker_src
        assert "self.queue.cancel(job.id)" not in worker_src
