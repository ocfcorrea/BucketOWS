"""Testes de integração FINAL-02 (B07/B08) em SurrealDB real Memory/RocksDB.

Cenários dirigidos:
- Fila: finish-current em ``draining``, deadline de ``enter_full_maintenance`` com
  interrupção segura (``pause_reason=drain_deadline_exceeded``), bloqueio de novos
  claims/admissões, rejeição de publicação por worker obsoleto e retomada após restart.
- Backup: manifesto consistente somente com trava efetiva + zero jobs running +
  autoridade runtime; admissão/claim/outbox pausados durante quiesce; expiração e job
  ativo recusam consistência.
- Restore: nova linha temporal ``restore_epoch``/``operation_revision``, manutenção
  obrigatória, jobs/outbox antigos preservados e não publicáveis/reexecutáveis,
  outbox da nova linha publicável após ``leave`` e evidência persistida.
"""

from __future__ import annotations

import os
import socket
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.backup.service import (
    BackupManifest,
    BackupNotQuiescedError,
)
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.maintenance import (
    enter_full_maintenance,
    enter_maintenance,
    leave_maintenance,
    read_system_state,
)
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.processing.queue import (
    JobAdmissionBlockedError,
    JobOwnershipError,
    JobStatus,
)

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_HTTP = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
INT_PASSWORD = "int_root_password_change"
_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


if _REQUIRE_INT and not _surreal_reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _surreal_reachable(),
    reason="SurrealDB de integração não está ativo.",
)


def _backend(database: str) -> SurrealBackend:
    return SurrealBackend(
        url=SURREAL_HTTP,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
    )


def _runtime(tmp_path: Path, database: str, *, tag: str) -> BucketOWSRuntime:
    return BucketOWSRuntime(
        storage_root=str(tmp_path / f"vault_final02_{tag}_{uuid.uuid4().hex[:8]}"),
        backend=_backend(database),
        persist=True,
    )


async def _run_migrations(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-final02-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-final02-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_BASE_SECONDS", "2")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_MAX_SECONDS", "60")
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


def _create_document_fixture(backend: SurrealBackend, tag: str) -> str:
    doc_id = f"document:fin_{tag}"
    statements = [
        "CREATE user:fin SET username = 'fin.final02', full_name = 'Fin Final02', status = 'active';",
        (
            f"CREATE library:fin_lib_{tag} SET name = 'Biblioteca FIN {tag}', kind = 'private', "
            "owner_id = user:fin, privacy_policy = { local_only: true };"
        ),
        (
            f"CREATE file_object:fin_file_{tag} SET sha256 = 'abc123', size_bytes = 12, "
            f"mime_type = 'text/plain', storage_key = 'originals/fin_{tag}.txt', ref_count = 1, "
            "quarantine_status = 'approved';"
        ),
        (
            f"CREATE document_version:fin_ver_{tag} SET document_id = {doc_id}, version_number = 1, "
            f"file_object_id = file_object:fin_file_{tag}, sha256 = 'abc123', created_by = user:fin;"
        ),
        (
            f"CREATE {doc_id} SET library_id = library:fin_lib_{tag}, title = 'Doc FIN {tag}', "
            "format = 'txt', owner_id = user:fin, classification = 'internal', status = 'queued', "
            f"quarantine_status = 'approved', current_version_id = 'document_version:fin_ver_{tag}';"
        ),
    ]
    for stmt in statements:
        backend.query(stmt)
    return doc_id


def _create_outbox_row(backend: SurrealBackend, outbox_id: str, action: str) -> None:
    from open_notebook.security.audit import AuditLogger

    sql, params = AuditLogger.build_outbox_upsert(
        outbox_id=outbox_id,
        action=action,
        resource_type="system",
        outcome="success",
        actor_id="user:fin",
    )
    backend.run_transaction(f"BEGIN TRANSACTION; {sql} COMMIT TRANSACTION;", params)


def _persisted_job(backend: SurrealBackend, job_id: str) -> dict[str, Any]:
    row = backend.get_by_id(job_id, table="processing_job")
    assert row is not None
    return row


# ---------------------------------------------------------------------------
# B07 — Fila: draining/finish-current, deadline, restart e rejeição de obsoleto
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_final02_integration_queue_finish_current_deadline_restart_and_stale_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_final02_q_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="queue")
        backend = rt.backend
        assert backend is not None
        doc_id = _create_document_fixture(backend, uuid.uuid4().hex[:6])

        state0 = read_system_state(backend)
        assert state0["maintenance_state"] == "normal"
        assert state0["restore_epoch"] == 1
        base_rev = int(state0["operation_revision"])

        job_a = rt.queue.enqueue(
            job_type="ingest_document",
            document_id=doc_id,
            actor_id="user:fin",
            idempotency_key="fin-queue-a",
            payload={"library_id": "library:fin_lib"},
        )
        job_b = rt.queue.enqueue(
            job_type="ingest_document",
            document_id=doc_id,
            actor_id="user:fin",
            idempotency_key="fin-queue-b",
            payload={"library_id": "library:fin_lib"},
        )
        assert job_a.operation_revision == base_rev and job_a.restore_epoch == 1
        assert job_b.operation_revision == base_rev and job_b.restore_epoch == 1

        claim_a = rt.queue.claim_next_job(
            worker_id="worker-a", job_types=("ingest_document",), lease_seconds=60
        )
        claim_b = rt.queue.claim_next_job(
            worker_id="worker-b", job_types=("ingest_document",), lease_seconds=60
        )
        assert claim_a is not None and claim_a.id in {job_a.id, job_b.id}
        assert claim_b is not None and claim_b.id in {job_a.id, job_b.id}
        assert claim_a.id != claim_b.id
        for claimed in (claim_a, claim_b):
            assert claimed.status == JobStatus.RUNNING
            assert claimed.operation_revision == base_rev
            assert claimed.restore_epoch == 1
            assert claimed.claim_token

        # Entra em draining: runtime operation_revision aumenta, novos claims/admissões bloqueiam.
        draining = enter_maintenance(backend, reason="finish-current", timeout_seconds=30)
        assert draining["maintenance_state"] == "draining"
        drain_rev = int(draining["operation_revision"])
        assert drain_rev > base_rev
        assert draining["drain_deadline_at"]

        with pytest.raises(JobAdmissionBlockedError):
            rt.queue.enqueue(
                job_type="ingest_document",
                document_id=doc_id,
                actor_id="user:fin",
                idempotency_key="fin-queue-c",
            )
        assert (
            rt.queue.claim_next_job(
                worker_id="worker-c", job_types=("ingest_document",), lease_seconds=60
            )
            is None
        )

        # Finish-current legítimo: heartbeat e publicação do job admitido antes da barreira.
        renewed = rt.queue.heartbeat(
            claim_a.id,
            claim_a.worker_id or "",
            60,
            claim_token=claim_a.claim_token,
            fencing_token=claim_a.fencing_token,
        )
        assert renewed is not None and renewed.status == JobStatus.RUNNING
        completed_a = rt.queue.publish_and_complete(
            job_id=claim_a.id,
            document_id=doc_id,
            worker_id=claim_a.worker_id or "",
            claim_token=claim_a.claim_token or "",
            fencing_token=claim_a.fencing_token,
            generation_id=f"gen-{claim_a.id}",
            library_service=rt.library,
        )
        assert completed_a.status == JobStatus.COMPLETED
        doc_row = backend.get_by_id(doc_id, table="document")
        assert doc_row and doc_row.get("status") == "ready"

        # O segundo job permanece running; enter_full_maintenance aguarda até o deadline e interrompe.
        started = time.monotonic()
        maintenance = enter_full_maintenance(
            backend, reason="deadline-test", timeout_seconds=0.25
        )
        elapsed = time.monotonic() - started
        assert maintenance["maintenance_state"] == "maintenance"
        assert elapsed >= 0.15
        assert int(maintenance["operation_revision"]) > drain_rev

        remaining_claim = claim_b
        row_b = _persisted_job(backend, remaining_claim.id)
        assert row_b["status"] == "pending"
        assert row_b["pause_reason"] == "drain_deadline_exceeded"
        assert row_b["error_message"] == "drain_deadline_exceeded"
        assert row_b.get("worker_id") is None
        assert row_b.get("claim_token") is None
        assert row_b.get("lease_until") is None
        assert int(row_b.get("attempts") or 0) == 1
        assert int(row_b.get("max_attempts") or 0) == 3
        job_b_id = remaining_claim.id
        old_tokens = {
            "worker_id": remaining_claim.worker_id or "worker-b",
            "claim_token": remaining_claim.claim_token or "",
            "fencing_token": remaining_claim.fencing_token,
        }

        # Worker antigo não renova nem publica após a barreira final.
        assert (
            rt.queue.heartbeat(
                job_b_id,
                old_tokens["worker_id"],
                60,
                claim_token=old_tokens["claim_token"],
                fencing_token=old_tokens["fencing_token"],
            )
            is None
        )
        with pytest.raises(JobOwnershipError):
            rt.queue.publish_and_complete(
                job_id=job_b_id,
                document_id=doc_id,
                worker_id=old_tokens["worker_id"],
                claim_token=old_tokens["claim_token"],
                fencing_token=old_tokens["fencing_token"],
                generation_id="gen-obsoleto",
                library_service=rt.library,
            )
        assert _persisted_job(backend, job_b_id)["status"] == "pending"

        # Restart/novo processo: estado persiste; leave e novo claim retomam o job interrompido.
        backend.reset_connection()
        rt_restarted = _runtime(tmp_path, db, tag="queue_restart")
        backend2 = rt_restarted.backend
        assert backend2 is not None
        assert read_system_state(backend2)["maintenance_state"] == "maintenance"
        normal = leave_maintenance(backend2, reason="retomada-controlada")
        assert normal["maintenance_state"] == "normal"
        normal_rev = int(normal["operation_revision"])

        reclaimed = rt_restarted.queue.claim_next_job(
            worker_id="worker-b-restart",
            job_types=("ingest_document",),
            lease_seconds=60,
        )
        assert reclaimed is not None and reclaimed.id == job_b_id
        assert reclaimed.status == JobStatus.RUNNING
        assert reclaimed.operation_revision == normal_rev
        assert reclaimed.restore_epoch == 1
        assert int(reclaimed.attempts) == 2
        completed_b = rt_restarted.queue.publish_and_complete(
            job_id=reclaimed.id,
            document_id=doc_id,
            worker_id="worker-b-restart",
            claim_token=reclaimed.claim_token or "",
            fencing_token=reclaimed.fencing_token,
            generation_id="gen-retomado",
            library_service=rt_restarted.library,
        )
        assert completed_b.status == JobStatus.COMPLETED
        assert _persisted_job(backend2, job_b_id)["status"] == "completed"
        backend2.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# B07 — Backup consistente exige trava/fence + zero jobs + autoridade runtime
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_final02_integration_backup_consistency_quiesce_blocks_writes_and_jobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_final02_bkp_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="backup")
        backend = rt.backend
        assert backend is not None
        state0 = read_system_state(backend)
        assert state0["restore_epoch"] == 1

        # Sem trava de quiesce ativa não existe manifesto consistente (fail-closed).
        with pytest.raises(BackupNotQuiescedError):
            rt.backup.create_consistent_manifest(
                actor_id="user:fin", database_snapshot_bytes=b"dump-sem-quiesce"
            )

        pending_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id="document:fin_backup",
            actor_id="user:fin",
            idempotency_key="fin-bkp-job",
        )
        outbox_cid = f"fin-bkp-outbox-{uuid.uuid4().hex[:10]}"
        _create_outbox_row(backend, outbox_cid, "backup.fin02.pending")
        outbox_before = backend.query(
            "SELECT processed_at, restore_epoch, operation_revision FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": outbox_cid},
        )
        assert outbox_before and outbox_before[0]["processed_at"] is None
        assert outbox_before[0]["restore_epoch"] == 1

        lease = rt.acquire_backup_quiesce_lease(holder="fin-backup", ttl_seconds=60)
        assert rt.is_backup_quiesce_active() is True
        assert lease.fencing_token >= 1
        assert lease.owner_token

        # Quiesce pausa admissão, claims e publicação da outbox; nada é perdido.
        with pytest.raises(JobAdmissionBlockedError):
            rt.queue.enqueue(
                job_type="ingest_document",
                document_id="document:fin_backup_2",
                actor_id="user:fin",
                idempotency_key="fin-bkp-job-2",
            )
        assert (
            rt.queue.claim_next_job(
                worker_id="worker-quiesce", job_types=("ingest_document",), lease_seconds=60
            )
            is None
        )
        assert rt.audit.drain_outbox() == 0
        still_pending = backend.query(
            "SELECT processed_at FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": outbox_cid},
        )
        assert still_pending and still_pending[0]["processed_at"] is None

        # Com trava efetiva, runtime válido e zero jobs running: manifesto consistente.
        manifest = rt.backup.create_consistent_manifest(
            actor_id="user:fin", database_snapshot_bytes=b"dump-consistente-fin02"
        )
        assert manifest.consistent is True
        assert manifest.quiesce_coordinated is True
        assert manifest.quiesce_fencing_token == lease.fencing_token
        assert manifest.restore_epoch == 1
        assert manifest.schema_version == 40
        assert manifest.manifest_sha256 == manifest.compute_manifest_hash()

        # Job running durante a janela torna a consistência não comprovada.
        backend.query(
            "UPDATE $rid SET status = 'running', worker_id = 'job-ativo' WHERE id = $rid;",
            {"rid": to_record_id("processing_job", pending_job.id)},
        )
        with pytest.raises(BackupNotQuiescedError):
            rt.backup.create_consistent_manifest(
                actor_id="user:fin", database_snapshot_bytes=b"dump-job-ativo"
            )
        backend.query(
            "UPDATE $rid SET status = 'pending', worker_id = NONE WHERE id = $rid;",
            {"rid": to_record_id("processing_job", pending_job.id)},
        )

        # Trava expirada não autoriza consistência.
        backend.query(
            "UPDATE backup_lock:singleton SET expires_at = $past;",
            {"past": datetime.now(timezone.utc) - timedelta(seconds=5)},
        )
        assert rt.is_backup_quiesce_active() is False
        with pytest.raises(BackupNotQuiescedError):
            rt.backup.create_consistent_manifest(
                actor_id="user:fin", database_snapshot_bytes=b"dump-quiesce-expirado"
            )

        # Sem quiesce ativo, claim e drenagem da outbox voltam ao fluxo normal.
        reclaimed = rt.queue.claim_next_job(
            worker_id="worker-pos-exp", job_types=("ingest_document",), lease_seconds=60
        )
        assert reclaimed is not None and reclaimed.id == pending_job.id
        assert rt.audit.drain_outbox() >= 1
        published = backend.query(
            "SELECT processed_at FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": outbox_cid},
        )
        assert published and published[0]["processed_at"] is not None
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# B07 — Restore: nova linha temporal invalida jobs/outbox antigos
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_final02_integration_restore_epoch_invalidates_old_jobs_and_outbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_final02_rest_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="restore")
        backend = rt.backend
        assert backend is not None
        doc_id = _create_document_fixture(backend, uuid.uuid4().hex[:6])

        old_pending = rt.queue.enqueue(
            job_type="ingest_document",
            document_id=doc_id,
            actor_id="user:old",
            idempotency_key="fin-restore-old-pending",
        )
        old_running = rt.queue.enqueue(
            job_type="ingest_document",
            document_id=doc_id,
            actor_id="user:old",
            idempotency_key="fin-restore-old-running",
        )
        claimed_old = rt.queue.claim_next_job(
            worker_id="worker-old", job_types=("ingest_document",), lease_seconds=120
        )
        assert claimed_old is not None and claimed_old.id in {old_pending.id, old_running.id}
        old_ids = {old_pending.id, old_running.id}
        old_pending_id = next(iter(old_ids - {claimed_old.id}))
        old_outbox_cid = f"fin-restore-old-{uuid.uuid4().hex[:10]}"
        _create_outbox_row(backend, old_outbox_cid, "restore.fin02.old_event")
        old_outbox_before = backend.query(
            "SELECT processed_at, restore_epoch, operation_revision FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": old_outbox_cid},
        )
        assert old_outbox_before and old_outbox_before[0]["processed_at"] is None
        assert old_outbox_before[0]["restore_epoch"] == 1
        assert isinstance(old_outbox_before[0]["operation_revision"], int)

        # Endurecimento pós-restore real (BackupService) em banco persistente.
        manifest = BackupManifest(
            database_dump_sha256="b" * 64,
            document_count=0,
            user_count=0,
        )
        manifest.snapshot_id = manifest.backup_id
        manifest.manifest_sha256 = manifest.compute_manifest_hash()
        exec_rec = rt.backup.execute_post_restore_hardening(
            actor_id="user:restore",
            backup_id=manifest.backup_id,
            manifest=manifest,
            tombstones=[],
            isolated_test=True,
        )
        assert exec_rec.status == "verified_isolated"
        assert exec_rec.integrity_ok is True
        assert exec_rec.previous_restore_epoch == 1
        assert exec_rec.restore_epoch == 2
        assert exec_rec.maintenance_state == "maintenance"

        state_after_restore = read_system_state(backend)
        assert state_after_restore["maintenance_state"] == "maintenance"
        assert state_after_restore["restore_epoch"] == 2
        assert state_after_restore["operation_revision"] >= 1

        # Evidência persistida inclui os novos campos da migration 39.
        persisted_exec = backend.query(
            "SELECT * FROM restore_execution WHERE backup_id = $bid;",
            {"bid": manifest.backup_id},
        )
        assert persisted_exec
        assert persisted_exec[0]["restore_epoch"] == 2
        assert persisted_exec[0]["previous_restore_epoch"] == 1
        assert persisted_exec[0]["maintenance_state"] == "maintenance"

        # Durante manutenção nova admissão/claim ficam bloqueados.
        with pytest.raises(JobAdmissionBlockedError):
            rt.queue.enqueue(
                job_type="ingest_document",
                document_id=doc_id,
                actor_id="user:new",
                idempotency_key="fin-restore-during-maint",
            )
        assert (
            rt.queue.claim_next_job(
                worker_id="worker-maint", job_types=("ingest_document",), lease_seconds=60
            )
            is None
        )

        normal = leave_maintenance(backend, reason="pos-restore-validado")
        assert normal["maintenance_state"] == "normal"
        assert normal["restore_epoch"] == 2
        normal_rev = int(normal["operation_revision"])

        # Job de epoch antigo (pending ou running) nunca é reivindicado/confirmado na nova linha.
        assert (
            rt.queue.claim_next_job(
                worker_id="worker-new-line", job_types=("ingest_document",), lease_seconds=60
            )
            is None
        )
        old_pending_row = _persisted_job(backend, old_pending_id)
        assert old_pending_row["status"] == "pending"
        assert old_pending_row["restore_epoch"] == 1
        assert isinstance(old_pending_row.get("operation_revision"), int)

        # Novo job na linha temporal atual funciona normalmente e não é bloqueado pelo antigo.
        new_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id=doc_id,
            actor_id="user:new",
            idempotency_key="fin-restore-new-line",
        )
        assert new_job.restore_epoch == 2
        assert new_job.operation_revision == normal_rev
        claimed_new = rt.queue.claim_next_job(
            worker_id="worker-new-line", job_types=("ingest_document",), lease_seconds=60
        )
        assert claimed_new is not None and claimed_new.id == new_job.id
        assert claimed_new.restore_epoch == 2
        assert claimed_new.operation_revision == normal_rev

        # Worker antigo: heartbeat/publish rejeitados por restore_epoch obsoleto.
        old_job_row = _persisted_job(backend, claimed_old.id)
        assert old_job_row["status"] == "running"
        assert old_job_row["restore_epoch"] == 1
        assert (
            rt.queue.heartbeat(
                claimed_old.id,
                "worker-old",
                60,
                claim_token=claimed_old.claim_token,
                fencing_token=claimed_old.fencing_token,
            )
            is None
        )
        with pytest.raises(JobOwnershipError):
            rt.queue.publish_and_complete(
                job_id=claimed_old.id,
                document_id=doc_id,
                worker_id="worker-old",
                claim_token=claimed_old.claim_token or "",
                fencing_token=claimed_old.fencing_token,
                generation_id="gen-linha-antiga",
                library_service=rt.library,
            )
        assert _persisted_job(backend, claimed_old.id)["restore_epoch"] == 1

        # Outbox antiga preservada, porém rejeitada com erro explícito e nunca publicada.
        # Uma nova intenção de outbox na época atual é publicável normalmente.
        new_outbox_cid = f"fin-restore-new-{uuid.uuid4().hex[:10]}"
        _create_outbox_row(backend, new_outbox_cid, "restore.fin02.new_event")
        new_outbox_row = backend.query(
            "SELECT restore_epoch FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": new_outbox_cid},
        )
        assert new_outbox_row and new_outbox_row[0]["restore_epoch"] == 2

        drained = rt.audit.drain_outbox()
        assert drained >= 1
        old_outbox_row = backend.query(
            "SELECT processed_at, last_error, attempts FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": old_outbox_cid},
        )
        assert old_outbox_row
        assert old_outbox_row[0]["processed_at"] is None
        assert "OUTBOX_RESTORE_EPOCH_MISMATCH" in str(old_outbox_row[0].get("last_error") or "")
        assert int(old_outbox_row[0].get("attempts") or 0) >= 1
        old_events = backend.query(
            "SELECT id FROM audit_event WHERE correlation_id = $cid;",
            {"cid": old_outbox_cid},
        )
        assert old_events == []
        new_events = backend.query(
            "SELECT id, action FROM audit_event WHERE action = 'restore.fin02.new_event' LIMIT 1;"
        )
        assert new_events and new_events[0]["action"] == "restore.fin02.new_event"
        new_outbox_after = backend.query(
            "SELECT processed_at FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": new_outbox_cid},
        )
        assert new_outbox_after and new_outbox_after[0]["processed_at"] is not None

        # Nova linha persiste após nova conexão/processo.
        backend.reset_connection()
        rt_restarted = _runtime(tmp_path, db, tag="restore_restart")
        backend2 = rt_restarted.backend
        assert backend2 is not None
        restarted_state = read_system_state(backend2)
        assert restarted_state["restore_epoch"] == 2
        assert restarted_state["maintenance_state"] == "normal"
        assert _persisted_job(backend2, new_job.id)["restore_epoch"] == 2
        assert _persisted_job(backend2, claimed_old.id)["restore_epoch"] == 1
        backend2.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
