"""Regressões de homologação FINAL-03 em SurrealDB real (Memory/RocksDB).

Cobre defeitos/garantias encontrados durante a homologação:
- Integridade de hash da auditoria com ``details`` contendo valores ``None``
  (removidos no round-trip do objeto SurrealDB e antes incluídos no hash).
- Reconciliação explícita e controlada de intenções restauradas de epoch anterior
  (jobs/outbox), sem publicação/reexecução automática e sem descarte silencioso.
- Concorrência de reconciliadores da outbox: publicação serializada por lease com
  fencing, sem dupla contagem, duplicação de eventos ou quebra da cadeia.
"""

from __future__ import annotations

import asyncio
import os
import socket
import uuid
from types import SimpleNamespace

import pytest

from open_notebook.backup.service import BackupManifest, BackupService
from open_notebook.database.async_migrate import (
    AsyncMigrationManager,
    AsyncMigrationRunner,
    MigrationStateError,
)
from open_notebook.database.maintenance import (
    MaintenanceStateConflict,
    leave_maintenance,
    list_restored_intent_candidates,
    reconcile_restored_intents,
)
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.processing.queue import JobStatus, ProcessingQueue
from open_notebook.security.audit import AuditLogger, AuditOutboxReconciler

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


async def _run_migrations(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-final03-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-final03-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()


async def _run_migrations_until(
    database: str, monkeypatch: pytest.MonkeyPatch, up_to: int
) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-final03-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-final03-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    mgr = AsyncMigrationManager()
    runner = AsyncMigrationRunner(
        up_migrations=mgr.up_migrations[:up_to],
        down_migrations=mgr.down_migrations[:up_to],
    )
    await runner.run_all()


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


def _create_outbox_row(backend: SurrealBackend, outbox_id: str, action: str) -> None:
    sql, params = AuditLogger.build_outbox_upsert(
        outbox_id=outbox_id,
        action=action,
        resource_type="system",
        outcome="success",
        actor_id="user:old",
        details={"nullable": None, "normal": "ok"},
    )
    backend.run_transaction(f"BEGIN TRANSACTION; {sql} COMMIT TRANSACTION;", params)


@pytest.mark.asyncio
async def test_final03_audit_details_with_none_roundtrip_keeps_chain_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_final03_audit_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)
        audit = AuditLogger(backend=backend)
        event = audit.record(
            action="final03.audit.nulls",
            resource_type="document",
            resource_id="document:null-details",
            outcome="success",
            actor_id="user:fin03",
            details={
                "target_library": "library:target",
                "target_folder": None,
                "nested": {"keep": 1, "drop": None},
                "list": [1, None, 2],
            },
        )
        stored = backend.query(
            "SELECT details, event_hash FROM audit_event WHERE id = $rid;",
            {"rid": to_record_id("audit_event", event.id)},
        )
        assert stored and stored[0]["event_hash"] == event.event_hash
        assert "target_folder" not in stored[0]["details"]
        assert "drop" not in stored[0]["details"]["nested"]
        assert stored[0]["details"]["list"] == [1, None, 2]
        verification = audit.verify_chain_full(persist_manual=False)
        assert verification["valid"] is True, verification
        assert verification["events_checked"] == 1
        assert verification["tail_hash"] == event.event_hash
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_final03_restore_intents_require_explicit_controlled_reconciliation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_final03_reconcile_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)
        queue = ProcessingQueue(backend=backend)
        audit = AuditLogger(backend=backend)
        old_job = queue.enqueue(
            job_type="ingest_document",
            document_id="document:fin03_reconcile",
            actor_id="user:old",
            idempotency_key="fin03-reconcile-old-job",
        )
        old_outbox_id = f"fin03-reconcile-old-outbox-{uuid.uuid4().hex[:8]}"
        _create_outbox_row(backend, old_outbox_id, "final03.reconcile.old_event")
        old_outbox_rid = f"audit_outbox:{old_outbox_id}"

        # Simula restore que cria nova linha temporal e manutenção obrigatória.
        service = BackupService(
            library_service=SimpleNamespace(file_objects_by_id={}, documents={}),  # type: ignore[arg-type]
            auth_service=SimpleNamespace(users={}),  # type: ignore[arg-type]
            audit=audit,
            backend=backend,
        )
        manifest = BackupManifest(database_dump_sha256="c" * 64)
        manifest.snapshot_id = manifest.backup_id
        manifest.manifest_sha256 = manifest.compute_manifest_hash()
        restore_exec = service.execute_post_restore_hardening(
            actor_id="user:fin03",
            backup_id=manifest.backup_id,
            manifest=manifest,
            tombstones=[],
            isolated_test=True,
        )
        assert restore_exec.restore_epoch == 2
        with pytest.raises(MaintenanceStateConflict):
            reconcile_restored_intents(backend, job_ids=[old_job.id])

        normal = leave_maintenance(backend, reason="final03-reconcile-validacao")
        assert normal["maintenance_state"] == "normal"
        # Sem reconciliação explícita, intenções antigas permanecem preservadas e bloqueadas.
        candidates = list_restored_intent_candidates(backend)
        assert candidates["eligible_job_count"] == 1
        assert candidates["eligible_outbox_count"] == 1
        assert queue.claim_next_job(
            worker_id="fin03-w", job_types=("ingest_document",), lease_seconds=30
        ) is None
        assert audit.drain_outbox() == 0
        old_job_row = backend.get_by_id(old_job.id, table="processing_job")
        assert old_job_row and old_job_row["restore_epoch"] == 1
        old_outbox_row = backend.query(
            "SELECT restore_epoch, processed_at, last_error FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": old_outbox_id},
        )
        assert old_outbox_row
        assert old_outbox_row[0]["restore_epoch"] == 1
        assert old_outbox_row[0]["processed_at"] is None
        assert "OUTBOX_RESTORE_EPOCH_MISMATCH" in str(old_outbox_row[0].get("last_error") or "")

        # Lote inválido (ID inexistente) é atômico: rejeita sem reconciliar o job válido.
        with pytest.raises(MaintenanceStateConflict):
            reconcile_restored_intents(
                backend,
                job_ids=[old_job.id],
                outbox_ids=["audit_outbox:inexistente"],
            )
        still_old_job = backend.get_by_id(old_job.id, table="processing_job")
        assert still_old_job is not None and still_old_job["restore_epoch"] == 1

        # Reconciliação explícita seleciona apenas os IDs e re-fenceia para epoch/revisão atuais.
        reconciled = reconcile_restored_intents(
            backend,
            job_ids=[old_job.id],
            outbox_ids=[old_outbox_rid],
            reason="final03-validacao-humana",
            actor_id="user:fin03",
        )
        assert reconciled["dry_run"] is False
        assert reconciled["jobs_reconciled"] == 1
        assert reconciled["outbox_reconciled"] == 1
        assert reconciled["restore_epoch"] == 2
        op_rev = reconciled["operation_revision"]
        assert op_rev > reconciled["previous_operation_revision"]
        reconciled_job = backend.get_by_id(old_job.id, table="processing_job")
        assert reconciled_job and reconciled_job["restore_epoch"] == 2
        assert reconciled_job["operation_revision"] == op_rev
        assert reconciled_job["status"] == "pending"
        assert reconciled_job.get("error_message") is None
        reconciled_outbox = backend.query(
            "SELECT restore_epoch, operation_revision, processed_at, attempts, last_error "
            "FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": old_outbox_id},
        )
        assert reconciled_outbox
        assert reconciled_outbox[0]["restore_epoch"] == 2
        assert reconciled_outbox[0]["operation_revision"] == op_rev
        assert reconciled_outbox[0]["processed_at"] is None
        assert reconciled_outbox[0].get("last_error") is None
        assert int(reconciled_outbox[0].get("attempts") or 0) == 0
        candidates_after = list_restored_intent_candidates(backend)
        assert candidates_after["eligible_job_count"] == 0
        assert candidates_after["eligible_outbox_count"] == 0

        # Após reconciliação controlada, o job pode ser reivindicado e a intenção publica.
        claimed = queue.claim_next_job(
            worker_id="fin03-reconcile-w",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert claimed is not None and claimed.id == old_job.id
        assert claimed.restore_epoch == 2
        assert claimed.status == JobStatus.RUNNING
        drained = audit.drain_outbox()
        assert drained >= 2  # intenção reconciliada + evento de auditoria da reconciliação
        published = backend.query(
            "SELECT action FROM audit_event WHERE correlation_id = $cid;",
            {"cid": old_outbox_id},
        )
        assert published and published[0]["action"] == "final03.reconcile.old_event"
        audit_events = audit.verify_chain_full(persist_manual=False)
        assert audit_events["valid"] is True, audit_events
        assert any(
            e.action == "restore.intents.reconcile" for e in audit.events
        )
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_final03_concurrent_outbox_reconcilers_do_not_double_count_or_duplicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_final03_outbox_race_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)
        audit_a = AuditLogger(backend=_backend(db))
        audit_b = AuditLogger(backend=_backend(db))
        for round_idx in range(3):
            outbox_ids = [
                f"fin03-race-{round_idx}-{idx}-{uuid.uuid4().hex[:8]}"
                for idx in range(4)
            ]
            for outbox_id in outbox_ids:
                _create_outbox_row(backend, outbox_id, "final03.race.event")
            rec_a = AuditOutboxReconciler(audit_a, owner=f"fin03-race-a-{round_idx}")
            rec_b = AuditOutboxReconciler(audit_b, owner=f"fin03-race-b-{round_idx}")
            count_a, count_b = await asyncio.gather(rec_a.run_once(), rec_b.run_once())
            assert sorted([count_a, count_b]) == [0, len(outbox_ids)], (count_a, count_b)
            rows = backend.query(
                "SELECT correlation_id, processed_at, event_id FROM audit_outbox "
                "WHERE correlation_id INSIDE $cids;",
                {"cids": outbox_ids},
            )
            assert len(rows) == len(outbox_ids)
            assert all(row["processed_at"] is not None for row in rows)
            assert all(row["event_id"] is not None for row in rows)
            events = backend.query(
                "SELECT correlation_id FROM audit_event WHERE correlation_id INSIDE $cids;",
                {"cids": outbox_ids},
            )
            assert sorted(str(e["correlation_id"]) for e in events) == sorted(outbox_ids)
            chain_check = audit_a.verify_chain_full(persist_manual=False)
            assert chain_check["valid"] is True, chain_check
        lock_row = backend.get_by_id("backup_lock:outbox_drain", table="backup_lock")
        assert lock_row is None or lock_row.get("lock_state") == "released"
        audit_a._backend.reset_connection()  # type: ignore[union-attr]
        audit_b._backend.reset_connection()  # type: ignore[union-attr]
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)

@pytest.mark.asyncio
async def test_final03_upgrade_v38_to_v39_backfills_legacy_rows_and_indexes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_final03_upg38_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations_until(db, monkeypatch, 38)
        backend = _backend(db)
        # Recria o schema real da imagem v38: system_state sem os campos introduzidos na 39.
        for field_name in (
            "operation_id",
            "operation_type",
            "fencing_token",
            "lease_until",
            "heartbeat_at",
            "operation_revision",
            "restore_epoch",
        ):
            backend.query(f"REMOVE FIELD IF EXISTS {field_name} ON TABLE system_state;")
        backend.query(
            "CREATE user:upg_u SET username = 'upg_u', full_name = 'Upg U', status = 'active';"
            "CREATE processing_job:upg_job SET job_type = 'ingest_document', "
            "document_id = 'document:upg', actor_id = 'user:upg_u', status = 'pending', "
            "idempotency_key = 'upg-job-38';"
        )
        backend.query(
            "CREATE audit_outbox:upg_legacy SET correlation_id = 'upg-legacy-38', "
            "action = 'groups.update', resource_type = 'group', resource_id = 'user_group:x', "
            "outcome = 'success', actor_id = 'user:upg_u', occurred_at = time::now(), "
            "created_at = time::now(), processed_at = NONE, attempts = 0;"
        )
        backend.query(
            "CREATE audit_event:upg_ev SET seq = 1, timestamp_utc = time::now(), "
            "action = 'upg.event', resource_type = 'system', resource_id = 'system', "
            "outcome = 'success', previous_hash = 'GENESIS', event_hash = 'legacy-hash';"
        )
        mgr = AsyncMigrationManager()
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 40
        st = backend.get_by_id("system_state:maintenance", table="system_state")
        assert st and st["state"] == "normal"
        outbox = backend.get_by_id("audit_outbox:upg_legacy", table="audit_outbox")
        assert outbox is not None
        assert outbox["operation_revision"] == 0 and outbox["restore_epoch"] == 1
        assert outbox["normalization_version"] == 0
        job = backend.get_by_id("processing_job:upg_job", table="processing_job")
        assert job is not None
        assert job["operation_revision"] == 0 and job["restore_epoch"] == 1
        assert job.get("pause_reason") is None
        event = backend.get_by_id("audit_event:upg_ev", table="audit_event")
        assert event is not None and event["hash_version"] == 1
        # Linhas legadas voltam a aceitar UPDATE após backfill (antes falhavam validação).
        backend.query("UPDATE audit_outbox:upg_legacy SET attempts = 1;")
        backend.query("UPDATE processing_job:upg_job SET priority = 4;")
        info = backend.query("INFO FOR TABLE audit_outbox;")
        info_text = str(info)
        assert "idx_audit_outbox_operation_revision" in info_text
        assert "idx_audit_outbox_restore_epoch" in info_text
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_final03_migration_active_lease_refuses_takeover_and_expired_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_final03_lease_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations_until(db, monkeypatch, 38)
        backend = _backend(db)
        for field_name in (
            "operation_id",
            "operation_type",
            "fencing_token",
            "lease_until",
            "heartbeat_at",
            "operation_revision",
            "restore_epoch",
        ):
            backend.query(f"REMOVE FIELD IF EXISTS {field_name} ON TABLE system_state;")
        backend.query(
            "UPSERT system_state:migration SET key = 'migration', state = 'migrating', "
            "target_version = 39, from_version = 38, schema_version = 38, owner = 'owner-ativo', "
            "details = { lease_until: (time::now() + 1h), fencing_token: 7, operation_id: 'op-ativa' }, "
            "updated_at = time::now();"
            "UPSERT system_state:maintenance SET key = 'maintenance', state = 'migrating', "
            "schema_version = 38, updated_at = time::now();"
        )
        mgr = AsyncMigrationManager()
        with pytest.raises(MigrationStateError) as active_exc:
            await mgr.run_migration_up()
        assert "lease vigente" in str(active_exc.value).lower()
        assert await mgr.get_current_version() == 38
        row_active = backend.get_by_id("system_state:migration", table="system_state")
        assert row_active and row_active["state"] == "migrating"
        assert row_active["owner"] == "owner-ativo"
        # Lease expirado: takeover permitido, nova fence monotônica e schema final íntegro.
        backend.query(
            "UPDATE system_state:migration SET details = { lease_until: (time::now() - 1h), "
            "fencing_token: 7, operation_id: 'op-ativa' };"
        )
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 40
        row_done = backend.get_by_id("system_state:migration", table="system_state")
        final_state = backend.get_by_id("system_state:maintenance", table="system_state")
        assert row_done and final_state
        assert row_done["state"] == "completed" and final_state["state"] == "normal"
        assert int(row_done["fencing_token"]) > 7
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
