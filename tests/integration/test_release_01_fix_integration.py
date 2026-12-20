"""Regressões RELEASE-01-FIX em SurrealDB real (Memory/RocksDB).

Cobre defeitos confirmados dos Grupos A–F que dependem de semântica real do banco:
- autorização transacional de status para operador não-superadmin;
- compatibilidade efetiva dos gates da fila em schema 38 (sem runtime row);
- persistência real de backup_record após migration 40 (round-trip/hash);
- drenagem obsoleta após leave não interrompe jobs reivindicados em normal;
- reconciliação vinculada à inspeção (epoch/revisão), preservação de jobs running
  e bloqueio transacional durante quiesce ativo;
- claim de recuperação de migration valida estado observado e não sobrescreve
  pré-marca concorrente (owner/fence/lease).
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import (
    PermissionCatalog,
    Role,
    RoleAssignment,
    ScopeType,
    UserStatus,
)
from open_notebook.database import async_migrate as am
from open_notebook.database.async_migrate import (
    AsyncMigrationManager,
    AsyncMigrationRunner,
    MigrationStateError,
)
from open_notebook.database.maintenance import (
    MaintenanceStateConflict,
    enter_full_maintenance,
    leave_maintenance,
    read_system_state,
    reconcile_restored_intents,
)
from open_notebook.database.repository import db_connection, repo_query
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.processing.queue import JobStatus, ProcessingQueue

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
        storage_root=str(tmp_path / f"vault_relfix_{tag}_{uuid.uuid4().hex[:8]}"),
        backend=_backend(database),
        persist=True,
    )


async def _run_migrations(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-relfix-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-relfix-teste-com-tamanho-2026")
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
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-relfix-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-relfix-teste-com-tamanho-2026")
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


def _create_user(rt: BucketOWSRuntime, username: str, full_name: str = "Usuario Release Fix"):
    return rt.auth.create_user(
        username=username,
        full_name=full_name,
        password="FraseSeguraDeIntegracao2026!",
        actor_id=None,
    )


def _assign_superadmin(rt: BucketOWSRuntime, user_id: str) -> None:
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=user_id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=user_id,
        ),
        actor_is_superadmin=True,
    )


@pytest.mark.asyncio
async def test_release01_set_user_status_authorized_and_unauthorized_persistent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_relfix_auth_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="auth")
        sup = _create_user(rt, "relfix_sup", "Sup Release Fix")
        _assign_superadmin(rt, sup.id)
        target = _create_user(rt, "relfix_target", "Alvo Release Fix")
        target2 = _create_user(rt, "relfix_target2", "Alvo Dois Release Fix")
        operator = _create_user(rt, "relfix_operator", "Operador Release Fix")

        role = Role(
            id="role:relfix_operator",
            name="Operador de status",
            description="",
            permissions={PermissionCatalog.USERS_DISABLE},
            applicable_scopes={ScopeType.SYSTEM},
        )
        rt.pdp.add_role(role)
        rt.pdp.assign_role(
            RoleAssignment(
                subject_type="user",
                subject_id=operator.id,
                role_id=role.id,
                granted_by=sup.id,
            ),
            actor_is_superadmin=True,
        )

        # Autorizado (não-superadmin): não pode haver negação residual após autorizar.
        updated = rt.auth.set_user_status(
            target.id,
            UserStatus.BLOCKED,
            actor_id=operator.id,
            required_permission=PermissionCatalog.USERS_DISABLE,
        )
        assert updated.status == UserStatus.BLOCKED
        row = rt.backend.get_by_id(target.id, table="user") if rt.backend else None
        assert row and row["status"] == "blocked"

        # Não autorizado continua negado por padrão, sem alterar o usuário.
        with pytest.raises(PermissionError):
            rt.auth.set_user_status(
                target2.id,
                UserStatus.BLOCKED,
                actor_id=target2.id,
                required_permission=PermissionCatalog.USERS_DISABLE,
            )
        row2 = rt.backend.get_by_id(target2.id, table="user") if rt.backend else None
        assert row2 and row2["status"] == "active"
        rt.backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release01_schema38_queue_gates_work_without_runtime_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import datetime, timedelta, timezone

    db = f"bucketows_relfix_s38_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations_until(db, monkeypatch, 38)
        backend = _backend(db)
        # Replica o schema 38 real: a linha de autoridade runtime só nasce na migration 39.
        backend.query("DELETE system_state:runtime;")
        queue = ProcessingQueue(backend=backend)
        assert backend.get_by_id("system_state:runtime", table="system_state") is None
        job = queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_schema38",
            actor_id="user:relfix",
            idempotency_key="relfix-schema38-job",
        )
        assert job.status == JobStatus.PENDING
        row = backend.get_by_id(job.id, table="processing_job")
        assert row and row["status"] == "pending"
        claimed = queue.claim_next_job(
            worker_id="relfix-w38",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert claimed is not None and claimed.id == job.id
        assert claimed.status == JobStatus.RUNNING
        heartbeat = queue.heartbeat(
            claimed.id,
            "relfix-w38",
            lease_seconds=30,
            claim_token=claimed.claim_token,
            fencing_token=claimed.fencing_token,
        )
        assert heartbeat is not None and heartbeat.status == JobStatus.RUNNING
        cancelled = queue.cancel_owned(
            claimed.id,
            worker_id="relfix-w38",
            claim_token=claimed.claim_token or "",
            fencing_token=claimed.fencing_token,
        )
        assert cancelled.status == JobStatus.CANCELLED

        # Recuperação em schema 38 (sem system_state:runtime) também funciona.
        job2 = queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_schema38_recover",
            actor_id="user:relfix",
            idempotency_key="relfix-schema38-recover",
        )
        claimed2 = queue.claim_next_job(
            worker_id="relfix-w38-old",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert claimed2 is not None and claimed2.id == job2.id
        backend.query(
            "UPDATE $rid SET lease_until = $past, worker_id = NONE WHERE id = $rid;",
            {
                "rid": to_record_id("processing_job", job2.id),
                "past": datetime.now(timezone.utc) - timedelta(seconds=5),
            },
        )
        recovered = queue.recover_interrupted_on_startup(only_expired_leases=True)
        assert recovered == 1
        recovered_row = backend.get_by_id(job2.id, table="processing_job")
        assert recovered_row and recovered_row["status"] == "pending"
        assert recovered_row["error_message"] == "recovered_after_lease_expiry"
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release01_migration40_persists_backup_record_fields_and_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_relfix_bkp_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="bkp")
        backend = rt.backend
        assert backend is not None
        lease = rt.acquire_backup_quiesce_lease(holder="relfix-backup", ttl_seconds=60)
        try:
            manifest = rt.backup.create_consistent_manifest(
                actor_id="user:relfix", database_snapshot_bytes=b"dump-relfix-migration40"
            )
            assert manifest.consistent is True
            assert manifest.quiesce_coordinated is True
            assert manifest.quiesce_fencing_token == lease.fencing_token
            assert manifest.restore_epoch == 1
            row = backend.query(
                "SELECT consistent, quiesce_coordinated, quiesce_fencing_token, restore_epoch, "
                "manifest_sha256 FROM backup_record WHERE backup_id = $bid LIMIT 1;",
                {"bid": manifest.backup_id},
            )
            assert row
            assert row[0]["consistent"] is True
            assert row[0]["quiesce_coordinated"] is True
            assert row[0]["quiesce_fencing_token"] == lease.fencing_token
            assert row[0]["restore_epoch"] == 1
            assert row[0]["manifest_sha256"] == manifest.manifest_sha256
            reloaded = rt.backup.manifests.get(manifest.backup_id)
            assert reloaded is not None
            assert reloaded.consistent is True
            assert reloaded.quiesce_coordinated is True
            assert reloaded.quiesce_fencing_token == lease.fencing_token
            assert reloaded.restore_epoch == 1
            assert rt.backup.verify_manifest(reloaded) is True
        finally:
            rt.release_backup_quiesce(
                holder="relfix-backup",
                owner_token=lease.owner_token,
                fencing_token=lease.fencing_token,
            )
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release01_stale_drain_after_leave_does_not_interrupt_new_running_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_relfix_drain_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="drain")
        backend = rt.backend
        assert backend is not None
        old_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_old",
            actor_id="user:relfix",
            idempotency_key="relfix-old-running",
        )
        old_claimed = rt.queue.claim_next_job(
            worker_id="relfix-old-worker",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert old_claimed is not None and old_claimed.id == old_job.id

        drain_backend = _backend(db)
        drain_result: dict[str, Any] = {}

        def _run_stale_drain() -> None:
            try:
                enter_full_maintenance(
                    drain_backend, reason="relfix-stale-drain", timeout_seconds=0.45
                )
                drain_result["outcome"] = "unexpected-success"
            except BaseException as exc:  # noqa: BLE001 - captura para asserção na thread
                drain_result["outcome"] = type(exc).__name__
                drain_result["error"] = exc

        thread = threading.Thread(target=_run_stale_drain, daemon=True)
        thread.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if read_system_state(backend)["maintenance_state"] == "draining":
                break
            time.sleep(0.01)
        else:
            raise AssertionError("Drenagem não entrou em draining dentro do prazo.")
        assert leave_maintenance(backend, reason="relfix-liberar-normal")["maintenance_state"] == "normal"

        new_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_new",
            actor_id="user:relfix",
            idempotency_key="relfix-new-running",
        )
        new_claimed = rt.queue.claim_next_job(
            worker_id="relfix-new-worker",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert new_claimed is not None and new_claimed.id == new_job.id
        thread.join(timeout=3.0)
        assert not thread.is_alive()
        assert drain_result.get("outcome") == "MaintenanceStateConflict", drain_result
        new_row = backend.get_by_id(new_job.id, table="processing_job")
        assert new_row and new_row["status"] == "running"
        assert new_row["worker_id"] == "relfix-new-worker"
        assert new_row["claim_token"]
        assert new_row["lease_until"] is not None
        drain_backend.reset_connection()
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release01_reconcile_binds_inspection_preserves_running_and_blocks_quiesce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_relfix_rec_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="rec")
        backend = rt.backend
        assert backend is not None
        old_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_rec",
            actor_id="user:old",
            idempotency_key="relfix-rec-old",
        )
        # Simula snapshot restaurado em epoch 2 preservando o job antigo em epoch 1.
        backend.query("UPDATE system_state:runtime SET restore_epoch = 2;")
        current_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_rec_current",
            actor_id="user:new",
            idempotency_key="relfix-rec-current",
        )
        claimed_current = rt.queue.claim_next_job(
            worker_id="relfix-current-worker",
            job_types=("ingest_document",),
            lease_seconds=60,
        )
        assert claimed_current is not None and claimed_current.id == current_job.id
        state = read_system_state(backend)
        assert state["restore_epoch"] == 2
        observed_rev = int(state["operation_revision"])

        with pytest.raises(MaintenanceStateConflict):
            reconcile_restored_intents(
                backend,
                job_ids=[old_job.id],
                expected_restore_epoch=1,
                expected_operation_revision=observed_rev,
            )
        with pytest.raises(MaintenanceStateConflict):
            reconcile_restored_intents(
                backend,
                job_ids=[old_job.id],
                expected_restore_epoch=2,
                expected_operation_revision=observed_rev - 1,
            )
        assert int(read_system_state(backend)["operation_revision"]) == observed_rev

        lease = rt.acquire_backup_quiesce_lease(holder="relfix-reconcile", ttl_seconds=60)
        from open_notebook.database import maintenance as maintenance_mod

        # Força a validação transacional (remove apenas o pré-check otimista externo).
        with monkeypatch.context() as mp:
            mp.setattr(maintenance_mod, "_backup_quiesce_active", lambda _b: False)
            try:
                with pytest.raises(MaintenanceStateConflict, match="[Bb]ackup|quiesce"):
                    reconcile_restored_intents(
                        backend,
                        job_ids=[old_job.id],
                        expected_restore_epoch=2,
                        expected_operation_revision=observed_rev,
                    )
            finally:
                rt.release_backup_quiesce(
                    holder="relfix-reconcile",
                    owner_token=lease.owner_token,
                    fencing_token=lease.fencing_token,
                )
        assert int(read_system_state(backend)["operation_revision"]) == observed_rev
        old_before = backend.get_by_id(old_job.id, table="processing_job")
        assert old_before and old_before["restore_epoch"] == 1

        reconciled = reconcile_restored_intents(
            backend,
            job_ids=[old_job.id],
            expected_restore_epoch=2,
            expected_operation_revision=observed_rev,
        )
        assert reconciled["jobs_reconciled"] == 1
        assert reconciled["operation_revision"] == observed_rev + 1
        old_after = backend.get_by_id(old_job.id, table="processing_job")
        assert old_after and old_after["restore_epoch"] == 2
        current_after = backend.get_by_id(current_job.id, table="processing_job")
        assert current_after and current_after["status"] == "running"
        assert current_after["operation_revision"] == observed_rev + 1
        assert current_after["worker_id"] == "relfix-current-worker"
        assert current_after["claim_token"] == claimed_current.claim_token
        # Heartbeat continua válido para o job que já estava em execução.
        renewed = rt.queue.heartbeat(
            current_job.id,
            "relfix-current-worker",
            60,
            claim_token=claimed_current.claim_token,
            fencing_token=claimed_current.fencing_token,
        )
        assert renewed is not None
        completed = rt.queue.complete(
            current_job.id,
            worker_id="relfix-current-worker",
            claim_token=claimed_current.claim_token,
            fencing_token=claimed_current.fencing_token,
        )
        assert completed.status == JobStatus.COMPLETED
        # Reaplicar a mesma inspeção obsoleta é rejeitado (revisão mudou).
        with pytest.raises(MaintenanceStateConflict):
            reconcile_restored_intents(
                backend,
                job_ids=[old_job.id],
                expected_restore_epoch=2,
                expected_operation_revision=observed_rev,
            )
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release01_upload_admission_rejection_compensates_persistent_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.vault.library import LibraryKind

    db = f"bucketows_relfix_upl_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="upload_persist")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "relfix_upl_sup", "Superadmin Upload Rollback")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id,
            name="Lib rollback persistente",
            kind=LibraryKind.PRIVATE,
        )
        doc, _verdict = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="rollback-persist.txt",
            content=b"conteudo de upload para compensacao persistente",
        )
        assert doc.current_version_id
        version = rt.library.versions[doc.current_version_id]
        fobj = rt.library.file_objects_by_id[version.file_object_id]
        assert int(fobj.ref_count) == 1
        assert backend.get_by_id(doc.id, table="document") is not None

        # Compensação persistente (mesma rotina chamada pelo router ao rejeitar admissão).
        rt.library.rollback_uploaded_document(
            document_id=doc.id,
            version_id=version.id,
        )
        assert backend.get_by_id(doc.id, table="document") is None
        assert backend.get_by_id(version.id, table="document_version") is None
        fobj_after = backend.get_by_id(fobj.id, table="file_object")
        assert fobj_after and int(fobj_after["ref_count"]) == 0
        assert fobj_after["quarantine_status"] == "pending_delete"
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release01_migration_recovery_claim_does_not_overwrite_concurrent_premark(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_relfix_migrace_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations_until(db, monkeypatch, 38)
        backend = _backend(db)
        backend.query(
            "UPSERT system_state:migration SET key = 'migration', state = 'recovery_required', "
            "schema_version = 38, owner = 'old-owner', "
            "details = { fencing_token: 2, lease_until: time::now() - 1h, operation_id: 'old-op' }, "
            "updated_at = time::now(); "
            "UPSERT system_state:maintenance SET key = 'maintenance', state = 'recovery_required', "
            "schema_version = 38, updated_at = time::now();"
        )

        claim_paused = asyncio.Event()
        resume_claim = asyncio.Event()
        original_raw_values = am._raw_values
        intercepted = {"done": False}

        async def _wrapped_raw_values(connection: Any, sql: str, params: Any = None) -> Any:
            if (
                not intercepted["done"]
                and "LET $mig = (SELECT owner, state, details, version FROM system_state:migration LIMIT 1);"
                in sql
            ):
                intercepted["done"] = True
                claim_paused.set()
                await resume_claim.wait()
            return await original_raw_values(connection, sql, params)

        monkeypatch.setattr(am, "_raw_values", _wrapped_raw_values)
        mgr = AsyncMigrationManager()
        task = asyncio.create_task(mgr.run_migration_up())
        await asyncio.wait_for(claim_paused.wait(), timeout=5.0)
        # Outro migrador adquire a pré-marca entre a leitura e o claim atrasado.
        async with db_connection() as other_conn:
            await am._raw_values(
                other_conn,
                am._premark_sql(39, 38, "other-owner"),
                {"owner": "other-owner"},
            )
        resume_claim.set()
        with pytest.raises(MigrationStateError, match="mudou antes do claim"):
            await asyncio.wait_for(task, timeout=5.0)

        mig_row = backend.get_by_id("system_state:migration", table="system_state")
        assert mig_row is not None
        assert mig_row["owner"] == "other-owner"
        assert mig_row["state"] == "migrating"
        assert int((mig_row.get("details") or {}).get("fencing_token") or 0) == 3
        assert mig_row.get("details", {}).get("lease_until") is not None
        # O claim antigo não removeu o lease vigente do migrador concorrente.
        assert am._lease_is_active(
            (mig_row.get("details") or {}).get("lease_until")
        ) is True
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
