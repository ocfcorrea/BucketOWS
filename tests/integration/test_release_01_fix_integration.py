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
    _interrupt_jobs_past_drain_deadline,
    enter_full_maintenance,
    enter_maintenance,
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
        interrupt_ready = threading.Event()
        allow_interrupt = threading.Event()
        paused = {"hit": False}
        from open_notebook.database import maintenance as maintenance_mod

        original_run_tx = maintenance_mod._run_tx_with_conflict_retry

        def _paused_run_tx(*args: Any, **kwargs: Any) -> Any:
            sql_arg = args[1] if len(args) > 1 else kwargs.get("sql", "")
            if "DRAIN_AUTHORITY_LOST" in str(sql_arg) and not paused["hit"]:
                paused["hit"] = True
                interrupt_ready.set()
                if not allow_interrupt.wait(timeout=10.0):
                    raise AssertionError("Teste não liberou a tentativa de interrupção a tempo.")
            return original_run_tx(*args, **kwargs)

        monkeypatch.setattr(maintenance_mod, "_run_tx_with_conflict_retry", _paused_run_tx)

        def _run_stale_drain() -> None:
            try:
                enter_full_maintenance(
                    drain_backend, reason="relfix-stale-drain", timeout_seconds=0.0
                )
                drain_result["outcome"] = "unexpected-success"
            except BaseException as exc:  # noqa: BLE001 - captura para asserção na thread
                drain_result["outcome"] = type(exc).__name__
                drain_result["error"] = exc

        thread = threading.Thread(target=_run_stale_drain, daemon=True)
        thread.start()
        # Sincronização determinística: pausa a interrupção antes da validação de autoridade.
        assert interrupt_ready.wait(timeout=10.0), "Tentativa de interrupção não chegou ao ponto de pausa."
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
        allow_interrupt.set()
        thread.join(timeout=10.0)
        assert not thread.is_alive()
        assert paused["hit"] is True
        assert drain_result.get("outcome") == "MaintenanceStateConflict", drain_result
        new_row = backend.get_by_id(new_job.id, table="processing_job")
        assert new_row and new_row["status"] == "running"
        assert new_row["worker_id"] == "relfix-new-worker"
        assert new_row["claim_token"]
        assert new_row["lease_until"] is not None
        old_row = backend.get_by_id(old_job.id, table="processing_job")
        assert old_row and old_row["status"] == "running"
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
        # Claim obsoleto no MESMO epoch: será invalidado pelo avanço de revisão abaixo.
        stale_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id="document:relfix_rec_stale",
            actor_id="user:stale",
            idempotency_key="relfix-rec-stale",
        )
        stale_claimed = rt.queue.claim_next_job(
            worker_id="relfix-stale-worker",
            job_types=("ingest_document",),
            lease_seconds=60,
        )
        assert stale_claimed is not None and stale_claimed.id == stale_job.id
        enter_maintenance(backend, reason="cr28-03-bump-revision")
        leave_maintenance(backend, reason="cr28-03-bump-revision")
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
        from open_notebook.processing.queue import JobOwnershipError

        stale_before = backend.get_by_id(stale_job.id, table="processing_job")
        assert stale_before and stale_before["status"] == "running"
        assert int(stale_before.get("operation_revision") or 0) < observed_rev
        assert (
            rt.queue.heartbeat(
                stale_job.id,
                "relfix-stale-worker",
                60,
                claim_token=stale_claimed.claim_token,
                fencing_token=stale_claimed.fencing_token,
            )
            is None
        )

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
        # CR28-03: claim já invalidado no mesmo epoch NÃO recupera autoridade na reconciliação.
        stale_after = backend.get_by_id(stale_job.id, table="processing_job")
        assert stale_after and stale_after["status"] == "running"
        assert int(stale_after.get("operation_revision") or 0) < observed_rev
        assert (
            rt.queue.heartbeat(
                stale_job.id,
                "relfix-stale-worker",
                60,
                claim_token=stale_claimed.claim_token,
                fencing_token=stale_claimed.fencing_token,
            )
            is None
        )
        with pytest.raises(JobOwnershipError):
            rt.queue.complete(
                stale_job.id,
                worker_id="relfix-stale-worker",
                claim_token=stale_claimed.claim_token,
                fencing_token=stale_claimed.fencing_token,
            )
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


async def _run_real_schema38(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncMigrationManager:
    """Aplica migrations 1..36 e 37/38 publicadas via SQL bruto (estrutura histórica real).

    Evita `_ensure_control_schema`, que adiciona campos de schema 39 a `system_state`.
    """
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
    await AsyncMigrationRunner(
        mgr.up_migrations[:36], mgr.down_migrations[:36]
    ).run_all()
    for version in (37, 38):
        await mgr.up_migrations[version - 1].run(bump=True, strict=True)
    return mgr


@pytest.mark.asyncio
async def test_cr28_01_migration40_backfills_legacy_backups_and_preserves_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_cr28_mig40_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations_until(db, monkeypatch, 39)
        backend = _backend(db)
        legacy_sql = (
            "CREATE {rid} SET backup_id = $bid, snapshot_id = $bid, manifest_sha256 = $sha, "
            "status = 'completed', timestamp_utc = '2026-01-01T00:00:00+00:00', "
            "app_version = '1.0.0-bucketows', schema_version = 39, key_id = 'k1', "
            "database_dump_sha256 = $dump, document_count = $docs, user_count = $users, "
            "encrypted = true, file_hashes = {{}};"
        )
        for idx, (docs, users, sha, dump) in enumerate(
            ((2, 3, "legacy-sha-a", "a" * 64), (5, 7, "legacy-sha-b", "b" * 64)), start=1
        ):
            backend.query(
                legacy_sql.format(rid=f"backup_record:legacy_cr28_{idx}"),
                {
                    "bid": f"backup_record:legacy_cr28_{idx}",
                    "sha": sha,
                    "dump": dump,
                    "docs": docs,
                    "users": users,
                },
            )
        info_before = backend.query("INFO FOR TABLE backup_record;")
        fields_before = info_before[0].get("fields", {}) if info_before else {}
        assert "consistent" not in fields_before
        assert "quiesce_coordinated" not in fields_before

        mgr = AsyncMigrationManager()
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 40
        state = read_system_state(backend)
        assert state["maintenance_state"] == "normal"
        assert state["migration_state"] == "completed"
        rows = backend.query("SELECT * FROM backup_record ORDER BY backup_id;")
        by_id = {str(row["id"]): row for row in rows}
        for idx, (docs, users, sha, dump) in enumerate(
            ((2, 3, "legacy-sha-a", "a" * 64), (5, 7, "legacy-sha-b", "b" * 64)), start=1
        ):
            row = by_id[f"backup_record:legacy_cr28_{idx}"]
            assert row["consistent"] is False
            assert row["quiesce_coordinated"] is False
            assert int(row["restore_epoch"]) == 1
            assert row.get("quiesce_fencing_token") is None
            assert row["manifest_sha256"] == sha
            assert row["database_dump_sha256"] == dump
            assert int(row["document_count"]) == docs
            assert int(row["user_count"]) == users
        info_after = backend.query("INFO FOR TABLE backup_record;")
        fields_after = info_after[0].get("fields", {}) if info_after else {}
        assert "TYPE bool" in str(fields_after.get("consistent", ""))
        assert "TYPE bool" in str(fields_after.get("quiesce_coordinated", ""))
        assert "TYPE int" in str(fields_after.get("restore_epoch", ""))

        # Banco já em 40 / reaplicação explícita: valores válidos existentes são preservados.
        backend.query(
            "CREATE backup_record:existing_cr28 SET backup_id = 'backup_record:existing_cr28', "
            "snapshot_id = 'backup_record:existing_cr28', manifest_sha256 = 'existing-sha', "
            "status = 'completed', timestamp_utc = '2026-02-01T00:00:00+00:00', "
            "app_version = '1.0.0-bucketows', schema_version = 40, key_id = 'k1', "
            "database_dump_sha256 = 'c', document_count = 1, user_count = 1, encrypted = true, "
            "consistent = true, quiesce_coordinated = true, quiesce_fencing_token = 7, restore_epoch = 9;"
        )
        await mgr.up_migrations[39].run(bump=False, strict=True)
        existing = backend.get_by_id("backup_record:existing_cr28", table="backup_record")
        assert existing is not None
        assert existing["consistent"] is True
        assert existing["quiesce_coordinated"] is True
        assert int(existing["quiesce_fencing_token"]) == 7
        assert int(existing["restore_epoch"]) == 9
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)

    # Operação interrompida em recovery_required (lease expirado) recupera e conclui a 40.
    db_recovery = f"bucketows_cr28_mig40rec_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations_until(db_recovery, monkeypatch, 39)
        backend = _backend(db_recovery)
        backend.query(
            "CREATE backup_record:legacy_cr28_rec SET backup_id = 'backup_record:legacy_cr28_rec', "
            "snapshot_id = 'backup_record:legacy_cr28_rec', manifest_sha256 = 'rec-sha', "
            "status = 'completed', timestamp_utc = '2026-01-01T00:00:00+00:00', "
            "app_version = '1.0.0-bucketows', schema_version = 39, key_id = 'k1', "
            "database_dump_sha256 = 'd', document_count = 0, user_count = 0, encrypted = true;"
        )
        backend.query(
            "UPSERT system_state:migration SET key = 'migration', state = 'recovery_required', "
            "schema_version = 39, owner = 'old-owner', "
            "details = { fencing_token: 3, lease_until: time::now() - 1h, operation_id: 'old-op' }, "
            "updated_at = time::now(); "
            "UPSERT system_state:maintenance SET key = 'maintenance', state = 'recovery_required', "
            "schema_version = 39, updated_at = time::now();"
        )
        mgr = AsyncMigrationManager()
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 40
        state = read_system_state(backend)
        assert state["maintenance_state"] == "normal"
        assert state["migration_state"] == "completed"
        row = backend.get_by_id("backup_record:legacy_cr28_rec", table="backup_record")
        assert row is not None
        assert row["consistent"] is False
        assert row["quiesce_coordinated"] is False
        assert int(row["restore_epoch"]) == 1
        backend.reset_connection()
    finally:
        await _drop_database(db_recovery, monkeypatch)


@pytest.mark.asyncio
async def test_cr28_02_upload_admission_indeterminate_preserves_and_reconciles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.processing.queue import (
        JobAdmissionBlockedError,
        JobAdmissionIndeterminateError,
    )
    from open_notebook.vault.library import LibraryKind, VaultIntegrityError

    db = f"bucketows_cr28_upload_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="cr28_upload")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "cr28_up_sup", "Superadmin CR28 Upload")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib CR28 Upload", kind=LibraryKind.PRIVATE
        )

        # 1. Rejeição anterior ao commit: admissão bloqueada por manutenção, sem job.
        doc1, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="cr28_rejeitado.txt",
            content=b"conteudo rejeitado antes do commit",
        )
        assert doc1.current_version_id
        version1 = rt.library.versions[doc1.current_version_id]
        fobj1 = rt.library.file_objects_by_id[version1.file_object_id]
        idem1 = f"ingest_document:{doc1.id}:{version1.id}"
        enter_maintenance(backend, reason="cr28-02-bloqueio")
        with pytest.raises(JobAdmissionBlockedError):
            rt.queue.enqueue(
                job_type="ingest_document",
                document_id=doc1.id,
                document_version_id=version1.id,
                actor_id=sup.id,
                idempotency_key=idem1,
            )
        assert not rt.queue.has_job_for_upload(
            document_id=doc1.id, document_version_id=version1.id, idempotency_key=idem1
        )
        assert backend.get_by_id(doc1.id, table="document") is not None
        rt.library.rollback_uploaded_document(
            document_id=doc1.id,
            version_id=version1.id,
            processing_queue=rt.queue,
            idempotency_key=idem1,
        )
        assert backend.get_by_id(doc1.id, table="document") is None
        assert backend.get_by_id(version1.id, table="document_version") is None
        fobj1_after = backend.get_by_id(fobj1.id, table="file_object")
        assert fobj1_after and int(fobj1_after["ref_count"]) == 0
        assert fobj1_after["quarantine_status"] == "pending_delete"
        leave_maintenance(backend, reason="cr28-02-normal")

        # 2. Resposta perdida APÓS commit confirmado: preservar tudo e reconciliar idempotente.
        doc2, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="cr28_pos_commit.txt",
            content=b"conteudo admitido com resposta perdida apos commit",
        )
        assert doc2.current_version_id
        version2 = rt.library.versions[doc2.current_version_id]
        fobj2 = rt.library.file_objects_by_id[version2.file_object_id]
        idem2 = f"ingest_document:{doc2.id}:{version2.id}"
        original_run_transaction = backend.run_transaction
        lost = {"after_commit": False}

        def _lose_after_commit(sql: str, params: Any = None) -> Any:
            result = original_run_transaction(sql, params)
            if (
                not lost["after_commit"]
                and "ADMISSION_BLOCKED_MAINTENANCE" in sql
                and "UPSERT $rid CONTENT $data" in sql
            ):
                lost["after_commit"] = True
                raise ConnectionError("resposta perdida após commit confirmado")
            return result

        monkeypatch.setattr(backend, "run_transaction", _lose_after_commit)
        with pytest.raises(JobAdmissionIndeterminateError):
            rt.queue.enqueue(
                job_type="ingest_document",
                document_id=doc2.id,
                document_version_id=version2.id,
                actor_id=sup.id,
                idempotency_key=idem2,
            )
        monkeypatch.setattr(backend, "run_transaction", original_run_transaction)
        assert lost["after_commit"] is True
        assert rt.queue.has_job_for_upload(
            document_id=doc2.id, document_version_id=version2.id, idempotency_key=idem2
        )
        assert backend.get_by_id(doc2.id, table="document") is not None
        assert backend.get_by_id(version2.id, table="document_version") is not None
        # Compensação atômica recusa apagar quando o job correspondente existe.
        with pytest.raises(VaultIntegrityError):
            rt.library.rollback_uploaded_document(
                document_id=doc2.id,
                version_id=version2.id,
                processing_queue=rt.queue,
                idempotency_key=idem2,
            )
        assert backend.get_by_id(doc2.id, table="document") is not None
        assert backend.get_by_id(version2.id, table="document_version") is not None
        fobj2_after = backend.get_by_id(fobj2.id, table="file_object")
        assert fobj2_after and int(fobj2_after["ref_count"]) == 1
        reconciled2 = rt.queue.reconcile_upload_admission(
            job_type="ingest_document",
            document_id=doc2.id,
            document_version_id=version2.id,
            actor_id=sup.id,
            idempotency_key=idem2,
        )
        assert reconciled2.document_id == doc2.id
        count2 = backend.query(
            "SELECT count() AS c FROM processing_job WHERE document_id = $doc GROUP ALL;",
            {"doc": doc2.id},
        )
        assert count2 and int(count2[0]["c"]) == 1
        reconciled2_again = rt.queue.reconcile_upload_admission(
            job_type="ingest_document",
            document_id=doc2.id,
            document_version_id=version2.id,
            actor_id=sup.id,
            idempotency_key=idem2,
        )
        assert reconciled2_again.id == reconciled2.id

        # 3. Resposta perdida ANTES do commit: preservar e reconciliar criando job uma única vez.
        doc3, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="cr28_antes_commit.txt",
            content=b"conteudo sem commit por perda de conexao antes do envio",
        )
        assert doc3.current_version_id
        version3 = rt.library.versions[doc3.current_version_id]
        idem3 = f"ingest_document:{doc3.id}:{version3.id}"
        lost_before = {"hit": False}

        def _lose_before_commit(sql: str, params: Any = None) -> Any:
            if (
                not lost_before["hit"]
                and "ADMISSION_BLOCKED_MAINTENANCE" in sql
                and "UPSERT $rid CONTENT $data" in sql
            ):
                lost_before["hit"] = True
                raise ConnectionError("conexão perdida antes do commit")
            return original_run_transaction(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lose_before_commit)
        with pytest.raises(JobAdmissionIndeterminateError):
            rt.queue.enqueue(
                job_type="ingest_document",
                document_id=doc3.id,
                document_version_id=version3.id,
                actor_id=sup.id,
                idempotency_key=idem3,
            )
        monkeypatch.setattr(backend, "run_transaction", original_run_transaction)
        assert lost_before["hit"] is True
        assert not rt.queue.has_job_for_upload(
            document_id=doc3.id, document_version_id=version3.id, idempotency_key=idem3
        )
        assert backend.get_by_id(doc3.id, table="document") is not None
        reconciled3 = rt.queue.reconcile_upload_admission(
            job_type="ingest_document",
            document_id=doc3.id,
            document_version_id=version3.id,
            actor_id=sup.id,
            idempotency_key=idem3,
        )
        assert reconciled3.document_id == doc3.id
        assert reconciled3.status == JobStatus.PENDING
        reconciled3_again = rt.queue.reconcile_upload_admission(
            job_type="ingest_document",
            document_id=doc3.id,
            document_version_id=version3.id,
            actor_id=sup.id,
            idempotency_key=idem3,
        )
        assert reconciled3_again.id == reconciled3.id
        count3 = backend.query(
            "SELECT count() AS c FROM processing_job WHERE document_id = $doc GROUP ALL;",
            {"doc": doc3.id},
        )
        assert count3 and int(count3[0]["c"]) == 1
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr28_04_real_schema38_deadline_interrupts_and_schema40_guard_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_cr28_s38_{uuid.uuid4().hex[:8]}"
    try:
        await _run_real_schema38(db, monkeypatch)
        backend = _backend(db)
        info = backend.query("INFO FOR TABLE system_state;")
        fields = info[0].get("fields", {}) if info else {}
        assert "operation_revision" not in fields
        assert "restore_epoch" not in fields
        assert backend.get_by_id("system_state:runtime", table="system_state") is None

        queue = ProcessingQueue(backend=backend)
        job = queue.enqueue(
            job_type="ingest_document",
            document_id="document:cr28_schema38",
            actor_id="user:cr28",
            idempotency_key="cr28-schema38-job",
        )
        claimed = queue.claim_next_job(
            worker_id="cr28-schema38-worker",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert claimed is not None and claimed.id == job.id
        state = enter_full_maintenance(
            backend, reason="cr28-04-schema38", timeout_seconds=0.0
        )
        assert state["maintenance_state"] == "maintenance"
        row = backend.get_by_id(job.id, table="processing_job")
        assert row is not None
        assert row["status"] == "pending"
        assert row["error_message"] == "drain_deadline_exceeded"
        assert row.get("worker_id") is None

        # Schema 40 preserva guarda estrita: runtime ausente -> autoridade indisponível.
        mgr = AsyncMigrationManager()
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 40
        backend.query("DELETE system_state:runtime;")
        with pytest.raises(MaintenanceStateConflict):
            _interrupt_jobs_past_drain_deadline(
                backend,
                expected_operation_id="",
                expected_fence=0,
                expected_operation_revision=0,
            )
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr28_06_audit_persisted_execution_identity_survives_reload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from open_notebook.security.audit import AuditLogger

    db = f"bucketows_cr28_audit_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)
        audit = AuditLogger(backend=backend)
        audit.record(
            action="cr28.audit.event",
            resource_type="system",
            outcome="success",
            actor_id="user:cr28",
        )
        result = audit.verify_chain_full(actor_id="user:cr28")
        assert result["valid"] is True
        assert result["persisted"] is True
        assert isinstance(result["run_id"], str) and result["run_id"].startswith("run_")
        assert isinstance(result["generation"], int) and result["generation"] >= 1
        report_after = audit.integrity_report()
        assert report_after["outbox"]["available"] is True
        assert report_after["outbox"]["pending_count"] == 0

        reloaded = AuditLogger(backend=_backend(db))
        loaded = reloaded.get_chain_verification()
        assert loaded is not None
        assert loaded["valid"] is True
        assert loaded["persisted"] is True
        assert loaded["run_id"] == result["run_id"]
        assert loaded["generation"] == result["generation"]
        report = reloaded.integrity_report()
        assert report["chain_status"] == "intact"
        assert report["last_manual_verification"]["run_id"] == result["run_id"]
        assert report["last_manual_verification"]["persisted"] is True
        assert report["outbox"]["available"] is True
        assert report["outbox"]["pending_count"] == 0
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
