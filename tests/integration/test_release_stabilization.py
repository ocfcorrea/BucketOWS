"""Regressões de estabilização da release (PR #30) em SurrealDB real (Memory/RocksDB).

Cobre:
1. Retomada de jobs (`queue.py`): todos os 11 cenários exigidos (epoch histórico,
   preservação antes da substituição atômica, validação doc/versão na transação,
   atualização condicional FAILED -> QUEUED, concorrência e conclusão sem regressão).
2. Identidade da drenagem (`maintenance.py`): regressão determinística com eventos em
   7 etapas provando rejeição de drenagem obsoleta sem adotar a segunda drenagem, sem
   forçar transição para `maintenance` e sem deixar jobs `running` após conclusão.
3. Retry transiente de conflito em upload concorrente no SurrealDB (`state_store.py`/`library.py`).
"""

from __future__ import annotations

import hashlib
import os
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.cli import maintenance as cli_maint
from open_notebook.database import maintenance as maint_mod
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.maintenance import (
    MaintenanceStateConflict,
    enter_full_maintenance,
    leave_maintenance,
    read_system_state,
    reconcile_restored_intents,
)
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.processing.queue import (
    JobAdmissionBlockedError,
    JobAdmissionIndeterminateError,
    ProcessingQueue,
    build_upload_admission_request,
)
from open_notebook.vault.library import DocumentStatus, LibraryKind

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_URL = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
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
        url=SURREAL_URL,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
        auth_scope="root",
    )


def _runtime(tmp_path: Path, database: str, *, tag: str) -> BucketOWSRuntime:
    return BucketOWSRuntime(
        storage_root=str((tmp_path / f"vault_stab_{tag}_{uuid.uuid4().hex[:8]}").resolve()),
        backend=_backend(database),
        persist=True,
    )


def _env_for_db(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_URL)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SURREAL_AUTH_SCOPE", "root")
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-relstab-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-relstab-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")


async def _run_migrations(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_for_db(database, monkeypatch)
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_for_db(database, monkeypatch)
    from open_notebook.database.repository import repo_query

    try:
        await repo_query(f"REMOVE DATABASE `{database}`;")
    except Exception:
        pass


def _setup_superadmin_and_lib(rt: BucketOWSRuntime, suffix: str) -> tuple[Any, Any]:
    sup = rt.auth.create_user(
        username=f"stab_sup_{suffix}",
        full_name="Superadmin Stabilize",
        password="FraseEstabilizacao2026!",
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
        name=f"LibStab_{suffix}",
        kind=LibraryKind.PRIVATE,
    )
    return sup, lib


def _upload_doc(
    rt: BucketOWSRuntime, *, sup_id: str, lib_id: str, name: str
) -> tuple[Any, Any, dict[str, Any]]:
    doc, _ = rt.library.upload_document(
        actor_id=sup_id,
        library_id=lib_id,
        filename=name,
        content=f"conteudo-{name}-{uuid.uuid4().hex}".encode("utf-8"),
    )
    assert doc.current_version_id
    version = rt.library.versions[doc.current_version_id]
    spec = build_upload_admission_request(
        document_id=doc.id,
        document_version_id=version.id,
        document_format=doc.format,
        library_id=lib_id,
        actor_id=sup_id,
    )
    return doc, version, spec


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("hist_status", "attempts", "max_attempts", "hist_epoch"),
    [
        ("pending", 0, 3, 1),
        ("error", 1, 3, 1),
        ("cancelled", 1, 3, 1),
        ("error", 3, 3, 0),  # inclui epoch=0 e tentativas esgotadas
    ],
)
async def test_stab_queue_historical_jobs_protected_across_all_statuses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    hist_status: str,
    attempts: int,
    max_attempts: int,
    hist_epoch: int,
) -> None:
    """Cenários 1–4: jobs históricos permanecem protegidos e apontam para reconcile-restored."""
    db = f"bucketows_stab_hist_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="hist")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])
        doc, version, spec = _upload_doc(rt, sup_id=sup.id, lib_id=lib.id, name="hist.txt")

        orig_job = rt.queue.enqueue(**spec)
        diag = f"diagnostico-{hist_status}-{attempts}"
        backend.query(
            "UPDATE system_state:runtime SET restore_epoch = 2, operation_revision = 5, version = (version ?? 0) + 1;"
        )
        backend.query(
            """
            UPDATE $rid SET
                status = $st,
                attempts = $att,
                max_attempts = $max_att,
                restore_epoch = $epoch,
                error_message = $err,
                updated_at = time::now();
            """,
            {
                "rid": to_record_id("processing_job", orig_job.id),
                "st": hist_status,
                "att": attempts,
                "max_att": max_attempts,
                "epoch": hist_epoch,
                "err": diag,
            },
        )

        # Caminho CLI e métodos Python recusam falso sucesso e auto-substituição
        capsys.readouterr()
        cli_code = cli_maint.main(
            ["resume-upload", "--document-id", doc.id, "--version-id", version.id]
        )
        captured = capsys.readouterr()
        assert cli_code == 2
        assert "reconcile-restored" in captured.err
        assert "restore_epoch" in captured.err

        with pytest.raises(JobAdmissionBlockedError, match="reconcile-restored"):
            rt.queue.resume_upload_document(document_id=doc.id, version_id=version.id)

        with pytest.raises(JobAdmissionBlockedError, match="reconcile-restored"):
            rt.queue.reconcile_upload_admission(**spec)

        with pytest.raises(JobAdmissionBlockedError, match="reconcile-restored"):
            rt.queue.enqueue(**spec, validate_document_in_tx=True)

        # Job histórico, tentativas e diagnóstico continuam 100% preservados
        rows = backend.query(
            "SELECT * FROM processing_job WHERE document_id = $doc;", {"doc": doc.id}
        )
        assert rows and len(rows) == 1
        kept = rows[0]
        assert str(kept["id"]) == orig_job.id
        assert kept["status"] == hist_status
        assert int(kept["attempts"]) == attempts
        assert int(kept["max_attempts"]) == max_attempts
        assert int(kept["restore_epoch"]) == hist_epoch
        assert kept["error_message"] == diag

        # Reconciliação explícita continua sendo o caminho oficial para elegíveis
        if hist_status == "pending" or (hist_status == "error" and attempts < max_attempts):
            res = reconcile_restored_intents(
                backend,
                job_ids=[orig_job.id],
                expected_restore_epoch=2,
                expected_operation_revision=5,
            )
            assert res["jobs_reconciled"] == 1
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_queue_preserves_prior_job_on_refusal_and_tx_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cenários 5–7: recusas (manutenção/backup) e falha transacional preservam job anterior."""
    db = f"bucketows_stab_pres_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="pres")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])
        doc, version, spec = _upload_doc(rt, sup_id=sup.id, lib_id=lib.id, name="pres.txt")

        err_job = rt.queue.enqueue(**spec)
        diag = "erro de extracao anterior"
        backend.query(
            """
            UPDATE $rid SET status = 'error', attempts = 2, error_message = $err;
            UPDATE $drid SET status = 'failed';
            """,
            {
                "rid": to_record_id("processing_job", err_job.id),
                "drid": to_record_id("document", doc.id),
                "err": diag,
            },
        )

        # 5. Substituição recusada por manutenção preserva ID, attempts, diagnóstico e doc FAILED
        enter_full_maintenance(backend, reason="stab_maint_block")
        with pytest.raises(JobAdmissionBlockedError, match="manutenção"):
            rt.queue.resume_upload_document(document_id=doc.id, version_id=version.id)
        kept_after_maint = backend.get_by_id(err_job.id, table="processing_job")
        assert kept_after_maint is not None
        assert kept_after_maint["status"] == "error"
        assert int(kept_after_maint["attempts"]) == 2
        assert kept_after_maint["error_message"] == diag
        doc_row = backend.get_by_id(doc.id, table="document")
        assert doc_row and doc_row["status"] == DocumentStatus.FAILED.value
        leave_maintenance(backend, reason="stab_normal")

        # 6. Substituição recusada por backup ativo preserva job anterior intacto
        backend.query(
            """
            UPSERT backup_lock:singleton SET
                lock_state = 'active',
                holder = 'backup-test',
                owner_token = 'tok-1',
                fencing_token = 7,
                expires_at = $exp;
            """,
            {"exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        )
        with pytest.raises(JobAdmissionBlockedError, match="backup"):
            rt.queue.resume_upload_document(document_id=doc.id, version_id=version.id)
        kept_after_bkp = backend.get_by_id(err_job.id, table="processing_job")
        assert kept_after_bkp is not None
        assert kept_after_bkp["status"] == "error"
        assert int(kept_after_bkp["attempts"]) == 2
        assert kept_after_bkp["error_message"] == diag
        backend.query("UPDATE backup_lock:singleton SET lock_state = 'released', expires_at = NONE;")

        # 7. Falha transacional durante substituição faz rollback e preserva job anterior
        orig_run_tx = backend.run_transaction

        def _fail_tx(sql: str, params: Any = None) -> Any:
            if "ADMISSION_BLOCKED_MAINTENANCE" in sql and "UPSERT $rid CONTENT $data" in sql:
                raise RuntimeError("falha simulada na transacao de substituicao")
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _fail_tx)
        with pytest.raises(Exception):
            rt.queue.resume_upload_document(document_id=doc.id, version_id=version.id)
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        kept_after_tx_fail = backend.get_by_id(err_job.id, table="processing_job")
        assert kept_after_tx_fail is not None
        assert kept_after_tx_fail["status"] == "error"
        assert int(kept_after_tx_fail["attempts"]) == 2
        assert kept_after_tx_fail["error_message"] == diag
        doc_row2 = backend.get_by_id(doc.id, table="document")
        assert doc_row2 and doc_row2["status"] == DocumentStatus.FAILED.value
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_queue_valid_replacement_concurrent_resume_and_status_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cenários 8–11: substituição no epoch atual, concorrência, FAILED->QUEUED e conclusão sem regressão."""
    db = f"bucketows_stab_cur_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="cur")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])

        # 8 & 10: Substituição válida no epoch atual + atualização condicional FAILED -> QUEUED
        doc_a, ver_a, spec_a = _upload_doc(rt, sup_id=sup.id, lib_id=lib.id, name="valid_a.txt")
        old_a = rt.queue.enqueue(**spec_a)
        backend.query(
            """
            UPDATE $rid SET status = 'cancelled', attempts = 1, error_message = 'cancelado_manual';
            UPDATE $drid SET status = 'failed';
            """,
            {
                "rid": to_record_id("processing_job", old_a.id),
                "drid": to_record_id("document", doc_a.id),
            },
        )
        resumed_a = rt.queue.resume_upload_document(document_id=doc_a.id, version_id=ver_a.id)
        assert resumed_a["job_id"] != old_a.id
        assert resumed_a["job_status"] == "pending"
        assert resumed_a["reused_existing_job"] is False
        assert backend.get_by_id(old_a.id, table="processing_job") is None
        doc_a_after = backend.get_by_id(doc_a.id, table="document")
        assert doc_a_after and doc_a_after["status"] == DocumentStatus.QUEUED.value
        # Idempotência da segunda chamada
        resumed_a2 = rt.queue.resume_upload_document(document_id=doc_a.id, version_id=ver_a.id)
        assert resumed_a2["job_id"] == resumed_a["job_id"]
        assert resumed_a2["reused_existing_job"] is True

        # Validação transacional de versão quando versão muda antes do commit
        doc_v, ver_v1, spec_v1 = _upload_doc(rt, sup_id=sup.id, lib_id=lib.id, name="ver_guard.txt")
        backend.query(
            "UPDATE $drid SET current_version_id = 'document_version:outra_versao_concorrente';",
            {"drid": to_record_id("document", doc_v.id)},
        )
        with pytest.raises(RuntimeError, match="versão atual"):
            rt.queue.enqueue(**spec_v1, validate_document_in_tx=True)

        # 9: Retomadas concorrentes partindo de job error no epoch atual convergem sem duplicação
        doc_c, ver_c, spec_c = _upload_doc(rt, sup_id=sup.id, lib_id=lib.id, name="conc_err.txt")
        err_c = rt.queue.enqueue(**spec_c)
        backend.query(
            """
            UPDATE $rid SET status = 'error', attempts = 1;
            UPDATE $drid SET status = 'failed';
            """,
            {
                "rid": to_record_id("processing_job", err_c.id),
                "drid": to_record_id("document", doc_c.id),
            },
        )
        barrier = threading.Barrier(3)

        def _concurrent_resume() -> dict[str, Any]:
            wb = _backend(db)
            try:
                q = ProcessingQueue(backend=wb)
                barrier.wait(timeout=10)
                return q.resume_upload_document(document_id=doc_c.id, version_id=ver_c.id)
            finally:
                wb.reset_connection()

        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(_concurrent_resume) for _ in range(3)]
            results = [f.result(timeout=45) for f in futs]
        unique_ids = {r["job_id"] for r in results}
        assert len(unique_ids) == 1
        jobs_c = backend.query(
            "SELECT id, status FROM processing_job WHERE document_id = $doc;", {"doc": doc_c.id}
        )
        assert jobs_c and len(jobs_c) == 1 and jobs_c[0]["status"] == "pending"
        doc_c_after = backend.get_by_id(doc_c.id, table="document")
        assert doc_c_after and doc_c_after["status"] == DocumentStatus.QUEUED.value

        # 11: Conclusão concorrente sem regressão de status (READY permanece READY, zero job novo)
        doc_r, ver_r, spec_r = _upload_doc(rt, sup_id=sup.id, lib_id=lib.id, name="ready_race.txt")
        job_r = rt.queue.enqueue(**spec_r)
        backend.query(
            """
            UPDATE $rid SET status = 'completed', progress_pct = 100.0;
            UPDATE $drid SET status = 'ready';
            """,
            {
                "rid": to_record_id("processing_job", job_r.id),
                "drid": to_record_id("document", doc_r.id),
            },
        )
        # Mesmo se outra chamada entrar com enqueue(validate_document_in_tx=True) após conclusão concorrente:
        direct_r = rt.queue.enqueue(**spec_r, validate_document_in_tx=True)
        assert direct_r.id == job_r.id
        resumed_r = rt.queue.resume_upload_document(document_id=doc_r.id, version_id=ver_r.id)
        assert resumed_r["job_id"] == job_r.id
        assert resumed_r["job_status"] == "completed"
        doc_r_after = backend.get_by_id(doc_r.id, table="document")
        assert doc_r_after and doc_r_after["status"] == DocumentStatus.READY.value
        jobs_r = backend.query(
            "SELECT id FROM processing_job WHERE document_id = $doc;", {"doc": doc_r.id}
        )
        assert jobs_r and len(jobs_r) == 1
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_maintenance_drain_identity_7step_deterministic_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão determinística de 7 etapas para identidade da drenagem em maintenance.py."""
    db = f"bucketows_stab_drain_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        b_main = _backend(db)
        b_drain1 = _backend(db)
        b_drain2 = _backend(db)
        q = ProcessingQueue(backend=b_main)

        # Etapa 1/2 setup: job original em execução antes da primeira drenagem
        orig_job = q.enqueue(
            job_type="ingest_document",
            document_id="document:stab_drain_orig",
            actor_id="user:stab",
            idempotency_key=f"stab-drain-orig-{uuid.uuid4().hex[:6]}",
        )
        orig_claim = q.claim_next_job(
            worker_id="w-drain-orig", job_types=("ingest_document",), lease_seconds=60
        )
        assert orig_claim is not None and orig_claim.id == orig_job.id

        paused_before_final = threading.Event()
        resume_first_drain = threading.Event()
        orig_complete = maint_mod._complete_drain_to_maintenance
        captured_drain1_identity: dict[str, Any] = {}
        drain1_error: list[BaseException] = []

        def _hooked_complete(
            backend_arg: SurrealBackend,
            *,
            reason: str,
            expected_operation_id: str,
            expected_fence: int,
            expected_operation_revision: int,
        ) -> dict[str, Any]:
            # Etapa 3: pausa determinística da primeira drenagem antes da transição final
            if not captured_drain1_identity:
                captured_drain1_identity.update(
                    {
                        "operation_id": expected_operation_id,
                        "fence": expected_fence,
                        "operation_revision": expected_operation_revision,
                    }
                )
                paused_before_final.set()
                assert resume_first_drain.wait(timeout=15)
            return orig_complete(
                backend_arg,
                reason=reason,
                expected_operation_id=expected_operation_id,
                expected_fence=expected_fence,
                expected_operation_revision=expected_operation_revision,
            )

        monkeypatch.setattr(maint_mod, "_complete_drain_to_maintenance", _hooked_complete)

        def _run_drain1() -> None:
            try:
                enter_full_maintenance(b_drain1, reason="drain-1", timeout_seconds=0.1)
            except BaseException as exc:
                drain1_error.append(exc)

        # Etapa 1 e 2: primeira drenagem entra em draining, interrompe job original no deadline e pausa na etapa 3
        th1 = threading.Thread(target=_run_drain1)
        th1.start()
        assert paused_before_final.wait(timeout=15), "Drain #1 não atingiu ponto antes da transição final"
        assert captured_drain1_identity["operation_id"]
        orig_row_mid = b_main.get_by_id(orig_job.id, table="processing_job")
        assert orig_row_mid is not None and orig_row_mid["status"] == "pending"

        # Etapa 4: leave concorrente restaura normal e avança fence/revisão
        left = leave_maintenance(b_main, reason="leave-concorrente")
        assert left["maintenance_state"] == "normal"

        # Etapa 5: novo job reivindicado e ativo em execução (priority=1 garante precedência sobre orig_job)
        new_job = q.enqueue(
            job_type="ingest_document",
            document_id="document:stab_drain_new",
            actor_id="user:stab",
            idempotency_key=f"stab-drain-new-{uuid.uuid4().hex[:6]}",
            priority=1,
        )
        new_claim = q.claim_next_job(
            worker_id="w-drain-new", job_types=("ingest_document",), lease_seconds=60
        )
        assert new_claim is not None and new_claim.id == new_job.id

        # Etapa 6: segunda drenagem inicia em draining com nova identidade enquanto novo job ainda roda
        drain2_state = maint_mod.enter_maintenance(
            b_drain2, reason="drain-2", timeout_seconds=10.0
        )
        assert drain2_state["maintenance_state"] == "draining"
        assert drain2_state["operation_id"] != captured_drain1_identity["operation_id"]
        assert int(drain2_state["fencing_token"]) > int(captured_drain1_identity["fence"])
        assert int(drain2_state["operation_revision"]) > int(
            captured_drain1_identity["operation_revision"]
        )

        # Etapa 7: retoma a primeira operação obsoleta -> DEVE falhar sem tocar Drain #2 nem new_job
        resume_first_drain.set()
        th1.join(timeout=15)
        assert len(drain1_error) == 1
        assert isinstance(drain1_error[0], MaintenanceStateConflict)

        # Mesmo que alguém tente concluir a Drain #2 enquanto new_job ainda está running -> bloqueio transacional!
        with pytest.raises(MaintenanceStateConflict, match="execução"):
            orig_complete(
                b_drain2,
                reason="drain-2",
                expected_operation_id=str(drain2_state["operation_id"]),
                expected_fence=int(drain2_state["fencing_token"]),
                expected_operation_revision=int(drain2_state["operation_revision"]),
            )

        # Estado continua draining da segunda drenagem (NÃO forçou maintenance!)
        state_after = read_system_state(b_main)
        assert state_after["maintenance_state"] == "draining"
        assert state_after["operation_id"] == drain2_state["operation_id"]
        assert int(state_after["fencing_token"]) == int(drain2_state["fencing_token"])
        assert int(state_after["operation_revision"]) == int(drain2_state["operation_revision"])

        # Novo job reivindicado segue em execução sem interferência da drenagem obsoleta
        new_row = b_main.get_by_id(new_job.id, table="processing_job")
        assert new_row is not None and new_row["status"] == "running"
        assert new_row.get("worker_id") == "w-drain-new"

        # Segunda drenagem conclui legitimamente somente quando novo job encerra
        monkeypatch.setattr(maint_mod, "_complete_drain_to_maintenance", orig_complete)
        q.complete(
            new_job.id,
            result={"ok": True},
            worker_id="w-drain-new",
            claim_token=new_claim.claim_token,
            fencing_token=new_claim.fencing_token,
        )
        final_state = orig_complete(
            b_drain2,
            reason="drain-2",
            expected_operation_id=str(drain2_state["operation_id"]),
            expected_fence=int(drain2_state["fencing_token"]),
            expected_operation_revision=int(drain2_state["operation_revision"]),
        )
        assert final_state["maintenance_state"] == "maintenance"
        assert final_state["operation_id"] == drain2_state["operation_id"]
        running_after = b_main.query(
            "SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL;"
        )
        assert not running_after or int(running_after[0]["total"]) == 0

        b_main.reset_connection()
        b_drain1.reset_connection()
        b_drain2.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_queue_preserves_distinct_idempotency_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Jobs legítimos da mesma versão com outra idempotency_key não são reutilizados nem removidos."""
    db = f"bucketows_stab_idem_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="idem")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])

        # Job ativo de reindexação com chave distinta permanece íntegro e não é devolvido como upload.
        doc_active, ver_active, spec_active = _upload_doc(
            rt, sup_id=sup.id, lib_id=lib.id, name="idem_active.txt"
        )
        reindex_key = f"reindex-active-{uuid.uuid4().hex}"
        reindex_job = rt.queue.enqueue(
            job_type="ingest_document",
            document_id=doc_active.id,
            document_version_id=ver_active.id,
            actor_id=sup.id,
            idempotency_key=reindex_key,
        )
        resumed_active = rt.queue.resume_upload_document(
            document_id=doc_active.id, version_id=ver_active.id
        )
        assert resumed_active["job_id"] != reindex_job.id
        assert resumed_active["idempotency_key"] == spec_active["idempotency_key"]
        assert resumed_active["reused_existing_job"] is False
        kept_active = backend.get_by_id(reindex_job.id, table="processing_job")
        assert kept_active is not None
        assert kept_active["idempotency_key"] == reindex_key
        assert kept_active["status"] == "pending"
        jobs_active = backend.query(
            "SELECT id, idempotency_key FROM processing_job WHERE document_id = $doc;",
            {"doc": doc_active.id},
        )
        assert len(jobs_active) == 2

        # Jobs error/cancelled legítimos com chave distinta são preservados integralmente.
        for status in ("error", "cancelled"):
            doc, ver, spec = _upload_doc(
                rt, sup_id=sup.id, lib_id=lib.id, name=f"idem_{status}.txt"
            )
            legitimate_key = f"reindex-{status}-{uuid.uuid4().hex}"
            prior = rt.queue.enqueue(
                job_type="ingest_document",
                document_id=doc.id,
                document_version_id=ver.id,
                actor_id=sup.id,
                idempotency_key=legitimate_key,
            )
            diagnostic = f"diagnostico-legitimo-{status}"
            backend.query(
                """
                UPDATE $rid SET status = $st, attempts = 2, error_message = $diag;
                UPDATE $drid SET status = 'failed';
                """,
                {
                    "rid": to_record_id("processing_job", prior.id),
                    "drid": to_record_id("document", doc.id),
                    "st": status,
                    "diag": diagnostic,
                },
            )
            resumed = rt.queue.resume_upload_document(
                document_id=doc.id, version_id=ver.id
            )
            assert resumed["job_id"] != prior.id
            assert resumed["idempotency_key"] == spec["idempotency_key"]
            assert resumed["job_status"] == "pending"
            kept = backend.get_by_id(prior.id, table="processing_job")
            assert kept is not None
            assert kept["idempotency_key"] == legitimate_key
            assert kept["status"] == status
            assert int(kept["attempts"]) == 2
            assert kept["error_message"] == diagnostic
            jobs = backend.query(
                "SELECT id, idempotency_key FROM processing_job WHERE document_id = $doc;",
                {"doc": doc.id},
            )
            assert len(jobs) == 2
            assert {str(row["idempotency_key"]) for row in jobs} == {
                legitimate_key,
                spec["idempotency_key"],
            }
            doc_row = backend.get_by_id(doc.id, table="document")
            assert doc_row is not None and doc_row["status"] == "queued"
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_upload_concurrent_same_sha_preserves_integrity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Uploads concorrentes com SHA idêntico preservam documentos, versões, ref_count e arquivo físico."""
    db = f"bucketows_stab_dedup_{uuid.uuid4().hex[:8]}"
    shared_vault = tmp_path / f"vault_stab_dedup_{uuid.uuid4().hex[:8]}"
    shared_vault.mkdir(parents=True, exist_ok=True)

    def _rt_shared() -> BucketOWSRuntime:
        return BucketOWSRuntime(
            storage_root=str(shared_vault),
            backend=_backend(db),
            persist=True,
        )

    try:
        await _run_migrations(db, monkeypatch)
        rt0 = _rt_shared()
        sup, lib = _setup_superadmin_and_lib(rt0, db[-6:])

        content_a = f"conteudo-dedup-{uuid.uuid4().hex}".encode("utf-8")
        sha_a = hashlib.sha256(content_a).hexdigest()
        barrier_a = threading.Barrier(4)
        uploaded_a: list[str] = []
        errors_a: list[tuple[int, str]] = []
        lock = threading.Lock()

        def _upload_new(index: int) -> None:
            wb = _backend(db)
            rt_w = BucketOWSRuntime(
                storage_root=str(shared_vault), backend=wb, persist=True
            )
            try:
                barrier_a.wait(timeout=15)
                doc, _ = rt_w.library.upload_document(
                    actor_id=sup.id,
                    library_id=lib.id,
                    filename=f"dedup_{index}.txt",
                    content=content_a,
                )
                with lock:
                    uploaded_a.append(doc.id)
            except BaseException as exc:
                with lock:
                    errors_a.append((index, repr(exc)))
            finally:
                wb.reset_connection()

        threads = [threading.Thread(target=_upload_new, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=60)
        assert all(not th.is_alive() for th in threads)
        assert errors_a == []
        assert len(set(uploaded_a)) == 4

        inspect = _rt_shared()
        be = inspect.backend
        assert be is not None
        docs = be.query("SELECT * FROM document;")
        assert len(docs) == 4
        for row in docs:
            version_ids = [str(v) for v in row.get("version_ids", [])]
            assert len(version_ids) == 1
            assert str(row.get("current_version_id")) == version_ids[0]
        fobs_a = be.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha_a}
        )
        assert len(fobs_a) == 1
        assert fobs_a[0]["quarantine_status"] == "approved"
        assert int(fobs_a[0]["ref_count"]) == 4
        versions_a = be.query("SELECT * FROM document_version;")
        assert len(versions_a) == 4
        assert {str(v["file_object_id"]) for v in versions_a} == {str(fobs_a[0]["id"])}
        physical_a = inspect.storage.resolve_safe_path(
            "originals", str(fobs_a[0]["storage_key"])
        )
        assert physical_a.exists()
        assert inspect.storage.compute_sha256(physical_a) == sha_a
        originals_root = inspect.storage.subdir("originals")
        originals_a = [p for p in originals_root.rglob("*") if p.is_file()]
        assert len(originals_a) == 1

        # Nova versão concorrente no MESMO documento (mesmo SHA) não perde referências nem duplica numeração.
        base_doc, _ = inspect.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="base_dedup.txt",
            content=b"base-" + content_a,
        )
        content_b = b"versao-" + content_a
        sha_b = hashlib.sha256(content_b).hexdigest()
        barrier_b = threading.Barrier(4)
        errors_b: list[tuple[int, str]] = []

        def _upload_version(index: int) -> None:
            wb = _backend(db)
            rt_w = BucketOWSRuntime(
                storage_root=str(shared_vault), backend=wb, persist=True
            )
            try:
                barrier_b.wait(timeout=15)
                rt_w.library.upload_document(
                    actor_id=sup.id,
                    library_id=lib.id,
                    filename=f"versao_{index}.txt",
                    content=content_b,
                    existing_document_id=base_doc.id,
                )
            except BaseException as exc:
                with lock:
                    errors_b.append((index, repr(exc)))
            finally:
                wb.reset_connection()

        threads_b = [
            threading.Thread(target=_upload_version, args=(i,)) for i in range(4)
        ]
        for th in threads_b:
            th.start()
        for th in threads_b:
            th.join(timeout=60)
        assert all(not th.is_alive() for th in threads_b)
        assert errors_b == []
        doc_row = be.get_by_id(base_doc.id, table="document")
        assert doc_row is not None
        version_ids = [str(v) for v in doc_row.get("version_ids", [])]
        assert len(version_ids) == 5
        assert len(set(version_ids)) == 5
        assert str(doc_row["current_version_id"]) in version_ids
        versions_b = be.query(
            "SELECT * FROM document_version WHERE document_id = $doc;",
            {"doc": to_record_id("document", base_doc.id)},
        )
        assert len(versions_b) == 5
        assert {str(v["id"]) for v in versions_b} == set(version_ids)
        assert sorted(int(v["version_number"]) for v in versions_b) == [1, 2, 3, 4, 5]
        fobs_b = be.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha_b}
        )
        assert len(fobs_b) == 1
        assert int(fobs_b[0]["ref_count"]) == 4
        assert fobs_b[0]["quarantine_status"] == "approved"
        versions_b_linked = [
            v for v in versions_b if str(v["file_object_id"]) == str(fobs_b[0]["id"])
        ]
        assert len(versions_b_linked) == 4
        physical_b = inspect.storage.resolve_safe_path(
            "originals", str(fobs_b[0]["storage_key"])
        )
        assert physical_b.exists()
        assert inspect.storage.compute_sha256(physical_b) == sha_b
        be.reset_connection()
        rt0.backend.reset_connection()  # type: ignore[union-attr]
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_queue_transaction_failure_after_delete_preserves_prior_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Falha real dentro da transação após DELETE desfaz a substituição e preserva o job anterior."""
    db = f"bucketows_stab_rb_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="rb")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])
        doc, version, spec = _upload_doc(
            rt, sup_id=sup.id, lib_id=lib.id, name="rollback_tx.txt"
        )
        prior = rt.queue.enqueue(**spec)
        diagnostic = "falha legítima anterior"
        backend.query(
            """
            UPDATE $rid SET status = 'error', attempts = 2, error_message = $diag;
            UPDATE $drid SET status = 'failed';
            """,
            {
                "rid": to_record_id("processing_job", prior.id),
                "drid": to_record_id("document", doc.id),
                "diag": diagnostic,
            },
        )
        original_run_tx = backend.run_transaction

        def _inject_failure_after_delete(sql: str, params: Any = None) -> Any:
            if "DELETE $replaceable_ids;" in sql:
                sql = sql.replace(
                    "DELETE $replaceable_ids;",
                    'DELETE $replaceable_ids;\nTHROW "ADMISSION_INJECTED_FAILURE";',
                )
            return original_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _inject_failure_after_delete)
        with pytest.raises(JobAdmissionIndeterminateError):
            rt.queue.resume_upload_document(
                document_id=doc.id, version_id=version.id
            )
        monkeypatch.setattr(backend, "run_transaction", original_run_tx)
        kept = backend.get_by_id(prior.id, table="processing_job")
        assert kept is not None
        assert kept["status"] == "error"
        assert int(kept["attempts"]) == 2
        assert kept["error_message"] == diagnostic
        jobs = backend.query(
            "SELECT id FROM processing_job WHERE document_id = $doc;",
            {"doc": doc.id},
        )
        assert len(jobs) == 1 and str(jobs[0]["id"]) == prior.id
        doc_row = backend.get_by_id(doc.id, table="document")
        assert doc_row is not None and doc_row["status"] == "failed"
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_upload_lost_response_after_commit_retry_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resposta perdida após commit da transação de upload é reconciliada sem duplicar registros."""
    db = f"bucketows_stab_lostup_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="lostup")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])
        original_run_tx = backend.run_transaction
        state = {"lost_new": False, "lost_append": False}

        def _lose_after_commit(sql: str, params: Any = None) -> Any:
            result = original_run_tx(sql, params)
            if "UPLOAD_RECORD_INCOMPLETE" in sql and not state["lost_new"]:
                state["lost_new"] = True
                raise ConnectionError("resposta perdida após commit do upload inicial")
            if "UPLOAD_VERSION_INCONSISTENT" in sql and not state["lost_append"]:
                state["lost_append"] = True
                raise ConnectionError("resposta perdida após commit da nova versão")
            return result

        monkeypatch.setattr(backend, "run_transaction", _lose_after_commit)
        content_a = f"conteudo-lost-{uuid.uuid4().hex}".encode("utf-8")
        sha_a = hashlib.sha256(content_a).hexdigest()
        doc, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="lost_new.txt",
            content=content_a,
        )
        assert state["lost_new"] is True
        docs = backend.query("SELECT id FROM document;")
        assert len(docs) == 1
        versions = backend.query("SELECT id FROM document_version;")
        assert len(versions) == 1
        fobs = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha_a}
        )
        assert len(fobs) == 1 and int(fobs[0]["ref_count"]) == 1
        physical = rt.storage.resolve_safe_path(
            "originals", str(fobs[0]["storage_key"])
        )
        assert physical.exists() and rt.storage.compute_sha256(physical) == sha_a

        content_b = b"versao-" + content_a
        sha_b = hashlib.sha256(content_b).hexdigest()
        updated_doc, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="lost_append.txt",
            content=content_b,
            existing_document_id=doc.id,
        )
        assert state["lost_append"] is True
        assert len(updated_doc.version_ids) == 2
        assert updated_doc.current_version_id in updated_doc.version_ids
        versions_after = backend.query(
            "SELECT * FROM document_version WHERE document_id = $doc;",
            {"doc": to_record_id("document", doc.id)},
        )
        assert len(versions_after) == 2
        assert sorted(int(v["version_number"]) for v in versions_after) == [1, 2]
        fobs_b = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha_b}
        )
        assert len(fobs_b) == 1 and int(fobs_b[0]["ref_count"]) == 1
        physical_b = rt.storage.resolve_safe_path(
            "originals", str(fobs_b[0]["storage_key"])
        )
        assert physical_b.exists() and rt.storage.compute_sha256(physical_b) == sha_b
        monkeypatch.setattr(backend, "run_transaction", original_run_tx)
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_stab_upsert_model_does_not_retry_stale_content_on_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """UPSERT CONTENT desatualizado não pode ser repetido após conflito e sobrescrever estado mais novo."""
    db = f"bucketows_stab_upsert_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="upsert")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup_superadmin_and_lib(rt, db[-6:])
        doc, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="stale.txt",
            content=b"conteudo para snapshot desatualizado",
        )
        stale_snapshot = rt.library.documents[doc.id]
        backend.query(
            """
            UPDATE $rid SET status = 'ready', active_generation_id = 'gen-concorrente';
            """,
            {"rid": to_record_id("document", doc.id)},
        )
        original_query = backend.query
        attempts = {"count": 0}

        def _conflict_once(sql: str, params: Any = None, **kwargs: Any) -> Any:
            if "UPSERT $rid CONTENT $data;" in sql:
                attempts["count"] += 1
                raise RuntimeError(
                    "The query was not executed due to a failed transaction. "
                    "Failed to commit transaction due to a read or write conflict. "
                    "This transaction can be retried"
                )
            return original_query(sql, params, **kwargs)

        monkeypatch.setattr(backend, "query", _conflict_once)
        with pytest.raises(RuntimeError, match="read or write conflict"):
            rt.library.documents[doc.id] = stale_snapshot
        assert attempts["count"] == 1
        monkeypatch.setattr(backend, "query", original_query)
        row = backend.get_by_id(doc.id, table="document")
        assert row is not None
        assert row["status"] == "ready"
        assert row["active_generation_id"] == "gen-concorrente"
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
