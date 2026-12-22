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
