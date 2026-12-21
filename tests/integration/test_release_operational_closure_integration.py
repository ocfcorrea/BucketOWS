"""Regressões RELEASE-OPERATIONAL-CLOSURE em SurrealDB real (Memory/RocksDB).

Cobre os três grupos operacionais:
1. Upload: resposta perdida após commit, perda antes do commit, retomada via CLI real,
   concorrência idempotente, V2 sem reutilizar job concluído da V1, documento/versão
   inexistentes e compensação com resultado indeterminado.
2. Restore/auditoria: pré-leave compatível com pendências históricas isoladas, leave
   controlado, reconciliação explícita de IDs autorizados, validação final com nova
   evidência persistida lida diretamente do registro e liberação de usuários.
3. Schema 38: drenagem usa revisão persistida quando existe e sintetiza zero somente
   quando ausente; schema 39/40 permanecem estritos. Origem schema 38 valida cadeia
   sem exigir campos da migration 39 e exige nova evidência após upgrade para 40.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment, ScopeType
from open_notebook.backup.service import BackupManifest, BackupService
from open_notebook.cli import maintenance as cli_maint
from open_notebook.database.async_migrate import (
    AsyncMigrationManager,
    AsyncMigrationRunner,
)
from open_notebook.database.maintenance import (
    MaintenanceStateConflict,
    _interrupt_jobs_past_drain_deadline,
    evaluate_compatibility,
    leave_maintenance,
    list_restored_intent_candidates,
    read_system_state,
)
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.processing.queue import (
    JobAdmissionIndeterminateError,
    JobStatus,
    ProcessingQueue,
    build_upload_admission_request,
)
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import (
    LibraryKind,
    UploadCompensationIndeterminateError,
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
        storage_root=str(tmp_path / f"vault_reloc_{tag}_{uuid.uuid4().hex[:8]}"),
        backend=_backend(database),
        persist=True,
    )


def _env_for_db(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-reloc-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-reloc-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")


async def _run_migrations(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_for_db(database, monkeypatch)
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()


async def _run_migrations_until(
    database: str, monkeypatch: pytest.MonkeyPatch, up_to: int
) -> None:
    _env_for_db(database, monkeypatch)
    mgr = AsyncMigrationManager()
    runner = AsyncMigrationRunner(
        up_migrations=mgr.up_migrations[:up_to],
        down_migrations=mgr.down_migrations[:up_to],
    )
    await runner.run_all()


async def _run_real_schema38(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncMigrationManager:
    """Aplica migrations 1..36 e 37/38 via SQL bruto (estrutura histórica real)."""
    _env_for_db(database, monkeypatch)
    mgr = AsyncMigrationManager()
    await AsyncMigrationRunner(
        mgr.up_migrations[:36], mgr.down_migrations[:36]
    ).run_all()
    for version in (37, 38):
        await mgr.up_migrations[version - 1].run(bump=True, strict=True)
    return mgr


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


def _create_user(rt: BucketOWSRuntime, username: str, full_name: str = "Usuario Reloc"):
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


def _parse_cli_json(stdout: str, stderr: str = "") -> dict[str, Any]:
    raw = stdout.strip() or stderr.strip()
    start = raw.find("{")
    end = raw.rfind("}")
    assert start >= 0 and end > start, f"Saída CLI sem JSON: stdout={stdout!r} stderr={stderr!r}"
    return json.loads(raw[start : end + 1])


def _upload_fixture(
    rt: BucketOWSRuntime, *, sup_id: str, lib_id: str, filename: str = "doc.txt", content: bytes = b"conteudo"
):
    doc, _ = rt.library.upload_document(
        actor_id=sup_id,
        library_id=lib_id,
        filename=filename,
        content=content,
    )
    assert doc.current_version_id
    version = rt.library.versions[doc.current_version_id]
    return doc, version


@pytest.mark.asyncio
async def test_release_closure_upload_lost_response_cli_resume_reuses_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = f"bucketows_reloc_up1_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="up1")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "reloc_up1_sup", "Superadmin Upload 1")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib Upload 1", kind=LibraryKind.PRIVATE
        )
        doc, version = _upload_fixture(rt, sup_id=sup.id, lib_id=lib.id, filename="perdido.txt")
        fobj_id = version.file_object_id
        spec = build_upload_admission_request(
            document_id=doc.id,
            document_version_id=version.id,
            document_format=doc.format,
            library_id=lib.id,
            actor_id=sup.id,
        )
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
            rt.queue.enqueue(**spec)
        monkeypatch.setattr(backend, "run_transaction", original_run_transaction)
        assert lost["after_commit"] is True
        jobs = backend.query(
            "SELECT id, status, idempotency_key FROM processing_job WHERE document_id = $doc;",
            {"doc": doc.id},
        )
        assert jobs and len(jobs) == 1
        persisted_job_id = str(jobs[0]["id"])
        assert jobs[0]["status"] == "pending"
        # Documento/versão/arquivo preservados após resposta perdida.
        assert backend.get_by_id(doc.id, table="document") is not None
        assert backend.get_by_id(version.id, table="document_version") is not None
        fobj = backend.get_by_id(fobj_id, table="file_object")
        assert fobj is not None and int(fobj["ref_count"]) == 1

        # Retomada pelo caminho operacional real (CLI persistente), sem reupload.
        capsys.readouterr()
        code = cli_maint.main(
            ["resume-upload", "--document-id", doc.id, "--version-id", version.id]
        )
        captured = capsys.readouterr()
        assert code == 0, captured.err
        resumed = _parse_cli_json(captured.out)
        assert resumed["job_id"] == persisted_job_id
        assert resumed["reused_existing_job"] is True
        assert resumed["idempotency_key"] == spec["idempotency_key"]
        assert resumed["document_id"] == doc.id
        assert resumed["version_id"] == version.id
        assert resumed["job_status"] == "pending"
        assert "resume-upload" in resumed["recovery_command"]
        jobs_after = backend.query(
            "SELECT id FROM processing_job WHERE document_id = $doc;", {"doc": doc.id}
        )
        assert jobs_after and len(jobs_after) == 1
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_upload_not_confirmed_no_job_cli_resume_creates_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = f"bucketows_reloc_up2_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="up2")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "reloc_up2_sup", "Superadmin Upload 2")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib Upload 2", kind=LibraryKind.PRIVATE
        )
        doc, version = _upload_fixture(rt, sup_id=sup.id, lib_id=lib.id, filename="sem_job.txt")
        spec = build_upload_admission_request(
            document_id=doc.id,
            document_version_id=version.id,
            document_format=doc.format,
            library_id=lib.id,
            actor_id=sup.id,
        )
        original_run_transaction = backend.run_transaction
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
            rt.queue.enqueue(**spec)
        monkeypatch.setattr(backend, "run_transaction", original_run_transaction)
        assert lost_before["hit"] is True
        assert not rt.queue.has_job_for_upload(
            document_id=doc.id,
            document_version_id=version.id,
            idempotency_key=spec["idempotency_key"],
        )
        assert backend.get_by_id(doc.id, table="document") is not None
        assert backend.get_by_id(version.id, table="document_version") is not None

        capsys.readouterr()
        code1 = cli_maint.main(["resume-upload", "--document-id", doc.id])
        cap1 = capsys.readouterr()
        assert code1 == 0, cap1.err
        first = _parse_cli_json(cap1.out)
        assert first["reused_existing_job"] is False
        assert first["job_status"] == "pending"

        capsys.readouterr()
        code2 = cli_maint.main(
            ["resume-upload", "--document-id", doc.id, "--version-id", version.id]
        )
        cap2 = capsys.readouterr()
        assert code2 == 0, cap2.err
        second = _parse_cli_json(cap2.out)
        assert second["job_id"] == first["job_id"]
        assert second["reused_existing_job"] is True
        count = backend.query(
            "SELECT count() AS c FROM processing_job WHERE document_id = $doc GROUP ALL;",
            {"doc": doc.id},
        )
        assert count and int(count[0]["c"]) == 1
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_upload_concurrent_cli_resumes_do_not_duplicate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_reloc_up3_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="up3")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "reloc_up3_sup", "Superadmin Upload 3")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib Upload 3", kind=LibraryKind.PRIVATE
        )
        for trial in range(3):
            doc, version = _upload_fixture(
                rt,
                sup_id=sup.id,
                lib_id=lib.id,
                filename=f"concorrente_{trial}.txt",
                content=f"conteudo concorrente {trial}".encode(),
            )
            barrier = threading.Barrier(2)

            def _resume() -> dict[str, Any]:
                worker_backend = _backend(db)
                try:
                    queue = ProcessingQueue(backend=worker_backend)
                    barrier.wait(timeout=10)
                    return queue.resume_upload_document(
                        document_id=doc.id, version_id=version.id
                    )
                finally:
                    worker_backend.reset_connection()

            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(_resume), pool.submit(_resume)]
                results = [f.result(timeout=45) for f in futures]
            assert results[0]["job_id"] == results[1]["job_id"]
            assert results[0]["idempotency_key"] == results[1]["idempotency_key"]
            jobs = backend.query(
                "SELECT id, document_version_id FROM processing_job WHERE document_id = $doc;",
                {"doc": doc.id},
            )
            assert jobs and len(jobs) == 1
            assert str(jobs[0]["document_version_id"]) == version.id
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_upload_v2_does_not_reuse_completed_v1_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_reloc_up4_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="up4")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "reloc_up4_sup", "Superadmin Upload 4")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib Upload 4", kind=LibraryKind.PRIVATE
        )
        doc, version_v1 = _upload_fixture(
            rt, sup_id=sup.id, lib_id=lib.id, filename="v1.txt", content=b"versao 1"
        )
        spec_v1 = build_upload_admission_request(
            document_id=doc.id,
            document_version_id=version_v1.id,
            document_format=doc.format,
            library_id=lib.id,
            actor_id=sup.id,
        )
        job_v1 = rt.queue.enqueue(**spec_v1)
        backend.query(
            "UPDATE $rid SET status = 'completed', updated_at = time::now();",
            {"rid": to_record_id("processing_job", job_v1.id)},
        )
        job_v1_row = backend.get_by_id(job_v1.id, table="processing_job")
        assert job_v1_row and job_v1_row["status"] == "completed"

        doc_v2, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="v2.txt",
            content=b"versao 2",
            existing_document_id=doc.id,
        )
        assert doc_v2.current_version_id
        version_v2_id = doc_v2.current_version_id
        assert version_v2_id != version_v1.id
        version_v2_row = backend.get_by_id(version_v2_id, table="document_version")
        assert version_v2_row is not None

        spec_v2 = build_upload_admission_request(
            document_id=doc.id,
            document_version_id=version_v2_id,
            document_format=doc_v2.format,
            library_id=lib.id,
            actor_id=sup.id,
        )
        assert spec_v2["idempotency_key"] != spec_v1["idempotency_key"]
        resumed_v2 = ProcessingQueue(backend=backend).resume_upload_document(
            document_id=doc.id, version_id=version_v2_id
        )
        assert resumed_v2["job_id"] != job_v1.id
        assert resumed_v2["version_id"] == version_v2_id
        assert resumed_v2["job_status"] == "pending"
        assert resumed_v2["reused_existing_job"] is False
        assert resumed_v2["idempotency_key"] == spec_v2["idempotency_key"]

        reconciled_v2 = rt.queue.reconcile_upload_admission(**spec_v2)
        assert reconciled_v2.id == resumed_v2["job_id"]
        assert reconciled_v2.document_version_id == version_v2_id
        # V1 concluído permanece intacto e não é reutilizado pela V2.
        v1_after = backend.get_by_id(job_v1.id, table="processing_job")
        assert v1_after is not None and v1_after["status"] == "completed"
        jobs = backend.query(
            "SELECT id, document_version_id, status FROM processing_job WHERE document_id = $doc;",
            {"doc": doc.id},
        )
        assert jobs and len(jobs) == 2
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_upload_missing_document_or_version_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = f"bucketows_reloc_up5_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="up5")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "reloc_up5_sup", "Superadmin Upload 5")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib Upload 5", kind=LibraryKind.PRIVATE
        )
        queue = ProcessingQueue(backend=backend)
        with pytest.raises(RuntimeError, match="inexistente"):
            queue.resume_upload_document(document_id="document:nao_existe_reloc")

        doc, version = _upload_fixture(rt, sup_id=sup.id, lib_id=lib.id, filename="existe.txt")
        with pytest.raises(RuntimeError, match="inexistente"):
            queue.resume_upload_document(
                document_id=doc.id, version_id="document_version:nao_existe_reloc"
            )
        doc2, version2 = _upload_fixture(
            rt,
            sup_id=sup.id,
            lib_id=lib.id,
            filename="outro.txt",
            content=b"outro conteudo",
        )
        with pytest.raises(RuntimeError, match="não pertence"):
            queue.resume_upload_document(
                document_id=doc.id, version_id=version2.id
            )
        assert not queue.has_job_for_upload(document_id=doc.id)
        assert not queue.has_job_for_upload(document_id=doc2.id)

        capsys.readouterr()
        code = cli_maint.main(
            ["resume-upload", "--document-id", "document:inexistente_cli_reloc"]
        )
        captured = capsys.readouterr()
        assert code == 2
        error = _parse_cli_json("", captured.err)
        assert "inexistente" in error["error"].lower()
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_upload_compensation_indeterminate_checks_real_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_reloc_up6_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="up6")
        backend = rt.backend
        assert backend is not None
        sup = _create_user(rt, "reloc_up6_sup", "Superadmin Upload 6")
        _assign_superadmin(rt, sup.id)
        lib = rt.library.create_library(
            actor_id=sup.id, name="Lib Upload 6", kind=LibraryKind.PRIVATE
        )
        # Caso 1: transação de compensação confirma commit mas resposta é perdida.
        doc1, ver1 = _upload_fixture(
            rt, sup_id=sup.id, lib_id=lib.id, filename="comp_pos_commit.txt"
        )
        idem1 = f"ingest_document:{doc1.id}:{ver1.id}"
        original_run_transaction = backend.run_transaction
        lost = {"hit": False}

        def _lose_after_compensation_commit(sql: str, params: Any = None) -> Any:
            if "UPLOAD_COMPENSATION_JOB_EXISTS" in sql and not lost["hit"]:
                original_run_transaction(sql, params)
                lost["hit"] = True
                raise ConnectionError("resposta perdida após commit da compensação")
            return original_run_transaction(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lose_after_compensation_commit)
        with pytest.raises(UploadCompensationIndeterminateError):
            rt.library.rollback_uploaded_document(
                document_id=doc1.id,
                version_id=ver1.id,
                processing_queue=rt.queue,
                idempotency_key=idem1,
            )
        monkeypatch.setattr(backend, "run_transaction", original_run_transaction)
        assert lost["hit"] is True
        assert (
            rt.library.uploaded_document_state(
                document_id=doc1.id, version_id=ver1.id
            )
            == "absent"
        )
        assert backend.get_by_id(doc1.id, table="document") is None
        assert backend.get_by_id(ver1.id, table="document_version") is None

        # Caso 2: falha antes do commit -> estado real permanece presente.
        doc2, ver2 = _upload_fixture(
            rt, sup_id=sup.id, lib_id=lib.id, filename="comp_antes_commit.txt", content=b"v2 comp"
        )
        idem2 = f"ingest_document:{doc2.id}:{ver2.id}"
        failed_before = {"hit": False}

        def _lose_before_compensation_commit(sql: str, params: Any = None) -> Any:
            if "UPLOAD_COMPENSATION_JOB_EXISTS" in sql and not failed_before["hit"]:
                failed_before["hit"] = True
                raise ConnectionError("falha antes do commit da compensação")
            return original_run_transaction(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lose_before_compensation_commit)
        with pytest.raises(UploadCompensationIndeterminateError):
            rt.library.rollback_uploaded_document(
                document_id=doc2.id,
                version_id=ver2.id,
                processing_queue=rt.queue,
                idempotency_key=idem2,
            )
        monkeypatch.setattr(backend, "run_transaction", original_run_transaction)
        assert failed_before["hit"] is True
        assert (
            rt.library.uploaded_document_state(
                document_id=doc2.id, version_id=ver2.id
            )
            == "present"
        )
        fobj2 = backend.get_by_id(ver2.file_object_id, table="file_object")
        assert fobj2 is not None and int(fobj2["ref_count"]) == 1
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_schema38_drain_revision_and_schema39_40_strict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db38 = f"bucketows_reloc_s38_{uuid.uuid4().hex[:8]}"
    db39 = f"bucketows_reloc_s39_{uuid.uuid4().hex[:8]}"
    db40 = f"bucketows_reloc_s40_{uuid.uuid4().hex[:8]}"
    try:
        await _run_real_schema38(db38, monkeypatch)
        backend = _backend(db38)
        # Schema 38 com metadados persistidos (ex.: preparo aditivo do restore) usa a
        # revisão persistida real em vez de forçar zero.
        backend.query(
            "DEFINE FIELD IF NOT EXISTS operation_revision ON TABLE system_state TYPE int DEFAULT 0;"
        )
        backend.query(
            "DEFINE FIELD IF NOT EXISTS restore_epoch ON TABLE system_state TYPE int DEFAULT 1;"
        )
        backend.query(
            "UPDATE system_state SET operation_revision = 0, restore_epoch = 1 "
            "WHERE operation_revision IS NONE OR restore_epoch IS NONE;"
        )
        backend.query(
            "UPSERT system_state:runtime SET key = 'runtime', state = 'normal', "
            "operation_revision = 7, restore_epoch = 1, version = 0, updated_at = time::now();"
        )
        backend.query(
            "CREATE processing_job:reloc_s38_running SET job_type = 'ingest_document', "
            "document_id = 'document:s38', actor_id = 'user:s38', "
            "idempotency_key = 'reloc-s38-running', status = 'running', attempts = 0, "
            "max_attempts = 3, worker_id = 'worker-s38', claim_token = 'claim-s38', "
            "fencing_token = 1, lease_until = time::now() + 1h, priority = 5, "
            "progress_pct = 0.0, operation_revision = 7, restore_epoch = 1, "
            "created_at = time::now(), updated_at = time::now();"
        )
        backend.query(
            "UPSERT system_state:maintenance SET key = 'maintenance', state = 'draining', "
            "schema_version = 38, version = 11, updated_at = time::now(), "
            "details = { operation_id: 'op-drain-s38', reason: 'drain', "
            "drain_deadline_at: time::now() - 1m };"
        )
        # Revisão observada deve ser 7: divergência é recusada antes de tocar no job.
        with pytest.raises(MaintenanceStateConflict):
            _interrupt_jobs_past_drain_deadline(
                backend,
                expected_operation_id="op-drain-s38",
                expected_fence=11,
                expected_operation_revision=0,
            )
        row_before = backend.get_by_id("processing_job:reloc_s38_running", table="processing_job")
        assert row_before and row_before["status"] == "running"
        interrupted = _interrupt_jobs_past_drain_deadline(
            backend,
            expected_operation_id="op-drain-s38",
            expected_fence=11,
            expected_operation_revision=7,
        )
        assert interrupted == 1
        row_after = backend.get_by_id("processing_job:reloc_s38_running", table="processing_job")
        assert row_after and row_after["status"] == "pending"
        assert row_after["error_message"] == "drain_deadline_exceeded"
        assert row_after.get("worker_id") is None
        backend.reset_connection()

        # Schema 39/40: ausência de autoridade runtime continua fail-closed (sem síntese).
        for db_s, schema_v in ((db39, 39), (db40, 40)):
            await _run_migrations_until(db_s, monkeypatch, schema_v)
            strict_backend = _backend(db_s)
            strict_backend.query("DELETE system_state:runtime;")
            with pytest.raises(MaintenanceStateConflict, match="indisponível"):
                _interrupt_jobs_past_drain_deadline(
                    strict_backend,
                    expected_operation_id="op",
                    expected_fence=0,
                    expected_operation_revision=0,
                )
            strict_backend.reset_connection()
    finally:
        await _drop_database(db38, monkeypatch)
        await _drop_database(db39, monkeypatch)
        await _drop_database(db40, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_restore_pending_historical_outbox_full_release_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = f"bucketows_reloc_rest_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="restore")
        backend = rt.backend
        assert backend is not None
        audit = AuditLogger(backend=backend)
        queue = ProcessingQueue(backend=backend)

        # Fixtures da linha temporal original (epoch 1).
        backend.query(
            "CREATE user:reloc_old SET username = 'reloc_old', full_name = 'Usuario Old', "
            "status = 'active';"
        )
        backend.query(
            "CREATE user_session:reloc_session SET user_id = user:reloc_old, "
            "token_hash = 'token-reloc-session', csrf_token = 'csrf-reloc', "
            "created_at = time::now(), last_activity_at = time::now(), "
            "expires_at = time::now() + 1h, revoked = false;"
        )
        old_job = queue.enqueue(
            job_type="ingest_document",
            document_id="document:reloc_restore_doc",
            actor_id="user:reloc_old",
            idempotency_key="reloc-restore-old-job",
        )
        old_outbox_id = f"reloc-restore-old-outbox-{uuid.uuid4().hex[:8]}"
        outbox_sql, outbox_params = AuditLogger.build_outbox_upsert(
            outbox_id=old_outbox_id,
            action="reloc.restore.historical_event",
            resource_type="system",
            resource_id="system",
            outcome="success",
            actor_id="user:reloc_old",
            details={"origem": "epoch-anterior"},
            occurred_at=datetime(2026, 12, 1, 10, 30, 0, tzinfo=timezone.utc),
        )
        backend.run_transaction(
            f"BEGIN TRANSACTION; {outbox_sql} COMMIT TRANSACTION;", outbox_params
        )
        old_outbox_record = to_record_id("audit_outbox", old_outbox_id)
        backend.query(
            "UPDATE $rid SET next_attempt_at = time::now() + 1h, "
            "last_error = 'HISTORICAL_PENDING_HOLD';",
            {"rid": old_outbox_record},
        )
        baseline_event = audit.record(
            action="reloc.restore.baseline",
            resource_type="system",
            resource_id="system",
            outcome="success",
            actor_id="user:reloc_old",
        )
        pre_state = backend.query("SELECT restore_epoch, operation_revision FROM system_state:runtime LIMIT 1;")
        assert pre_state and int(pre_state[0]["restore_epoch"]) == 1

        # Restore real (hardening transacional) -> epoch 2 + manutenção obrigatória.
        service = BackupService(
            library_service=SimpleNamespace(file_objects_by_id={}, documents={}),  # type: ignore[arg-type]
            auth_service=SimpleNamespace(users={}),  # type: ignore[arg-type]
            audit=audit,
            backend=backend,
        )
        manifest = BackupManifest(database_dump_sha256="e" * 64)
        manifest.snapshot_id = manifest.backup_id
        manifest.manifest_sha256 = manifest.compute_manifest_hash()
        restore_exec = service.execute_post_restore_hardening(
            actor_id="user:restore",
            backup_id=manifest.backup_id,
            manifest=manifest,
            tombstones=[],
            isolated_test=True,
        )
        assert restore_exec.restore_epoch == 2
        state_restored = read_system_state(backend)
        assert state_restored["maintenance_state"] == "maintenance"
        assert state_restored["restore_epoch"] == 2
        assert state_restored["maintenance"]["details"]["reason"] == "restore_validation_required"
        # Usuários isolados: sessão restaurada revogada e barreira de manutenção não pronta.
        session_row = backend.get_by_id("user_session:reloc_session", table="user_session")
        assert session_row and session_row["revoked"] is True
        assert session_row["revoked_reason"] == "backup_restore"
        compat_maint = evaluate_compatibility(state_restored)
        assert compat_maint["ready"] is False
        assert compat_maint["mutations_allowed"] is False
        # Intenções históricas permanecem isoladas por epoch (não publicadas/reivindicadas).
        candidates_pre = list_restored_intent_candidates(backend)
        assert candidates_pre["current_restore_epoch"] == 2
        assert candidates_pre["eligible_job_count"] == 1
        assert candidates_pre["eligible_outbox_count"] == 1
        assert str(candidates_pre["outbox"][0]["id"]).strip("⟨⟩") == f"audit_outbox:{old_outbox_id}"
        assert str(candidates_pre["jobs"][0]["id"]) == old_job.id
        assert queue.claim_next_job(
            worker_id="worker-pre-reconcile",
            job_types=("ingest_document",),
            lease_seconds=30,
        ) is None

        # 1. Validação pré-leave: cadeia criptográfica válida + evidência durável atual;
        # pendências históricas são classificadas, NÃO se exige outbox vazia.
        pre_verify = audit.verify_chain_full(actor_id="user:pre_leave")
        assert pre_verify["valid"] is True
        assert pre_verify["persisted"] is True
        assert pre_verify["persisted_record_verified"] is True
        pre_run_id = pre_verify["run_id"]
        pre_generation = pre_verify["generation"]
        assert isinstance(pre_generation, int) and pre_generation >= 1
        pre_report = audit.integrity_report()
        assert pre_report["outbox"]["pending_count"] == 1
        assert pre_report["chain_status"] == "intact_with_pending"
        assert pre_report["persisted_verification_record"]["run_id"] == pre_run_id
        assert audit.verify_chain_full(persist_manual=False)["valid"] is True

        # 2. Leave controlado.
        left = leave_maintenance(backend, reason="reloc-pos-pre-validacao")
        assert left["maintenance_state"] == "normal"
        assert evaluate_compatibility(left)["ready"] is True
        # Intenções históricas seguem isoladas até reconciliação explícita.
        assert queue.claim_next_job(
            worker_id="worker-pos-leave-sem-reconcile",
            job_types=("ingest_document",),
            lease_seconds=30,
        ) is None
        drained_before = audit.drain_outbox()
        assert drained_before == 0  # epoch antigo rejeitado pelo mecanismo real
        old_row_isolated = backend.query(
            "SELECT processed_at, restore_epoch FROM audit_outbox WHERE id = $rid;",
            {"rid": old_outbox_record},
        )
        assert old_row_isolated
        assert old_row_isolated[0]["processed_at"] is None
        assert int(old_row_isolated[0]["restore_epoch"]) == 1

        # 3. Reconciliação explícita por IDs autorizados via CLI real, preservando
        # fencing/epoch/revisão e identidade dos eventos (sem publicação cega).
        candidates = list_restored_intent_candidates(backend)
        expected_epoch = candidates["current_restore_epoch"]
        expected_revision = candidates["operation_revision"]
        allowed_outbox_ids = [
            str(row["id"])
            for row in candidates["outbox"]
            if row.get("correlation_id") == old_outbox_id
        ]
        assert len(allowed_outbox_ids) == 1
        selected_outbox_id = allowed_outbox_ids[0]
        capsys.readouterr()
        reconcile_code = cli_maint.main(
            [
                "reconcile-restored",
                "--jobs",
                old_job.id,
                "--outbox",
                selected_outbox_id,
                "--expected-epoch",
                str(expected_epoch),
                "--expected-operation-revision",
                str(expected_revision),
                "--reason",
                "reloc-validacao-humana",
            ]
        )
        captured = capsys.readouterr()
        assert reconcile_code == 0, captured.err
        reconciled = _parse_cli_json(captured.out)
        assert reconciled["dry_run"] is False
        assert reconciled["jobs_reconciled"] == 1
        assert reconciled["outbox_reconciled"] == 1
        assert reconciled["restore_epoch"] == expected_epoch
        assert reconciled["operation_revision"] > expected_revision
        # Reconciliar com revisão antiga é recusado (preserva fencing/revisão).
        capsys.readouterr()
        stale_code = cli_maint.main(
            [
                "reconcile-restored",
                "--outbox",
                selected_outbox_id,
                "--expected-epoch",
                str(expected_epoch),
                "--expected-operation-revision",
                str(expected_revision),
            ]
        )
        stale_cap = capsys.readouterr()
        assert stale_code == 2
        assert "revisão" in _parse_cli_json("", stale_cap.err)["error"].lower()

        # Publicação normal após reconciliação; identidade do evento antigo preservada.
        drained = audit.drain_outbox()
        assert drained >= 1
        pending_after = audit.outbox_status()
        assert pending_after["pending_count"] == 0
        published_old = backend.query(
            "SELECT action, correlation_id, timestamp_utc FROM audit_event "
            "WHERE correlation_id = $cid;",
            {"cid": old_outbox_id},
        )
        assert published_old and published_old[0]["action"] == "reloc.restore.historical_event"
        assert published_old[0]["correlation_id"] == old_outbox_id
        assert str(published_old[0]["timestamp_utc"]).startswith("2026-12-01T10:30:00")
        reconcile_event = backend.query(
            "SELECT action FROM audit_event WHERE action = 'restore.intents.reconcile' LIMIT 1;"
        )
        assert reconcile_event
        # Job reconciliado retorna à linha atual e é reivindicável (epoch/revisão novos).
        claimed = queue.claim_next_job(
            worker_id="worker-final",
            job_types=("ingest_document",),
            lease_seconds=30,
        )
        assert claimed is not None and claimed.id == old_job.id
        assert claimed.restore_epoch == 2
        assert claimed.operation_revision == reconciled["operation_revision"]
        assert claimed.status == JobStatus.RUNNING

        # 4. Validação final: outbox vazia, NOVA verificação persistida, confirmação
        # direta no registro persistido e chain_status=intact antes de liberar usuários.
        final_state = read_system_state(backend)
        assert final_state["maintenance_state"] == "normal"
        assert evaluate_compatibility(final_state)["ready"] is True
        final_verify = audit.verify_chain_full(actor_id="user:final_release")
        assert final_verify["valid"] is True
        assert final_verify["persisted"] is True
        assert final_verify["persisted_record_verified"] is True
        assert final_verify["run_id"] != pre_run_id
        assert final_verify["generation"] > pre_generation
        assert final_verify["persisted_record"]["run_id"] == final_verify["run_id"]
        assert final_verify["persisted_record"]["generation"] == final_verify["generation"]
        assert audit.integrity_report()["outbox"]["pending_count"] == 0
        assert audit.integrity_report()["chain_status"] == "intact"

        # Leitura direta por nova instância (sem confiar em cache do processo).
        fresh_backend = _backend(db)
        fresh_audit = AuditLogger(backend=fresh_backend)
        direct_record = fresh_audit.read_persisted_manual_verification()
        assert direct_record is not None
        assert direct_record["run_id"] == final_verify["run_id"]
        assert direct_record["generation"] == final_verify["generation"]
        assert direct_record["valid"] is True
        assert direct_record["persisted"] is True
        assert direct_record["persisted_record"]["run_id"] == final_verify["run_id"]
        assert direct_record["persisted_record"]["generation"] == final_verify["generation"]
        loaded_fresh = fresh_audit.get_chain_verification()
        assert loaded_fresh is not None
        assert loaded_fresh["run_id"] == final_verify["run_id"]
        assert loaded_fresh["generation"] == final_verify["generation"]
        fresh_report = fresh_audit.integrity_report()
        assert fresh_report["chain_status"] == "intact"
        assert fresh_report["outbox"]["pending_count"] == 0
        assert fresh_report["persisted_verification_record"]["run_id"] == final_verify["run_id"]
        # Evidência anterior (pré-leave) não é a nova verificação final.
        assert pre_run_id != final_verify["run_id"]
        assert baseline_event.event_hash in {
            e.event_hash for e in fresh_audit.events
        }
        fresh_backend.reset_connection()
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_release_closure_schema38_origin_compatible_preupgrade_and_postupgrade_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = f"bucketows_reloc_s38orig_{uuid.uuid4().hex[:8]}"
    try:
        await _run_real_schema38(db, monkeypatch)
        backend = _backend(db)
        audit_v1 = AuditLogger(backend=backend)
        event = audit_v1.record(
            action="reloc.schema38.event",
            resource_type="system",
            resource_id="system",
            outcome="success",
            actor_id="user:s38",
        )
        state_before = read_system_state(backend)
        assert state_before["schema_version"] == 38
        assert evaluate_compatibility(state_before)["schema_compatible"] is True
        # Pré-upgrade no schema 38: validação criptográfica compatível SEM exigir campos
        # introduzidos pela migration 39 (runtime/verification_lock/audit_verification).
        pre_crypto = audit_v1.verify_chain_full(persist_manual=False)
        assert pre_crypto["valid"] is True
        assert pre_crypto["events_checked"] == 1
        assert pre_crypto["tail_hash"] == event.event_hash
        assert audit_v1.read_persisted_manual_verification() is None
        assert audit_v1.get_chain_verification() is None

        # Simula origem restaurada em manutenção antes do upgrade para schema 40.
        backend.query(
            "UPSERT system_state:maintenance SET key = 'maintenance', state = 'maintenance', "
            "schema_version = 38, details = { reason: 'restore_validation_required' }, "
            "updated_at = time::now(), version = (version ?? 0) + 1;"
        )
        mgr = AsyncMigrationManager()
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 40
        state_after = read_system_state(backend)
        assert state_after["schema_version"] == 40
        # Exige nova evidência durável completa após upgrade e antes de liberar usuários.
        if state_after["maintenance_state"] != "maintenance":
            # A migration finaliza normal por contrato; a exposição deve permanecer isolada
            # até a nova verificação persistida. Recoloca-se a barreira para o gate.
            from open_notebook.database.maintenance import enter_full_maintenance

            state_after = enter_full_maintenance(
                backend, reason="reloc-schema38-pos-upgrade", timeout_seconds=5.0
            )
            assert state_after["maintenance_state"] == "maintenance"
        post_verify = audit_v1.verify_chain_full(actor_id="user:post_upgrade")
        assert post_verify["valid"] is True
        assert post_verify["persisted"] is True
        assert post_verify["persisted_record_verified"] is True
        assert post_verify["run_id"] != pre_crypto["run_id"]
        fresh_backend = _backend(db)
        fresh = AuditLogger(backend=fresh_backend)
        record = fresh.read_persisted_manual_verification()
        assert record is not None
        assert record["run_id"] == post_verify["run_id"]
        assert record["generation"] == post_verify["generation"]
        assert record["valid"] is True
        fresh_report = fresh.integrity_report()
        assert fresh_report["chain_status"] == "intact"
        assert fresh_report["outbox"]["pending_count"] == 0
        left = leave_maintenance(backend, reason="reloc-schema38-final")
        assert left["maintenance_state"] == "normal"
        assert evaluate_compatibility(left)["ready"] is True
        fresh_backend.reset_connection()
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
