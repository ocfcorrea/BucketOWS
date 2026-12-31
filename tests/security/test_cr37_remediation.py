"""Regressões da estabilização CR37 (PR #37): integridade de Vault, jobs e conexões SurrealDB."""

from __future__ import annotations

import base64
import io
import json
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import PermissionCatalog, RoleAssignment, ScopeType
from open_notebook.database import repository as repo_mod
from open_notebook.database import state_store as store_mod
from open_notebook.processing.queue import JobStatus, ProcessingJob, ProcessingQueue
from open_notebook.vault.library import (
    LibraryKind,
    QuarantineStatus,
    UploadPersistenceIndeterminateError,
)


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag: str = "cr37") -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / f"vault_{tag}"), persist=False)


def _test_jwt(ttl_seconds: int = 3600) -> str:
    payload = json.dumps({"exp": int(time.time()) + ttl_seconds}).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{b64}.sig"


def test_cr37_01_post_commit_read_failure_preserves_reservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Falha pré-tx compensa; versão persistida bloqueia rollback e reconciliador ajusta sobras."""
    rt = _runtime(tmp_path, monkeypatch, "memlib")
    sup = rt.auth.bootstrap_superadmin(
        username="cr37owner",
        full_name="Owner CR37",
        password="FraseCR37Segura2026!",
    )
    uploader = rt.auth.create_user(
        username="cr37uploader",
        full_name="Uploader Sem ManageVersions",
        password="FraseCR37Segura2026!",
    )
    lib = rt.library.create_library(
        actor_id=sup.id,
        name="Lib CR37",
        kind=LibraryKind.SHARED,
    )
    # Concede acesso apenas na biblioteca (upload), mas nega explicitamente manage_versions no doc
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=uploader.id,
            role_id="role:library_manager",
            scope_type=ScopeType.LIBRARY,
            scope_id=lib.id,
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    doc, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="doc.txt",
        content=b"conteudo inicial estavel",
    )
    from open_notebook.auth.models import ResourcePermissionRule

    rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="user",
            subject_id=uploader.id,
            scope_type=ScopeType.DOCUMENT,
            scope_id=doc.id,
            permission=PermissionCatalog.DOCUMENTS_MANAGE_VERSIONS,
            effect="deny",
            granted_by=sup.id,
        )
    )
    doc_v1 = rt.library.versions[doc.current_version_id or ""]
    fobj_before = rt.library.file_objects_by_id[doc_v1.file_object_id]
    assert fobj_before.ref_count == 1

    # Versão já persistida não pode ter ref_count decrementado por _rollback_file_reservation
    assert rt.library._rollback_file_reservation(fobj_before.id, version_id=doc_v1.id) is False
    assert rt.library.file_objects_by_id[fobj_before.id].ref_count == 1

    # Sem permissão na etapa pré-upload não chega a criar file_object
    with pytest.raises(PermissionError):
        rt.library.upload_document(
            actor_id=uploader.id,
            library_id=lib.id,
            filename="negado.txt",
            content=b"conteudo negado unico",
            existing_document_id=doc.id,
        )
    assert len(rt.library.file_objects_by_id) == 1

    # Caso 1: falha comprovadamente pré-transação após reserva do arquivo
    # (ex.: documento removido entre prevalidate_upload e leitura de self.documents) DEVE compensar
    orig_prevalidate = rt.library.prevalidate_upload
    monkeypatch.setattr(rt.library, "prevalidate_upload", lambda **_kw: doc)
    orig_docs = dict(rt.library.documents)
    rt.library.documents.clear()
    with pytest.raises(KeyError):
        rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="doc_removido_pre_tx.txt",
            content=b"conteudo pre tx compensavel",
            existing_document_id=doc.id,
        )
    rt.library.documents.update(orig_docs)
    monkeypatch.setattr(rt.library, "prevalidate_upload", orig_prevalidate)
    denied_objs = [
        f for f in rt.library.file_objects_by_id.values() if f.id != fobj_before.id
    ]
    assert len(denied_objs) == 1
    assert denied_objs[0].ref_count == 0
    assert denied_objs[0].quarantine_status == QuarantineStatus.PENDING_DELETE.value

    # Reconciliador preserva referência real de doc_v1 e limpa objeto sem versões
    res_keep = rt.library.reconcile_file_object_references(fobj_before.id)
    assert res_keep["actual_refs"] == 1
    assert res_keep["quarantine_status"] == QuarantineStatus.APPROVED.value
    res_clean = rt.library.reconcile_file_object_references(denied_objs[0].id)
    assert res_clean["actual_refs"] == 0
    assert res_clean["quarantine_status"] == QuarantineStatus.PENDING_DELETE.value


def test_cr37_01_post_commit_read_and_adjacent_file_create_with_backend_stub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stub persistente: (a) leitura pós-commit com falha não faz rollback; (b) CREATE file_object perdido mantém arquivo."""
    rt = _runtime(tmp_path, monkeypatch, "stub")
    sup = rt.auth.bootstrap_superadmin(
        username="cr37stub",
        full_name="Stub CR37",
        password="FraseCR37Segura2026!",
    )
    lib = rt.library.create_library(
        actor_id=sup.id,
        name="Lib Stub",
        kind=LibraryKind.SHARED,
    )
    doc, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="v1.txt",
        content=b"primeira versao real",
    )
    lib_svc = rt.library
    lib_id = lib.id
    lib_obj = lib_svc.libraries[lib_id]
    fobj = lib_svc.file_objects_by_id[lib_svc.versions[doc.current_version_id or ""].file_object_id]

    class _StubBackend:
        def __init__(self) -> None:
            self.created_file: dict[str, Any] | None = None
            self.rollback_tx_calls = 0

        def get_by_id(self, record_id: str, table: str | None = None) -> dict[str, Any] | None:
            if table == "document":
                return doc.model_dump(mode="python")
            if table == "document_version":
                raise ConnectionError("leitura pós-commit falhou")
            if table == "library":
                return lib_obj.model_dump(mode="python")
            return None

        def query(self, sql: str, params: dict[str, Any] | None = None) -> list[Any]:
            if "SELECT * FROM $rid LIMIT 1" in sql and self.created_file:
                return [self.created_file]
            return []

        def query_with_retry(
            self, sql: str, params: dict[str, Any] | None = None, **_kwargs: Any
        ) -> list[Any]:
            if "ROLLBACK_REFUSED_VERSION_EXISTS" in sql:
                self.rollback_tx_calls += 1
                return [True]
            if "SELECT" in sql and "FROM $lrid" in sql:
                return []
            if "UPDATE $lrid SET" in sql:
                return [{"id": "system_state:lease"}]
            return []

        def run_transaction(self, sql: str, params: dict[str, Any] | None = None) -> list[Any]:
            if "CREATE $rid CONTENT $data" in sql:
                # Simula commit bem-sucedido no banco seguido de perda de resposta na rede
                data = dict((params or {}).get("data") or {})
                data["id"] = str((params or {}).get("rid"))
                self.created_file = data
                raise ConnectionError("resposta perdida após CREATE file_object")
            if "UPLOAD_VERSION_INCONSISTENT" in sql:
                return [{"status": "ok"}]
            return []

    stub = _StubBackend()
    lib_svc.backend = stub  # type: ignore[assignment]
    monkeypatch.setattr(lib_svc, "libraries", {lib_id: lib_obj})
    monkeypatch.setattr(lib_svc, "documents", {doc.id: doc})

    class _FailingVerMap(dict):  # type: ignore[type-arg]
        def get(self, key: Any, default: Any = None) -> Any:
            raise ConnectionError("falha de leitura pós-commit em versions.get")

    monkeypatch.setattr(lib_svc, "versions", _FailingVerMap())

    with pytest.raises(UploadPersistenceIndeterminateError) as exc_info:
        lib_svc.upload_document(
            actor_id=sup.id,
            library_id=lib_id,
            filename="v2.txt",
            content=b"conteudo novo para disparo create perdido",
            existing_document_id=doc.id,
        )
    assert exc_info.value.persisted_confirmed is True
    assert exc_info.value.document_state == "present"
    assert stub.rollback_tx_calls == 0
    # Arquivo físico criado pelo CREATE perdido NÃO foi removido indevidamente
    assert stub.created_file is not None
    phys = lib_svc.storage.resolve_safe_path("originals", str(stub.created_file["storage_key"]))
    assert phys.exists()
    assert fobj.ref_count == 1


def test_cr37_01_http_router_maps_upload_indeterminate_to_503_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Router HTTP de upload mapeia UploadPersistenceIndeterminateError para HTTP 503 recuperável."""
    rt = _runtime(tmp_path, monkeypatch, "http503")
    sup = rt.auth.bootstrap_superadmin(
        username="cr37http",
        full_name="HTTP CR37",
        password="FraseCR37Segura2026!",
    )
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib HTTP CR37", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "cr37http", "password": "FraseCR37Segura2026!"},
    )
    assert login_resp.status_code == 200
    headers = {"X-CSRF-Token": login_resp.json()["csrf_token"]}

    def _raise_indeterminate(**_kwargs: Any) -> Any:
        raise UploadPersistenceIndeterminateError(
            "Leitura pós-commit falhou; reserva preservada.",
            document_id="document:doc123",
            version_id="document_version:ver123",
            file_object_id="file_object:f123",
            document_state="present",
            persisted_confirmed=True,
            recovery_command="python -m open_notebook.cli.maintenance resume-upload --document-id document:doc123",
        )

    monkeypatch.setattr(rt.library, "upload_document", _raise_indeterminate)
    resp = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": "Teste 503"},
        files={"file": ("indet503.txt", b"bytes 503", "text/plain")},
        headers=headers,
    )
    assert resp.status_code == 503, resp.text
    body = resp.json()
    assert body["recovery_required"] is True
    assert body["document_state"] == "present"
    assert body["persisted_confirmed"] is True
    assert body["document_id"] == "document:doc123"
    assert body["version_id"] == "document_version:ver123"


def test_cr37_02_historical_error_messages_match_executable_paths() -> None:
    """Mensagens de epoch histórico em queue.py apontam apenas para caminhos realmente aceitos."""
    pending_job = ProcessingJob(
        id="processing_job:p1",
        job_type="ingest_document",
        document_id="document:d1",
        document_version_id="document_version:v1",
        actor_id="user:u1",
        idempotency_key="ingest_document:document:d1:document_version:v1",
        status=JobStatus.PENDING,
        attempts=0,
        max_attempts=3,
        restore_epoch=1,
    )
    msg_pending = str(ProcessingQueue._historical_epoch_error(pending_job, 2))
    assert "reconcile-restored" in msg_pending
    assert "recover-restored-upload" not in msg_pending

    retryable_job = pending_job.model_copy(
        update={"id": "processing_job:r1", "status": JobStatus.ERROR, "attempts": 1, "max_attempts": 3}
    )
    msg_retryable = str(ProcessingQueue._historical_epoch_error(retryable_job, 2))
    assert "reconcile-restored" in msg_retryable
    assert "recover-restored-upload" not in msg_retryable

    exhausted_job = pending_job.model_copy(
        update={
            "id": "processing_job:e1",
            "status": JobStatus.ERROR,
            "attempts": 3,
            "max_attempts": 3,
            "payload": {"library_id": "library:l1"},
        }
    )
    msg_exhausted = str(
        ProcessingQueue._historical_epoch_error(
            exhausted_job, 2, library_id="library:l1", current_revision=7
        )
    )
    assert "recover-restored-upload" in msg_exhausted
    assert "--document-id document:d1" in msg_exhausted
    assert "--library-id library:l1" in msg_exhausted
    assert "--expected-epoch 2" in msg_exhausted
    assert "--expected-operation-revision 7" in msg_exhausted
    assert "reconcile-restored" not in msg_exhausted

    cancelled_job = pending_job.model_copy(
        update={"id": "processing_job:c1", "status": JobStatus.CANCELLED, "attempts": 1}
    )
    msg_cancelled = str(ProcessingQueue._historical_epoch_error(cancelled_job, 2))
    assert "reconcile-restored" not in msg_cancelled
    assert "recover-restored-upload" not in msg_cancelled


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_scope", ["root", "database", "auto"])
@pytest.mark.parametrize("fail_stage", ["authenticate_cached", "signin", "use"])
async def test_cr37_03_async_db_connection_closes_on_setup_failure(
    monkeypatch: pytest.MonkeyPatch,
    auth_scope: str,
    fail_stage: str,
) -> None:
    """Falha em authenticate/signin/use no async db_connection fecha AsyncSurreal sem retries extras."""
    monkeypatch.setenv("SURREAL_AUTH_SCOPE", auth_scope)
    monkeypatch.setenv("SURREAL_USER", "usr")
    monkeypatch.setenv("SURREAL_PASSWORD", "pwd")
    monkeypatch.setenv("SURREAL_PASS", "pwd")
    monkeypatch.setenv("SURREAL_NAMESPACE", "ns")
    monkeypatch.setenv("SURREAL_DATABASE", "db")
    repo_mod.invalidate_token(
            repo_mod.credential_cache_key(
            url=repo_mod.get_database_url(),
            username="usr",
            password="pwd",
            scope="root",
        ),
            repo_mod.get_cached_token(repo_mod.credential_cache_key(
            url=repo_mod.get_database_url(),
            username="usr",
            password="pwd",
            scope="root",
        )) or "",
        )
    repo_mod.invalidate_token(
            repo_mod.credential_cache_key(
            url=repo_mod.get_database_url(),
            username="usr",
            password="pwd",
            scope="db:ns:db",
        ),
            repo_mod.get_cached_token(repo_mod.credential_cache_key(
            url=repo_mod.get_database_url(),
            username="usr",
            password="pwd",
            scope="db:ns:db",
        )) or "",
        )

    instances: list[Any] = []

    class _FakeAsyncSurreal:
        def __init__(self, url: str) -> None:
            self.url = url
            self.auth_calls = 0
            self.signin_calls = 0
            self.use_calls = 0
            self.close_calls = 0
            instances.append(self)

        async def authenticate(self, token: str) -> None:
            self.auth_calls += 1
            if fail_stage == "authenticate_cached":
                raise RuntimeError("jwt_invalido")

        async def signin(self, creds: dict[str, Any]) -> str:
            self.signin_calls += 1
            if fail_stage == "signin":
                if auth_scope == "auto" and self.signin_calls == 1 and "namespace" in creds:
                    raise RuntimeError("authentication fallback root")
                raise RuntimeError("signin_falhou")
            return _test_jwt()

        async def use(self, ns: str, db: str) -> None:
            self.use_calls += 1
            if fail_stage == "use":
                raise RuntimeError("use_falhou")

        async def close(self) -> None:
            self.close_calls += 1

    monkeypatch.setattr(repo_mod, "AsyncSurreal", _FakeAsyncSurreal)
    scope_for_cache = "root" if auth_scope == "root" else "db:ns:db"
    cache_key = repo_mod.credential_cache_key(
        url=repo_mod.get_database_url(),
        username="usr",
        password="pwd",
        scope=scope_for_cache,
    )
    if fail_stage == "authenticate_cached":
        repo_mod.store_token(cache_key, _test_jwt())

    with pytest.raises(RuntimeError) as exc_info:
        async with repo_mod.db_connection():
            pytest.fail("db_connection não deveria ceder conexão após falha no setup")

    assert len(instances) == 1
    inst = instances[0]
    assert inst.close_calls == 1
    if fail_stage == "authenticate_cached":
        assert "jwt_invalido" in str(exc_info.value)
        assert inst.auth_calls == 1
        assert inst.signin_calls == 0
        assert repo_mod.get_cached_token(cache_key) is None
    elif fail_stage == "signin":
        assert "signin_falhou" in str(exc_info.value)
        expected_signins = 2 if auth_scope == "auto" else 1
        assert inst.signin_calls == expected_signins
    else:
        assert "use_falhou" in str(exc_info.value)
        assert inst.use_calls == 1


@pytest.mark.parametrize("auth_scope", ["root", "database", "auto"])
@pytest.mark.parametrize("fail_stage", ["authenticate_cached", "signin", "use"])
def test_cr37_04_sync_surreal_backend_connect_closes_on_setup_failure(
    monkeypatch: pytest.MonkeyPatch,
    auth_scope: str,
    fail_stage: str,
) -> None:
    """Falha em authenticate/signin/use em SurrealBackend._connect fecha Surreal e não retém _conn."""
    backend = store_mod.SurrealBackend(
        url="ws://127.0.0.1:18000/rpc",
        namespace="ns",
        database="db",
        username="usr",
        password="pwd",
        auth_scope=auth_scope,
    )
    scope_for_cache = "root" if auth_scope == "root" else "db:ns:db"
    cache_key = store_mod.credential_cache_key(
        url="ws://127.0.0.1:18000/rpc",
        username="usr",
        password="pwd",
        scope=scope_for_cache,
    )
    store_mod.invalidate_token(cache_key, store_mod.get_cached_token(cache_key) or "")
    instances: list[Any] = []

    class _FakeSyncSurreal:
        def __init__(self, url: str) -> None:
            self.url = url
            self.auth_calls = 0
            self.signin_calls = 0
            self.use_calls = 0
            self.close_calls = 0
            instances.append(self)

        def authenticate(self, token: str) -> None:
            self.auth_calls += 1
            if fail_stage == "authenticate_cached":
                raise RuntimeError("sync_jwt_invalido")

        def signin(self, creds: dict[str, Any]) -> str:
            self.signin_calls += 1
            if fail_stage == "signin":
                if auth_scope == "auto" and self.signin_calls == 1 and "namespace" in creds:
                    raise RuntimeError("namespace denied fallback")
                raise RuntimeError("sync_signin_falhou")
            return _test_jwt()

        def use(self, ns: str, db: str) -> None:
            self.use_calls += 1
            if fail_stage == "use":
                raise RuntimeError("sync_use_falhou")

        def close(self) -> None:
            self.close_calls += 1

    monkeypatch.setattr(store_mod, "Surreal", _FakeSyncSurreal)
    if fail_stage == "authenticate_cached":
        store_mod.store_token(cache_key, _test_jwt())

    with pytest.raises(RuntimeError) as exc_info:
        backend._get_conn()

    assert len(instances) == 1
    inst = instances[0]
    assert inst.close_calls == 1
    assert backend._conn is None
    if fail_stage == "authenticate_cached":
        assert "sync_jwt_invalido" in str(exc_info.value)
        assert inst.auth_calls == 1
        assert inst.signin_calls == 0
        assert store_mod.get_cached_token(cache_key) is None
    elif fail_stage == "signin":
        assert "sync_signin_falhou" in str(exc_info.value)
    else:
        assert "sync_use_falhou" in str(exc_info.value)
        assert inst.use_calls == 1


def test_cr37_05_runbooks_forbid_enter_before_phase_c() -> None:
    """Runbooks não orientam chamar maintenance enter após upgrade 38->40 antes da Fase C."""
    root = Path(__file__).resolve().parents[2]
    runbook = (root / "docs" / "RUNBOOK-UPDATE.md").read_text(encoding="utf-8")
    backup_doc = (root / "docs" / "BACKUP-RESTORE.md").read_text(encoding="utf-8")

    assert "reestabeleça barreira de manutenção com\n      `enter`" not in runbook
    assert "reestabeleça barreira de manutenção com `enter`" not in runbook
    assert "reativar a barreira de manutenção" not in backup_doc
    assert "reative a barreira de manutenção" not in backup_doc
    assert "OUTBOX_RESTORE_EPOCH_MISMATCH" in runbook
    assert "OUTBOX_RESTORE_EPOCH_MISMATCH" in backup_doc
    assert "recover-restored-upload" in runbook
    assert "recover-restored-upload" in backup_doc


def test_cr37_01_reconcile_protects_inflight_upload_reservations_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """reconcile_file_object_references recusa baixar ref_count enquanto houver upload em andamento."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    rt = _runtime(tmp_path, monkeypatch, "inflight_mem")
    sup = rt.auth.bootstrap_superadmin(
        username="cr37inflight",
        full_name="Inflight CR37",
        password="FraseCR37Segura2026!",
    )
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib Inflight", kind=LibraryKind.SHARED
    )
    entered = threading.Event()
    release = threading.Event()
    orig_setitem = rt.library.documents.__setitem__

    class _BlockedDocs(dict):  # type: ignore[type-arg]
        def __setitem__(self, k: Any, v: Any) -> None:
            entered.set()
            assert release.wait(timeout=5.0)
            super().__setitem__(k, v)

    _ = orig_setitem
    docs_proxy = _BlockedDocs(rt.library.documents)
    monkeypatch.setattr(rt.library, "documents", docs_proxy)

    def _run_upload() -> Any:
        return rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="inflight_mem.txt",
            content=b"conteudo protegido em voo",
        )

    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(_run_upload)
        assert entered.wait(timeout=5.0)
        fobjs = list(rt.library.file_objects_by_id.values())
        assert len(fobjs) == 1 and fobjs[0].ref_count == 1
        rec = rt.library.reconcile_file_object_references(fobjs[0].id)
        assert rec["status"] == "upload_in_flight"
        assert rec["active_upload_leases"] == 1
        assert rec["reconciled"] is False
        assert fobjs[0].ref_count == 1
        assert fobjs[0].quarantine_status == QuarantineStatus.APPROVED.value
        assert rt.library.cleanup_pending_unlinks() == 0
        release.set()
        fut.result(timeout=5.0)

    assert rt.library.reconcile_file_object_references(fobjs[0].id)["actual_refs"] == 1


def test_cr37_02_cli_authenticate_operator_blocks_spoofing_and_impersonation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fronteira CLI de recover-restored-upload recusa autodeclaração sem credencial e impersonação."""
    from types import SimpleNamespace

    from open_notebook.cli import maintenance as cli_maint

    class _FakeUser:
        id = "user:real_op"
        username = "real_op"

    class _FakeSvc:
        id = "service_account:svc1"
        scopes = {"documents.reprocess", "jobs.read"}

    class _FakeTok:
        scopes = {"documents.reprocess"}

    class _FakeSession:
        id = "user_session:s1"

    class _FakeAuth:
        def authenticate_api_token(self, token: str) -> tuple[Any, Any]:
            assert token == "btk_valido"
            return _FakeSvc(), _FakeTok()

        def authenticate_session(self, token: str) -> tuple[Any, Any]:
            assert token == "sess_valida"
            return _FakeUser(), _FakeSession()

        def login_local(self, **_kwargs: Any) -> tuple[Any, str, Any]:
            return _FakeUser(), "raw", _FakeSession()

        def revoke_session_by_id(self, *_args: Any, **_kwargs: Any) -> bool:
            return True

    fake_backend = object()
    monkeypatch.setattr(cli_maint, "_build_operator_auth", lambda _b: _FakeAuth())
    monkeypatch.delenv("BUCKETOWS_OPERATOR_PASSWORD", raising=False)
    monkeypatch.delenv("BUCKETOWS_OPERATOR_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("BUCKETOWS_OPERATOR_API_TOKEN", raising=False)

    # 1. --actor-id sem credencial -> recusado
    with pytest.raises(PermissionError, match="Autenticação obrigatória"):
        cli_maint._authenticate_cli_operator(
            fake_backend,
            SimpleNamespace(actor_id="user:superadmin"),
        )

    # 2. --session-token-stdin válido + --actor-id divergente -> impersonação
    monkeypatch.setattr("sys.stdin", io.StringIO("sess_valida\n"))
    with pytest.raises(PermissionError, match="Impersonação recusada"):
        cli_maint._authenticate_cli_operator(
            fake_backend,
            SimpleNamespace(
                session_token_stdin=True, actor_id="user:superadmin"
            ),
        )

    # 3. --api-token-stdin válido + --actor-id divergente -> impersonação
    monkeypatch.setattr("sys.stdin", io.StringIO("btk_valido\n"))
    with pytest.raises(PermissionError, match="Impersonação recusada"):
        cli_maint._authenticate_cli_operator(
            fake_backend,
            SimpleNamespace(api_token_stdin=True, actor_id="user:superadmin"),
        )

    # 4. --api-token-stdin válido sem impersonação deriva actor_id e escopos
    monkeypatch.setattr("sys.stdin", io.StringIO("btk_valido\n"))
    _auth, actor_id, scopes, _tmp = cli_maint._authenticate_cli_operator(
        fake_backend,
        SimpleNamespace(api_token_stdin=True, actor_id=None),
    )
    assert actor_id == "service_account:svc1"
    assert scopes == {"documents.reprocess"}

    # 5. Antigas opções em argumentos são recusadas fail-closed
    with pytest.raises(PermissionError, match="removidas"):
        cli_maint._authenticate_cli_operator(
            fake_backend,
            SimpleNamespace(api_token="btk_valido", actor_id=None),
        )
