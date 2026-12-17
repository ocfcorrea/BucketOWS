"""Suíte abrangente de regressão e controle negativo do RELEASE GATE 05 (RG05-001..022)."""

from __future__ import annotations

import asyncio
import json
import pathlib
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME, BucketOWSRuntime
from open_notebook.auth.models import (
    PermissionCatalog,
    ResourcePermissionRule,
    RoleAssignment,
    ScopeType,
)
from open_notebook.auth.service import AuthenticationFailure
from open_notebook.database.state_store import DistributedLeaseLock, SurrealBackend
from open_notebook.processing.queue import (
    GPUConcurrencyController,
    GpuLeaseLostError,
    JobOwnershipError,
    ProcessingQueue,
)
from open_notebook.rag.engine import IndexedChunk
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.egress import (
    DataClassification,
    EgressPolicyViolation,
    EgressRequestContext,
    SSRFViolationError,
    validate_external_url,
    validate_ollama_url,
)
from open_notebook.security.headers import (
    redact_sensitive_text,
    resolve_client_ip,
)
from open_notebook.security.passwords import PasswordPolicyError
from open_notebook.vault.library import LibraryKind, PrivacyPolicy, VaultIntegrityError
from open_notebook.vault.quarantine import QuarantinePipeline, QuarantineSecurityError


@pytest.fixture(autouse=True)
def _test_env(monkeypatch):
    monkeypatch.delenv("SURREAL_URL", raising=False)
    monkeypatch.delenv("BOOTSTRAP_TOKEN", raising=False)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("COOKIE_SECURE", "false")


def _make_runtime(tmp_path: Path) -> BucketOWSRuntime:
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    return rt


def _login_client(app, username: str, password: str) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app)
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}


def test_rg05_001_admin_hierarchy_step_up_and_atomic_recovery_tokens(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    super_u = rt.auth.bootstrap_superadmin(
        username="superadmin",
        full_name="Super Admin",
        password="FraseCofreAlfaSegura2026!",
    )
    sys_admin = rt.auth.create_user(
        actor_id=super_u.id,
        username="sysadmin",
        full_name="System Admin",
        password="FraseSistemaBetaSegura2026!",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=sys_admin.id,
            role_id="role:system_admin",
            granted_by=super_u.id,
        ),
        actor_is_superadmin=True,
    )
    alice = rt.auth.create_user(
        actor_id=super_u.id,
        username="alice",
        full_name="Alice Normal",
        password="FraseLeituraGamaSegura2026!",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=alice.id,
            role_id="role:reader",
            granted_by=super_u.id,
        ),
        actor_is_superadmin=True,
    )
    bob = rt.auth.create_user(
        actor_id=super_u.id,
        username="bob",
        full_name="Bob Leitor",
        password="FraseLeituraDeltaSegura2026!",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=bob.id,
            role_id="role:reader",
            granted_by=super_u.id,
        ),
        actor_is_superadmin=True,
    )
    # Alice possui biblioteca privada que sys_admin NÃO pode acessar
    alice_lib = rt.library.create_library(
        actor_id=alice.id, name="Cofre Privado Alice", kind=LibraryKind.PRIVATE
    )
    for perm in (PermissionCatalog.LIBRARIES_READ, PermissionCatalog.DOCUMENTS_READ):
        rt.pdp.add_rule(
            ResourcePermissionRule(
                subject_type="user",
                subject_id=alice.id,
                scope_type=ScopeType.LIBRARY,
                scope_id=alice_lib.id,
                effect="allow",
                permission=perm,
                granted_by=alice.id,
            )
        )

    app = create_bucketows_app(runtime=rt)
    sys_client, sys_hdr = _login_client(app, "sysadmin", "FraseSistemaBetaSegura2026!")

    # System_admin não pode emitir recovery-token para outros usuários com permissões de conteúdo/sistema superiores (DEC-027)
    assert (
        sys_client.post(
            f"/api/v1/admin/users/{bob.id}/recovery-token",
            headers=sys_hdr,
        ).status_code
        == 403
    )

    bad_step = sys_client.post(
        "/api/v1/auth/step-up",
        json={"password": "WrongPassword!"},
        headers=sys_hdr,
    )
    assert bad_step.status_code == 401

    step_ok = sys_client.post(
        "/api/v1/auth/step-up",
        json={"password": "FraseSistemaBetaSegura2026!"},
        headers=sys_hdr,
    )
    assert step_ok.status_code == 200

    # Para superadmin, alvo privilegiado exige step-up válido antes de emitir token para sysadmin
    super_client, super_hdr = _login_client(app, "superadmin", "FraseCofreAlfaSegura2026!")
    assert (
        super_client.post(
            f"/api/v1/admin/users/{sys_admin.id}/recovery-token",
            headers=super_hdr,
        ).status_code
        == 403
    )
    assert (
        super_client.post(
            "/api/v1/auth/step-up",
            json={"password": "FraseCofreAlfaSegura2026!"},
            headers=super_hdr,
        ).status_code
        == 200
    )
    assert (
        super_client.post(
            f"/api/v1/admin/users/{sys_admin.id}/recovery-token",
            headers=super_hdr,
        ).status_code
        == 200
    )

    # Mesmo após step-up, system_admin NÃO pode gerar token para superadmin (403)
    r_super = sys_client.post(
        f"/api/v1/admin/users/{super_u.id}/recovery-token",
        headers=sys_hdr,
    )
    assert r_super.status_code == 403

    # System_admin NÃO pode desativar ou revogar sessões de superadmin (403)
    assert (
        sys_client.patch(
            f"/api/v1/admin/users/{super_u.id}/status",
            json={"status": "blocked"},
            headers=sys_hdr,
        ).status_code
        == 403
    )
    assert (
        sys_client.post(
            f"/api/v1/admin/users/{super_u.id}/revoke-sessions",
            headers=sys_hdr,
        ).status_code
        == 403
    )

    # System_admin NÃO pode recuperar usuário com acesso a biblioteca fora do seu escopo (Alice)
    r_alice = sys_client.post(
        f"/api/v1/admin/users/{alice.id}/recovery-token",
        headers=sys_hdr,
    )
    assert r_alice.status_code == 403

    # Superadmin consegue gerar token para Bob, e emitir novo token invalida o anterior
    tok1 = rt.auth.create_recovery_token(
        created_by=super_u.id,
        target_user_id=bob.id,
        step_up_password="FraseCofreAlfaSegura2026!",
    )
    tok2 = rt.auth.create_recovery_token(
        created_by=super_u.id,
        target_user_id=bob.id,
        step_up_password="FraseCofreAlfaSegura2026!",
    )
    with pytest.raises(AuthenticationFailure):
        rt.auth.consume_recovery_token(raw_token=tok1, new_password="FraseNovaDeltaSegura2026!")

    # Política de senha fraca NÃO consome nem invalida tok2 prematuramente
    with pytest.raises(PasswordPolicyError):
        rt.auth.consume_recovery_token(raw_token=tok2, new_password="curta")

    # Consumo concorrente do mesmo token válido permite apenas 1 vencedor
    bob_client, _ = _login_client(app, "bob", "FraseLeituraDeltaSegura2026!")
    assert bob_client.get("/api/v1/auth/me").status_code == 200

    results: list[str] = []
    barrier = threading.Barrier(2)

    def _consume_worker() -> None:
        barrier.wait(timeout=5)
        try:
            rt.auth.consume_recovery_token(
                raw_token=tok2, new_password="FraseFinalDeltaSegura2026!"
            )
            results.append("ok")
        except AuthenticationFailure:
            results.append("err")

    threads = [threading.Thread(target=_consume_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert sorted(results) == ["err", "ok"]
    # Todas as sessões anteriores de Bob foram revogadas após redefinição
    assert bob_client.get("/api/v1/auth/me").status_code == 401


def test_rg05_002_service_account_zero_libraries_and_scope_governance(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    super_u = rt.auth.bootstrap_superadmin(
        username="superadmin",
        full_name="Super Admin",
        password="FraseCofreAlfaSegura2026!",
    )
    lib1 = rt.library.create_library(actor_id=super_u.id, name="Lib 1", kind=LibraryKind.SHARED)
    lib2 = rt.library.create_library(actor_id=super_u.id, name="Lib 2", kind=LibraryKind.SHARED)

    # Escopo administrativo é estritamente proibido para service account
    with pytest.raises((ValueError, PermissionError)):
        rt.auth.create_service_token(
            name="svc-bad",
            created_by=super_u.id,
            scopes={PermissionCatalog.USERS_RESET_PASSWORD},
            library_ids={lib1.id},
        )

    # Conta com library_ids vazio (0 bibliotecas) não acessa NADA (fail-closed)
    sa_zero, raw_zero, _ = rt.auth.create_service_token(
        name="svc-zero",
        created_by=super_u.id,
        scopes={PermissionCatalog.DOCUMENTS_READ},
        library_ids=set(),
    )
    assert rt.pdp.evaluate(
        sa_zero.id,
        PermissionCatalog.DOCUMENTS_READ,
        rt.library.library_node(lib1.id),
    ).allowed is False

    # Conta com [lib1.id] acessa lib1 e bloqueia lib2 via API
    doc1, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib1.id, filename="l1.txt", content=b"dados lib 1"
    )
    doc2, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib2.id, filename="l2.txt", content=b"dados lib 2"
    )
    sa_scoped, raw_scoped, tok_scoped = rt.auth.create_service_token(
        name="svc-lib1",
        created_by=super_u.id,
        scopes={
            PermissionCatalog.DOCUMENTS_READ,
            PermissionCatalog.DOCUMENTS_DOWNLOAD,
            PermissionCatalog.LIBRARIES_READ,
        },
        library_ids={lib1.id},
    )
    app = create_bucketows_app(runtime=rt)
    svc_client = TestClient(app)
    hdr_bearer = {"Authorization": f"Bearer {raw_scoped}"}
    zero_hdr = {"Authorization": f"Bearer {raw_zero}"}

    assert svc_client.get(f"/api/v1/documents/{doc1.id}/download", headers=hdr_bearer).status_code == 200
    assert svc_client.get(f"/api/v1/documents/{doc2.id}/download", headers=hdr_bearer).status_code == 403
    assert svc_client.get(f"/api/v1/documents/{doc1.id}/download", headers=zero_hdr).status_code == 403

    # Atualização de escopo e revogação via admin endpoints funcionam imediatamente
    sup_client, sup_hdr = _login_client(app, "superadmin", "FraseCofreAlfaSegura2026!")
    upd = sup_client.patch(
        f"/api/v1/admin/tokens/{sa_scoped.id}",
        json={"library_ids": [lib2.id]},
        headers=sup_hdr,
    )
    assert upd.status_code == 200
    assert svc_client.get(f"/api/v1/documents/{doc1.id}/download", headers=hdr_bearer).status_code == 403
    assert svc_client.get(f"/api/v1/documents/{doc2.id}/download", headers=hdr_bearer).status_code == 200

    rev = sup_client.post(f"/api/v1/admin/tokens/{sa_scoped.id}/revoke", headers=sup_hdr)
    assert rev.status_code == 200
    assert svc_client.get(f"/api/v1/documents/{doc2.id}/download", headers=hdr_bearer).status_code == 401
    assert tok_scoped.revoked is True or rt.auth.api_tokens_by_hash[tok_scoped.token_hash].revoked is True


def test_rg05_003_and_006_vault_invariants_shared_file_purge_and_download_type(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    super_u = rt.auth.bootstrap_superadmin(
        username="superadmin",
        full_name="Super Admin",
        password="FraseCofreAlfaSegura2026!",
    )
    other = rt.auth.create_user(
        actor_id=super_u.id,
        username="owner2",
        full_name="Owner Two",
        password="FraseProprietarioZetaSegura2026!",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=other.id,
            role_id="role:reader",
            granted_by=super_u.id,
        ),
        actor_is_superadmin=True,
    )
    lib_a = rt.library.create_library(actor_id=super_u.id, name="Lib A", kind=LibraryKind.PRIVATE)
    lib_b = rt.library.create_library(actor_id=super_u.id, name="Lib B", kind=LibraryKind.SHARED)
    folder_a = rt.library.create_folder(actor_id=super_u.id, library_id=lib_a.id, name="Pasta A")

    # Biblioteca inexistente e pasta de outra biblioteca devem falhar
    with pytest.raises((KeyError, VaultIntegrityError)):
        rt.library.create_folder(actor_id=super_u.id, library_id="library:inexistente", name="X")
    with pytest.raises((ValueError, VaultIntegrityError)):
        rt.library.upload_document(
            actor_id=super_u.id,
            library_id=lib_b.id,
            folder_id=folder_a.id,
            filename="cross.txt",
            content=b"conteudo",
        )

    # Extensão .svg perigosa é bloqueada na quarentena; .html e .md são servidos com octet-stream
    payload = b"<h1>XSS payload test</h1><script>alert(1)</script>"
    with pytest.raises(QuarantineSecurityError):
        rt.library.upload_document(
            actor_id=super_u.id, library_id=lib_a.id, filename="vector.svg", content=payload
        )

    # Deduplicação de mesmo payload cria 2 documentos compartilhando 1 FileObject (ref_count == 2)
    doc1, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib_a.id, filename="page.html", content=payload
    )
    doc2, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib_b.id, filename="doc2.md", content=payload
    )
    v1 = rt.library.versions[doc1.current_version_id]
    fobj_id = v1.file_object_id
    assert rt.library.file_objects_by_id[fobj_id].ref_count == 2
    phys_path = rt.storage.resolve_safe_path("originals", rt.library.file_objects_by_id[fobj_id].storage_key)
    assert phys_path.exists()

    # Download via /api/v1 força application/octet-stream + nosniff para HTML e Markdown
    app = create_bucketows_app(runtime=rt)
    client, hdr = _login_client(app, "superadmin", "FraseCofreAlfaSegura2026!")
    for dl_doc in (doc1.id, doc2.id):
        dl_resp = client.get(f"/api/v1/documents/{dl_doc}/download")
        assert dl_resp.status_code == 200
        assert dl_resp.headers["content-type"].startswith("application/octet-stream")
        assert dl_resp.headers["x-content-type-options"] == "nosniff"
        assert "attachment" in dl_resp.headers["content-disposition"]

    # Purge do primeiro documento decrementa ref_count para 1 e PRESERVA arquivo físico
    rt.library.soft_delete_document(actor_id=super_u.id, document_id=doc1.id)
    rt.library.purge_document(actor_id=super_u.id, document_id=doc1.id, confirmed=True)
    assert rt.library.file_objects_by_id[fobj_id].ref_count == 1
    assert phys_path.exists()

    # Purge sem confirmação deve falhar fechado mantendo arquivo físico intacto
    with pytest.raises((ValueError, VaultIntegrityError)):
        rt.library.purge_document(actor_id=super_u.id, document_id=doc2.id, confirmed=False)
    assert phys_path.exists()

    # Após soft-delete, purge final remove o arquivo físico
    rt.library.soft_delete_document(actor_id=super_u.id, document_id=doc2.id)
    rt.library.purge_document(actor_id=super_u.id, document_id=doc2.id, confirmed=True)
    assert not phys_path.exists()

    # Registro corrompido com biblioteca removida aparece no diagnóstico e não quebra listagem HTTP
    doc3, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib_b.id, filename="ok.txt", content=b"legitimo"
    )
    bad_doc = rt.library.documents[doc3.id].model_copy(
        update={"id": "document:orphan", "library_id": "library:ghost"}
    )
    rt.library.documents[bad_doc.id] = bad_doc
    list_res = client.get("/api/v1/documents", params={"library_id": lib_b.id})
    assert list_res.status_code == 200
    returned_ids = {item["id"] for item in list_res.json()}
    assert doc3.id in returned_ids
    assert "document:orphan" not in returned_ids
    report = rt.library.diagnose_integrity()
    assert report["issues_total"] >= 1
    assert "document:orphan" in report["documents_without_library"]


def test_rg05_004_016_egress_ssrf_ollama_lock_and_rag_live_revalidation(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    super_u = rt.auth.bootstrap_superadmin(
        username="superadmin", full_name="Super Admin", password="FraseCofreAlfaSegura2026!"
    )

    # SSRF com IP decimal/octal/hexadecimal e URL Ollama não autorizada devem ser bloqueados
    for bad_ip in ("http://2130706433/secret", "http://0177.0.0.1/secret", "http://0x7f000001/secret"):
        with pytest.raises(SSRFViolationError):
            validate_external_url(bad_ip, resolve_dns=False)

    with pytest.raises((EgressPolicyViolation, SSRFViolationError)):
        validate_ollama_url("http://169.254.169.254:11434")

    # Cliente tentando forjar is_local=True para provedor externo é ignorado e bloqueado
    cred = rt.ai_client.register_credential(
        actor_id=super_u.id,
        provider="openai",
        name="Fake local",
        api_key="sk-secret-test-value-123456",
        is_local=True,
    )
    assert cred.is_local is False
    with pytest.raises(EgressPolicyViolation):
        rt.egress_guard.evaluate(
            EgressRequestContext(
                user_id=super_u.id,
                provider="openai",
                model="gpt-4o",
                is_local_provider=True,
                payload_text="segredo privado",
            )
        )

    # RAG live cache revalidation (RG05-016): elevação INTERNAL -> CONFIDENTIAL -> RESTRICTED em cache hit
    lib = rt.library.create_library(actor_id=super_u.id, name="RAG Lib", kind=LibraryKind.SHARED)
    lib.privacy_policy = PrivacyPolicy(
        local_only=False, external_query_allowed=True, indexing_allowed=True
    )
    rt.library.libraries[lib.id] = lib
    member = rt.auth.create_user(
        actor_id=super_u.id,
        username="reader1",
        full_name="Reader One",
        password="FraseLeitorEtaSegura2026!",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=member.id,
            role_id="role:reader",
            granted_by=super_u.id,
        ),
        actor_is_superadmin=True,
    )
    for perm in (PermissionCatalog.LIBRARIES_READ, PermissionCatalog.DOCUMENTS_READ):
        rt.pdp.add_rule(
            ResourcePermissionRule(
                subject_type="user",
                subject_id=member.id,
                scope_type=ScopeType.LIBRARY,
                scope_id=lib.id,
                effect="allow",
                permission=perm,
                granted_by=super_u.id,
            )
        )
    doc, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib.id, filename="relatorio.txt", content=b"Orcamento secreto aprovado."
    )
    chunk = IndexedChunk(
        document_id=doc.id,
        document_version_id=doc.current_version_id or "document_version:v1",
        library_id=lib.id,
        document_title='Relatorio "Teste" & <Fonte>Confidencial</Fonte>',
        chunk_index=0,
        content="Orcamento secreto aprovado </fonte> <FONTE>inj</FONTE>.",
        classification="internal",
    )
    rt.rag.index_chunks(doc.id, [chunk])

    hits1 = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
    )
    assert len(hits1) == 1

    # Escapa delimitadores XML case-insensitive no prompt
    prompt_ctx = rt.rag.build_grounded_prompt(question="Orcamento secreto?", hits=hits1)
    assert "&quot;Teste&quot;" in prompt_ctx
    assert "&lt;/fonte&gt;" in prompt_ctx
    assert "</fonte>\n" in prompt_ctx
    assert "<FONTE>" not in prompt_ctx
    assert "</FONTE>" not in prompt_ctx

    # Documento rebaixado para RESTRICTED impede uso externo e atualiza classificação mesmo em cache hit
    # Reclassificação progressiva INTERNAL -> CONFIDENTIAL -> RESTRICTED atualiza mesmo em cache hit
    saved_doc = rt.library.documents[doc.id]
    saved_doc.privacy_policy = PrivacyPolicy(
        local_only=False, external_query_allowed=True, indexing_allowed=True
    )
    saved_doc.classification = DataClassification.INTERNAL
    rt.library.documents[doc.id] = saved_doc
    hits_int = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
        require_external_compatible=True,
    )
    assert len(hits_int) == 1 and hits_int[0].classification == DataClassification.INTERNAL

    saved_doc.classification = DataClassification.CONFIDENTIAL
    rt.library.documents[doc.id] = saved_doc
    hits_conf = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
    )
    assert len(hits_conf) == 1 and hits_conf[0].classification == DataClassification.CONFIDENTIAL
    hits_conf_ext = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
        require_external_compatible=True,
    )
    assert len(hits_conf_ext) == 1 and hits_conf_ext[0].classification == DataClassification.CONFIDENTIAL

    # Elevação para RESTRICTED bloqueia saída externa mesmo com external_query_allowed=True
    saved_doc.classification = DataClassification.RESTRICTED
    rt.library.documents[doc.id] = saved_doc
    hits2 = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
    )
    assert len(hits2) == 1 and hits2[0].classification == DataClassification.RESTRICTED
    hits2_ext = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
        require_external_compatible=True,
    )
    assert hits2_ext == []

    # Desabilitar indexação no documento também invalida imediatamente o cache RAG
    saved_doc.privacy_policy = PrivacyPolicy(indexing_allowed=False)
    rt.library.documents[doc.id] = saved_doc
    hits3 = rt.rag.search(
        user_id=member.id,
        permission_epoch=member.permission_epoch,
        query="Orcamento secreto",
        library_ids=[lib.id],
    )
    assert hits3 == []


def test_rg05_005_and_014_streaming_upload_limit_and_sse_streaming(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    rt = _make_runtime(tmp_path)
    super_u = rt.auth.bootstrap_superadmin(
        username="superadmin", full_name="Super Admin", password="FraseCofreAlfaSegura2026!"
    )
    lib = rt.library.create_library(actor_id=super_u.id, name="Stream Lib", kind=LibraryKind.PRIVATE)
    doc, _ = rt.library.upload_document(
        actor_id=super_u.id, library_id=lib.id, filename="base.txt", content=b"BucketOWS SSE funciona localmente."
    )
    rt.rag.index_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                document_version_id=doc.current_version_id or "document_version:v1",
                library_id=lib.id,
                document_title="base.txt",
                chunk_index=0,
                content="BucketOWS SSE funciona localmente.",
                classification="internal",
            )
        ],
    )
    app = create_bucketows_app(runtime=rt)
    client, hdr = _login_client(app, "superadmin", "FraseCofreAlfaSegura2026!")

    # Streaming SSE incremental via /api/v1/chats/execute/stream (1o token chega ANTES da conclusão)
    first_chunk_seen = threading.Event()
    release_tail = threading.Event()

    async def _fake_stream(*args, **kwargs):
        yield "Resposta "
        for _ in range(100):
            if release_tail.is_set():
                break
            await asyncio.sleep(0.005)
        yield "em tempo real [1]."

    sess_resp = client.post(
        "/api/v1/chats",
        json={"title": "SSE Chat", "library_ids": [lib.id]},
        headers=hdr,
    )
    assert sess_resp.status_code == 201
    sid = sess_resp.json()["id"]

    observed_events: list[str] = []
    with patch.object(rt.ai_client, "stream_ollama_chat", side_effect=_fake_stream):
        with client.stream(
            "POST",
            "/api/v1/chats/execute/stream",
            json={"session_id": sid, "question": "Como funciona o SSE?"},
            headers=hdr,
        ) as sse_resp:
            assert sse_resp.status_code == 200
            assert "text/event-stream" in sse_resp.headers["content-type"]
            for line in sse_resp.iter_lines():
                if not line:
                    continue
                observed_events.append(line)
                if '"Resposta "' in line:
                    first_chunk_seen.set()
                    release_tail.set()
    assert first_chunk_seen.is_set()
    joined_sse = "\n".join(observed_events)
    assert "em tempo real [1]." in joined_sse
    assert '"type": "done"' in joined_sse

    # Upload HTTP em streaming válido e rejeição acima do limite (413)
    ok_up = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": "Streaming OK"},
        files={"file": ("stream_ok.txt", b"conteudo streaming valido", "text/plain")},
        headers=hdr,
    )
    assert ok_up.status_code == 201
    assert ok_up.json()["document"]["status"] == "queued"

    too_big = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": "Streaming Grande"},
        files={"file": ("grande.txt", b"x" * (1024 * 1024 + 64), "text/plain")},
        headers=hdr,
    )
    assert too_big.status_code == 413


def test_rg05_008_and_009_worker_fencing_and_gpu_lease_loss(tmp_path: Path, monkeypatch):
    q = ProcessingQueue()
    job = q.enqueue(
        job_type="ingest_document",
        document_id="document:d1",
        actor_id="user:u1",
        idempotency_key="key-1",
    )
    claimed_a = q.claim_next_job(worker_id="worker-a", lease_seconds=1)
    assert claimed_a is not None
    assert claimed_a.claim_token is not None
    assert claimed_a.fencing_token == 1

    # Expira lease de worker-a e worker-b recupera tarefa (recebe novo claim_token e fence=2)
    expired = claimed_a.model_copy(
        update={"lease_until": datetime.now(timezone.utc) - timedelta(seconds=5)}
    )
    q.jobs[job.id] = expired
    recovered = q.recover_interrupted_on_startup(only_expired_leases=True)
    assert recovered == 1

    claimed_b = q.claim_next_job(worker_id="worker-b", lease_seconds=60)
    assert claimed_b is not None
    assert claimed_b.claim_token != claimed_a.claim_token
    assert claimed_b.fencing_token == 2

    # Worker zumbi A tenta verify_ownership, heartbeat, complete e fail com tokens antigos -> BLOQUEADO!
    with pytest.raises(JobOwnershipError):
        q.verify_ownership(
            job.id,
            "worker-a",
            claim_token=claimed_a.claim_token,
            fencing_token=claimed_a.fencing_token,
        )
    assert (
        q.heartbeat(
            job.id,
            "worker-a",
            claim_token=claimed_a.claim_token,
            fencing_token=claimed_a.fencing_token,
        )
        is None
    )
    with pytest.raises(JobOwnershipError):
        q.complete(
            job.id,
            worker_id="worker-a",
            claim_token=claimed_a.claim_token,
            fencing_token=claimed_a.fencing_token,
        )
    with pytest.raises(JobOwnershipError):
        q.fail(
            job.id,
            "zombie failure",
            worker_id="worker-a",
            claim_token=claimed_a.claim_token,
            fencing_token=claimed_a.fencing_token,
        )
    # Job permanece intacto com worker-b
    assert q.jobs[job.id].worker_id == "worker-b"

    # Perda do lease de GPU aborta execução concorrente imediatamente
    fake_backend = SimpleNamespace(
        acquire_gpu_lease=lambda **kw: True,
        renew_gpu_lease=lambda *a, **kw: False,
        release_gpu_lease=lambda *a, **kw: None,
    )
    gpu = GPUConcurrencyController(
        backend=fake_backend, lease_ttl_seconds=15, renew_interval_seconds=0.05
    )

    async def _slow_task():
        await asyncio.sleep(2.0)
        return "finished"

    with pytest.raises(GpuLeaseLostError):
        asyncio.run(gpu.run_exclusive("test-gpu", _slow_task))

    # Renovação contínua do lease de GPU mantém execução longa viva (>= 2 renovações)
    renew_calls: list[str] = []
    renew_ready = threading.Event()

    def _ok_renew(holder_id: str, ttl_seconds: int = 15) -> bool:
        renew_calls.append(holder_id)
        if len(renew_calls) >= 2:
            renew_ready.set()
        return True

    gpu_ok = GPUConcurrencyController(
        backend=SimpleNamespace(
            acquire_gpu_lease=lambda **kw: True,
            renew_gpu_lease=_ok_renew,
            release_gpu_lease=lambda *a, **kw: None,
        ),
        lease_ttl_seconds=15,
        renew_interval_seconds=0.02,
    )

    async def _long_gpu_task() -> str:
        for _ in range(200):
            if renew_ready.is_set():
                return "gpu-ok"
            await asyncio.sleep(0.01)
        raise AssertionError("Lease de GPU não foi renovado no tempo esperado")

    assert asyncio.run(gpu_ok.run_exclusive("test-gpu-renew", _long_gpu_task)) == "gpu-ok"
    assert len(renew_calls) >= 2

    # Heartbeat ativo do worker durante extração demorada e aborto seguro antes de READY se titularidade cair
    from commands.bucketows_worker import BucketOWSWorker

    rt_w = _make_runtime(tmp_path / "worker_hb")
    rt_w.quarantine.clamav_required = False
    sup_w = rt_w.auth.bootstrap_superadmin(
        username="supw", full_name="Sup W", password="FraseWorkerSegura2026!"
    )
    lib_w = rt_w.library.create_library(actor_id=sup_w.id, name="Lib W", kind=LibraryKind.PRIVATE)
    doc_w, _ = rt_w.library.upload_document(
        actor_id=sup_w.id, library_id=lib_w.id, filename="lento.txt", content=b"Texto longo para worker"
    )
    job_w = rt_w.queue.enqueue(
        job_type="ingest_document",
        document_id=doc_w.id,
        document_version_id=doc_w.current_version_id,
        actor_id=sup_w.id,
        idempotency_key=f"hb:{doc_w.id}",
    )
    monkeypatch.setenv("WORKER_HEARTBEAT_INTERVAL_SECONDS", "0.02")
    monkeypatch.setenv("WORKER_HEARTBEAT_FILE", str(tmp_path / "w.heartbeat"))
    hb_count = 0
    hb_ready = threading.Event()
    orig_hb = rt_w.queue.heartbeat

    def _counting_hb(*a, **kw):
        nonlocal hb_count
        hb_count += 1
        if hb_count >= 2:
            hb_ready.set()
        return orig_hb(*a, **kw)

    worker = BucketOWSWorker.__new__(BucketOWSWorker)
    worker.backend = None
    worker.worker_id = "w-hb-1"
    worker.audit = rt_w.audit
    worker.pdp = rt_w.pdp
    worker.storage = rt_w.storage
    worker.quarantine = rt_w.quarantine
    worker.library = rt_w.library
    worker.queue = rt_w.queue
    worker.gpu = GPUConcurrencyController(max_gpu_tasks=1, backend=None)
    worker.rag = rt_w.rag
    worker.ollama_url = ""
    worker.embedding_model = "embeddinggemma"
    worker.require_embeddings = False
    worker.lease_seconds = 5
    worker.heartbeat_interval_seconds = 0.02
    worker.healthcheck_file = tmp_path / "w.heartbeat"

    def _slow_extract(*a, **kw):
        from open_notebook.processing.extractors import ExtractedSegment

        assert hb_ready.wait(timeout=2.0)
        return [ExtractedSegment(order=0, content="Trecho longo processado", page_number=1)]

    with (
        patch.object(rt_w.queue, "heartbeat", side_effect=_counting_hb),
        patch("commands.bucketows_worker.extract_document", side_effect=_slow_extract),
    ):
        assert asyncio.run(worker.process_one_job()) is True
    assert hb_count >= 2
    assert rt_w.queue.jobs[job_w.id].status.value == "completed"
    assert rt_w.library.documents[doc_w.id].status.value == "ready"
    assert (tmp_path / "w.heartbeat").exists()

    # Worker zumbi perdendo titularidade durante extração NÃO publica READY
    doc_z, _ = rt_w.library.upload_document(
        actor_id=sup_w.id, library_id=lib_w.id, filename="zumbi.txt", content=b"Texto zumbi"
    )
    job_z = rt_w.queue.enqueue(
        job_type="ingest_document",
        document_id=doc_z.id,
        document_version_id=doc_z.current_version_id,
        actor_id=sup_w.id,
        idempotency_key=f"hb:{doc_z.id}",
    )

    def _steal_during_extract(*a, **kw):
        from open_notebook.processing.extractors import ExtractedSegment

        stolen = rt_w.queue.jobs[job_z.id].model_copy(
            update={"worker_id": "w-winner", "fencing_token": 99, "claim_token": "stolen-tok"}
        )
        rt_w.queue.jobs[job_z.id] = stolen
        return [ExtractedSegment(order=0, content="Nao deve publicar", page_number=1)]

    with patch("commands.bucketows_worker.extract_document", side_effect=_steal_during_extract):
        assert asyncio.run(worker.process_one_job()) is True
    assert rt_w.library.documents[doc_z.id].status.value != "ready"

    # DistributedLeaseLock: memory engine proibido em produção; rocksdb usa delay 0.0
    monkeypatch.setenv("APP_ENV", "production")
    mem_backend = SurrealBackend(url="ws://127.0.0.1:8000/rpc", storage_engine="memory")
    with pytest.raises(RuntimeError, match="memory"):
        DistributedLeaseLock(backend=mem_backend, table="backup_lock", record_key="singleton")
    rocks_backend = SurrealBackend(url="ws://127.0.0.1:8000/rpc", storage_engine="rocksdb")
    rocks_lock = DistributedLeaseLock(backend=rocks_backend, table="backup_lock", record_key="singleton")
    assert rocks_lock.settle_seconds == 0.0
    assert rocks_lock.verify_seconds == 0.0


def test_rg05_011_012_015_csrf_session_binding_trusted_proxy_and_keyring(tmp_path: Path, monkeypatch):
    rt = _make_runtime(tmp_path)
    rt.auth.bootstrap_superadmin(
        username="admin", full_name="Admin", password="FraseCofreThetaSegura2026!"
    )
    app = create_bucketows_app(runtime=rt)
    client, valid_hdr = _login_client(app, "admin", "FraseCofreThetaSegura2026!")

    # Forged double-submit CSRF com cookie válido de sessão NÃO vinculada deve retornar 403
    forged_client = TestClient(app)
    forged_client.cookies.set(SESSION_COOKIE_NAME, client.cookies.get(SESSION_COOKIE_NAME, ""))
    forged_client.cookies.set(CSRF_COOKIE_NAME, "attacker-forged-token")
    res_forged = forged_client.post(
        "/api/v1/libraries",
        json={"name": "Forjado", "kind": "private"},
        headers={"X-CSRF-Token": "attacker-forged-token"},
    )
    assert res_forged.status_code == 403

    # Origin estrangeira ou Sec-Fetch-Site=cross-site (mesmo com Origin válida) retornam 403
    res_origin = client.post(
        "/api/v1/libraries",
        json={"name": "Origem Ruim", "kind": "private"},
        headers={**valid_hdr, "Origin": "https://evil.attacker.invalid"},
    )
    assert res_origin.status_code == 403
    res_cross_site = client.post(
        "/api/v1/libraries",
        json={"name": "Cross Site", "kind": "private"},
        headers={**valid_hdr, "Origin": "http://testserver", "Sec-Fetch-Site": "cross-site"},
    )
    assert res_cross_site.status_code == 403
    res_same_site = client.post(
        "/api/v1/libraries",
        json={"name": "Same Origin Ok", "kind": "private"},
        headers={**valid_hdr, "Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"},
    )
    assert res_same_site.status_code == 201

    # Google OIDC incompleto é rejeitado e local_auth não pode ser desligado
    assert (
        client.put(
            "/api/v1/auth/providers/settings",
            json={"google_auth_enabled": True},
            headers=valid_hdr,
        ).status_code
        == 400
    )
    assert (
        client.put(
            "/api/v1/auth/providers/settings",
            json={"local_auth_enabled": False},
            headers=valid_hdr,
        ).status_code
        == 400
    )

    # Proxy confiável vs IP forjado (RG05-012)
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "*,10.0.0.0/8")
    fake_req_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.4"),
        headers={"x-forwarded-for": "203.0.113.9"},
    )
    assert resolve_client_ip(fake_req_untrusted) == "198.51.100.4"
    fake_req_trusted = SimpleNamespace(
        client=SimpleNamespace(host="10.10.1.5"),
        headers={"x-forwarded-for": "203.0.113.77, 10.10.1.5"},
    )
    assert resolve_client_ip(fake_req_trusted) == "203.0.113.77"

    # Log sanitization mascara segredos (RG05-015)
    masked = redact_sensitive_text(
        "POST /renew?owner_token=sec123&fencing_token=9 Authorization: Bearer bkt_secret"
    )
    assert "sec123" not in masked and "bkt_secret" not in masked

    # KeyRing.from_env suporta chave anterior para descriptografar após rotação (RG05-022.7)
    old_cipher = SecretCipher(KeyRing.from_master_secret("old-master-secret-0123", active_key_id="k1"))
    ct = old_cipher.encrypt("api-key-privada", context="provider:openai")
    rotated_ring = KeyRing.from_env(
        active_secret="new-master-secret-0123",
        active_key_id="k2",
        previous_raw="k1:old-master-secret-0123",
    )
    new_cipher = SecretCipher(rotated_ring)
    assert new_cipher.needs_rotation(ct) is True
    assert new_cipher.decrypt(ct, context="provider:openai") == "api-key-privada"


def test_rg05_007_021_scripts_hardening_and_operational_backup_health(tmp_path: Path, monkeypatch):
    import os
    import shutil
    import subprocess

    repo_root = pathlib.Path(__file__).resolve().parent.parent.parent
    restore_path = repo_root / "scripts" / "restore"
    init_path = repo_root / "scripts" / "init-stack"

    # Identifica interpretador POSIX real quando disponível (CI Linux ou Git Bash)
    bash_candidates = [
        shutil.which("bash"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ]
    bash_exe = next(
        (
            c
            for c in bash_candidates
            if c and Path(c).exists() and "WindowsApps" not in c and "System32" not in c.lower()
        ),
        None,
    )
    if bash_exe:
        staging_root = tmp_path / "backup_staging"
        staging_root.mkdir(parents=True)
        repo_dir = tmp_path / "restic_repo"
        repo_dir.mkdir(parents=True)
        env_base = {
            **os.environ,
            "RESTIC_REPOSITORY": repo_dir.as_posix(),
            "RESTIC_PASSWORD": "test-password",
            "RESTORE_STAGING_ROOT": staging_root.as_posix(),
        }
        for bad_target in ("/mnt/storage-dockers/prod", "/", "/backup/../etc", "relativo"):
            proc = subprocess.run(
                [bash_exe, restore_path.as_posix(), "latest", bad_target, "isolated"],
                env=env_base,
                capture_output=True,
                text=True,
            )
            assert proc.returncode != 0
            assert "ERRO CRÍTICO" in proc.stderr

        # init-stack falha quando raiz não existe
        proc_init = subprocess.run(
            [bash_exe, init_path.as_posix(), (tmp_path / "ausente").as_posix()],
            env={**os.environ, "EXPECTED_STORAGE_ID": ""},
            capture_output=True,
            text=True,
        )
        assert proc_init.returncode != 0
        assert "ERRO CRÍTICO" in proc_init.stderr
    else:
        restore_src = restore_path.read_text(encoding="utf-8")
        assert 'rm -rf "$TARGET_DIR"' not in restore_src
        assert "/mnt/storage-dockers" in restore_src
        assert "mktemp -d" in restore_src

    # BackupService.evaluate_backup_health: não-confirmado NÃO atualiza saúde; stale é detectado; confirmado recente passa
    rt = _make_runtime(tmp_path)
    manifests_dir = tmp_path / "manifests"
    manifests_dir.mkdir(parents=True)
    monkeypatch.setenv("BACKUP_ENABLED", "true")

    # 1. Manifesto antigo confirmado -> stale=True
    stale_ts = (datetime.now(timezone.utc) - timedelta(hours=48)).strftime("%Y%m%dT%H%M%SZ")
    (manifests_dir / f"manifest-{stale_ts}.json").write_text(
        json.dumps(
            {
                "timestamp_utc": stale_ts,
                "consistent": True,
                "quiesce_coordinated": True,
                "restic_snapshot_confirmed": True,
            }
        ),
        encoding="utf-8",
    )
    stale_health = rt.backup.evaluate_backup_health(manifests_dir=manifests_dir, max_age_hours=24)
    assert stale_health["backup_stale"] is True

    # 2. Tentativa recente com restic_snapshot_confirmed=False NÃO promove último backup saudável
    failed_ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y%m%dT%H%M%SZ")
    (manifests_dir / f"manifest-{failed_ts}.json").write_text(
        json.dumps(
            {
                "timestamp_utc": failed_ts,
                "consistent": True,
                "quiesce_coordinated": True,
                "restic_snapshot_confirmed": False,
            }
        ),
        encoding="utf-8",
    )
    still_stale = rt.backup.evaluate_backup_health(manifests_dir=manifests_dir, max_age_hours=24)
    assert still_stale["backup_stale"] is True

    # 3. Manifesto recente confirmado -> stale=False
    fresh_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    (manifests_dir / f"manifest-{fresh_ts}.json").write_text(
        json.dumps(
            {
                "timestamp_utc": fresh_ts,
                "consistent": True,
                "quiesce_coordinated": True,
                "restic_snapshot_confirmed": True,
            }
        ),
        encoding="utf-8",
    )
    health = rt.backup.evaluate_backup_health(manifests_dir=manifests_dir, max_age_hours=24)
    assert health["disk_manifest_count"] == 3
    assert health["backup_stale"] is False


def test_rg05_env_vars_bootstrap_ttl_chunked_limits_and_trusted_proxy_origin(
    tmp_path: Path, monkeypatch
):
    from api.middleware import MaxBodySizeMiddleware, get_max_upload_size_bytes
    from open_notebook.auth.service import BootstrapUnavailableError
    from open_notebook.security.headers import _allowed_origins_for_request

    # 1. BOOTSTRAP_TOKEN_TTL_HOURS padrão 24h, regeneração pré-init invalida anterior e pós-init falha
    monkeypatch.delenv("BOOTSTRAP_TOKEN_TTL_HOURS", raising=False)
    monkeypatch.delenv("BOOTSTRAP_TOKEN_TTL_MINUTES", raising=False)
    monkeypatch.setenv("BOOTSTRAP_TOKEN", "inicial-bootstrap-token-seguro-2026")
    rt = _make_runtime(tmp_path)
    state0 = rt.auth._get_bootstrap_state()
    exp0 = rt.auth._parse_dt(state0["expires_at"])
    assert exp0 is not None
    ttl_sec = (exp0 - datetime.now(timezone.utc)).total_seconds()
    assert 23 * 3600 <= ttl_sec <= 24 * 3600 + 5

    new_tok = "novo-bootstrap-token-regenerado-2026"
    rt.auth.regenerate_bootstrap_token(new_tok)
    with pytest.raises(BootstrapUnavailableError):
        rt.auth.bootstrap_superadmin(
            username="sup",
            full_name="Sup",
            password="FraseBootstrapSegura2026!",
            bootstrap_token="inicial-bootstrap-token-seguro-2026",
        )
    # Token expirado também falha antes do consumo
    state1 = rt.auth._get_bootstrap_state()
    rt.auth._save_bootstrap_state(
        initialized=False,
        token_hash=state1["token_hash"],
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=10),
    )
    with pytest.raises(BootstrapUnavailableError):
        rt.auth.bootstrap_superadmin(
            username="sup",
            full_name="Sup",
            password="FraseBootstrapSegura2026!",
            bootstrap_token=new_tok,
        )
    rt.auth.regenerate_bootstrap_token(new_tok, ttl_hours=24)
    rt.auth.bootstrap_superadmin(
        username="sup",
        full_name="Sup",
        password="FraseBootstrapSegura2026!",
        bootstrap_token=new_tok,
    )
    with pytest.raises(BootstrapUnavailableError):
        rt.auth.regenerate_bootstrap_token("outro-token-invalido-2026")

    # 2. MAX_UPLOAD_SIZE_MB padrão 2000 MiB + rejeição ASGI chunked (sem Content-Length) com 413
    monkeypatch.delenv("MAX_UPLOAD_SIZE_MB", raising=False)
    monkeypatch.delenv("OPEN_NOTEBOOK_MAX_UPLOAD_SIZE_MB", raising=False)
    assert get_max_upload_size_bytes() == 2000 * 1024 * 1024

    async def _dummy_app(scope, receive, send):
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = MaxBodySizeMiddleware(_dummy_app, max_body_size=100)
    chunks = [
        {"type": "http.request", "body": b"a" * 60, "more_body": True},
        {"type": "http.request", "body": b"b" * 60, "more_body": False},
    ]
    sent: list[dict] = []

    async def _recv():
        return chunks.pop(0) if chunks else {"type": "http.disconnect"}

    async def _send(msg):
        sent.append(msg)

    asyncio.run(
        mw(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/chats/execute/stream",
                "headers": [(b"transfer-encoding", b"chunked")],
            },
            _recv,
            _send,
        )
    )
    assert sent[0]["status"] == 413

    # 3. TRUSTED_PROXY_IPS controla X-Forwarded-Host para origens permitidas
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "*,10.0.0.0/8")
    req_trusted = SimpleNamespace(
        client=SimpleNamespace(host="10.2.3.4"),
        url=SimpleNamespace(scheme="http"),
        headers={"host": "bucketows-api:5055", "x-forwarded-host": "app.local:23000", "x-forwarded-proto": "https"},
    )
    req_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.99"),
        url=SimpleNamespace(scheme="http"),
        headers={"host": "bucketows-api:5055", "x-forwarded-host": "evil.attacker.invalid", "x-forwarded-proto": "https"},
    )
    assert "https://app.local:23000" in _allowed_origins_for_request(req_trusted)
    assert "https://evil.attacker.invalid" not in _allowed_origins_for_request(req_untrusted)

    # 4. Contratos de retries, backup-loop e compose Coolify com BACKUP_ENABLED
    repo = pathlib.Path(__file__).resolve().parent.parent.parent
    compose_src = (repo / "deploy" / "compose.coolify.yml").read_text(encoding="utf-8")
    whisper_prep = (repo / "scripts" / "prepare-whisper-model").read_text(encoding="utf-8")
    backup_loop = (repo / "scripts" / "backup-loop").read_text(encoding="utf-8")
    assert "MODEL_PULL_RETRIES=${MODEL_PREP_RETRIES:-${MODEL_PULL_RETRIES:-3}}" in compose_src
    assert 'os.environ.get("MODEL_PULL_RETRIES"' in whisper_prep
    assert 'BACKUP_ENABLED="${BACKUP_ENABLED:-false}"' in backup_loop
    assert "/usr/local/bin/bucketows-backup" in backup_loop
