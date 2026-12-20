"""Regressões FINAL-01 — fechamento de pendências de segurança (B01–B06).

Cobre correções confirmadas na verificação final:
- ``_authorize_with_revision`` fail-closed para recurso inválido (nunca vira avaliação global).
- Egress: revalidação persistida entre processos + fail-closed em indisponibilidade.
- Normalização de outbox: outcome ausente/ inválido nunca vira "success".
- Hash v2: falha de leitura do schema não rebaixa silenciosamente para v1.
- Contrato HTTP: GET /admin/audit/chain-verify é somente leitura; POST executa com CSRF e permissão.
- RAG: cache indexado por permission epoch/escopo e revalidado; revogação não reutiliza cache antigo.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Dict, Optional

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.ai.isolated_client import IsolatedProviderConfig
from open_notebook.auth.models import (
    PermissionCatalog,
    ResourcePermissionRule,
    RoleAssignment,
    ScopeType,
)
from open_notebook.auth.rbac import ResourceNode
from open_notebook.rag.engine import IndexedChunk
from open_notebook.security.audit import AuditLogger
from open_notebook.security.egress import (
    DataClassification,
    EgressPolicyConfig,
    EgressPolicyGuard,
    EgressPolicyViolation,
    EgressRequestContext,
)
from open_notebook.vault.library import DocumentStatus, LibraryKind


def _runtime(tmp_path: Path) -> BucketOWSRuntime:
    os.environ["CLAMAV_REQUIRED"] = "false"
    os.environ["COOKIE_SECURE"] = "false"
    os.environ["APP_ENV"] = "test"
    from open_notebook.vault.quarantine import QuarantinePipeline

    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    return rt


def _bootstrap(rt: BucketOWSRuntime, username: str = "finalsup") -> Any:
    return rt.auth.bootstrap_superadmin(
        username=username,
        full_name="Admin FINAL01",
        password="FraseFinal01SuperSegura2026!",
    )


def _login(client: TestClient, username: str, password: str) -> Dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


# ---------------------------------------------------------------------------
# Autorização revisional fail-closed
# ---------------------------------------------------------------------------
def test_final01_authorize_rejects_invalid_resource_fail_closed(tmp_path: Path) -> None:
    """Recurso inválido (não ResourceNode) não pode virar avaliação global (None)."""
    rt = _runtime(tmp_path)
    sup = _bootstrap(rt)
    # Mesmo para superadmin, um objeto arbitrário com 'scope_type' não é um ResourceNode.
    fake_resource = {"scope_type": "library", "scope_id": "library:x"}
    with pytest.raises(PermissionError, match="Recurso inválido"):
        rt.auth._authorize_with_revision(
            sup.id,
            PermissionCatalog.LIBRARIES_READ,
            fake_resource,  # type: ignore[arg-type]
            action="final01.invalid_resource",
            resource_type="library",
            resource_id="library:x",
        )
    denied = [e for e in rt.audit.events if e.action == "final01.invalid_resource"]
    assert denied and denied[0].outcome == "denied"
    assert "Recurso inválido" in (denied[0].reason or "")


def test_final01_authorize_valid_resource_and_revision_capture(tmp_path: Path) -> None:
    """ResourceNode válido continua autorizado e a revision capturada é retornada."""
    rt = _runtime(tmp_path)
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib Final01", kind=LibraryKind.PRIVATE
    )
    node = rt.library.library_node(lib.id)
    assert isinstance(node, ResourceNode)
    rev_before = rt.pdp.current_policy_revision()
    rev = rt.auth._authorize_with_revision(sup.id, PermissionCatalog.LIBRARIES_READ, node)
    assert rev == rev_before

    # Usuário sem permissão é negado e auditoria de denied é registrada.
    reader = rt.auth.create_user(
        username="final_reader",
        full_name="Leitor Final",
        password="FraseFinal01Leitor2026!",
        actor_id=sup.id,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=reader.id,
            role_id="role:reader",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    with pytest.raises(PermissionError):
        rt.auth._authorize_with_revision(
            reader.id,
            PermissionCatalog.USERS_DISABLE,
            node,
            action="final01.denied_check",
            resource_type="library",
            resource_id=lib.id,
        )
    denied = [e for e in rt.audit.events if e.action == "final01.denied_check"]
    assert denied and denied[0].outcome == "denied"


# ---------------------------------------------------------------------------
# Egress: revalidação persistida e fail-closed
# ---------------------------------------------------------------------------
class _FakeEgressBackend:
    def __init__(self, row: Optional[Dict[str, Any]] = None, *, fail: bool = False) -> None:
        self._row = row
        self._fail = fail

    def get_by_id(self, record_id: str, table: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if self._fail:
            raise RuntimeError("banco indisponível")
        return self._row


def _external_ctx() -> EgressRequestContext:
    return EgressRequestContext(
        user_id="user:1",
        provider="openai",
        model="gpt-4o-mini",
        is_local_provider=False,
        library_ids=["library:l1"],
        classifications=[DataClassification.INTERNAL],
        resource_external_allowed=True,
        user_approved_transfer=True,
        payload_text="Texto público de teste",
    )


def test_final01_egress_reloads_persisted_kill_switch_and_fails_closed() -> None:
    permissive = EgressPolicyConfig(
        allow_external_ai=True,
        authorized_providers={"openai"},
        authorized_models={"gpt-4o-mini"},
        authorized_user_ids={"user:1"},
        authorized_library_ids={"library:l1"},
        require_explicit_approval=True,
        emergency_kill_switch=False,
    )
    # 1) Linha persistida com kill switch ligado por outro processo -> bloqueia imediatamente.
    killed = permissive.model_copy(update={"emergency_kill_switch": True})
    guard = EgressPolicyGuard(config=permissive)
    guard.backend = _FakeEgressBackend(killed.model_dump(mode="python"))  # type: ignore[assignment]
    with pytest.raises(EgressPolicyViolation, match="emergência"):
        guard.evaluate(_external_ctx())

    # 2) Falha de leitura do banco -> fail-closed (nunca usa config local permissiva).
    guard_fail = EgressPolicyGuard(config=permissive)
    guard_fail.backend = _FakeEgressBackend(None, fail=True)  # type: ignore[assignment]
    with pytest.raises(EgressPolicyViolation, match="indisponível"):
        guard_fail.evaluate(_external_ctx())

    # 3) Linha persistida inválida -> fail-closed.
    guard_bad = EgressPolicyGuard(config=permissive)
    guard_bad.backend = _FakeEgressBackend(  # type: ignore[assignment]
        {"allowed_classifications": "nao-e-lista", "config_version": "x"}
    )
    with pytest.raises(EgressPolicyViolation, match="inválida"):
        guard_bad.evaluate(_external_ctx())

    # 4) Backend presente sem linha persistida: admissão externa é fail-closed;
    #    somente leitura/edição administrativa inicial pode usar a config local.
    guard_local = EgressPolicyGuard(config=permissive)
    guard_local.backend = _FakeEgressBackend(None)  # type: ignore[assignment]
    with pytest.raises(EgressPolicyViolation, match="não configurada"):
        guard_local.evaluate(_external_ctx())
    readable = guard_local.resolve_effective_config(allow_unconfigured=True)
    assert readable.allow_external_ai is True


def test_final01_egress_default_denies_when_backend_unavailable_without_config() -> None:
    guard = EgressPolicyGuard(
        config=EgressPolicyConfig(allow_external_ai=False),
    )
    with pytest.raises(EgressPolicyViolation):
        guard.evaluate(_external_ctx())


def test_final01_egress_send_time_revalidation_blocks_kill_switch_before_network(
    tmp_path: Path,
) -> None:
    """Kill switch ligado após resolve_isolated_config bloqueia execute_external_chat."""
    rt = _runtime(tmp_path)
    _bootstrap(rt, "finalegress")
    guard = rt.egress_guard
    guard.config.allow_external_ai = True
    guard.config.authorized_providers = {"openai"}
    guard.config.authorized_models = {"gpt-4o-mini"}
    guard.config.authorized_user_ids = {"user:1"}

    async def _attempt() -> None:
        cfg = IsolatedProviderConfig(
            provider="openai",
            model="gpt-4o-mini",
            is_local=False,
            base_url="https://api.openai.com/v1",
            api_key="sk-test-nao-enviar",
        )
        guard.config.emergency_kill_switch = True
        await rt.ai_client.execute_external_chat(cfg, prompt="texto", user_id="user:1")

    with pytest.raises(EgressPolicyViolation, match="emergência"):
        asyncio.run(_attempt())


# ---------------------------------------------------------------------------
# Auditoria: normalização fail-closed e hash v2 fail-closed
# ---------------------------------------------------------------------------
def test_final01_outbox_normalization_never_defaults_outcome_to_success() -> None:
    base = {
        "id": "audit_outbox:abc",
        "correlation_id": "c1",
        "action": "groups.create",
        "resource_type": "group",
    }
    with pytest.raises(ValueError, match="outcome"):
        AuditLogger._outbox_row_to_event_fields(dict(base))
    with pytest.raises(ValueError, match="outcome"):
        AuditLogger._outbox_row_to_event_fields({**base, "outcome": "valor-desconhecido"})
    # outcome legítimo é preservado exatamente (inclusive failure/denied)
    fields = AuditLogger._outbox_row_to_event_fields({**base, "outcome": "failure"})
    assert fields["outcome"] == "failure"

    # Linha legada com payload JSON: o payload é autoridade sobre placeholders da migration 37.
    legacy_payload = (
        '{"action":"groups.create","resource_type":"group","outcome":"denied","actor_id":"user:l"}'
    )
    legacy_fields = AuditLogger._outbox_row_to_event_fields(
        {
            **base,
            "action": "",
            "resource_type": "",
            "outcome": "success",
            "payload": legacy_payload,
        }
    )
    assert legacy_fields["action"] == "groups.create"
    assert legacy_fields["resource_type"] == "group"
    assert legacy_fields["outcome"] == "denied"
    # Payload legado sem outcome não pode ser presumido success.
    with pytest.raises(ValueError, match="outcome"):
        AuditLogger._outbox_row_to_event_fields(
            {
                **base,
                "action": "",
                "resource_type": "",
                "outcome": "success",
                "payload": '{"action":"groups.create","resource_type":"group"}',
            }
        )


def test_final01_hash_v2_schema_read_failure_is_fail_closed() -> None:
    class _BrokenSchemaBackend:
        def query(self, sql: str, params: Optional[Dict[str, Any]] = None):
            raise RuntimeError("banco fora do ar")

        def query_with_retry(self, sql: str, params: Optional[Dict[str, Any]] = None, **kwargs: Any):
            # Cauda disponível, mas leitura do schema falha: não pode cair para hash v1.
            return []

        def list_table(self, *args: Any, **kwargs: Any):
            raise RuntimeError("banco fora do ar")

    audit = AuditLogger(backend=_BrokenSchemaBackend())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="hash de auditoria"):
        audit.record(
            action="groups.create",
            resource_type="group",
            resource_id="group:g1",
            outcome="success",
        )


def test_final01_hash_v2_not_silently_disabled_when_schema_missing() -> None:
    class _EmptySchemaBackend:
        def query(self, sql: str, params: Optional[Dict[str, Any]] = None):
            return []

    audit = AuditLogger(backend=_EmptySchemaBackend())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="schema"):
        audit._supports_hash_v2()


# ---------------------------------------------------------------------------
# Contrato HTTP: GET sem mutação; POST protegido por CSRF e permissão
# ---------------------------------------------------------------------------
def test_final01_chain_verify_get_read_only_and_post_protected(tmp_path: Path) -> None:
    rt = _runtime(tmp_path)
    sup = _bootstrap(rt, "finalaudit")
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "finalaudit", "FraseFinal01SuperSegura2026!")

    listed = client.get("/api/v1/admin/audit", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["chain_verification"] is None

    # GET é estritamente consulta: não executa verificação nem grava evidência.
    get1 = client.get("/api/v1/admin/audit/chain-verify", headers=headers)
    assert get1.status_code == 200
    body1 = get1.json()
    assert body1["read_only"] is True
    assert body1["chain_verification"] is None
    assert body1["integrity_state"] == "verification_required"
    assert client.get("/api/v1/admin/audit", headers=headers).json()["chain_verification"] is None

    # POST sem CSRF (sessão por cookie) é recusado pelo middleware.
    no_csrf = client.post("/api/v1/admin/audit/chain-verify", json={})
    assert no_csrf.status_code == 403

    # POST com CSRF executa e persiste evidência.
    post = client.post("/api/v1/admin/audit/chain-verify", headers=headers, json={})
    assert post.status_code == 200
    pb = post.json()
    assert pb["valid"] is True
    assert pb["run_id"]
    assert pb["scope"] == "full_chain"
    # GET subsequente apenas consulta a evidência existente (mesmo run_id, sem reexecutar).
    get2 = client.get("/api/v1/admin/audit/chain-verify", headers=headers)
    assert get2.status_code == 200
    gb = get2.json()
    assert gb["read_only"] is True
    assert gb["chain_verification"]["run_id"] == pb["run_id"]

    # Usuário com audit.read mas sem audit.export: GET 200, POST 403.
    from open_notebook.auth.models import Role

    rt.pdp.roles["role:final_audit_only"] = Role(
        id="role:final_audit_only",
        name="Auditor sem export",
        description="Teste FINAL-01",
        permissions={PermissionCatalog.AUDIT_READ},
    )
    auditor = rt.auth.create_user(
        username="final_auditor",
        full_name="Auditor Final",
        password="FraseFinal01Auditor2026!",
        actor_id=sup.id,
    )
    rt.pdp.assignments.append(
        RoleAssignment(
            subject_type="user",
            subject_id=auditor.id,
            role_id="role:final_audit_only",
            granted_by=sup.id,
        )
    )
    client2 = TestClient(create_bucketows_app(runtime=rt))
    h2 = _login(client2, "final_auditor", "FraseFinal01Auditor2026!")
    assert client2.get("/api/v1/admin/audit/chain-verify", headers=h2).status_code == 200
    denied = client2.post("/api/v1/admin/audit/chain-verify", headers=h2, json={})
    assert denied.status_code == 403


# ---------------------------------------------------------------------------
# RAG: cache por permission epoch e revogação sem reutilização
# ---------------------------------------------------------------------------
def test_final01_rag_cache_not_reused_after_revocation_and_epoch_change(
    tmp_path: Path,
) -> None:
    rt = _runtime(tmp_path)
    sup = _bootstrap(rt, "finalrag")
    alice = rt.auth.create_user(
        username="final_alice",
        full_name="Alice Final",
        password="FraseFinal01Alice2026!",
        actor_id=sup.id,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=alice.id,
            role_id="role:collaborator",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib Final RAG", kind=LibraryKind.PRIVATE
    )
    doc, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="final01.txt",
        content=b"Conteudo exclusivo FINAL01_TOKEN_SECRETO",
    )
    doc.status = DocumentStatus.READY
    rt.rag.index_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                document_version_id=doc.current_version_id or "v1",
                library_id=lib.id,
                document_title="final01.txt",
                chunk_index=0,
                content="Conteudo exclusivo FINAL01_TOKEN_SECRETO",
                page_number=1,
                embedding=[1.0, 0.0, 0.0],
            )
        ],
    )
    # Concede acesso explícito de leitura na biblioteca ao usuário comum.
    for perm in (PermissionCatalog.LIBRARIES_READ, PermissionCatalog.DOCUMENTS_READ):
        rt.pdp.add_rule(
            ResourcePermissionRule(
                subject_type="user",
                subject_id=alice.id,
                scope_type=ScopeType.LIBRARY,
                scope_id=lib.id,
                effect="allow",
                permission=perm,
                granted_by=sup.id,
            )
        )
    epoch_before = rt.auth.users[alice.id].permission_epoch
    hits = rt.rag.search(
        user_id=alice.id,
        permission_epoch=epoch_before,
        query="FINAL01_TOKEN_SECRETO",
        query_embedding=[1.0, 0.0, 0.0],
        library_ids=[lib.id],
    )
    assert [h.document_id for h in hits] == [doc.id]
    assert len(rt.rag._cache) >= 1  # resultado ficou em cache sob a autorização válida

    # Outro processo revoga a concessão e incrementa o permission epoch do usuário.
    rt.pdp.rules = [r for r in rt.pdp.rules if r.subject_id != alice.id]
    stale_user = rt.auth.users[alice.id]
    stale_user.permission_epoch = epoch_before + 1
    rt.auth.users[alice.id] = stale_user

    # Reutilizar o epoch antigo não pode devolver o conteúdo revogado.
    hits_stale = rt.rag.search(
        user_id=alice.id,
        permission_epoch=epoch_before,
        query="FINAL01_TOKEN_SECRETO",
        query_embedding=[1.0, 0.0, 0.0],
        library_ids=[lib.id],
    )
    assert hits_stale == []
    # Novo epoch também não vê conteúdo revogado (autorização reavaliada do zero).
    hits_new = rt.rag.search(
        user_id=alice.id,
        permission_epoch=stale_user.permission_epoch,
        query="FINAL01_TOKEN_SECRETO",
        query_embedding=[1.0, 0.0, 0.0],
        library_ids=[lib.id],
    )
    assert hits_new == []

    # Montagem de contexto no servidor sob autoridade obsoleta não entrega conteúdo:
    sess = rt.chat.create_session(
        actor_id=alice.id, title="Sessão Final01", library_ids=[lib.id]
    )
    ctx_hits, grounded_prompt = rt.chat.build_server_context(
        actor_id=alice.id,
        permission_epoch=epoch_before,  # epoch obsoleto após revogação
        session_id=sess.id,
        question="FINAL01_TOKEN_SECRETO",
        query_embedding=[1.0, 0.0, 0.0],
    )
    assert ctx_hits == []
    # A pergunta do usuário aparece no prompt, mas nenhum trecho recuperado da fonte revogada.
    assert "Conteudo exclusivo" not in grounded_prompt
    assert "final01.txt" not in grounded_prompt

    # Histórico antigo com citação de fonte revogada é ocultado na entrega das mensagens.
    from open_notebook.chat.service import ChatMessageRecord

    rt.chat.messages.setdefault(sess.id, []).append(
        ChatMessageRecord(
            session_id=sess.id,
            role="assistant",
            content="Resposta com FINAL01_TOKEN_SECRETO",
            source_document_ids=[doc.id],
        )
    )
    msgs = rt.chat.get_session_messages(actor_id=alice.id, session_id=sess.id)
    assert len(msgs) == 1
    assert "FINAL01_TOKEN_SECRETO" not in msgs[0].content
    assert "acesso" in msgs[0].content.lower()
