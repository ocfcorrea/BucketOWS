"""Regressões DEF-017/018/020: auditoria paginada/filtrada, grupos e coerência de permissões de tokens."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import PermissionCatalog
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.quarantine import QuarantinePipeline


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    return rt


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


def test_audit_query_filters_pagination_and_count_in_memory():
    audit = AuditLogger(backend=None)
    for i in range(250):
        audit.record(
            action="documents.upload" if i % 2 == 0 else "documents.download",
            resource_type="document",
            resource_id=f"document:{i}",
            outcome="success" if i % 5 else "denied",
            actor_id="user:1",
            actor_username="alice" if i % 3 == 0 else "bob",
        )
    # total não é limitado pela página
    assert audit.count() == 250
    assert audit.count(action="documents.upload") == 125
    assert audit.count(actor_username="alice") == len([i for i in range(250) if i % 3 == 0])
    assert audit.count(outcome="denied") == 50
    # paginação
    page = audit.query(action="documents.upload", limit=10, offset=100)
    assert len(page) == 10
    assert audit.count(action="documents.upload", resource_id="document:0") == 1
    # ordem asc
    asc = audit.query(limit=2, order="asc")
    assert asc[0].seq == 1
    # filtro por recurso
    only = audit.query(resource_id="document:42")
    assert len(only) == 1 and only[0].resource_id == "document:42"


def test_audit_endpoint_paginates_and_exports_authorized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_aud", full_name="Sup Aud", password="FraseAuditoriaSuperSegura2026!")
    for i in range(60):
        rt.audit.record(
            action="documents.upload",
            resource_type="document",
            resource_id=f"document:{i}",
            outcome="success",
            actor_id=sup.id,
            actor_username=sup.username,
        )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "sup_aud", "FraseAuditoriaSuperSegura2026!")

    resp = client.get("/api/v1/admin/audit?limit=25&offset=25", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] >= 60
    assert len(body["events"]) == 25
    assert body["limit"] == 25 and body["offset"] == 25

    filtered = client.get("/api/v1/admin/audit?action=documents.upload&outcome=denied", headers=headers)
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 0

    # Exportação integral exige audit.export (superadmin tem); resposta inclui total_matched
    export = client.get("/api/v1/admin/audit/export?action=documents.upload", headers=headers)
    assert export.status_code == 200
    ej = export.json()
    assert ej["exported"] >= 60
    assert ej["total_matched"] >= 60

    # Usuário sem permissões de auditoria → 403
    rt.auth.create_user(username="sem_aud", full_name="Sem Aud", password="FraseSemAuditoriaSuperSegura2026!", actor_id=sup.id)
    other = TestClient(create_bucketows_app(runtime=rt))
    _login(other, "sem_aud", "FraseSemAuditoriaSuperSegura2026!")
    denied = other.get("/api/v1/admin/audit")
    assert denied.status_code == 403


def test_groups_update_and_delete_persist_and_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_grp", full_name="Sup Grp", password="FraseGruposSuperSegura2026!")
    member = rt.auth.create_user(username="membro", full_name="Membro", password="FraseDeEquipeSuperSegura2026!", actor_id=sup.id)
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "sup_grp", "FraseGruposSuperSegura2026!")

    created = client.post(
        "/api/v1/admin/groups",
        json={"name": "Equipe", "description": "Inicial", "member_user_ids": []},
        headers=headers,
    )
    assert created.status_code == 201
    gid = created.json()["id"]

    patched = client.patch(
        f"/api/v1/admin/groups/{gid}",
        json={"name": "Equipe A", "member_user_ids": [member.id]},
        headers=headers,
    )
    assert patched.status_code == 200, patched.text
    pj = patched.json()
    assert pj["name"] == "Equipe A"
    assert member.id in pj["member_user_ids"]

    # atribuição ao grupo é removida junto na exclusão (sem vínculo órfão)
    rt.pdp.assignments.append(
        __import__("open_notebook.auth.models", fromlist=["RoleAssignment"]).RoleAssignment(
            subject_type="group", subject_id=gid, role_id="role:auditor", scope_type="system", scope_id="system"
        )
    )
    deleted = client.delete(f"/api/v1/admin/groups/{gid}", headers=headers)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert deleted.json()["removed_assignments"] == 1
    assert client.get("/api/v1/admin/groups", headers=headers).json() == []
    assert all(not (a.subject_type == "group" and a.subject_id == gid) for a in rt.pdp.assignments)
    actions = [e.action for e in rt.audit.events]
    assert "groups.create" in actions and "groups.update" in actions and "groups.delete" in actions


def test_service_account_listing_uses_token_permission_not_ai_providers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_tok", full_name="Sup Tok", password="FraseTokensSuperSegura2026!")
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "sup_tok", "FraseTokensSuperSegura2026!")
    created = client.post(
        "/api/v1/admin/tokens",
        json={"name": "svc", "scopes": [PermissionCatalog.DOCUMENTS_READ], "library_ids": [], "expires_days": 30},
        headers=headers,
    )
    assert created.status_code == 201
    raw_token = created.json()["token_once"]

    from open_notebook.auth.models import Role, RoleAssignment, ScopeType

    # Papel com ai.providers.read (mas NÃO api.tokens.read) não deve listar contas de serviço
    rt.pdp.add_role(
        Role(
            id="role:custom_prov_only",
            name="Só provedores",
            description="Somente provedores",
            permissions={PermissionCatalog.AI_PROVIDERS_READ},
            applicable_scopes={ScopeType.SYSTEM},
        )
    )
    u = rt.auth.create_user(username="prov_only", full_name="Prov Only", password="FraseProvedorSuperSegura2026!", actor_id=sup.id)
    rt.pdp.assign_role(
        RoleAssignment(subject_type="user", subject_id=u.id, role_id="role:custom_prov_only", scope_type=ScopeType.SYSTEM, scope_id="system"),
        actor_is_superadmin=True,
    )
    c2 = TestClient(create_bucketows_app(runtime=rt))
    h2 = _login(c2, "prov_only", "FraseProvedorSuperSegura2026!")
    denied = c2.get("/api/v1/admin/tokens", headers=h2)
    assert denied.status_code == 403

    listed = client.get("/api/v1/admin/tokens", headers=headers)
    assert listed.status_code == 200
    assert raw_token not in listed.text
    assert any(a["name"] == "svc" for a in listed.json())
