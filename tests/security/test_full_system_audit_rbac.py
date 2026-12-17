"""Regressões FULL-SYSTEM-AUDIT-01 (DEF-008/009/010): catálogo, papéis, regras e simulador."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import PermissionCatalog
from open_notebook.auth.permission_catalog import CATEGORY_LABELS, catalog_payload
from open_notebook.vault.library import LibraryKind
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


def test_official_catalog_covers_all_permissions_with_category_and_description():
    payload = catalog_payload()
    all_perms = PermissionCatalog.all_permissions()
    assert payload["total"] == len(all_perms)
    assert {p["permission"] for p in payload["permissions"]} == all_perms
    for item in payload["permissions"]:
        assert item["category"] in CATEGORY_LABELS
        assert item["category_label"]
        assert item["description"] and len(item["description"]) > 5
    # Todas as categorias contêm todas as permissões declaradas
    flattened = {p["permission"] for cat in payload["categories"] for p in cat["permissions"]}
    assert flattened == all_perms


def test_roles_assignments_revoke_rules_and_simulation_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="sup_rbac", full_name="Sup RBAC", password="FraseRbacSegura2026!"
    )
    lib = rt.library.create_library(actor_id=sup.id, name="Biblioteca RBAC", kind=LibraryKind.PRIVATE)
    app = create_bucketows_app(runtime=rt)
    client = TestClient(app)
    headers = _login(client, "sup_rbac", "FraseRbacSegura2026!")

    # Catálogo oficial
    cat = client.get("/api/v1/admin/permissions/catalog", headers=headers)
    assert cat.status_code == 200, cat.text
    assert cat.json()["total"] == len(PermissionCatalog.all_permissions())

    # Atribuição + listagem + revogação
    assn = client.post(
        "/api/v1/admin/roles/assign",
        json={
            "subject_type": "user",
            "subject_id": sup.id,
            "role_id": "role:auditor",
            "scope_type": "system",
            "scope_id": "system",
        },
        headers=headers,
    )
    assert assn.status_code == 201, assn.text
    assn_id = assn.json()["id"]
    listed = client.get("/api/v1/admin/roles/assignments", headers=headers)
    assert listed.status_code == 200
    assert any(a["id"] == assn_id for a in listed.json())

    # Regra explícita allow + listagem + remoção
    rule = client.post(
        "/api/v1/admin/permissions/rules",
        json={
            "subject_type": "user",
            "subject_id": sup.id,
            "scope_type": "library",
            "scope_id": lib.id,
            "permission": PermissionCatalog.DOCUMENTS_READ,
            "effect": "allow",
        },
        headers=headers,
    )
    assert rule.status_code == 201, rule.text
    rule_id = rule.json()["id"]
    rules = client.get("/api/v1/admin/permissions/rules", headers=headers)
    assert any(r["id"] == rule_id for r in rules.json())
    removed_rule = client.delete(f"/api/v1/admin/permissions/rules/{rule_id}", headers=headers)
    assert removed_rule.status_code == 200
    revoked = client.delete(f"/api/v1/admin/roles/assignments/{assn_id}", headers=headers)
    assert revoked.status_code == 200

    # Simulador: usuário inexistente → 404
    bad_user = client.get(
        "/api/v1/admin/access/simulate",
        params={"user_id": "user:inexistente", "permission": "documents.read", "scope_type": "system", "scope_id": "system"},
        headers=headers,
    )
    assert bad_user.status_code == 404
    # permissão desconhecida → 400
    bad_perm = client.get(
        "/api/v1/admin/access/simulate",
        params={"user_id": sup.id, "permission": "nao.existe", "scope_type": "system", "scope_id": "system"},
        headers=headers,
    )
    assert bad_perm.status_code == 400
    # biblioteca inexistente → 404 (sem fallback silencioso para system)
    missing_lib = client.get(
        "/api/v1/admin/access/simulate",
        params={"user_id": sup.id, "permission": "documents.read", "scope_type": "library", "scope_id": "library:nao-existe"},
        headers=headers,
    )
    assert missing_lib.status_code == 404
    # escopo system com scope_id de recurso → 400
    mismatch = client.get(
        "/api/v1/admin/access/simulate",
        params={"user_id": sup.id, "permission": "documents.read", "scope_type": "system", "scope_id": lib.id},
        headers=headers,
    )
    assert mismatch.status_code == 400
    # biblioteca existente → 200
    ok = client.get(
        "/api/v1/admin/access/simulate",
        params={"user_id": sup.id, "permission": "documents.read", "scope_type": "library", "scope_id": lib.id},
        headers=headers,
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["scope_id"] == lib.id
    assert "allowed" in body and "reason" in body


def test_simulation_requires_operator_access_to_simulated_resource(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from open_notebook.auth.models import RoleAssignment, ScopeType

    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="sup_sim", full_name="Sup Sim", password="FraseSimulacaoSegura2026!"
    )
    secret_lib = rt.library.create_library(actor_id=sup.id, name="Privada Sup", kind=LibraryKind.PRIVATE)
    other_user = rt.auth.create_user(
        username="operador", full_name="Operador", password="FraseDeAcessoSuperSegura2026!", actor_id=sup.id
    )
    sim_user = rt.auth.create_user(
        username="simuser", full_name="Sim User", password="FraseDeAvaliacaoSuperSegura2026!", actor_id=sup.id
    )
    # Operador tem users.read (simulador) mas NÃO libraries.read na biblioteca privada do sup.
    from open_notebook.auth.models import Role

    rt.pdp.add_role(
        Role(
            id="role:custom_sim",
            name="Simulador sem leitura",
            description="Permite apenas simular permissões.",
            permissions={PermissionCatalog.USERS_READ},
            applicable_scopes={ScopeType.SYSTEM},
        )
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=other_user.id,
            role_id="role:custom_sim",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
        ),
        actor_is_superadmin=True,
    )
    client_other = TestClient(create_bucketows_app(runtime=rt))
    h_other = _login(client_other, "operador", "FraseDeAcessoSuperSegura2026!")
    denied = client_other.get(
        "/api/v1/admin/access/simulate",
        params={"user_id": sim_user.id, "permission": "documents.read", "scope_type": "library", "scope_id": secret_lib.id},
        headers=h_other,
    )
    assert denied.status_code == 403, denied.text


def test_last_superadmin_assignment_cannot_be_revoked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="sup_last", full_name="Sup Last", password="FraseLastAdminSegura2026!"
    )
    super_assignments = [a for a in rt.pdp.assignments if a.role_id == "role:superadmin"]
    assert super_assignments
    with pytest.raises(PermissionError):
        rt.pdp.revoke_assignment(
            super_assignments[0].id,
            actor_id=sup.id,
            actor_is_superadmin=True,
        )
