"""Regressões FRONTEND-COMPLETE-01: validação segura (422), política de auth e compatibilidade."""

from __future__ import annotations

from fastapi import Body, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

from api.validation_errors import (
    format_validation_detail,
    install_safe_validation_handler,
    safe_validation_errors,
)
from open_notebook.security.passwords import PasswordService


def _make_client() -> TestClient:
    app = FastAPI()
    install_safe_validation_handler(app)

    @app.post("/echo")
    async def echo(payload: dict):
        return payload

    return TestClient(app)


class _BootstrapPayload(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=PasswordService.MIN_LENGTH, max_length=256)


class _ItemPayload(BaseModel):
    count: int
    tags: list[str]


def test_validation_error_never_exposes_sensitive_input_or_ctx():
    app = FastAPI()
    install_safe_validation_handler(app)

    @app.post("/bootstrap")
    async def bootstrap(payload: _BootstrapPayload = Body(...)):
        return {"ok": True}

    client = TestClient(app)
    secret = "SenhaSuperSecreta123!"
    resp = client.post(
        "/bootstrap",
        json={"username": "ab", "password": "curta"},
    )
    assert resp.status_code == 422
    body = resp.json()
    assert isinstance(body["detail"], str)
    assert "senha" in body["detail"].lower()
    # Nunca ecoa input/ctx do Pydantic
    assert "input" not in resp.text
    assert "ctx" not in resp.text
    assert "curta" not in resp.text
    assert secret not in resp.text
    assert isinstance(body["validation_errors"], list)
    for entry in body["validation_errors"]:
        assert set(entry.keys()) == {"field", "message", "type"}
        assert isinstance(entry["message"], str)


def test_safe_validation_errors_handles_pydantic_array_dict():
    raw = [
        {
            "type": "string_too_short",
            "loc": ("body", "password"),
            "msg": "String should have at least 15 characters",
            "input": {"secret": "valor-nao-pode-vazar"},
            "ctx": {"min_length": 15},
            "url": "https://errors.pydantic.dev/2.12/v/string_too_short",
        },
        {
            "type": "missing",
            "loc": ("body", "username"),
            "msg": "Field required",
        },
    ]
    safe = safe_validation_errors(raw)
    assert [e["field"] for e in safe] == ["password", "username"]
    message = format_validation_detail(raw)
    assert isinstance(message, str)
    assert "valor-nao-pode-vazar" not in message
    assert "minimum" not in message  # mensagem em pt-BR
    assert "15" in message
    assert "obrigatório" in message


def test_validation_errors_never_return_object_detail():
    app = FastAPI()
    install_safe_validation_handler(app)

    @app.post("/items")
    async def create(item: _ItemPayload):
        return item.model_dump()

    client = TestClient(app)
    resp = client.post("/items", json={"count": "nao-numero", "tags": "nao-lista"})
    assert resp.status_code == 422
    body = resp.json()
    assert isinstance(body["detail"], str)
    assert body["detail"].strip()
    # TypeScript normalization safely parses array/string; here detail is string.
    resp2 = client.post("/items", json={})
    assert resp2.status_code == 422
    assert isinstance(resp2.json()["detail"], str)


def test_auth_policy_endpoint_public_and_matches_password_service():
    from api.main import app

    client = TestClient(app)
    resp = client.get("/api/v1/auth/policy")
    assert resp.status_code == 200
    data = resp.json()
    assert data["password_min_length"] == PasswordService.MIN_LENGTH
    assert data["password_max_length"] == PasswordService.MAX_LENGTH
    assert data["username_min_length"] == 3
    assert data["username_max_length"] == 64
    assert data["full_name_min_length"] == 2
    assert data["full_name_max_length"] == 120
    assert data["legacy_unscoped_routers_enabled"] is False
    assert data["mfa_totp_enabled"] is True
    # Não expõe segredos (apenas parâmetros públicos de política)
    assert "secret" not in resp.text.lower()
    assert "bootstrap_token\"" not in resp.text.lower()
    assert "password_hash" not in resp.text.lower()


def test_auth_policy_is_in_public_allowlist():
    from api.bucketows_app import PUBLIC_V1_PATHS

    assert "/api/v1/auth/policy" in PUBLIC_V1_PATHS


def test_admin_groups_list_and_service_accounts_never_expose_secrets(
    tmp_path, monkeypatch, ):
    from fastapi.testclient import TestClient

    from api.bucketows_app import create_bucketows_app
    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.auth.models import PermissionCatalog
    from open_notebook.vault.quarantine import QuarantinePipeline

    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    rt.auth.bootstrap_superadmin(
        username="sup_admin_ui", full_name="Sup Admin UI", password="FraseAdminUiSegura2026!"
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "sup_admin_ui", "password": "FraseAdminUiSegura2026!"},
    )
    assert login.status_code == 200
    headers = {"X-CSRF-Token": login.json()["csrf_token"]}

    # Criação + listagem de grupo (v1)
    created = client.post(
        "/api/v1/admin/groups",
        json={"name": "Leitores", "description": "Grupo de leitura", "member_user_ids": []},
        headers=headers,
    )
    assert created.status_code == 201, created.text
    listed = client.get("/api/v1/admin/groups", headers=headers)
    assert listed.status_code == 200
    assert any(g["name"] == "Leitores" for g in listed.json())

    # Criação + listagem de conta de serviço sem expor token
    token_resp = client.post(
        "/api/v1/admin/tokens",
        json={
            "name": "robô-backup",
            "scopes": [PermissionCatalog.DOCUMENTS_READ],
            "library_ids": [],
            "expires_days": 30,
        },
        headers=headers,
    )
    assert token_resp.status_code == 201, token_resp.text
    raw_token = token_resp.json()["token_once"]
    assert raw_token.startswith("bkt_")

    accounts = client.get("/api/v1/admin/tokens", headers=headers)
    assert accounts.status_code == 200
    assert accounts.text.find(raw_token) == -1
    assert any(a["name"] == "robô-backup" for a in accounts.json())

    # Usuário comum sem permissão não lista grupos
    rt.auth.create_user(
        username="comum", full_name="Usuário Comum", password="FraseSeguraUsuario2026!", actor_id="system"
    )
    client2 = TestClient(create_bucketows_app(runtime=rt))
    login2 = client2.post(
        "/api/v1/auth/login", json={"username": "comum", "password": "FraseSeguraUsuario2026!"}
    )
    assert login2.status_code == 200
    h2 = {"X-CSRF-Token": login2.json()["csrf_token"]}
    forbidden = client2.get("/api/v1/admin/groups", headers=h2)
    assert forbidden.status_code == 403

    # Rota protegida globalmente sem sessão
    anon_client = TestClient(create_bucketows_app(runtime=rt))
    anon = anon_client.get("/api/v1/admin/groups")
    assert anon.status_code == 401
