"""Testes de contrato para provedores externos via egress_gateway, SSRF, BOOTSTRAP_TOKEN e routers legados."""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.v1.runtime import BucketOWSRuntime, set_runtime
from open_notebook.auth.models import PermissionCatalog, RoleAssignment, ScopeType
from open_notebook.security.egress import (
    DataClassification,
    EgressPolicyConfig,
    SSRFViolationError,
    resolve_and_validate_external_url,
)
from open_notebook.security.egress_gateway import app as egress_app


class _FakeProviderHandler(BaseHTTPRequestHandler):
    last_path = ""
    last_headers = {}
    last_body = {}

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        _FakeProviderHandler.last_path = self.path
        _FakeProviderHandler.last_headers = {k.lower(): v for k, v in self.headers.items()}
        _FakeProviderHandler.last_body = json.loads(raw)

        if self.path.startswith("/anthropic"):
            resp = {
                "content": [{"type": "text", "text": "Resposta Anthropic [chunk:abc123]"}],
                "usage": {"input_tokens": 11, "output_tokens": 7},
            }
        elif ":generateContent" in self.path:
            resp = {
                "candidates": [
                    {"content": {"parts": [{"text": "Resposta Gemini configurada"}]}}
                ],
                "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 5},
            }
        else:
            resp = {
                "choices": [{"message": {"content": "Resposta OpenAI-compatível válida"}}],
                "usage": {"prompt_tokens": 15, "completion_tokens": 8},
            }

        encoded = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):  # noqa: A002
        return


@pytest.fixture()
def simulated_provider_server():
    server = HTTPServer(("127.0.0.1", 0), _FakeProviderHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_legacy_unscoped_routers_disabled_by_default_and_bootstrap_token_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.environ["APP_ENV"] = "test"
    monkeypatch.setenv("BOOTSTRAP_TOKEN", "segredo-bootstrap-auditado-2026")
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"))
    set_runtime(rt)

    client = TestClient(app)

    # 1. Endpoints legados não montados em runtime por padrão (404/401, nunca dados sem RBAC)
    legacy_paths = [
        "/api/notebooks",
        "/api/sources",
        "/api/search",
        "/api/credentials",
        "/api/chat/sessions",
        "/api/settings",
    ]
    from api.bucketows_app import iter_registered_routes

    registered_paths = {getattr(r, "path", "") for r in iter_registered_routes(app.routes)}
    assert any(p.startswith("/api/v1/") for p in registered_paths)
    for lp in legacy_paths:
        assert lp not in registered_paths, f"Endpoint legado não deveria estar montado: {lp}"

    # 2. Config segura permanece ativa sem vazar segredos
    cfg = client.get("/api/config")
    assert cfg.status_code == 200

    # 3. Bootstrap sem token ou token inválido deve falhar e contar tentativas
    st = client.get("/api/v1/auth/status")
    assert st.status_code == 200
    assert st.json()["bootstrap_token_required"] is True

    bad_boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "username": "super.audit",
            "full_name": "Super Auditado",
            "password": "frase-secreta-super-auditado-2026",
            "bootstrap_token": "token-errado",
        },
    )
    assert bad_boot.status_code == 403

    good_boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "username": "super.audit",
            "full_name": "Super Auditado",
            "password": "frase-secreta-super-auditado-2026",
            "bootstrap_token": "segredo-bootstrap-auditado-2026",
        },
    )
    assert good_boot.status_code == 201

    # Uso único irreversível
    reuse_boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "username": "super.segundo",
            "full_name": "Segundo",
            "password": "frase-secreta-segundo-usuario-2026",
            "bootstrap_token": "segredo-bootstrap-auditado-2026",
        },
    )
    assert reuse_boot.status_code == 403

    # Login & consulta do inventário de rotas protegido por RBAC
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "super.audit", "password": "frase-secreta-super-auditado-2026"},
    )
    assert login.status_code == 200
    csrf = client.cookies.get("bucketows_csrf", "")
    inv = client.get("/api/v1/admin/security/routes-inventory")
    assert inv.status_code == 200
    assert inv.json()["total"] > 10
    assert csrf


def test_external_provider_adapters_via_egress_gateway_contracts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    simulated_provider_server: str,
) -> None:
    os.environ["APP_ENV"] = "test"
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"))
    set_runtime(rt)

    # Verifica SSRF & anti-DNS rebinding: loopbacks bloqueados por padrão
    with pytest.raises(SSRFViolationError):
        resolve_and_validate_external_url("http://127.0.0.1:8080/v1/chat/completions")
    with pytest.raises(SSRFViolationError):
        resolve_and_validate_external_url("http://169.254.169.254/latest/meta-data/")

    # Libera apenas o servidor simulado local via flag explícita de teste para /forward do gateway
    monkeypatch.setenv("ALLOW_EXTERNAL_AI", "true")
    monkeypatch.setenv("EGRESS_SHARED_TOKEN", "gw-contract-token")
    monkeypatch.setenv("EGRESS_ALLOW_INTERNAL_TEST_HOSTS", "127.0.0.1")

    gw_client = TestClient(egress_app)

    admin = rt.auth.create_user(
        username="admin.ext",
        full_name="Admin Externo",
        password="frase-secreta-admin-externo-2026",
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=admin.id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
        ),
        actor_is_superadmin=True,
    )

    rt.egress_guard.config = EgressPolicyConfig(
        allow_external_ai=True,
        authorized_providers={"openai", "anthropic", "gemini", "openrouter", "deepseek", "opencode_zen"},
        authorized_models={"gpt-4o-mini", "claude-3-5-sonnet", "gemini-2.5-flash", "deepseek-chat", "zen-pro"},
        authorized_user_ids={admin.id},
        allowed_classifications={DataClassification.PUBLIC, DataClassification.INTERNAL},
        require_explicit_approval=True,
    )

    cases = [
        ("openai", "gpt-4o-mini", f"{simulated_provider_server}/v1", "authorization", "sk-sim-openai", "Bearer sk-sim-openai"),
        ("openrouter", "gpt-4o-mini", f"{simulated_provider_server}/openrouter/v1", "authorization", "sk-sim-or", "Bearer sk-sim-or"),
        ("deepseek", "deepseek-chat", f"{simulated_provider_server}/deepseek/v1", "authorization", "sk-sim-ds", "Bearer sk-sim-ds"),
        ("opencode_zen", "zen-pro", f"{simulated_provider_server}/zen/v1", "authorization", "sk-sim-zen", "Bearer sk-sim-zen"),
        ("anthropic", "claude-3-5-sonnet", f"{simulated_provider_server}/anthropic/v1", "x-api-key", "sk-ant-sim", "sk-ant-sim"),
        ("gemini", "gemini-2.5-flash", f"{simulated_provider_server}/gemini/v1beta", "x-goog-api-key", "AIza-sim-key", "AIza-sim-key"),
    ]

    for provider, model, base_url, expected_header, secret, expected_value in cases:
        cred = rt.ai_client.register_credential(
            name=f"Cred {provider}",
            provider=provider,
            api_key=secret,
            base_url=base_url,
            is_local=False,
            enabled=True,
            models=[model],
            actor_id=admin.id,
        )
        cfg, _ = rt.ai_client.resolve_isolated_config(
            credential_id=cred.id,
            model=model,
            user_id=admin.id,
            library_ids=[],
            classifications=[DataClassification.INTERNAL],
            resource_external_allowed=True,
            user_approved_transfer=True,
            payload_text="Resumo técnico não confidencial.",
        )
        target_url, headers, body = rt.ai_client.build_external_adapter_request(
            cfg, prompt="Resuma o trecho autorizado."
        )
        gw_resp = gw_client.post(
            "/forward",
            headers={"X-Egress-Token": "gw-contract-token"},
            json={
                "method": "POST",
                "target_url": target_url,
                "headers": headers,
                "json_body": body,
            },
        )
        assert gw_resp.status_code == 200, gw_resp.text
        gw_data = gw_resp.json()
        assert gw_data["status_code"] == 200
        text, tok_in, tok_out = rt.ai_client.parse_external_adapter_response(
            provider, gw_data["body"]
        )
        assert text
        assert tok_in > 0 and tok_out > 0
        assert _FakeProviderHandler.last_headers.get(expected_header) == expected_value
        # Garante que nenhuma chave vazou para os.environ
        assert secret not in str(os.environ)

    # Egress gateway bloqueia sem token ou para domínio fora da allowlist mesmo com permissão
    no_tok = gw_client.post(
        "/forward",
        json={"method": "POST", "target_url": f"{simulated_provider_server}/v1/chat/completions"},
    )
    assert no_tok.status_code == 401

    bad_domain = gw_client.post(
        "/forward",
        headers={"X-Egress-Token": "gw-contract-token"},
        json={"method": "POST", "target_url": "https://evil.example.com/exfiltrate"},
    )
    assert bad_domain.status_code == 403
    assert PermissionCatalog.AI_CHAT_EXTERNAL.startswith("ai.")
