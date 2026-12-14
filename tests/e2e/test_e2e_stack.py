"""Testes ponta a ponta (E2E) contra a stack Docker isolada `bucketows-e2e`.

Requer `deploy/compose.e2e.yml` ativo (web em 23000, api em 25055, db em 28000).
Todas as requisições passam pelo proxy reverso do `bucketows-web` (porta 23000).
"""

from __future__ import annotations

import os
import socket
import uuid

import httpx
import pytest

WEB_HOST = "127.0.0.1"
WEB_PORT = int(os.environ.get("E2E_WEB_PORT", "23000"))
BASE_URL = f"http://{WEB_HOST}:{WEB_PORT}"


def _e2e_stack_reachable() -> bool:
    try:
        with socket.create_connection((WEB_HOST, WEB_PORT), timeout=1.5):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _e2e_stack_reachable(),
    reason="Stack E2E (porta 23000) não está ativa no Docker Desktop.",
)


def _csrf_headers(client: httpx.Client) -> dict[str, str]:
    token = client.cookies.get("bucketows_csrf", "")
    return {"X-CSRF-Token": token} if token else {}


def test_e2e_web_proxy_auth_csrf_upload_and_isolation() -> None:
    with httpx.Client(base_url=BASE_URL, timeout=15.0, follow_redirects=True) as anon:
        # 1. Página inicial web (redireciona / -> /notebooks ou /login) e config
        home = anon.get("/")
        assert home.status_code == 200
        assert 'lang="pt-BR"' in home.text

        cfg_web = anon.get("/config")
        assert cfg_web.status_code == 200
        assert cfg_web.json().get("apiUrl") == "/api"

        # 2. Proxy /api -> bucketows-api
        cfg_api = anon.get("/api/config")
        assert cfg_api.status_code == 200
        assert cfg_api.json().get("dbStatus") == "online"

        # 3. Negar por padrão sem autenticação
        denied = anon.get("/api/v1/libraries")
        assert denied.status_code == 401

        # 4. Bootstrap único se necessário
        status_resp = anon.get("/api/v1/auth/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["public_registration_enabled"] is False

    admin_user = "superadmin.e2e"
    admin_pass = "frase-secreta-superadmin-e2e-2026"

    with httpx.Client(base_url=BASE_URL, timeout=15.0) as admin:
        status_data = admin.get("/api/v1/auth/status").json()
        if status_data.get("bootstrap_required"):
            # Sem token válido deve falhar
            bad_boot = admin.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": admin_user,
                    "full_name": "Superadmin E2E",
                    "password": admin_pass,
                    "bootstrap_token": "token-invalido",
                },
            )
            assert bad_boot.status_code == 403

            boot = admin.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": admin_user,
                    "full_name": "Superadmin E2E",
                    "password": admin_pass,
                    "email": "superadmin.e2e@example.local",
                    "bootstrap_token": os.environ.get(
                        "E2E_BOOTSTRAP_TOKEN", "e2e-bootstrap-token-secure-2026"
                    ),
                },
            )
            assert boot.status_code == 201

            # Repetir bootstrap deve falhar (uso único)
            boot2 = admin.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": "atacante.e2e",
                    "full_name": "Atacante",
                    "password": "frase-secreta-atacante-123456",
                },
            )
            assert boot2.status_code == 403

        login = admin.post(
            "/api/v1/auth/login",
            json={"username": admin_user, "password": admin_pass},
        )
        assert login.status_code == 200
        assert admin.cookies.get("bucketows_session")
        assert admin.cookies.get("bucketows_csrf")

        # 5. CSRF obrigatório em mutação autenticada por cookie
        no_csrf = admin.post(
            "/api/v1/libraries",
            json={"name": "Sem CSRF", "kind": "private"},
        )
        assert no_csrf.status_code == 403

        # 6. Criar biblioteca e diretório com CSRF válido
        lib_name = f"Biblioteca E2E {uuid.uuid4().hex[:6]}"
        lib_resp = admin.post(
            "/api/v1/libraries",
            json={"name": lib_name, "kind": "private", "classification": "confidential"},
            headers=_csrf_headers(admin),
        )
        assert lib_resp.status_code == 201
        lib_id = lib_resp.json()["id"]

        folder_resp = admin.post(
            "/api/v1/folders",
            json={"library_id": lib_id, "name": "Contratos Sintéticos"},
            headers=_csrf_headers(admin),
        )
        assert folder_resp.status_code == 201
        folder_id = folder_resp.json()["id"]

        # 7. Upload sintético + download autorizado pelo proxy web
        sample_bytes = b"Documento sintetico E2E BucketOWS: politica interna de seguranca."
        up_resp = admin.post(
            "/api/v1/documents/upload",
            data={"library_id": lib_id, "folder_id": folder_id, "title": "Política E2E"},
            files={"file": ("politica-e2e.txt", sample_bytes, "text/plain")},
            headers=_csrf_headers(admin),
        )
        assert up_resp.status_code == 201
        doc_id = up_resp.json()["document"]["id"]

        dl_resp = admin.get(f"/api/v1/documents/{doc_id}/download")
        assert dl_resp.status_code == 200
        assert dl_resp.content == sample_bytes

        # 8. Criar segundo usuário sem acesso à biblioteca privada e validar negação
        other_user = f"leitor.{uuid.uuid4().hex[:6]}"
        other_pass = "frase-leitor-sintetica-segura-99"
        create_u = admin.post(
            "/api/v1/admin/users",
            json={
                "username": other_user,
                "full_name": "Leitor Sem Acesso",
                "password": other_pass,
                "role_ids": ["role:reader"],
            },
            headers=_csrf_headers(admin),
        )
        assert create_u.status_code in (200, 201)

    with httpx.Client(base_url=BASE_URL, timeout=15.0) as reader:
        r_login = reader.post(
            "/api/v1/auth/login",
            json={"username": other_user, "password": other_pass},
        )
        assert r_login.status_code == 200

        # Não deve enxergar biblioteca nem baixar documento privado
        r_libs = reader.get("/api/v1/libraries")
        assert r_libs.status_code == 200
        assert all(item["id"] != lib_id for item in r_libs.json())

        r_dl = reader.get(f"/api/v1/documents/{doc_id}/download")
        assert r_dl.status_code == 403

        # Logout revoga imediatamente a sessão
        r_logout = reader.post("/api/v1/auth/logout", headers=_csrf_headers(reader))
        assert r_logout.status_code == 200
        assert reader.get("/api/v1/libraries").status_code == 401
