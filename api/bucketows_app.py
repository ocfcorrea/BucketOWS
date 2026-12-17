"""Fábrica da aplicação FastAPI endurecida do BucketOWS (OWASP ASVS 5.0 nível 2)."""

from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from api.middleware import MaxBodySizeMiddleware, get_max_request_body_size_bytes
from api.v1 import v1_router
from api.v1.runtime import (
    SESSION_COOKIE_NAME,
    BucketOWSRuntime,
    get_runtime,
    set_runtime,
)
from api.validation_errors import install_safe_validation_handler
from open_notebook.security.crypto import hash_token
from open_notebook.security.headers import (
    CSRFProtectionMiddleware,
    SecurityHeadersMiddleware,
)


def _resolve_session_csrf(raw_session_token: str) -> Optional[str]:
    rt = get_runtime()
    sess = rt.auth.sessions_by_hash.get(
        hash_token(raw_session_token, pepper=rt.auth.session_pepper)
    )
    if sess is None or sess.revoked:
        return None
    if sess.expires_at is not None:
        exp = (
            sess.expires_at
            if sess.expires_at.tzinfo is not None
            else sess.expires_at.replace(tzinfo=timezone.utc)
        )
        if exp <= datetime.now(timezone.utc):
            return None
    return sess.csrf_token

PUBLIC_V1_PATHS = frozenset(
    {
        "/",
        "/health",
        "/api/config",
        "/api/v1/auth/status",
        "/api/v1/auth/policy",
        "/api/v1/auth/bootstrap",
        "/api/v1/auth/login",
        "/api/v1/auth/recovery/confirm",
    }
)


class EnforceSessionGuardMiddleware(BaseHTTPMiddleware):
    """Bloqueia qualquer rota não pública sem sessão válida ou token Bearer bkt_."""

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path
        if request.method == "OPTIONS" or path in PUBLIC_V1_PATHS:
            return await call_next(request)

        # Rotas /api/v1/* validam sessão/token nas dependências + guard global
        # Rotas legadas /api/* (quando montadas) também exigem sessão ou token válido
        if path in (
            "/api/v1/internal/backup/quiesce",
            "/api/v1/internal/backup/renew",
            "/api/v1/internal/backup/resume",
        ):
            coord_tok = request.headers.get("X-Backup-Coord-Token", "").strip()
            expected_tok = os.environ.get("BACKUP_COORD_TOKEN", "").strip()
            if coord_tok and expected_tok and hmac.compare_digest(coord_tok, expected_tok):
                return await call_next(request)
            return JSONResponse(
                status_code=401,
                content={"detail": "Token de coordenação de backup inválido ou ausente."},
            )

        if path.startswith("/api/"):
            rt = get_runtime()
            cookie = request.cookies.get(SESSION_COOKIE_NAME)
            auth_header = request.headers.get("Authorization", "")
            authenticated = False
            if cookie:
                try:
                    rt.auth.authenticate_session(cookie)
                    authenticated = True
                except Exception:
                    authenticated = False
            elif auth_header.lower().startswith("bearer "):
                raw = auth_header.split(" ", 1)[1].strip()
                if raw.startswith("bkt_"):
                    try:
                        rt.auth.authenticate_api_token(raw)
                        authenticated = True
                    except Exception:
                        authenticated = False
            if not authenticated:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Autenticação individual obrigatória no BucketOWS."},
                )
        return await call_next(request)


def create_bucketows_app(
    *,
    runtime: Optional[BucketOWSRuntime] = None,
    lifespan=None,
) -> FastAPI:
    if runtime is not None:
        set_runtime(runtime)

    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    is_dev = app_env == "development"

    application = FastAPI(
        title="BucketOWS API",
        description="API privada e segura do BucketOWS",
        version="0.1.1-alpha",
        lifespan=lifespan,
        # Em produção, desabilita documentação pública interativa (Seção 86 / Correção 13)
        docs_url="/docs" if is_dev else None,
        redoc_url="/redoc" if is_dev else None,
        openapi_url="/openapi.json" if is_dev else None,
    )

    application.add_middleware(EnforceSessionGuardMiddleware)
    application.add_middleware(
        CSRFProtectionMiddleware,
        cookie_name=SESSION_COOKIE_NAME,
        session_csrf_resolver=_resolve_session_csrf,
    )
    application.add_middleware(
        MaxBodySizeMiddleware, max_body_size=get_max_request_body_size_bytes()
    )
    application.add_middleware(
        SecurityHeadersMiddleware, enable_hsts=(app_env == "production")
    )

    install_safe_validation_handler(application)
    application.include_router(v1_router)

    @application.get("/")
    async def root():
        return {"service": "BucketOWS API", "version": "1.0.0"}

    @application.get("/health")
    async def health():
        return {"status": "healthy"}

    return application
