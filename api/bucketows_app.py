"""Fábrica da aplicação FastAPI endurecida do BucketOWS (OWASP ASVS 5.0 nível 2)."""

from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional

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
from open_notebook.availability import (
    not_ready_payload,
    public_readiness_payload,
    run_bounded,
)
from open_notebook.security.crypto import hash_token
from open_notebook.security.headers import (
    CSRFProtectionMiddleware,
    SecurityHeadersMiddleware,
)


def iter_registered_routes(routes: Iterable[Any]) -> List[Any]:
    """Itera todas as rotas efetivamente montadas no FastAPI (inclui `_IncludedRouter` do FastAPI >=0.168)."""
    collected: List[Any] = []
    for route in routes:
        eff_fn = getattr(route, "effective_route_contexts", None)
        if callable(eff_fn):
            collected.extend(eff_fn())
            continue
        sub_routes = getattr(route, "routes", None)
        if isinstance(sub_routes, (list, tuple)):
            collected.extend(iter_registered_routes(sub_routes))
            continue
        collected.append(route)
    return collected


def _resolve_session_csrf(
    raw_session_token: str, runtime: Optional[BucketOWSRuntime] = None
) -> Optional[str]:
    rt = runtime or get_runtime()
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


_MAINTENANCE_SAFE_PATHS = frozenset(
    {
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        # Verificação integral autorizada (audit.export + CSRF + auth) é necessária
        # dentro da barreira de manutenção/antes do leave, sem reabrir mutações gerais.
        "/api/v1/admin/audit/chain-verify",
    }
)


class EnforceSessionGuardMiddleware(BaseHTTPMiddleware):
    """Bloqueia rotas não públicas sem sessão/token e mutações durante manutenção/migração."""

    def __init__(
        self, app: ASGIApp, runtime: Optional[BucketOWSRuntime] = None
    ) -> None:
        super().__init__(app)
        self._runtime = runtime

    def _runtime_for(self, request: Request) -> BucketOWSRuntime:
        bound = self._runtime or getattr(request.app.state, "runtime", None)
        return bound if bound is not None else get_runtime()

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path
        method = request.method.upper()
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

        # Guard de manutenção/migração para mutações /api (exceto login/logout).
        is_api_path = path.startswith("/api/")
        is_safe_read_method = method in ("GET", "HEAD", "OPTIONS")
        rt_for_guard: Optional[BucketOWSRuntime] = None
        if is_api_path and not is_safe_read_method and path not in _MAINTENANCE_SAFE_PATHS:
            try:
                rt_for_guard = self._runtime_for(request)
                allowed_mutations = (
                    await run_bounded(
                        "ops", rt_for_guard.mutations_allowed, timeout=1.5
                    )
                    if rt_for_guard.backend is not None
                    else True
                )
            except Exception:
                allowed_mutations = False
            if not allowed_mutations:
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": (
                            "Sistema em manutenção/migração: mutações temporariamente bloqueadas. "
                            "Consulte /health/ready."
                        ),
                        "code": "MAINTENANCE_MODE",
                    },
                    headers={"Retry-After": "5"},
                )

        # Quiesce de backup consistente: pausa TODA a API /api/ (inclusive GET/login/logout)
        # porque leituras autenticadas também atualizam sessão/auditoria e poderiam cruzar a
        # fronteira do snapshot; health/liveness/readiness e rotas internas de backup seguem.
        if is_api_path:
            if rt_for_guard is None:
                try:
                    rt_for_guard = self._runtime_for(request)
                except Exception:
                    rt_for_guard = None
            if rt_for_guard is None:
                backup_active = True
            else:
                try:
                    backup_active = await run_bounded(
                        "ops", rt_for_guard.is_backup_quiesce_active, timeout=1.0
                    )
                except Exception:
                    backup_active = True
            if backup_active:
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": (
                            "Janela de backup consistente (quiesce) ativa: API temporariamente "
                            "pausada até a conclusão do snapshot."
                        ),
                        "code": "BACKUP_QUIESCE_ACTIVE",
                    },
                    headers={"Retry-After": "5"},
                )

        if method == "OPTIONS" or path in PUBLIC_V1_PATHS:
            return await call_next(request)

        # Rotas /api/v1/* validam sessão/token nas dependências + guard global
        # Rotas legadas /api/* (quando montadas) também exigem sessão ou token válido
        if path.startswith("/api/"):
            rt = self._runtime_for(request)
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
    if runtime is not None:
        # Vincula o runtime a ESTA instância FastAPI (middleware, dependências e CSRF),
        # sem depender apenas do singleton global compartilhado entre apps.
        application.state.runtime = runtime
        application.dependency_overrides[get_runtime] = lambda: runtime
        set_runtime(runtime)

    application.add_middleware(EnforceSessionGuardMiddleware, runtime=runtime)
    csrf_resolver = (
        (lambda raw: _resolve_session_csrf(raw, runtime))
        if runtime is not None
        else _resolve_session_csrf
    )
    application.add_middleware(
        CSRFProtectionMiddleware,
        cookie_name=SESSION_COOKIE_NAME,
        session_csrf_resolver=csrf_resolver,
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

    @application.get("/health/live")
    async def health_live():
        return {"status": "alive", "liveness": "alive"}

    @application.get("/health/ready")
    async def health_ready(request: Request):
        bound = getattr(request.app.state, "runtime", None)
        rt_bound = bound if bound is not None else runtime
        try:
            rt_ready = rt_bound if rt_bound is not None else get_runtime()
            bounded = getattr(rt_ready, "readiness_status_bounded", None)
            if callable(bounded):
                payload = await bounded()
            else:
                payload = rt_ready.readiness_status()
        except Exception:
            payload = not_ready_payload(
                "readiness_error", "Runtime indisponível para verificação."
            )
        public_payload = public_readiness_payload(payload)
        return JSONResponse(
            status_code=200 if public_payload.get("ready") else 503,
            content=public_payload,
        )

    return application
