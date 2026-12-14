"""Headers de segurança HTTP, proteção CSRF e limitador contra força bruta."""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Tuple

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Aplica cabeçalhos defensivos alinhados ao OWASP ASVS 5.0 nível 2."""

    def __init__(self, app: ASGIApp, *, enable_hsts: Optional[bool] = None) -> None:
        super().__init__(app)
        if enable_hsts is None:
            self.enable_hsts = (
                os.environ.get("APP_ENV", "production").strip().lower() == "production"
            )
        else:
            self.enable_hsts = enable_hsts

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault(
                "Cache-Control", "no-store, no-cache, must-revalidate, private"
            )
            response.headers.setdefault("Pragma", "no-cache")
        if self.enable_hsts and request.url.scheme == "https":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


class CSRFProtectionMiddleware(BaseHTTPMiddleware):
    """Proteção CSRF para requisições autenticadas por cookie em métodos mutáveis."""

    SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    EXEMPT_PATHS = frozenset(
        {
            "/api/v1/auth/login",
            "/api/v1/auth/recovery/confirm",
            "/health",
        }
    )

    def __init__(self, app: ASGIApp, cookie_name: str = "bucketows_session") -> None:
        super().__init__(app)
        self.cookie_name = cookie_name

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method in self.SAFE_METHODS or request.url.path in self.EXEMPT_PATHS:
            return await call_next(request)

        # Só exige CSRF quando a autenticação utiliza cookie (tokens Bearer/API não sofrem CSRF)
        has_session_cookie = bool(request.cookies.get(self.cookie_name))
        if has_session_cookie:
            csrf_cookie = request.cookies.get("bucketows_csrf")
            csrf_header = request.headers.get("X-CSRF-Token")
            if not csrf_cookie or not csrf_header or csrf_cookie != csrf_header:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Falha na validação CSRF da requisição."},
                )
        return await call_next(request)


@dataclass
class AttemptRecord:
    timestamps: Deque[float]
    locked_until: float = 0.0
    consecutive_failures: int = 0


class LoginRateLimiter:
    """Proteção contra força bruta e credential stuffing sem permitir bloqueio permanente."""

    def __init__(
        self,
        *,
        max_attempts_per_ip: int = 20,
        max_attempts_per_account: int = 8,
        window_seconds: int = 300,
        base_lockout_seconds: int = 60,
        max_lockout_seconds: int = 900,
    ) -> None:
        self.max_attempts_per_ip = max_attempts_per_ip
        self.max_attempts_per_account = max_attempts_per_account
        self.window_seconds = window_seconds
        self.base_lockout_seconds = base_lockout_seconds
        self.max_lockout_seconds = max_lockout_seconds
        self._ip_attempts: Dict[str, AttemptRecord] = defaultdict(
            lambda: AttemptRecord(timestamps=deque())
        )
        self._account_attempts: Dict[str, AttemptRecord] = defaultdict(
            lambda: AttemptRecord(timestamps=deque())
        )

    def _prune(self, rec: AttemptRecord, now: float) -> None:
        cutoff = now - self.window_seconds
        while rec.timestamps and rec.timestamps[0] < cutoff:
            rec.timestamps.popleft()

    def check_allowed(self, username: str, source_ip: str) -> Tuple[bool, int]:
        now = time.monotonic()
        ip_rec = self._ip_attempts[source_ip]
        acc_key = f"{username.strip().lower()}@{source_ip}"
        acc_rec = self._account_attempts[acc_key]

        self._prune(ip_rec, now)
        self._prune(acc_rec, now)

        if ip_rec.locked_until > now:
            return False, int(ip_rec.locked_until - now) + 1
        if acc_rec.locked_until > now:
            return False, int(acc_rec.locked_until - now) + 1
        if len(ip_rec.timestamps) >= self.max_attempts_per_ip:
            return False, self.base_lockout_seconds
        if len(acc_rec.timestamps) >= self.max_attempts_per_account:
            return False, self.base_lockout_seconds
        return True, 0

    def record_failure(self, username: str, source_ip: str) -> int:
        now = time.monotonic()
        ip_rec = self._ip_attempts[source_ip]
        acc_key = f"{username.strip().lower()}@{source_ip}"
        acc_rec = self._account_attempts[acc_key]

        for rec, limit in (
            (ip_rec, self.max_attempts_per_ip),
            (acc_rec, self.max_attempts_per_account),
        ):
            self._prune(rec, now)
            rec.timestamps.append(now)
            rec.consecutive_failures += 1
            if len(rec.timestamps) >= limit:
                exponent = min(rec.consecutive_failures - limit, 4)
                duration = min(
                    self.base_lockout_seconds * (2**exponent),
                    self.max_lockout_seconds,
                )
                rec.locked_until = now + duration
        return max(0, int(acc_rec.locked_until - now))

    def record_success(self, username: str, source_ip: str) -> None:
        acc_key = f"{username.strip().lower()}@{source_ip}"
        self._account_attempts.pop(acc_key, None)
