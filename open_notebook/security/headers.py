"""Headers de segurança HTTP, proteção CSRF e limitador contra força bruta."""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

from fastapi import Request
from loguru import logger
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)\b(owner_token|fencing_token|csrf_token|bootstrap_token|access_token|refresh_token|password|secret|token)=([^&\s]+)"
)
_AUTH_HEADER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+")


def redact_sensitive_text(value: str) -> str:
    """Remove segredos comuns (tokens em query string, Bearer, senhas) antes de gravar logs."""
    masked = _SENSITIVE_PARAM_RE.sub(r"\1=[REDACTED]", value)
    return _AUTH_HEADER_RE.sub(r"\1[REDACTED]", masked)


def _parse_trusted_proxy_networks(raw: Optional[str] = None) -> List[ipaddress._BaseNetwork]:
    spec = (raw if raw is not None else os.environ.get("TRUSTED_PROXY_IPS", "")).strip()
    if not spec:
        return []
    networks: List[ipaddress._BaseNetwork] = []
    for item in spec.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        if candidate in ("*", "0.0.0.0/0", "::/0"):
            logger.warning("TRUSTED_PROXY_IPS não aceita wildcard '{}'; ignorado por segurança.", candidate)
            continue
        try:
            networks.append(ipaddress.ip_network(candidate, strict=False))
        except ValueError:
            logger.warning("Entrada inválida em TRUSTED_PROXY_IPS ignorada: '{}'.", candidate)
    return networks


def _is_trusted_proxy_peer(request: Request, trusted: List[ipaddress._BaseNetwork]) -> bool:
    if not trusted:
        return False
    peer = request.client.host if request.client and request.client.host else ""
    if not peer:
        return False
    try:
        peer_addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(peer_addr in net for net in trusted)


def resolve_client_ip(request: Request) -> str:
    """Resolve IP real do cliente confiando em X-Forwarded-For somente de proxies confiáveis explícitos."""
    peer = request.client.host if request.client and request.client.host else "127.0.0.1"
    trusted = _parse_trusted_proxy_networks()
    if not _is_trusted_proxy_peer(request, trusted):
        return peer

    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        for raw_hop in reversed(hops):
            try:
                hop_addr = ipaddress.ip_address(raw_hop)
            except ValueError:
                continue
            if any(hop_addr in net for net in trusted):
                continue
            return str(hop_addr)

    x_real = request.headers.get("x-real-ip", "").strip()
    if x_real:
        try:
            return str(ipaddress.ip_address(x_real))
        except ValueError:
            pass
    return peer


def _extract_origin(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    parsed = urlparse(value.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _allowed_origins_for_request(
    request: Request,
    extra_origins: Iterable[str] = (),
) -> Set[str]:
    allowed: Set[str] = set()
    for env_name in ("PUBLIC_ORIGIN", "APP_BASE_URL", "ALLOWED_ORIGINS"):
        raw = os.environ.get(env_name, "").strip()
        if not raw:
            continue
        for part in raw.split(","):
            origin = _extract_origin(part)
            if origin:
                allowed.add(origin)
    for item in extra_origins:
        origin = _extract_origin(item)
        if origin:
            allowed.add(origin)
    host = request.headers.get("host", "").strip().lower()
    if host:
        scheme = request.url.scheme.lower()
        if scheme in ("http", "https"):
            allowed.add(f"{scheme}://{host}")
        # Permite https quando proxy termina TLS externamente
        allowed.add(f"https://{host}")
    if _is_trusted_proxy_peer(request, _parse_trusted_proxy_networks()):
        xf_host = request.headers.get("x-forwarded-host", "").split(",", 1)[0].strip().lower()
        xf_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        if xf_host:
            proto = xf_proto if xf_proto in ("http", "https") else request.url.scheme.lower()
            if proto in ("http", "https"):
                extracted = _extract_origin(f"{proto}://{xf_host}")
                if extracted:
                    allowed.add(extracted)
    return allowed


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
    """Proteção CSRF vinculada à sessão + validação de Origin/Referer em métodos mutáveis."""

    SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    EXEMPT_PATHS = frozenset(
        {
            "/api/v1/auth/login",
            "/api/v1/auth/recovery/confirm",
            "/health",
        }
    )

    def __init__(
        self,
        app: ASGIApp,
        cookie_name: str = "bucketows_session",
        *,
        session_csrf_resolver: Optional[Callable[[str], Optional[str]]] = None,
        allowed_origins: Iterable[str] = (),
    ) -> None:
        super().__init__(app)
        self.cookie_name = cookie_name
        self.session_csrf_resolver = session_csrf_resolver
        self.allowed_origins = tuple(allowed_origins)

    def _origin_is_forbidden(self, request: Request) -> bool:
        sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
        if sec_fetch_site == "cross-site":
            return True

        allowed = _allowed_origins_for_request(request, self.allowed_origins)
        raw_origin = request.headers.get("origin")
        if raw_origin is not None:
            if raw_origin.strip().lower() == "null":
                return True
            parsed_origin = _extract_origin(raw_origin)
            if not parsed_origin or parsed_origin not in allowed:
                return True

        raw_referer = request.headers.get("referer")
        if raw_origin is None and raw_referer:
            parsed_ref = _extract_origin(raw_referer)
            if not parsed_ref or parsed_ref not in allowed:
                return True
        return False

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method in self.SAFE_METHODS:
            return await call_next(request)

        if self._origin_is_forbidden(request):
            return JSONResponse(
                status_code=403,
                content={"detail": "Origem da requisição mutável não autorizada (CSRF/Origin)."},
            )

        if request.url.path in self.EXEMPT_PATHS:
            return await call_next(request)

        # Só exige CSRF quando a autenticação utiliza cookie (tokens Bearer/API não sofrem CSRF)
        session_cookie = request.cookies.get(self.cookie_name)
        if session_cookie:
            expected_csrf: Optional[str] = None
            if self.session_csrf_resolver is not None:
                expected_csrf = self.session_csrf_resolver(session_cookie)
                if not expected_csrf:
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "Sessão inválida, expirada ou revogada."},
                    )
            csrf_cookie = request.cookies.get("bucketows_csrf")
            csrf_header = request.headers.get("X-CSRF-Token")
            if (
                not csrf_cookie
                or not csrf_header
                or not hmac.compare_digest(csrf_cookie, csrf_header)
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Falha na validação CSRF da requisição."},
                )
            if expected_csrf is not None and not hmac.compare_digest(csrf_header, expected_csrf):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Token CSRF inválido ou não vinculado à sessão atual."},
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

    def _prune_stale_maps(self, now: float) -> None:
        if len(self._ip_attempts) > 4096:
            stale_ips = [
                k for k, rec in self._ip_attempts.items()
                if rec.locked_until <= now and not rec.timestamps
            ]
            for k in stale_ips:
                self._ip_attempts.pop(k, None)
        if len(self._account_attempts) > 8192:
            stale_accs = [
                k for k, rec in self._account_attempts.items()
                if rec.locked_until <= now and not rec.timestamps
            ]
            for k in stale_accs:
                self._account_attempts.pop(k, None)

    def check_allowed(self, username: str, source_ip: str) -> Tuple[bool, int]:
        now = time.monotonic()
        ip_rec = self._ip_attempts[source_ip]
        acc_key = f"{username.strip().lower()}@{source_ip}"
        acc_rec = self._account_attempts[acc_key]

        self._prune(ip_rec, now)
        self._prune(acc_rec, now)
        self._prune_stale_maps(now)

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
