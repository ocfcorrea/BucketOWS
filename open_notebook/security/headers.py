"""Headers de segurança HTTP, proteção CSRF e limitador contra força bruta."""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import socket
import threading
import time
from collections import deque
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


_TRUSTED_HOST_CACHE_LOCK = threading.Lock()
_TRUSTED_HOST_CACHE: Dict[str, Tuple[float, List[ipaddress._BaseNetwork]]] = {}
_TRUSTED_HOST_TTL_SECONDS = 30.0


def _resolve_trusted_proxy_hosts(raw_hosts: Optional[str] = None) -> List[ipaddress._BaseNetwork]:
    """Resolve hostnames internos explícitos (ex.: `bucketows-web`) para redes /32 ou /128 com cache curto."""
    spec = (raw_hosts if raw_hosts is not None else os.environ.get("TRUSTED_PROXY_HOSTS", "")).strip()
    if not spec:
        return []
    now = time.monotonic()
    with _TRUSTED_HOST_CACHE_LOCK:
        cached = _TRUSTED_HOST_CACHE.get(spec)
        if cached is not None and cached[0] > now:
            return list(cached[1])

    resolved: List[ipaddress._BaseNetwork] = []
    seen: Set[str] = set()
    for item in spec.split(","):
        host = item.strip()
        if not host:
            continue
        if host in ("*", "0.0.0.0", "::", "0.0.0.0/0", "::/0"):
            logger.warning("TRUSTED_PROXY_HOSTS não aceita wildcard '{}'; ignorado.", host)
            continue
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            continue
        for info in infos:
            addr_str = str(info[4][0])
            if addr_str in seen:
                continue
            try:
                ip_obj = ipaddress.ip_address(addr_str)
                net = ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}", strict=False)
                seen.add(addr_str)
                resolved.append(net)
            except ValueError:
                continue

    with _TRUSTED_HOST_CACHE_LOCK:
        _TRUSTED_HOST_CACHE[spec] = (now + _TRUSTED_HOST_TTL_SECONDS, resolved)
    return list(resolved)


def _clear_trusted_proxy_host_cache() -> None:
    with _TRUSTED_HOST_CACHE_LOCK:
        _TRUSTED_HOST_CACHE.clear()


def _parse_trusted_proxy_networks(
    raw: Optional[str] = None,
    raw_hosts: Optional[str] = None,
) -> List[ipaddress._BaseNetwork]:
    spec = (raw if raw is not None else os.environ.get("TRUSTED_PROXY_IPS", "")).strip()
    networks: List[ipaddress._BaseNetwork] = []
    if spec:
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
    networks.extend(_resolve_trusted_proxy_hosts(raw_hosts))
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
                # Salto inválido interrompe a cadeia de confiança para impedir spoofing à esquerda
                return peer
            if any(hop_addr in net for net in trusted):
                continue
            return str(hop_addr)
        # Se todos os saltos pertencem a proxies confiáveis, não aceitar cabeçalhos arbitrários à esquerda
        return peer

    x_real = request.headers.get("x-real-ip", "").strip()
    if x_real:
        try:
            real_addr = ipaddress.ip_address(x_real)
            if not any(real_addr in net for net in trusted):
                return str(real_addr)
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
    """Proteção contra força bruta e credential stuffing com memória estritamente limitada."""

    def __init__(
        self,
        *,
        max_attempts_per_ip: int = 20,
        max_attempts_per_account: int = 8,
        window_seconds: int = 300,
        base_lockout_seconds: int = 60,
        max_lockout_seconds: int = 900,
        max_ip_entries: int = 4096,
        max_account_entries: int = 8192,
        prune_batch_size: int = 256,
        prune_interval_seconds: float = 30.0,
    ) -> None:
        self.max_attempts_per_ip = max_attempts_per_ip
        self.max_attempts_per_account = max_attempts_per_account
        self.window_seconds = window_seconds
        self.base_lockout_seconds = base_lockout_seconds
        self.max_lockout_seconds = max_lockout_seconds
        self.max_ip_entries = max(16, int(max_ip_entries))
        self.max_account_entries = max(16, int(max_account_entries))
        self.prune_batch_size = max(16, int(prune_batch_size))
        self.prune_interval_seconds = max(0.0, float(prune_interval_seconds))
        self._ip_attempts: Dict[str, AttemptRecord] = {}
        self._account_attempts: Dict[str, AttemptRecord] = {}
        self._last_prune_at: float = 0.0
        self._ip_prune_cursor: int = 0
        self._acc_prune_cursor: int = 0

    def _prune(self, rec: AttemptRecord, now: float) -> None:
        cutoff = now - self.window_seconds
        while rec.timestamps and rec.timestamps[0] < cutoff:
            rec.timestamps.popleft()

    def _is_expired(self, rec: AttemptRecord, now: float) -> bool:
        if rec.locked_until > now:
            return False
        if not rec.timestamps:
            return True
        return rec.timestamps[-1] < (now - self.window_seconds)

    def _prune_map_batch(
        self,
        store: Dict[str, AttemptRecord],
        now: float,
        max_entries: int,
        cursor: int,
    ) -> int:
        if not store:
            return 0
        keys = list(store.keys())
        total = len(keys)
        if total == 0:
            return 0
        start = cursor % total
        batch_len = min(self.prune_batch_size, total)
        to_remove: List[str] = []
        for offset in range(batch_len):
            k = keys[(start + offset) % total]
            rec = store.get(k)
            if rec is not None and self._is_expired(rec, now):
                to_remove.append(k)
        for k in to_remove:
            store.pop(k, None)

        # Garantia de limite rígido de memória caso o mapa exceda max_entries
        if len(store) > max_entries:
            expired_all = [k for k, rec in store.items() if self._is_expired(rec, now)]
            for k in expired_all:
                store.pop(k, None)
            if len(store) > max_entries:
                excess = len(store) - max_entries
                # Descarta entradas mais antigas não bloqueadas primeiro, depois mais antigas globais
                ranked = sorted(
                    store.items(),
                    key=lambda kv: (
                        kv[1].locked_until > now,
                        kv[1].timestamps[-1] if kv[1].timestamps else 0.0,
                    ),
                )
                for k, _ in ranked[:excess]:
                    store.pop(k, None)
        return (start + batch_len) % max(1, len(store))

    def _maybe_prune_maps(self, now: float, *, force: bool = False) -> None:
        over_cap = (
            len(self._ip_attempts) > self.max_ip_entries
            or len(self._account_attempts) > self.max_account_entries
        )
        if not force and not over_cap and (now - self._last_prune_at) < self.prune_interval_seconds:
            return
        self._last_prune_at = now
        self._ip_prune_cursor = self._prune_map_batch(
            self._ip_attempts, now, self.max_ip_entries, self._ip_prune_cursor
        )
        self._acc_prune_cursor = self._prune_map_batch(
            self._account_attempts, now, self.max_account_entries, self._acc_prune_cursor
        )

    def check_allowed(self, username: str, source_ip: str) -> Tuple[bool, int]:
        now = time.monotonic()
        self._maybe_prune_maps(now)

        ip_rec = self._ip_attempts.get(source_ip)
        acc_key = f"{username.strip().lower()}@{source_ip}"
        acc_rec = self._account_attempts.get(acc_key)

        if ip_rec is not None:
            self._prune(ip_rec, now)
            if self._is_expired(ip_rec, now):
                self._ip_attempts.pop(source_ip, None)
                ip_rec = None
        if acc_rec is not None:
            self._prune(acc_rec, now)
            if self._is_expired(acc_rec, now):
                self._account_attempts.pop(acc_key, None)
                acc_rec = None

        if ip_rec is not None:
            if ip_rec.locked_until > now:
                return False, int(ip_rec.locked_until - now) + 1
            if len(ip_rec.timestamps) >= self.max_attempts_per_ip:
                return False, self.base_lockout_seconds
        if acc_rec is not None:
            if acc_rec.locked_until > now:
                return False, int(acc_rec.locked_until - now) + 1
            if len(acc_rec.timestamps) >= self.max_attempts_per_account:
                return False, self.base_lockout_seconds
        return True, 0

    def record_failure(self, username: str, source_ip: str) -> int:
        now = time.monotonic()
        ip_rec = self._ip_attempts.get(source_ip)
        if ip_rec is None:
            ip_rec = AttemptRecord(timestamps=deque())
            self._ip_attempts[source_ip] = ip_rec
        acc_key = f"{username.strip().lower()}@{source_ip}"
        acc_rec = self._account_attempts.get(acc_key)
        if acc_rec is None:
            acc_rec = AttemptRecord(timestamps=deque())
            self._account_attempts[acc_key] = acc_rec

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
        self._maybe_prune_maps(now)
        return max(0, int(acc_rec.locked_until - now))

    def record_success(self, username: str, source_ip: str) -> None:
        acc_key = f"{username.strip().lower()}@{source_ip}"
        self._account_attempts.pop(acc_key, None)
        now = time.monotonic()
        ip_rec = self._ip_attempts.get(source_ip)
        if ip_rec is not None and self._is_expired(ip_rec, now):
            self._ip_attempts.pop(source_ip, None)
