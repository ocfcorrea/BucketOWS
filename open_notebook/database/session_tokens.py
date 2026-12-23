"""Cache em memória de tokens de sessão do SurrealDB.

Reutiliza o JWT emitido pelo ``SIGNIN`` dentro da sua validade para evitar
reverificar a senha (Argon2id) em cada conexão curta criada pelo cliente
legado e pelas migrations. O token continua sendo validado criptograficamente
pelo servidor; credenciais diferentes geram chaves de cache diferentes e
tokens expirados/sem ``exp`` verificável não são armazenados.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from typing import Dict, Optional, Tuple

TokenCacheKey = Tuple[str, str, str, str]

_TOKENS: Dict[TokenCacheKey, Tuple[str, float]] = {}
_LOCK = threading.Lock()
_EXPIRY_MARGIN_SECONDS = 30.0


def credential_cache_key(
    *,
    url: str,
    username: str,
    password: str,
    scope: str,
) -> TokenCacheKey:
    password_fingerprint = hashlib.sha256(password.encode("utf-8")).hexdigest()
    return (str(url), str(username), password_fingerprint, str(scope))


def _token_expiration(token: str) -> Optional[float]:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return None
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        exp = payload.get("exp")
        if exp is None:
            return None
        return float(exp)
    except Exception:
        return None


def get_cached_token(key: TokenCacheKey) -> Optional[str]:
    now = time.time()
    with _LOCK:
        entry = _TOKENS.get(key)
        if entry is None:
            return None
        token, expires_at = entry
        if expires_at <= now + _EXPIRY_MARGIN_SECONDS:
            _TOKENS.pop(key, None)
            return None
        return token


def store_token(key: TokenCacheKey, token: str) -> None:
    expires_at = _token_expiration(token)
    if expires_at is None or expires_at <= time.time() + _EXPIRY_MARGIN_SECONDS:
        return
    with _LOCK:
        _TOKENS[key] = (token, expires_at)


def invalidate_token(key: TokenCacheKey, rejected_token: str) -> None:
    with _LOCK:
        entry = _TOKENS.get(key)
        if entry is not None and entry[0] == rejected_token:
            _TOKENS.pop(key, None)
