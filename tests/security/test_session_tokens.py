"""Testes unitários do cache de tokens de sessão SurrealDB."""

from __future__ import annotations

import base64
import json
import time

from open_notebook.database import session_tokens


def _jwt_with_exp(exp: float) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS512"}').rstrip(b"=").decode()
    payload = (
        base64.urlsafe_b64encode(json.dumps({"ID": "int_root", "exp": exp}).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{payload}.assinatura"


def test_session_tokens_cache_validates_expiry_and_separates_credentials() -> None:
    key = session_tokens.credential_cache_key(
        url="ws://127.0.0.1:18000/rpc",
        username="int_root",
        password="segredo-a",
        scope="root",
    )
    other_password_key = session_tokens.credential_cache_key(
        url="ws://127.0.0.1:18000/rpc",
        username="int_root",
        password="segredo-b",
        scope="root",
    )
    assert key != other_password_key
    assert session_tokens.get_cached_token(key) is None

    valid_token = _jwt_with_exp(time.time() + 3600)
    session_tokens.store_token(key, valid_token)
    assert session_tokens.get_cached_token(key) == valid_token
    assert session_tokens.get_cached_token(other_password_key) is None

    session_tokens.invalidate_token(key, valid_token)
    expired_token = _jwt_with_exp(time.time() - 5)
    session_tokens.store_token(key, expired_token)
    assert session_tokens.get_cached_token(key) is None

    almost_expired = _jwt_with_exp(time.time() + 5)
    session_tokens.store_token(key, almost_expired)
    assert session_tokens.get_cached_token(key) is None
    session_tokens.store_token(key, "token-sem-formato-jwt")
    assert session_tokens.get_cached_token(key) is None

    session_tokens.store_token(key, valid_token)
    assert session_tokens.get_cached_token(key) == valid_token
    session_tokens.invalidate_token(key, valid_token)
    assert session_tokens.get_cached_token(key) is None


def test_late_rejection_preserves_replacement_token() -> None:
    key = session_tokens.credential_cache_key(
        url="ws://localhost:18000/rpc", username="operador",
        password="teste", scope="db:ns:db",
    )
    rejected = _jwt_with_exp(time.time() + 3600)
    replacement = _jwt_with_exp(time.time() + 7200)
    session_tokens.store_token(key, rejected)
    session_tokens.store_token(key, replacement)
    session_tokens.invalidate_token(key, rejected)
    assert session_tokens.get_cached_token(key) == replacement
    session_tokens.invalidate_token(key, replacement)
    assert session_tokens.get_cached_token(key) is None
