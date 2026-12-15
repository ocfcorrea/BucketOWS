"""Criptografia autenticada AES-256-GCM versionada e hashing de tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from typing import Dict, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from open_notebook.utils.encryption import decrypt_value as legacy_decrypt_value

AES_GCM_PREFIX = "aesgcmv1"
_HKDF_SALT = b"bucketows-aesgcm-v1"


def derive_aes256_key(master_secret: str, key_id: str) -> bytes:
    """Deriva chave simétrica de 256 bits determinística por versão (`key_id`)."""
    if not master_secret:
        raise ValueError("Chave mestra não pode ser vazia.")
    return hashlib.pbkdf2_hmac(
        "sha256",
        master_secret.encode("utf-8"),
        _HKDF_SALT + b":" + key_id.encode("utf-8"),
        200_000,
        dklen=32,
    )


@dataclass
class KeyRing:
    """Conjunto versionado de chaves para rotação controlada sem perda de dados antigos."""

    active_key_id: str
    keys: Dict[str, bytes] = field(default_factory=dict)

    @classmethod
    def from_master_secret(
        cls,
        master_secret: str,
        active_key_id: str = "k1",
        previous_secrets: Optional[Dict[str, str]] = None,
    ) -> "KeyRing":
        ring: Dict[str, bytes] = {
            active_key_id: derive_aes256_key(master_secret, active_key_id)
        }
        if previous_secrets:
            for kid, secret in previous_secrets.items():
                ring[kid] = derive_aes256_key(secret, kid)
        return cls(active_key_id=active_key_id, keys=ring)

    def add_key(self, key_id: str, master_secret: str, make_active: bool = False) -> None:
        self.keys[key_id] = derive_aes256_key(master_secret, key_id)
        if make_active:
            self.active_key_id = key_id

    @classmethod
    def from_env(
        cls,
        *,
        active_secret: str,
        active_key_id: Optional[str] = None,
        previous_raw: Optional[str] = None,
    ) -> "KeyRing":
        """Constrói `KeyRing` a partir da chave ativa e chaves anteriores para rotação sem downtime."""
        kid = (active_key_id or os.environ.get("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID") or "k1").strip() or "k1"
        raw_prev = (
            previous_raw
            if previous_raw is not None
            else os.environ.get("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS", "")
        ).strip()
        prev_map: Dict[str, str] = {}
        if raw_prev:
            if raw_prev.startswith("{"):
                parsed = json.loads(raw_prev)
                if not isinstance(parsed, dict):
                    raise ValueError("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS JSON inválido.")
                for k, v in parsed.items():
                    if str(k).strip() and str(v).strip():
                        prev_map[str(k).strip()] = str(v).strip()
            else:
                for entry in raw_prev.split(","):
                    item = entry.strip()
                    if not item or ":" not in item:
                        continue
                    pk, pv = item.split(":", 1)
                    if pk.strip() and pv.strip():
                        prev_map[pk.strip()] = pv.strip()
        return cls.from_master_secret(
            master_secret=active_secret,
            active_key_id=kid,
            previous_secrets=prev_map or None,
        )


class SecretCipher:
    """Cifrador autenticado AES-256-GCM com versionamento de chave (`key_id`) e AAD."""

    def __init__(self, keyring: KeyRing) -> None:
        self.keyring = keyring

    def encrypt(self, plaintext: str, context: str = "default") -> str:
        if not isinstance(plaintext, str):
            raise TypeError("Texto a cifrar deve ser str.")
        key_id = self.keyring.active_key_id
        key = self.keyring.keys[key_id]
        nonce = os.urandom(12)
        aes = AESGCM(key)
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
        nonce_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
        ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii")
        return f"{AES_GCM_PREFIX}:{key_id}:{nonce_b64}:{ct_b64}"

    def decrypt(self, token: str, context: str = "default") -> str:
        if token.startswith(f"{AES_GCM_PREFIX}:"):
            parts = token.split(":", 3)
            if len(parts) != 4:
                raise ValueError("Token criptografado malformado.")
            _, key_id, nonce_b64, ct_b64 = parts
            key = self.keyring.keys.get(key_id)
            if key is None:
                raise ValueError(f"Versão de chave desconhecida: {key_id}")
            nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
            ct = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
            aes = AESGCM(key)
            pt = aes.decrypt(nonce, ct, context.encode("utf-8"))
            return pt.decode("utf-8")
        # Compatibilidade controlada para valores legados Fernet (`pbkdf2v1:`)
        return legacy_decrypt_value(token)

    def needs_rotation(self, token: str) -> bool:
        if not token.startswith(f"{AES_GCM_PREFIX}:"):
            return True
        parts = token.split(":", 3)
        return len(parts) != 4 or parts[1] != self.keyring.active_key_id


def hash_token(raw_token: str, pepper: str = "") -> str:
    """Gera hash SHA-256 (ou HMAC-SHA256 com pepper) para tokens opacos."""
    if pepper:
        return hmac.new(
            pepper.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256
        ).hexdigest()
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_token_hash(raw_token: str, expected_hash: str, pepper: str = "") -> bool:
    """Comparação em tempo constante de token opaco contra seu hash armazenado."""
    candidate = hash_token(raw_token, pepper=pepper)
    return hmac.compare_digest(candidate, expected_hash)
