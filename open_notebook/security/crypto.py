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

from open_notebook.security.secrets import (
    OpenBaoSecretProvider,
    SecretConfigurationError,
    SecretProvider,
)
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


def _validate_key_id(raw_id: str, label: str = "Identificador de chave") -> str:
    if not isinstance(raw_id, str):
        raise ValueError(f"{label} deve ser uma string válida.")
    clean = raw_id.strip()
    if not clean:
        raise ValueError(f"{label} não pode ser vazio.")
    if any(ch in clean for ch in (":", "=", ",")) or any(ch.isspace() for ch in clean):
        raise ValueError(
            f"{label} '{clean}' inválido: não pode conter ':', '=', ',' ou espaços devido ao formato do envelope."
        )
    return clean


def _parse_json_object_no_dupes(raw_json: str) -> Dict[str, str]:
    """Faz parse de objeto JSON rejeitando chaves duplicadas e preservando exatamente os valores."""

    def _hook(pairs: list[tuple[str, object]]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for k, v in pairs:
            pk = _validate_key_id(k, "ID de chave anterior")
            if pk in out:
                raise ValueError(
                    f"ID duplicado em OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS: '{pk}'."
                )
            if not isinstance(v, str) or not v:
                raise ValueError(
                    f"Segredo inválido ou vazio para chave anterior '{pk}' (esperada string não vazia)."
                )
            out[pk] = v
        return out

    parsed = json.loads(raw_json, object_pairs_hook=_hook)
    if not isinstance(parsed, dict):
        raise ValueError("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS JSON inválido: esperado objeto.")
    return parsed


def parse_previous_encryption_keys_raw(
    raw_prev: str,
    *,
    active_key_id: str = "k1",
    active_secret: Optional[str] = None,
) -> Dict[str, str]:
    """Faz parse e valida OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS com as regras exatas do runtime KeyRing."""
    clean_active_id = _validate_key_id(active_key_id or "k1", "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID")
    prev_map: Dict[str, str] = {}
    if not raw_prev or not raw_prev.strip():
        return prev_map

    if raw_prev.lstrip().startswith("{"):
        prev_map = _parse_json_object_no_dupes(raw_prev)
    else:
        # Preserva integralmente o conteúdo após o delimitador ('=' ou ':'), inclusive espaços.
        # Para chaves que contenham vírgula ',', utilize a representação JSON canônica.
        for entry in raw_prev.split(","):
            if not entry.strip():
                raise ValueError(
                    "Entrada vazia em OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS: "
                    "remova vírgulas excedentes ou utilize formato JSON."
                )
            eq_pos = entry.find("=")
            col_pos = entry.find(":")
            if eq_pos != -1 and (col_pos == -1 or eq_pos < col_pos):
                raw_pk, raw_pv = entry.split("=", 1)
            elif col_pos != -1:
                raw_pk, raw_pv = entry.split(":", 1)
            else:
                raise ValueError(
                    "Entrada inválida em OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS: "
                    "use JSON '{\"kid\":\"segredo\"}' ou 'kid=segredo'/'kid:segredo'."
                )
            pk = _validate_key_id(raw_pk, "ID de chave anterior")
            if not raw_pv:
                raise ValueError(f"Segredo vazio para chave anterior '{pk}'.")
            if pk in prev_map:
                raise ValueError(
                    f"ID duplicado em OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS: '{pk}'."
                )
            prev_map[pk] = raw_pv

    for pk, pv in prev_map.items():
        if pk == clean_active_id:
            raise ValueError(
                f"Colisão de identificador: chave anterior '{pk}' coincide com a chave ativa."
            )
        if active_secret is not None and pv == active_secret:
            raise ValueError(
                f"Chave anterior '{pk}' não pode reutilizar o mesmo segredo da chave ativa."
            )
    return prev_map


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
        if not isinstance(master_secret, str) or not master_secret:
            raise ValueError("Chave mestra ativa não pode ser vazia.")
        clean_active_id = _validate_key_id(active_key_id, "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID")
        ring: Dict[str, bytes] = {
            clean_active_id: derive_aes256_key(master_secret, clean_active_id)
        }
        if previous_secrets:
            for raw_kid, secret in previous_secrets.items():
                kid = _validate_key_id(str(raw_kid), "ID de chave anterior")
                if not isinstance(secret, str) or not secret:
                    raise ValueError(f"Segredo vazio para chave anterior '{kid}'.")
                if kid == clean_active_id:
                    raise ValueError(
                        f"Colisão de identificador: chave anterior '{kid}' coincide com a chave ativa."
                    )
                if kid in ring:
                    raise ValueError(f"Identificador duplicado nas chaves anteriores: '{kid}'.")
                ring[kid] = derive_aes256_key(secret, kid)
        return cls(active_key_id=clean_active_id, keys=ring)

    def add_key(self, key_id: str, master_secret: str, make_active: bool = False) -> None:
        clean_id = _validate_key_id(key_id, "key_id")
        self.keys[clean_id] = derive_aes256_key(master_secret, clean_id)
        if make_active:
            self.active_key_id = clean_id

    @classmethod
    def from_secret_provider(cls, *, active_secret: str, provider: SecretProvider) -> "KeyRing":
        """Valida a identidade legada sem contornar a política do provedor."""
        id_name = "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID"
        previous_name = "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"
        provider_id = provider.get_secret(id_name)
        provider_previous = provider.get_secret(previous_name)
        legacy_id = os.environ.get(id_name)
        legacy_previous = os.environ.get(previous_name)

        try:
            kid = _validate_key_id(provider_id or "k1", id_name)
            # O runtime anterior selecionava o ID diretamente do ambiente.
            if legacy_id is not None and _validate_key_id(legacy_id or "k1", id_name) != kid:
                raise SecretConfigurationError(
                    f"Configuração incompatível de {id_name}: alinhe o identificador legado "
                    "com o provedor antes do upgrade, sem trocar a identidade criptográfica."
                )
            previous = parse_previous_encryption_keys_raw(provider_previous or "", active_key_id=kid)
            # O runtime anterior recorria ao ambiente se o provedor não entregasse
            # as chaves anteriores. No OpenBao estrito, elas precisam estar no KV.
            strict_openbao = isinstance(provider, OpenBaoSecretProvider) and not provider.allow_env_fallback
            if legacy_previous and (provider_previous is None or strict_openbao):
                legacy = parse_previous_encryption_keys_raw(legacy_previous, active_key_id=kid)
                if any(previous.get(key) != secret for key, secret in legacy.items()):
                    raise SecretConfigurationError(
                        f"Configuração incompatível de {previous_name}: preserve as chaves "
                        "históricas no provedor antes do upgrade."
                    )
        except ValueError:
            raise SecretConfigurationError(
                f"Configuração criptográfica inválida em {id_name} ou {previous_name}."
            ) from None

        return cls.from_master_secret(active_secret, kid, previous_secrets=previous or None)

    @classmethod
    def from_env(
        cls,
        *,
        active_secret: str,
        active_key_id: Optional[str] = None,
        previous_raw: Optional[str] = None,
    ) -> "KeyRing":
        """Constrói `KeyRing` preservando exatamente os bytes das chaves ativa e anteriores."""
        raw_kid = (
            active_key_id
            if active_key_id is not None
            else os.environ.get("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID", "k1")
        )
        kid = _validate_key_id(raw_kid or "k1", "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID")
        raw_prev = (
            previous_raw
            if previous_raw is not None
            else os.environ.get("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS", "")
        )
        prev_map = parse_previous_encryption_keys_raw(
            raw_prev,
            active_key_id=kid,
        )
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
