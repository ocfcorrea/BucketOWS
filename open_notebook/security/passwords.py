"""Armazenamento seguro de senhas com Argon2id e política de senhas (Seção 10)."""

from __future__ import annotations

import hmac
from typing import Iterable, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Lista offline básica de senhas/frases trivialmente comprometidas (verificação local sem envio externo)
_OFFLINE_COMPROMISED_PASSWORDS = frozenset(
    {
        "123456789012345",
        "1234567890123456",
        "password1234567",
        "admin1234567890",
        "bucketows123456",
        "opennotebook123",
        "qwertyuiopasdfg",
        "aaaaaaaaaaaaaaaa",
        "letmein12345678",
    }
)


class PasswordPolicyError(ValueError):
    """Violação da política de senhas do BucketOWS."""


class PasswordService:
    """Gerenciamento de senhas usando Argon2id compatível com recomendações OWASP."""

    MIN_LENGTH = 15
    MAX_LENGTH = 256

    def __init__(
        self,
        time_cost: int = 3,
        memory_cost: int = 65536,
        parallelism: int = 4,
    ) -> None:
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=32,
            salt_len=16,
        )
        # Hash pré-computado para equilibrar tempo quando usuário não existe
        self._dummy_hash = self._hasher.hash("dummy-constant-time-verification-value")

    def validate_policy(
        self,
        password: str,
        username: Optional[str] = None,
        extra_forbidden: Optional[Iterable[str]] = None,
    ) -> None:
        """Valida política: mínimo 15 caracteres, suporte a frases-senha, sem composição artificial."""
        if not isinstance(password, str):
            raise PasswordPolicyError("Senha inválida.")
        if len(password) < self.MIN_LENGTH:
            raise PasswordPolicyError(
                f"A senha deve conter no mínimo {self.MIN_LENGTH} caracteres."
            )
        if len(password) > self.MAX_LENGTH:
            raise PasswordPolicyError(
                f"A senha excede o limite máximo de {self.MAX_LENGTH} caracteres."
            )
        normalized = password.strip().lower()
        if not normalized or len(set(password)) < 4:
            raise PasswordPolicyError(
                "A senha é muito repetitiva ou composta apenas por espaços."
            )
        if normalized in _OFFLINE_COMPROMISED_PASSWORDS:
            raise PasswordPolicyError(
                "Esta senha consta em lista de senhas conhecidamente comprometidas."
            )
        if username and len(username.strip()) >= 4:
            if username.strip().lower() in normalized:
                raise PasswordPolicyError(
                    "A senha não deve conter o nome de usuário."
                )
        if extra_forbidden:
            for item in extra_forbidden:
                if item and len(item.strip()) >= 4 and item.strip().lower() in normalized:
                    raise PasswordPolicyError(
                        "A senha contém informação pessoal óbvia associada à conta."
                    )

    def hash_password(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify_password(self, password: str, stored_hash: str) -> bool:
        try:
            return self._hasher.verify(stored_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            return False

    def verify_dummy(self, password: str) -> None:
        """Executa verificação Argon2id sintética para evitar enumeração por timing."""
        try:
            self._hasher.verify(self._dummy_hash, password)
        except VerifyMismatchError:
            pass

    def needs_rehash(self, stored_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(stored_hash)
        except InvalidHashError:
            return True

    @staticmethod
    def constant_time_equals(a: str, b: str) -> bool:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
