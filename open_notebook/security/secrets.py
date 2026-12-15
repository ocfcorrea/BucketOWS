"""Provedores abstratos de segredos (Ambiente, Docker Secrets e OpenBao)."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Optional

import httpx
from loguru import logger

INSECURE_PLACEHOLDERS = frozenset(
    {
        "",
        "change-me-to-a-secret-string",
        "changeme",
        "secret",
        "password",
        "admin",
        "root",
    }
)


class SecretConfigurationError(RuntimeError):
    """Erro levantado quando um segredo obrigatório está ausente ou inseguro."""


class SecretProvider(ABC):
    """Interface abstrata para obtenção de segredos em runtime (DEC-026 / DEC-041)."""

    @abstractmethod
    def get_secret(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """Obtém o valor de um segredo pelo nome lógico."""

    def require_secret(self, name: str, min_length: int = 16) -> str:
        """Obtém segredo obrigatório validando tamanho mínimo e proibindo placeholders."""
        value = self.get_secret(name)
        if value is None or not value.strip():
            raise SecretConfigurationError(
                f"Segredo obrigatório '{name}' não configurado."
            )
        cleaned = value.strip()
        if cleaned.lower() in INSECURE_PLACEHOLDERS:
            raise SecretConfigurationError(
                f"Segredo '{name}' utiliza valor padrão inseguro."
            )
        if len(cleaned) < min_length:
            raise SecretConfigurationError(
                f"Segredo '{name}' deve possuir ao menos {min_length} caracteres."
            )
        return cleaned


class DockerSecretsProvider(SecretProvider):
    """Lê `<NAME>_FILE` (Docker/Coolify Secrets) com fallback para variável de ambiente."""

    def get_secret(self, name: str, default: Optional[str] = None) -> Optional[str]:
        file_path = os.environ.get(f"{name}_FILE")
        if file_path:
            path = Path(file_path)
            if path.exists() and path.is_file():
                content = path.read_text(encoding="utf-8").rstrip("\r\n")
                if content:
                    return content
                logger.warning("Arquivo de segredo vazio para {}", name)
            else:
                logger.warning("Caminho de segredo inexistente para {}", name)
        return os.environ.get(name, default)


class EnvironmentSecretProvider(DockerSecretsProvider):
    """Provedor inicial padrão compatível com Coolify Secrets e Docker Secrets."""


class OpenBaoSecretProvider(SecretProvider):
    """Adaptador preparado para OpenBao (KV v2 via AppRole ou token).

    Mantém fallback local controlado caso configurado como secundário, mas falha de forma
    segura quando OpenBao estiver explicitamente selecionado e indisponível.
    """

    def __init__(
        self,
        addr: str,
        mount: str = "secret",
        path: str = "bucketows",
        role_id: Optional[str] = None,
        secret_id: Optional[str] = None,
        token: Optional[str] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.addr = addr.rstrip("/")
        self.mount = mount.strip("/")
        self.path = path.strip("/")
        self.role_id = role_id or DockerSecretsProvider().get_secret("OPENBAO_ROLE_ID")
        self.secret_id = secret_id or DockerSecretsProvider().get_secret("OPENBAO_SECRET_ID")
        self._token = token or DockerSecretsProvider().get_secret("OPENBAO_TOKEN")
        self.timeout_seconds = timeout_seconds
        self.allow_env_fallback = (
            os.environ.get("OPENBAO_ALLOW_ENV_FALLBACK", "false").strip().lower() == "true"
        )
        self._cache: Dict[str, str] = {}

    def _authenticate(self) -> str:
        if self._token:
            return self._token
        if not (self.role_id and self.secret_id):
            raise SecretConfigurationError(
                "OpenBao selecionado sem OPENBAO_TOKEN ou AppRole (ROLE_ID/SECRET_ID)."
            )
        resp = httpx.post(
            f"{self.addr}/v1/auth/approle/login",
            json={"role_id": self.role_id, "secret_id": self.secret_id},
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        client_token = resp.json().get("auth", {}).get("client_token")
        if not client_token:
            raise SecretConfigurationError("Resposta inválida de login AppRole do OpenBao.")
        self._token = str(client_token)
        return self._token

    def refresh(self) -> None:
        token = self._authenticate()
        resp = httpx.get(
            f"{self.addr}/v1/{self.mount}/data/{self.path}",
            headers={"X-Vault-Token": token},
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("data", {})
        if isinstance(data, dict):
            self._cache = {str(k): str(v) for k, v in data.items() if v is not None}

    def get_secret(self, name: str, default: Optional[str] = None) -> Optional[str]:
        if not self._cache:
            try:
                self.refresh()
            except Exception as exc:
                raise SecretConfigurationError(
                    f"Falha ao consultar OpenBao para '{name}': {type(exc).__name__}"
                ) from exc
        if name in self._cache:
            return self._cache[name]
        if self.allow_env_fallback:
            return DockerSecretsProvider().get_secret(name, default)
        return default


def load_secret_env(name: str, default: Optional[str] = None) -> Optional[str]:
    """Lê segredo via `<NAME>_FILE` (Coolify/Docker Secrets) ou variável de ambiente."""
    return DockerSecretsProvider().get_secret(name, default)


def get_secret_provider() -> SecretProvider:
    """Instancia o provedor configurado em SECRET_PROVIDER."""
    provider_name = (os.environ.get("SECRET_PROVIDER") or "environment").strip().lower()
    if provider_name in ("environment", "docker_secrets", "coolify"):
        return EnvironmentSecretProvider()
    if provider_name == "openbao":
        addr = os.environ.get("OPENBAO_ADDR", "").strip()
        if not addr:
            raise SecretConfigurationError(
                "SECRET_PROVIDER=openbao exige OPENBAO_ADDR configurado."
            )
        return OpenBaoSecretProvider(
            addr=addr,
            mount=os.environ.get("OPENBAO_KV_MOUNT", "secret"),
            path=os.environ.get("OPENBAO_KV_PATH", "bucketows"),
            role_id=os.environ.get("OPENBAO_ROLE_ID"),
            secret_id=os.environ.get("OPENBAO_SECRET_ID"),
            token=os.environ.get("OPENBAO_TOKEN"),
        )
    raise SecretConfigurationError(f"SECRET_PROVIDER desconhecido: {provider_name}")


INDEPENDENT_CREDENTIAL_NAMES = (
    "SURREAL_ROOT_PASSWORD",
    "SURREAL_PASSWORD",
    "SURREAL_MIGRATION_PASSWORD",
    "SURREAL_BACKUP_PASSWORD",
    "APP_SECRET",
    "SESSION_SECRET",
    "OPEN_NOTEBOOK_ENCRYPTION_KEY",
    "BOOTSTRAP_TOKEN",
    "RESTIC_PASSWORD",
    "EGRESS_SHARED_TOKEN",
    "BACKUP_COORD_TOKEN",
)


def validate_independent_credentials(
    provider: Optional[SecretProvider] = None,
    *,
    require_all_role_secrets: bool = False,
    min_length: int = 16,
) -> Dict[str, str]:
    """Garante que credenciais de funções de segurança distintas nunca compartilhem o mesmo valor."""
    sec_provider = provider or get_secret_provider()
    values: Dict[str, str] = {}
    seen: Dict[str, str] = {}

    for name in INDEPENDENT_CREDENTIAL_NAMES:
        raw = sec_provider.get_secret(name)
        if raw is None or not raw.strip():
            if require_all_role_secrets:
                raise SecretConfigurationError(
                    f"Credencial independente obrigatória '{name}' não configurada."
                )
            continue
        cleaned = raw.strip()
        if cleaned.lower() in INSECURE_PLACEHOLDERS:
            raise SecretConfigurationError(
                f"Credencial '{name}' utiliza valor padrão inseguro."
            )
        if len(cleaned) < min_length:
            raise SecretConfigurationError(
                f"Credencial '{name}' deve possuir ao menos {min_length} caracteres."
            )
        if cleaned in seen:
            other = seen[cleaned]
            raise SecretConfigurationError(
                f"Credencial '{name}' não pode reutilizar o mesmo valor de '{other}'."
            )
        seen[cleaned] = name
        values[name] = cleaned
    return values


def validate_startup_secrets(
    provider: Optional[SecretProvider] = None,
    app_env: Optional[str] = None,
) -> Dict[str, str]:
    """Valida segredos críticos na inicialização; falha fechado em produção."""
    sec_provider = provider or get_secret_provider()
    env_mode = (app_env or os.environ.get("APP_ENV") or "production").strip().lower()
    required = ["APP_SECRET", "SESSION_SECRET", "OPEN_NOTEBOOK_ENCRYPTION_KEY"]

    resolved: Dict[str, str] = {}
    if env_mode in ("production", "prod", "staging"):
        for name in required:
            resolved[name] = sec_provider.require_secret(name, min_length=16)
        surreal_pass = sec_provider.get_secret("SURREAL_PASSWORD") or ""
        if surreal_pass.strip().lower() in INSECURE_PLACEHOLDERS or len(surreal_pass.strip()) < 16:
            raise SecretConfigurationError(
                "SURREAL_PASSWORD ausente, curto ou com valor padrão inseguro em produção."
            )
        resolved.update(validate_independent_credentials(sec_provider, min_length=16))
    else:
        for name in required:
            val = sec_provider.get_secret(name)
            if val and val.strip().lower() in INSECURE_PLACEHOLDERS:
                raise SecretConfigurationError(
                    f"Segredo '{name}' usa placeholder proibido mesmo em {env_mode}."
                )
            if val:
                resolved[name] = val.strip()
        validate_independent_credentials(sec_provider, min_length=8)
    return resolved
