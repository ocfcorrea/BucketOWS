"""Provedores abstratos de segredos (Ambiente, Docker Secrets e OpenBao)."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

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

    def get_secret_with_source(
        self, name: str, default: Optional[str] = None
    ) -> tuple[Optional[str], str]:
        """Retorna o valor e a procedência categórica, sem expor o material."""
        value = self.get_secret(name, None)
        if value is None:
            if default is not None:
                return default, "padrao"
            return None, "ausente"
        return value, "provedor"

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

    def get_secret_with_source(
        self, name: str, default: Optional[str] = None
    ) -> tuple[Optional[str], str]:
        file_path = os.environ.get(f"{name}_FILE")
        if file_path:
            path = Path(file_path)
            if path.exists() and path.is_file():
                content = path.read_text(encoding="utf-8").rstrip("\r\n")
                if content:
                    return content, "arquivo"
                logger.warning("Arquivo de segredo vazio para {}", name)
            else:
                logger.warning("Caminho de segredo inexistente para {}", name)
        if name in os.environ:
            return os.environ.get(name), "ambiente"
        if default is not None:
            return default, "padrao"
        return None, "ausente"

    def get_secret(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.get_secret_with_source(name, default)[0]


class EnvironmentSecretProvider(DockerSecretsProvider):
    """Provedor inicial padrão compatível com Coolify Secrets e Docker Secrets."""


PRODUCTION_ENV_NAMES = frozenset({"production", "prod", "staging"})


def _resolve_production_policy(app_env: Optional[str] = None) -> tuple[bool, str]:
    """Determina modo efetivo sem permitir rebaixamento por APP_ENV quando política de produção estiver ativa."""
    env_mode = (app_env or os.environ.get("APP_ENV") or "production").strip().lower()
    enforced = (
        os.environ.get("BUCKETOWS_ENFORCE_PRODUCTION_POLICY", "false").strip().lower()
        == "true"
    )
    if enforced and env_mode not in PRODUCTION_ENV_NAMES:
        raise SecretConfigurationError(
            f"BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true proíbe APP_ENV={env_mode!r}; "
            "controles de produção não podem ser relaxados."
        )
    return (enforced or env_mode in PRODUCTION_ENV_NAMES), env_mode


def validate_openbao_addr(
    addr: str,
    *,
    app_env: Optional[str] = None,
) -> str:
    """Valida URL do OpenBao exigindo HTTPS obrigatório em produção/staging e bloqueando credenciais embutidas."""
    cleaned = (addr or "").strip().rstrip("/")
    if not cleaned:
        raise SecretConfigurationError("SECRET_PROVIDER=openbao exige OPENBAO_ADDR configurado.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http") or not parsed.netloc or not parsed.hostname:
        raise SecretConfigurationError(f"OPENBAO_ADDR inválido: {addr!r}.")
    if parsed.username or parsed.password:
        raise SecretConfigurationError(
            "OPENBAO_ADDR não pode conter credenciais embutidas na URL."
        )

    require_https, env_mode = _resolve_production_policy(app_env)
    if require_https and scheme != "https":
        raise SecretConfigurationError(
            f"OPENBAO_ADDR deve usar esquema https:// em ambiente '{env_mode}' (encontrado {scheme}://)."
        )
    return cleaned


class OpenBaoSecretProvider(SecretProvider):
    """Adaptador preparado para OpenBao (KV v2 via AppRole ou token).

    Exige HTTPS em produção/staging, valida CA configurada (nunca verify=False) e não
    segue redirecionamentos HTTP 3xx ao transmitir AppRole/token.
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
        ca_bundle: Optional[str | Path] = None,
        app_env: Optional[str] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.app_env = (app_env or os.environ.get("APP_ENV") or "production").strip().lower()
        self.addr = validate_openbao_addr(addr, app_env=self.app_env)
        self.mount = mount.strip("/")
        self.path = path.strip("/")
        self.role_id = role_id or DockerSecretsProvider().get_secret("OPENBAO_ROLE_ID")
        self.secret_id = secret_id or DockerSecretsProvider().get_secret("OPENBAO_SECRET_ID")
        self._token = token or DockerSecretsProvider().get_secret("OPENBAO_TOKEN")
        self.timeout_seconds = timeout_seconds

        raw_ca = ca_bundle if ca_bundle is not None else os.environ.get("OPENBAO_CA_BUNDLE", "").strip()
        self.verify: bool | str = True
        if raw_ca:
            ca_path = Path(raw_ca)
            if not ca_path.is_file():
                raise SecretConfigurationError(
                    f"Arquivo de CA do OpenBao (OPENBAO_CA_BUNDLE) não encontrado: {ca_path}"
                )
            self.verify = str(ca_path)

        self._transport = transport
        self.allow_env_fallback = (
            os.environ.get("OPENBAO_ALLOW_ENV_FALLBACK", "false").strip().lower() == "true"
        )
        self._cache: Dict[str, str] = {}

    def _make_client(self) -> httpx.Client:
        kwargs: Dict[str, Any] = {
            "timeout": self.timeout_seconds,
            "follow_redirects": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        else:
            kwargs["verify"] = self.verify
        return httpx.Client(**kwargs)

    def _authenticate(self) -> str:
        if self._token:
            return self._token
        if not (self.role_id and self.secret_id):
            raise SecretConfigurationError(
                "OpenBao selecionado sem OPENBAO_TOKEN ou AppRole (ROLE_ID/SECRET_ID)."
            )
        validate_openbao_addr(self.addr, app_env=self.app_env)
        with self._make_client() as client:
            resp = client.post(
                f"{self.addr}/v1/auth/approle/login",
                json={"role_id": self.role_id, "secret_id": self.secret_id},
            )
        if 300 <= resp.status_code < 400:
            raise SecretConfigurationError(
                f"Redirecionamento HTTP ({resp.status_code}) recusado no login AppRole do OpenBao."
            )
        resp.raise_for_status()
        client_token = resp.json().get("auth", {}).get("client_token")
        if not client_token:
            raise SecretConfigurationError("Resposta inválida de login AppRole do OpenBao.")
        self._token = str(client_token)
        return self._token

    def refresh(self) -> None:
        validate_openbao_addr(self.addr, app_env=self.app_env)
        token = self._authenticate()
        with self._make_client() as client:
            resp = client.get(
                f"{self.addr}/v1/{self.mount}/data/{self.path}",
                headers={"X-Vault-Token": token},
            )
        if 300 <= resp.status_code < 400:
            raise SecretConfigurationError(
                f"Redirecionamento HTTP ({resp.status_code}) recusado ao ler KV do OpenBao."
            )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("data", {})
        if isinstance(data, dict):
            self._cache = {str(k): str(v) for k, v in data.items() if v is not None}

    def get_secret_with_source(
        self, name: str, default: Optional[str] = None
    ) -> tuple[Optional[str], str]:
        if not self._cache:
            try:
                self.refresh()
            except Exception as exc:
                raise SecretConfigurationError(
                    f"Falha ao consultar OpenBao para '{name}': {type(exc).__name__}"
                ) from exc
        if name in self._cache:
            return self._cache[name], "openbao_kv"
        if self.allow_env_fallback:
            value, source = DockerSecretsProvider().get_secret_with_source(name, default)
            if source == "arquivo":
                return value, "openbao_fallback_arquivo"
            if source == "ambiente":
                return value, "openbao_fallback_ambiente"
            return value, source
        if default is not None:
            return default, "padrao"
        return None, "ausente"

    def get_secret(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.get_secret_with_source(name, default)[0]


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
    is_prod_policy, env_mode = _resolve_production_policy(app_env)
    required = ["APP_SECRET", "SESSION_SECRET", "OPEN_NOTEBOOK_ENCRYPTION_KEY"]

    resolved: Dict[str, str] = {}
    if is_prod_policy:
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
