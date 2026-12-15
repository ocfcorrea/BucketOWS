"""Cliente HTTP oficial para a API REST v1 do Coolify (COOLIFY-OPS-02.4)."""

from __future__ import annotations

import getpass
import os
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx


class CoolifyClientError(RuntimeError):
    """Erro base do cliente Coolify."""


class CoolifyAuthError(CoolifyClientError):
    """Token ausente, inválido ou sem permissão suficiente na API do Coolify."""


class CoolifyNotFoundError(CoolifyClientError):
    """Recurso não encontrado na instância Coolify."""


class CoolifyValidationError(CoolifyClientError):
    """Payload rejeitado (HTTP 422), inclusive campos não suportados na versão alvo."""

    def __init__(self, message: str, errors: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.errors = errors or {}


class CoolifyProtocolError(CoolifyClientError):
    """Erro de transporte, TLS, timeout ou resposta inesperada da API Coolify."""


def load_coolify_token(
    *,
    token_file: Path | None = None,
    interactive: bool = True,
    prompt_label: str = "Token Bearer da API Coolify (entrada oculta): ",
) -> str:
    """Lê token do Coolify via variável de ambiente, arquivo protegido ou prompt sem eco."""
    env_tok = os.environ.get("COOLIFY_API_TOKEN", "").strip()
    if env_tok:
        return env_tok

    if token_file is not None:
        if not token_file.is_file():
            raise CoolifyAuthError(f"Arquivo de token não encontrado: {token_file}")
        if os.name == "posix":
            mode = stat.S_IMODE(token_file.stat().st_mode)
            if mode & 0o077:
                raise CoolifyAuthError(
                    f"Arquivo de token '{token_file}' possui permissões permissivas ({oct(mode)}). "
                    "Restrinja com chmod 600 antes de usar."
                )
        tok = token_file.read_text(encoding="utf-8").strip()
        if not tok:
            raise CoolifyAuthError(f"Arquivo de token vazio: {token_file}")
        return tok

    if interactive:
        tok = getpass.getpass(prompt_label).strip()
        if tok:
            return tok

    raise CoolifyAuthError(
        "Token da API Coolify não fornecido. Informe via prompt oculto, --token-file ou COOLIFY_API_TOKEN."
    )


def redact_sensitive(text: str, token: str | None) -> str:
    if not token:
        return text
    return text.replace(token, "<TOKEN_COOLIFY_OCULTO>")


class CoolifyClient:
    """Cliente seguro exclusivo para endpoints oficialmente documentados em `/api/v1`."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        allow_insecure_http: bool = False,
        ca_bundle: Path | None = None,
        timeout_seconds: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        raw_url = base_url.strip().rstrip("/")
        parsed = urlparse(raw_url)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise CoolifyProtocolError(f"URL do Coolify inválida: {base_url!r}")
        if parsed.scheme == "http" and not allow_insecure_http:
            raise CoolifyProtocolError(
                "Conexão HTTP sem TLS bloqueada por padrão. Use https:// ou passe --allow-insecure-http explicitamente (risco de exposição do token em trânsito)."
            )
        if raw_url.endswith("/api/v1"):
            api_base = raw_url
        elif raw_url.endswith("/api"):
            api_base = f"{raw_url}/v1"
        else:
            api_base = f"{raw_url}/api/v1"

        self.api_base = api_base
        self._token = token
        verify: bool | str = str(ca_bundle) if ca_bundle else True
        client_kwargs: dict[str, Any] = {
            "base_url": api_base,
            "headers": {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            "timeout": timeout_seconds,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        else:
            client_kwargs["verify"] = verify
        self._client = httpx.Client(**client_kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "CoolifyClient":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _request(self, method: str, path: str, *, json_body: Any | None = None) -> Any:
        try:
            resp = self._client.request(method, path, json=json_body)
        except httpx.TimeoutException as exc:
            raise CoolifyProtocolError(f"Timeout ao chamar Coolify API ({method} {path}).") from exc
        except httpx.HTTPError as exc:
            safe_msg = redact_sensitive(str(exc), self._token)
            raise CoolifyProtocolError(f"Erro HTTP/TLS ao conectar no Coolify ({method} {path}): {safe_msg}") from exc

        if resp.status_code in (401, 403):
            raise CoolifyAuthError(
                f"Autenticação/permissão recusada pelo Coolify ({resp.status_code} em {method} {path})."
            )
        if resp.status_code == 404:
            raise CoolifyNotFoundError(f"Recurso não encontrado no Coolify ({method} {path}).")

        payload: Any = None
        if resp.text.strip():
            try:
                payload = resp.json()
            except ValueError as exc:
                raise CoolifyProtocolError(
                    f"Resposta não-JSON inesperada do Coolify (HTTP {resp.status_code} em {method} {path})."
                ) from exc

        if resp.status_code == 422:
            errs = payload.get("errors") if isinstance(payload, dict) else None
            msg = payload.get("message") if isinstance(payload, dict) else "Validation failed"
            raise CoolifyValidationError(f"Coolify rejeitou payload ({msg})", errors=errs if isinstance(errs, dict) else {})

        if resp.status_code >= 400:
            msg = payload.get("message") if isinstance(payload, dict) else f"HTTP {resp.status_code}"
            raise CoolifyProtocolError(
                redact_sensitive(f"Erro da API Coolify (HTTP {resp.status_code} em {method} {path}): {msg}", self._token)
            )

        return payload

    def list_applications(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/applications")
        if not isinstance(data, list):
            raise CoolifyProtocolError("Resposta inesperada em GET /applications (esperada lista).")
        return [item for item in data if isinstance(item, dict)]

    def get_application(self, app_uuid: str) -> dict[str, Any]:
        data = self._request("GET", f"/applications/{app_uuid}")
        if not isinstance(data, dict) or not data.get("uuid"):
            raise CoolifyProtocolError("Resposta incompleta ou inválida em GET /applications/{uuid}.")
        return data

    def update_application(self, app_uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request("PATCH", f"/applications/{app_uuid}", json_body=payload)
        return dict(data) if isinstance(data, dict) else {"raw": data}

    def list_envs(self, app_uuid: str) -> list[dict[str, Any]]:
        data = self._request("GET", f"/applications/{app_uuid}/envs")
        if not isinstance(data, list):
            raise CoolifyProtocolError("Resposta inesperada em GET /applications/{uuid}/envs (esperada lista).")
        return [item for item in data if isinstance(item, dict)]

    def create_env(self, app_uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request("POST", f"/applications/{app_uuid}/envs", json_body=payload)
        if not isinstance(data, dict):
            raise CoolifyProtocolError("Resposta inesperada em POST /applications/{uuid}/envs.")
        return data

    def update_env(self, app_uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request("PATCH", f"/applications/{app_uuid}/envs", json_body=payload)
        if not isinstance(data, dict):
            raise CoolifyProtocolError("Resposta inesperada em PATCH /applications/{uuid}/envs.")
        return data

    def bulk_upsert_envs(self, app_uuid: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not items:
            return []
        data = self._request("PATCH", f"/applications/{app_uuid}/envs/bulk", json_body={"data": items})
        if not isinstance(data, list):
            raise CoolifyProtocolError("Resposta inesperada em PATCH /applications/{uuid}/envs/bulk (esperada lista).")
        return [item for item in data if isinstance(item, dict)]
