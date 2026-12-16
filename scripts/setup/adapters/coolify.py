"""Adaptador opcional para Coolify (Developer View, API v1, reconciliação e verificação de compatibilidade)."""

from __future__ import annotations

import getpass
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES
from scripts.setup.environment import (
    HEADER_LABELS,
    EnvValidationError,
    build_env_bundle,
    format_env_value,
    normalize_legacy_aliases,
    validate_env_bundle,
)
from scripts.setup.preflight import PreflightItem
from scripts.setup.schema import (
    load_application_defaults,
    load_variables_schema,
    validate_schema_sync,
)
from scripts.setup.secrets import ExistingSecretMissingError, mask_secret_value

PREVIEW_FORBIDDEN_KEYS = frozenset(
    set(INDEPENDENT_CREDENTIAL_NAMES)
    | {
        "STORAGE_HOST_ROOT",
        "EXPECTED_STORAGE_ID",
        "APP_BASE_URL",
        "RESTIC_REPOSITORY",
        "GOOGLE_CLIENT_SECRET",
        "OPENBAO_SECRET_ID",
    }
)

RECONCILE_PLANNED = "PLANNED"
RECONCILE_SENT = "SENT"
RECONCILE_CONFIRMED = "CONFIRMED"
RECONCILE_PARTIAL_FLAGS_MASKED = "PARTIAL_FLAGS_CONFIRMED_VALUE_MASKED"
RECONCILE_NOT_APPLIED = "NOT_APPLIED"
RECONCILE_UNKNOWN = "UNKNOWN"
RECONCILE_REJECTED = "REJECTED"
RECONCILE_MANUAL_REQUIRED = "MANUAL_ACTION_REQUIRED"


class CoolifyClientError(RuntimeError):
    """Erro base do cliente Coolify."""


class CoolifyAuthError(CoolifyClientError):
    """Token ausente, inválido, arquivo com permissões inseguras ou sem permissão na API."""


class CoolifyNotFoundError(CoolifyClientError):
    """Recurso não encontrado na instância Coolify."""


class CoolifyValidationError(CoolifyClientError):
    """Payload rejeitado (HTTP 400/422), inclusive campos não suportados na versão alvo."""

    def __init__(self, message: str, errors: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.errors = errors or {}


class CoolifyProtocolError(CoolifyClientError):
    """Erro de transporte, HTTPS/TLS, redirecionamento, timeout ou resposta inesperada."""


class CoolifyPlanDriftError(CoolifyClientError):
    """Estado remoto da aplicação mudou entre `plan` e `apply`; exige novo planejamento."""


class CoolifyPartialApplyError(CoolifyClientError):
    """Aplicação interrompida ou parcialmente rejeitada com estado remoto reconciliado."""

    def __init__(self, message: str, reconciliation: dict[str, Any]) -> None:
        super().__init__(message)
        self.reconciliation = reconciliation


def _check_windows_token_acl(token_file: Path) -> None:
    """Verifica no Windows que ACLs NTFS não concedem leitura/escrita a Everyone (*S-1-1-0)."""
    icacls = shutil.which("icacls")
    if not icacls:
        return
    proc = subprocess.run(
        [icacls, str(token_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise CoolifyAuthError(
            f"Não foi possível verificar ACLs de '{token_file}' no Windows (código {proc.returncode})."
        )
    out_lower = (proc.stdout or "").lower()
    if "everyone:(" in out_lower or "*s-1-1-0:(" in out_lower:
        raise CoolifyAuthError(
            f"Arquivo de token '{token_file}' possui ACL permissiva (Everyone) no Windows. Restrinja ao proprietário."
        )


def load_coolify_token(
    *,
    token_file: Path | None = None,
    interactive: bool = True,
    prompt_label: str = "Token Bearer da API Coolify (entrada oculta): ",
) -> str:
    """Lê token do Coolify via variável de ambiente, arquivo protegido ou prompt sem eco.

    Em POSIX exige modo restritivo (`0600`/`0400`, sem bits de grupo/outros).
    Em Windows valida arquivo regular não symlink e verifica ausência de permissão a `Everyone` via ACL NTFS
    (nota: `os.chmod` no Windows não provê isolamento equivalente ao `0600` POSIX).
    """
    env_tok = os.environ.get("COOLIFY_API_TOKEN", "").strip()
    if env_tok:
        return env_tok

    if token_file is not None:
        if token_file.is_symlink():
            raise CoolifyAuthError(f"Arquivo de token '{token_file}' não pode ser symlink.")
        if not token_file.exists() or not token_file.is_file():
            raise CoolifyAuthError(f"Arquivo de token não encontrado: {token_file}")
        if os.name == "posix":
            mode = stat.S_IMODE(token_file.stat().st_mode)
            if mode & 0o077:
                raise CoolifyAuthError(
                    f"Arquivo de token '{token_file}' possui permissões permissivas ({oct(mode)}). "
                    "Restrinja com chmod 600 antes de usar."
                )
        elif os.name == "nt":
            _check_windows_token_acl(token_file)
        tok = token_file.read_text(encoding="utf-8").strip()
        if not tok:
            raise CoolifyAuthError(f"Arquivo de token vazio: {token_file}")
        return tok

    if interactive:
        try:
            tok = getpass.getpass(prompt_label).strip()
        except (EOFError, KeyboardInterrupt) as exc:
            raise CoolifyAuthError("Entrada interativa de token cancelada.") from exc
        if tok:
            return tok

    raise CoolifyAuthError(
        "Token da API Coolify não fornecido. Informe via prompt oculto, --token-file ou COOLIFY_API_TOKEN."
    )


def redact_sensitive(text: str, *secrets_to_hide: str | None) -> str:
    """Remove token e segredos registrados de textos de diagnóstico, logs e exceções."""
    out = text
    candidates = sorted({s for s in secrets_to_hide if isinstance(s, str) and len(s) >= 3}, key=len, reverse=True)
    for sec in candidates:
        out = out.replace(sec, "<SEGREDO_OCULTO>")
    return out


def _sanitize_errors_dict(
    errors: dict[str, Any] | None,
    secrets_to_hide: set[str],
) -> dict[str, list[str]]:
    if not isinstance(errors, dict):
        return {}
    clean: dict[str, list[str]] = {}
    for k, v in errors.items():
        if isinstance(v, list):
            clean[str(k)] = [redact_sensitive(str(item), *secrets_to_hide) for item in v]
        else:
            clean[str(k)] = [redact_sensitive(str(v), *secrets_to_hide)]
    return clean


class CoolifyClient:
    """Cliente seguro exclusivo para endpoints oficialmente documentados em `/api/v1` (HTTPS obrigatório)."""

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
        if not parsed.scheme or not parsed.netloc or not parsed.hostname:
            raise CoolifyProtocolError(f"URL do Coolify inválida: {base_url!r}")
        if parsed.username or parsed.password:
            raise CoolifyProtocolError("URL do Coolify não pode conter usuário ou senha embutidos.")
        if parsed.scheme.lower() != "https":
            raise CoolifyProtocolError(
                "Operações autenticadas na API do Coolify exigem HTTPS com validação TLS (mesmo que --allow-insecure-http seja informado). "
                "Para instâncias Coolify apenas HTTP, utilize o modo offline Developer View (`scripts/setup/cli.py generate --adapter coolify`) sem transmitir tokens pela rede."
            )

        if raw_url.endswith("/api/v1"):
            api_base = raw_url
        elif raw_url.endswith("/api"):
            api_base = f"{raw_url}/v1"
        else:
            api_base = f"{raw_url}/api/v1"

        self.api_base = api_base
        self._token = token
        self._sensitive_values: set[str] = {token} if token else set()

        verify: bool | str = True
        if ca_bundle is not None:
            ca_path = Path(ca_bundle)
            if not ca_path.is_file():
                raise CoolifyProtocolError(f"Arquivo de CA (--ca-bundle) não encontrado: {ca_path}")
            verify = str(ca_path)

        client_kwargs: dict[str, Any] = {
            "base_url": api_base,
            "headers": {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            "timeout": timeout_seconds,
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        else:
            client_kwargs["verify"] = verify
        self._client = httpx.Client(**client_kwargs)

    def register_sensitive_values(self, *values: str | None) -> None:
        for v in values:
            if v and len(v) >= 4:
                self._sensitive_values.add(v)

    def _redact(self, text: str) -> str:
        return redact_sensitive(text, *self._sensitive_values)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "CoolifyClient":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _request(self, method: str, path: str, *, json_body: Any | None = None) -> Any:
        if isinstance(json_body, dict):
            if "value" in json_body and isinstance(json_body["value"], str):
                self.register_sensitive_values(json_body["value"])
            data_list = json_body.get("data")
            if isinstance(data_list, list):
                for entry in data_list:
                    if isinstance(entry, dict) and isinstance(entry.get("value"), str):
                        self.register_sensitive_values(entry["value"])

        try:
            resp = self._client.request(method, path, json=json_body)
        except httpx.TimeoutException as exc:
            raise CoolifyProtocolError(f"Timeout ao chamar Coolify API ({method} {path}).") from exc
        except httpx.HTTPError as exc:
            safe_msg = self._redact(str(exc))
            raise CoolifyProtocolError(
                f"Erro HTTP/TLS ao conectar no Coolify ({method} {path}): {safe_msg}"
            ) from exc

        status = resp.status_code
        if 300 <= status < 400:
            loc = self._redact(resp.headers.get("Location", "<ausente>"))
            raise CoolifyProtocolError(
                f"Redirecionamento HTTP {status} recusado em {method} {path} (Location={loc}); "
                "Authorization não encaminhado. Aponte --coolify-url diretamente para o endpoint HTTPS final."
            )

        if status in (401, 403):
            raise CoolifyAuthError(
                f"Autenticação/permissão recusada pelo Coolify ({status} em {method} {path})."
            )
        if status == 404:
            raise CoolifyNotFoundError(f"Recurso não encontrado no Coolify ({method} {path}).")

        raw_text = resp.text.strip()
        payload: Any = None
        if raw_text:
            try:
                payload = resp.json()
            except ValueError as exc:
                raise CoolifyProtocolError(
                    f"Resposta não-JSON inesperada do Coolify (HTTP {status} em {method} {path})."
                ) from exc

        if status in (400, 422):
            raw_errs = payload.get("errors") if isinstance(payload, dict) else None
            errs = _sanitize_errors_dict(raw_errs, self._sensitive_values)
            msg = payload.get("message") if isinstance(payload, dict) else f"HTTP {status} validation failed"
            safe_msg = self._redact(str(msg))
            raise CoolifyValidationError(
                f"Coolify rejeitou requisição (HTTP {status}: {safe_msg})",
                errors=errs,
            )

        if status == 409:
            msg = payload.get("message") if isinstance(payload, dict) else "Conflito de estado (409)"
            raise CoolifyProtocolError(self._redact(f"Conflito na API Coolify (409 em {method} {path}): {msg}"))

        if status in (429, 500, 503) or status >= 400:
            msg = payload.get("message") if isinstance(payload, dict) else f"HTTP {status}"
            raise CoolifyProtocolError(
                self._redact(f"Erro da API Coolify (HTTP {status} em {method} {path}): {msg}")
            )

        if not (200 <= status < 300):
            raise CoolifyProtocolError(f"Status HTTP inesperado ({status} em {method} {path}).")

        return payload

    def list_applications(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/applications")
        if not isinstance(data, list):
            raise CoolifyProtocolError("Resposta inesperada em GET /applications (esperada lista).")
        apps = [item for item in data if isinstance(item, dict) and item.get("uuid")]
        if len(apps) != len(data):
            raise CoolifyProtocolError("Resposta parcialmente válida em GET /applications (itens sem uuid).")
        return apps

    def get_application(self, app_uuid: str) -> dict[str, Any]:
        data = self._request("GET", f"/applications/{app_uuid}")
        if not isinstance(data, dict) or not data.get("uuid"):
            raise CoolifyProtocolError("Resposta incompleta ou inválida em GET /applications/{uuid}.")
        return data

    def update_application(self, app_uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request("PATCH", f"/applications/{app_uuid}", json_body=payload)
        return dict(data) if isinstance(data, dict) else {"status": "accepted_empty"}

    def list_envs(self, app_uuid: str) -> list[dict[str, Any]]:
        data = self._request("GET", f"/applications/{app_uuid}/envs")
        if not isinstance(data, list):
            raise CoolifyProtocolError("Resposta inesperada em GET /applications/{uuid}/envs (esperada lista).")
        valid = [item for item in data if isinstance(item, dict) and str(item.get("key") or "").strip()]
        if len(valid) != len(data):
            raise CoolifyProtocolError("Resposta parcialmente válida em GET /applications/{uuid}/envs (item sem key).")
        return valid

    def create_env(self, app_uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request("POST", f"/applications/{app_uuid}/envs", json_body=payload)
        if data is None:
            return {"key": payload.get("key"), "status": "accepted_empty"}
        if not isinstance(data, dict):
            raise CoolifyProtocolError("Resposta inesperada em POST /applications/{uuid}/envs.")
        return data

    def update_env(self, app_uuid: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._request("PATCH", f"/applications/{app_uuid}/envs", json_body=payload)
        if data is None:
            return {"key": payload.get("key"), "status": "accepted_empty"}
        if not isinstance(data, dict):
            raise CoolifyProtocolError("Resposta inesperada em PATCH /applications/{uuid}/envs.")
        return data

    def bulk_upsert_envs(self, app_uuid: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not items:
            return []
        data = self._request("PATCH", f"/applications/{app_uuid}/envs/bulk", json_body={"data": items})
        if data is None:
            return []
        if not isinstance(data, list):
            raise CoolifyProtocolError("Resposta inesperada em PATCH /applications/{uuid}/envs/bulk (esperada lista).")
        return [item for item in data if isinstance(item, dict)]


def render_developer_view(
    values: dict[str, str],
    schema: dict[str, Any] | None = None,
    *,
    include_empty_optional: bool = True,
    locked_remote_keys: set[str] | None = None,
) -> str:
    """Renderiza bloco 100% compatível com `parseEnvDevView()` oficial do Coolify."""
    sch = schema or load_variables_schema()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    locked = locked_remote_keys or set()

    if any(k in locked and not values.get(k) for k in variables):
        missing = sorted(k for k in locked if not values.get(k))
        raise ExistingSecretMissingError(
            "Não é possível exportar bloco Developer View completo sem os valores reais de variáveis "
            f"trancadas (`is_shown_once=true`) no Coolify: {', '.join(missing)}. "
            "Use o fluxo via API (`apply`) para preservar segredos trancados ou informe-os via arquivo local protegido."
        )

    lines: list[str] = [
        "# BucketOWS — Configuração Coolify (Developer View)",
        "# Diretivas oficiais Coolify (# coolify: literal buildtime=false runtime=true).",
        "# ATENÇÃO: Arquivo pode conter segredos reais em texto claro quando preenchido.",
        "# NUNCA habilite 'Build Variable' (buildtime=true) para segredos.",
        "",
    ]

    last_category: str | None = None
    for name, spec in variables.items():
        if not spec.get("coolify_managed"):
            continue
        val = values.get(name, "")
        if val == "" and not include_empty_optional and not spec.get("required"):
            continue

        cat = str(spec.get("category") or "outros")
        if cat != last_category:
            label = HEADER_LABELS.get(cat, cat)
            if lines[-1] != "":
                lines.append("")
            lines.append(f"# === {label} ===")
            last_category = cat

        flags: list[str] = []
        if spec.get("is_literal", True):
            flags.append("literal")
        flags.append(f"buildtime={'true' if spec.get('is_buildtime') else 'false'}")
        flags.append(f"runtime={'true' if spec.get('is_runtime', True) else 'false'}")

        try:
            formatted = format_env_value(
                val,
                allow_multiline=bool(spec.get("is_multiline", False)),
                target_format="coolify",
            )
        except EnvValidationError:
            raise
        lines.append(f"# coolify: {' '.join(flags)}")
        lines.append(f"{name}={formatted}")

    lines.append("")
    return "\n".join(lines)


@dataclass
class EnvAction:
    key: str
    operation: str
    is_secret: bool
    is_locked_remote: bool
    payload: dict[str, Any]
    reason: str


@dataclass
class CoolifyPlan:
    app_uuid: str
    app_name: str
    mode: str
    app_identity: dict[str, Any] = field(default_factory=dict)
    identity_warnings: list[str] = field(default_factory=list)
    env_actions: list[EnvAction] = field(default_factory=list)
    app_updates: dict[str, Any] = field(default_factory=dict)
    app_update_reasons: dict[str, str] = field(default_factory=dict)
    unknown_existing_keys: list[str] = field(default_factory=list)
    duplicate_keys: list[str] = field(default_factory=list)
    preview_violations: list[str] = field(default_factory=list)
    preview_warnings: list[str] = field(default_factory=list)
    locked_preserved_keys: list[str] = field(default_factory=list)
    recoverable_empty_secrets: list[str] = field(default_factory=list)
    secret_conflicts: list[str] = field(default_factory=list)
    newly_generated_secrets: dict[str, str] = field(default_factory=dict)
    resolved_known_values: dict[str, str] = field(default_factory=dict)
    hardware_profile: str = "nvidia"
    validation_errors: list[str] = field(default_factory=list)
    unsupported_app_fields: dict[str, str] = field(default_factory=dict)
    baseline_snapshot: dict[str, Any] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return bool(self.env_actions or self.app_updates)


def _extract_app_setting(app: dict[str, Any], field_name: str) -> Any:
    if field_name in app and app[field_name] is not None:
        return app[field_name]
    settings = app.get("settings")
    if isinstance(settings, dict) and field_name in settings:
        return settings[field_name]
    return None


def verify_application_identity(
    application: dict[str, Any],
    *,
    adopt_existing: bool = False,
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Valida identidade e escopo da aplicação Coolify antes de planejar/escrever."""
    uuid_val = str(application.get("uuid") or "").strip()
    name_val = str(application.get("name") or "").strip()
    repo_val = str(_extract_app_setting(application, "git_repository") or "").strip()
    branch_val = str(_extract_app_setting(application, "git_branch") or "").strip()
    build_pack = str(_extract_app_setting(application, "build_pack") or "").strip()
    base_dir = str(_extract_app_setting(application, "base_directory") or "").strip()
    compose_loc = str(_extract_app_setting(application, "docker_compose_location") or "").strip()

    identity = {
        "uuid": uuid_val,
        "name": name_val,
        "git_repository": repo_val,
        "git_branch": branch_val,
        "build_pack": build_pack,
        "base_directory": base_dir,
        "docker_compose_location": compose_loc,
    }
    errors: list[str] = []
    warnings: list[str] = []

    if not uuid_val:
        errors.append("Aplicação Coolify sem UUID válido.")
        return identity, errors, warnings

    if build_pack and build_pack != "dockercompose":
        msg = (
            f"Aplicação '{name_val or uuid_val}' possui build_pack={build_pack!r} (esperado 'dockercompose'). "
            "Confirme que o UUID aponta realmente para o BucketOWS ou passe --adopt-existing-app."
        )
        if adopt_existing:
            warnings.append(msg)
        else:
            errors.append(msg)

    if repo_val and "bucketows" not in repo_val.lower():
        msg = (
            f"Repositório remoto da aplicação ({repo_val!r}) não parece corresponder ao BucketOWS. "
            "Passe --adopt-existing-app apenas se estiver adotando intencionalmente um fork próprio."
        )
        if adopt_existing:
            warnings.append(msg)
        else:
            errors.append(msg)

    if compose_loc and compose_loc not in (
        "/compose.coolify.yml",
        "compose.coolify.yml",
        "/compose.coolify.cpu.yml",
        "compose.coolify.cpu.yml",
        "/docker-compose.yml",
    ):
        warnings.append(
            f"docker_compose_location atual={compose_loc!r} diverge dos arquivos Coolify oficiais (será ajustado pelo plano)."
        )

    return identity, errors, warnings


def resolve_application(
    client: CoolifyClient,
    *,
    app_uuid: str | None = None,
    app_name: str | None = None,
) -> dict[str, Any]:
    if app_uuid:
        return client.get_application(app_uuid)
    apps = client.list_applications()
    if app_name:
        matches = [a for a in apps if str(a.get("name") or "").strip().lower() == app_name.strip().lower()]
        if not matches:
            raise CoolifyClientError(f"Aplicação Coolify '{app_name}' não encontrada.")
        if len(matches) > 1:
            raise CoolifyClientError(f"Mais de uma aplicação encontrada com o nome '{app_name}'. Informe --app-uuid.")
        return client.get_application(str(matches[0]["uuid"]))
    raise CoolifyClientError("Informe --app-uuid ou --app-name para localizar a aplicação no Coolify.")


def _index_remote_envs(
    envs: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[str]]:
    prod: dict[str, dict[str, Any]] = {}
    preview: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []

    for item in envs:
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        is_preview = bool(item.get("is_preview", False))
        bucket = preview if is_preview else prod
        scope = "preview" if is_preview else "production"
        if key in bucket:
            duplicates.append(f"{key} ({scope})")
        else:
            bucket[key] = item
    return prod, preview, duplicates


def _detect_preview_isolation_issues(
    prod: dict[str, dict[str, Any]],
    preview: dict[str, dict[str, Any]],
    bundle: dict[str, str],
) -> tuple[list[str], list[str]]:
    """Distingue vazamento/compartilhamento real (FAIL) de chaves Preview vazias auto-criadas (NOT VERIFIED)."""
    hard_violations: list[str] = []
    empty_name_warnings: list[str] = []

    prod_secret_vals = {
        str(bundle.get(k) or prod.get(k, {}).get("value") or "").strip()
        for k in INDEPENDENT_CREDENTIAL_NAMES
    }
    prod_secret_vals.discard("")

    prod_storage_root = str(bundle.get("STORAGE_HOST_ROOT") or prod.get("STORAGE_HOST_ROOT", {}).get("value") or "").strip()
    prod_base_url = str(bundle.get("APP_BASE_URL") or prod.get("APP_BASE_URL", {}).get("value") or "").strip()
    prod_storage_id = str(bundle.get("EXPECTED_STORAGE_ID") or prod.get("EXPECTED_STORAGE_ID", {}).get("value") or "").strip()

    for key, env_obj in sorted(preview.items()):
        val = str(env_obj.get("value") or "").strip()
        is_locked = bool(env_obj.get("is_shown_once", False))

        if val and val in prod_secret_vals:
            hard_violations.append(f"Variável de Preview '{key}' reutiliza exatamente o mesmo segredo de Production.")
            continue

        if key in INDEPENDENT_CREDENTIAL_NAMES or key in ("GOOGLE_CLIENT_SECRET", "OPENBAO_SECRET_ID"):
            if is_locked or val != "":
                hard_violations.append(
                    f"Variável de Preview '{key}' possui valor preenchido/trancado de credencial sensível."
                )
            else:
                empty_name_warnings.append(
                    f"Preview possui chave '{key}' com valor vazio (verificar no painel que Preview não herda Production)."
                )
        elif key == "STORAGE_HOST_ROOT" and val:
            if prod_storage_root and val == prod_storage_root:
                hard_violations.append("Preview compartilha o mesmo STORAGE_HOST_ROOT de Production.")
        elif key == "APP_BASE_URL" and val:
            if prod_base_url and val == prod_base_url:
                hard_violations.append("Preview compartilha a mesma APP_BASE_URL de Production.")
        elif key == "EXPECTED_STORAGE_ID" and val:
            if prod_storage_id and val == prod_storage_id:
                hard_violations.append("Preview compartilha o mesmo EXPECTED_STORAGE_ID de Production.")

    return hard_violations, empty_name_warnings


def _capture_snapshot(application: dict[str, Any], remote_envs: list[dict[str, Any]]) -> dict[str, Any]:
    prod, preview, duplicates = _index_remote_envs(remote_envs)
    env_snap: dict[tuple[str, str], tuple[bool, bool, bool, bool, bool, str]] = {}
    for scope_name, bucket in (("prod", prod), ("preview", preview)):
        for k, v in sorted(bucket.items()):
            locked = bool(v.get("is_shown_once", False))
            env_snap[(scope_name, k)] = (
                locked,
                bool(v.get("is_buildtime", True)),
                bool(v.get("is_runtime", True)),
                bool(v.get("is_literal", False)),
                bool(v.get("is_multiline", False)),
                "<locked>" if locked else str(v.get("value") or ""),
            )
    app_snap = {
        k: _extract_app_setting(application, k)
        for k in (
            "name",
            "git_repository",
            "fqdn",
            "build_pack",
            "base_directory",
            "docker_compose_location",
            "git_branch",
            "ports_exposes",
            "is_auto_deploy_enabled",
            "is_preview_deployments_enabled",
            "connect_to_docker_network",
            "is_raw_compose_deployment_enabled",
            "redact_all_env_values_in_logs",
            "is_env_sorting_enabled",
        )
    }
    return {"envs": env_snap, "duplicates": sorted(duplicates), "app": app_snap}


def build_plan(
    *,
    application: dict[str, Any],
    remote_envs: list[dict[str, Any]],
    mode: str,
    overrides: dict[str, str] | None = None,
    local_import: dict[str, str] | None = None,
    schema: dict[str, Any] | None = None,
    app_defaults: dict[str, Any] | None = None,
    allow_generate_missing_secrets_on_update: bool = False,
    recover_empty_secrets: bool = False,
    adopt_existing: bool = False,
    hardware_profile: str = "nvidia",
) -> CoolifyPlan:
    """Planeja alterações idempotentes no Coolify separando valor remoto, importado, recuperado e proposto."""
    if hardware_profile not in ("cpu", "nvidia"):
        raise ValueError(f"hardware_profile inválido: {hardware_profile!r}. Use 'cpu' ou 'nvidia'.")
    sch = schema or load_variables_schema()
    app_def = app_defaults or load_application_defaults()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}

    identity, id_errors, id_warnings = verify_application_identity(
        application,
        adopt_existing=adopt_existing,
    )

    prod, preview, duplicates = _index_remote_envs(remote_envs)
    locked_remote_keys = {k for k, v in prod.items() if bool(v.get("is_shown_once", False))}

    remote_unlocked_values: dict[str, str] = {}
    remote_empty_keys: set[str] = set()
    for k, env_obj in prod.items():
        if bool(env_obj.get("is_shown_once", False)):
            continue
        raw_val = env_obj.get("value")
        val_str = "" if raw_val is None else str(raw_val)
        if val_str == "":
            remote_empty_keys.add(k)
        else:
            remote_unlocked_values[k] = val_str

    imported = normalize_legacy_aliases(dict(local_import or {}))
    ovr = normalize_legacy_aliases(dict(overrides or {}))
    if hardware_profile == "cpu":
        ovr.setdefault("OLLAMA_FLASH_ATTENTION", "0")
        ovr.setdefault("WHISPER_DEVICE", "cpu")
        ovr.setdefault("WHISPER_ALLOW_EXPERIMENTAL_GPU", "false")
    elif "OLLAMA_FLASH_ATTENTION" in ovr or mode == "new":
        ovr.setdefault("OLLAMA_FLASH_ATTENTION", "1")

    # Separa explicitamente origem remota mantida vs origem local importada (`INC-09`)
    seed_values: dict[str, str] = {}
    secret_conflicts: list[str] = []
    recoverable_empty: list[str] = []

    for name, spec in variables.items():
        if not spec.get("coolify_managed"):
            continue
        is_secret = bool(spec.get("secret", False))
        imp_val = imported.get(name, "")
        if name in prod:
            if name in locked_remote_keys:
                if imp_val and is_secret:
                    secret_conflicts.append(
                        f"{name}: trancada remotamente (is_shown_once=true); valor local não substituirá o segredo remoto."
                    )
                continue
            if name in remote_unlocked_values:
                seed_values[name] = remote_unlocked_values[name]
                if imp_val and is_secret and imp_val != remote_unlocked_values[name]:
                    secret_conflicts.append(
                        f"{name}: segredo remoto válido divergente do arquivo local; segredo remoto preservado."
                    )
                continue
            # Registro remoto existente com valor vazio (`remote_empty_keys`)
            if is_secret:
                if imp_val != "":
                    if recover_empty_secrets:
                        seed_values[name] = imp_val
                    else:
                        recoverable_empty.append(name)
                        seed_values[name] = ""
                else:
                    seed_values[name] = ""
            else:
                if imp_val != "":
                    seed_values[name] = imp_val
                else:
                    seed_values[name] = ""
        else:
            if imp_val != "":
                seed_values[name] = imp_val

    bundle, meta = build_env_bundle(
        mode=mode,
        existing_values=seed_values,
        locked_remote_keys=locked_remote_keys,
        overrides=ovr,
        schema=sch,
        allow_generate_missing_secrets_on_update=allow_generate_missing_secrets_on_update,
        allow_missing_secrets_report=bool(recoverable_empty),
    )
    unrecoverable_missing = [
        k for k in meta.get("missing_preserved_secrets", []) if k not in recoverable_empty
    ]
    if mode == "recover" and unrecoverable_missing:
        raise ExistingSecretMissingError(
            "Recuperação bloqueada: segredos existentes ausentes da origem informada e não trancados remotamente: "
            + ", ".join(sorted(unrecoverable_missing))
            + ". Forneça os valores existentes via arquivo protegido ou prompt seguro (nunca substituir silenciosamente)."
        )

    plan = CoolifyPlan(
        app_uuid=str(application.get("uuid") or ""),
        app_name=str(application.get("name") or ""),
        mode=mode,
        app_identity=identity,
        identity_warnings=id_warnings,
        duplicate_keys=duplicates,
        recoverable_empty_secrets=sorted(recoverable_empty),
        secret_conflicts=secret_conflicts,
        hardware_profile=hardware_profile,
        baseline_snapshot=_capture_snapshot(application, remote_envs),
    )

    for key in sorted(prod):
        if key not in variables:
            plan.unknown_existing_keys.append(key)

    post_apply_values: dict[str, str] = {}

    for name, spec in variables.items():
        if not spec.get("coolify_managed"):
            continue

        desired_val = bundle.get(name, "")
        desired_buildtime = bool(spec.get("is_buildtime", False))
        desired_runtime = bool(spec.get("is_runtime", True))
        desired_literal = bool(spec.get("is_literal", True))
        desired_multiline = bool(spec.get("is_multiline", False))
        desired_preview = bool(spec.get("is_preview", False))
        desired_shown_once = bool(spec.get("is_shown_once", False))
        is_secret = bool(spec.get("secret", False))

        cur = prod.get(name)
        if cur is None:
            if desired_val == "" and not spec.get("required") and name not in ovr:
                if spec.get("default", "") == "":
                    post_apply_values[name] = ""
                    continue
            payload: dict[str, Any] = {
                "key": name,
                "value": desired_val,
                "is_preview": desired_preview,
                "is_literal": desired_literal,
                "is_multiline": desired_multiline,
                "is_runtime": desired_runtime,
                "is_buildtime": desired_buildtime,
            }
            if desired_shown_once:
                payload["is_shown_once"] = True
            plan.env_actions.append(
                EnvAction(
                    key=name,
                    operation="create",
                    is_secret=is_secret,
                    is_locked_remote=False,
                    payload=payload,
                    reason="variável ausente",
                )
            )
            if is_secret and name in meta.get("generated_keys", []) and desired_val:
                plan.newly_generated_secrets[name] = desired_val
            post_apply_values[name] = desired_val
            continue

        cur_locked = bool(cur.get("is_shown_once", False))
        cur_buildtime = bool(cur.get("is_buildtime", True))
        cur_runtime = bool(cur.get("is_runtime", True))
        cur_literal = bool(cur.get("is_literal", False))
        cur_multiline = bool(cur.get("is_multiline", False))
        cur_val = "" if cur.get("value") is None else str(cur.get("value"))

        if cur_locked and name not in ovr:
            plan.locked_preserved_keys.append(name)

        flag_diffs: list[str] = []
        if cur_buildtime != desired_buildtime:
            flag_diffs.append(f"is_buildtime {cur_buildtime}->{desired_buildtime}")
        if cur_runtime != desired_runtime:
            flag_diffs.append(f"is_runtime {cur_runtime}->{desired_runtime}")
        if cur_literal != desired_literal:
            flag_diffs.append(f"is_literal {cur_literal}->{desired_literal}")
        if cur_multiline != desired_multiline:
            flag_diffs.append(f"is_multiline {cur_multiline}->{desired_multiline}")
        if desired_shown_once and not cur_locked:
            flag_diffs.append("is_shown_once False->True")

        explicit_value_change = False
        action_op = "update_flags"
        action_reason_suffix = "valor existente preservado"

        if name in ovr and ovr[name] != "":
            if cur_locked or ovr[name] != cur_val:
                explicit_value_change = True
                action_reason_suffix = "valor atualizado explicitamente"
        elif is_secret and name in remote_empty_keys:
            if recover_empty_secrets and imported.get(name, "") != "":
                explicit_value_change = True
                action_op = "recover_empty_secret"
                action_reason_suffix = "recuperação explícita de segredo remoto vazio via --recover-empty-secrets"
            elif allow_generate_missing_secrets_on_update and desired_val != "":
                explicit_value_change = True
                action_op = "recover_empty_secret"
                action_reason_suffix = "geração autorizada para segredo remoto vazio"
        elif (not is_secret) and (not spec.get("preserve_existing")) and desired_val != cur_val:
            explicit_value_change = True
            action_reason_suffix = "valor atualizado pelo plano"
        elif (not is_secret) and spec.get("preserve_existing") and (name in imported or name in ovr) and desired_val != cur_val:
            if cur_val == "" or name in ovr or recover_empty_secrets:
                explicit_value_change = True
                action_reason_suffix = "valor atualizado explicitamente"

        if explicit_value_change:
            post_apply_values[name] = desired_val
        elif cur_locked:
            post_apply_values[name] = ""
        else:
            post_apply_values[name] = cur_val

        if flag_diffs or explicit_value_change:
            patch_payload: dict[str, Any] = {
                "key": name,
                "is_preview": desired_preview,
                "is_literal": desired_literal,
                "is_multiline": desired_multiline,
                "is_runtime": desired_runtime,
                "is_buildtime": desired_buildtime,
            }
            if desired_shown_once:
                patch_payload["is_shown_once"] = True
            if explicit_value_change:
                patch_payload["value"] = desired_val
                op = "recover_empty_secret" if action_op == "recover_empty_secret" else "update_value_and_flags"
                reason = ", ".join(flag_diffs + [action_reason_suffix])
                if is_secret and name in meta.get("generated_keys", []) and desired_val:
                    plan.newly_generated_secrets[name] = desired_val
            else:
                op = "update_flags"
                reason = ", ".join(flag_diffs) + f" ({action_reason_suffix})"
            plan.env_actions.append(
                EnvAction(
                    key=name,
                    operation=op,
                    is_secret=is_secret,
                    is_locked_remote=cur_locked,
                    payload=patch_payload,
                    reason=reason,
                )
            )

    # Política obrigatória de produção (`FINAL-04`): APP_ENV=development/test NUNCA relaxa produção no Coolify
    val_errors = list(id_errors)
    val_errors.extend(
        validate_env_bundle(
            post_apply_values,
            sch,
            locked_remote_keys=locked_remote_keys,
            strict_https=True,
            enforce_production_policy=True,
        )
    )
    if recoverable_empty and not recover_empty_secrets:
        val_errors.append(
            "Segredo(s) remoto(s) vazio(s) com origem local disponível ("
            + ", ".join(sorted(recoverable_empty))
            + "): passe --recover-empty-secrets para autorizar explicitamente o preenchimento sem tocar nos demais segredos válidos."
        )

    plan.validation_errors = val_errors

    preview_violations, preview_warnings = _detect_preview_isolation_issues(prod, preview, post_apply_values)
    plan.preview_violations = preview_violations
    plan.preview_warnings = preview_warnings

    plan.resolved_known_values = {
        k: v
        for k, v in post_apply_values.items()
        if v != "" and (k not in locked_remote_keys or k in ovr)
    }

    effective_web_port = (post_apply_values.get("WEB_PORT") or "3010").strip()
    policy: dict[str, Any] = dict(app_def.get("application_settings_policy") or {})
    if hardware_profile == "cpu":
        policy["docker_compose_location"] = "/compose.coolify.cpu.yml"
    else:
        policy["docker_compose_location"] = "/compose.coolify.yml"
    if effective_web_port.isdigit() and 1024 <= int(effective_web_port) <= 65535:
        policy["ports_exposes"] = effective_web_port

    for prop, expected in policy.items():
        current = _extract_app_setting(application, prop)
        if current != expected:
            plan.app_updates[prop] = expected
            plan.app_update_reasons[prop] = f"{current!r} -> {expected!r}"

    return plan


def _env_matches_action(remote_env: dict[str, Any] | None, act: EnvAction) -> tuple[bool, bool, bool]:
    """Retorna `(flags_ok, content_verified, masked_by_policy)`.

    Nunca declara conteúdo verificado quando `is_shown_once` oculta o valor na resposta da API.
    """
    if remote_env is None:
        return False, False, False
    p = act.payload
    for flag in ("is_buildtime", "is_runtime", "is_literal", "is_multiline"):
        if flag in p and bool(remote_env.get(flag)) != bool(p[flag]):
            return False, False, False
    if p.get("is_shown_once") and not bool(remote_env.get("is_shown_once", False)):
        return False, False, False
    if "value" in p:
        if bool(remote_env.get("is_shown_once", False)):
            return True, False, True
        if str(remote_env.get("value") or "") != str(p["value"]):
            return True, False, False
    return True, True, False


def _reconcile_envs(
    plan: CoolifyPlan,
    remote_envs: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    prod, _, _ = _index_remote_envs(remote_envs)
    states: dict[str, dict[str, Any]] = {}
    for act in plan.env_actions:
        cur = prod.get(act.key)
        flags_ok, content_ok, masked = _env_matches_action(cur, act)
        if not flags_ok or (not content_ok and not masked):
            state = RECONCILE_NOT_APPLIED
        elif masked:
            state = RECONCILE_PARTIAL_FLAGS_MASKED
        else:
            state = RECONCILE_CONFIRMED
        states[act.key] = {
            "operation": act.operation,
            "state": state,
            "flags_confirmed": flags_ok,
            "content_confirmed": content_ok,
            "masked_by_is_shown_once": masked,
        }
    return states


def apply_plan(
    client: CoolifyClient,
    plan: CoolifyPlan,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Aplica alterações verificando drift prévio e reconciliando estado remoto após qualquer falha (`INC-10`)."""
    for act in plan.env_actions:
        val = act.payload.get("value")
        if act.is_secret and isinstance(val, str):
            client.register_sensitive_values(val)

    reconciliation: dict[str, Any] = {
        "env_states": {
            act.key: {"operation": act.operation, "state": RECONCILE_PLANNED}
            for act in plan.env_actions
        },
        "app_states": {prop: RECONCILE_PLANNED for prop in plan.app_updates},
    }
    result: dict[str, Any] = {
        "dry_run": dry_run,
        "envs_applied": 0,
        "app_fields_applied": [],
        "unsupported_app_fields": {},
        "reconciliation": reconciliation,
    }
    if dry_run:
        return result

    # Verifica drift antes de qualquer mutação
    live_app = client.get_application(plan.app_uuid)
    live_envs = client.list_envs(plan.app_uuid)
    if plan.baseline_snapshot and _capture_snapshot(live_app, live_envs) != plan.baseline_snapshot:
        raise CoolifyPlanDriftError(
            "Estado remoto da aplicação ou das variáveis foi modificado entre `plan` e `apply`. Gere novo plano."
        )

    if plan.env_actions:
        items = [act.payload for act in plan.env_actions]
        for act in plan.env_actions:
            reconciliation["env_states"][act.key]["state"] = RECONCILE_SENT

        try:
            client.bulk_upsert_envs(plan.app_uuid, items)
        except CoolifyNotFoundError:
            # Endpoint bulk não existe nesta versão do Coolify -> verificar estado remoto antes de sequencial
            mid_envs = client.list_envs(plan.app_uuid)
            mid_states = _reconcile_envs(plan, mid_envs)
            reconciliation["env_states"].update(mid_states)
            for act in plan.env_actions:
                if mid_states[act.key]["state"] == RECONCILE_CONFIRMED:
                    continue
                try:
                    if act.operation == "create":
                        client.create_env(plan.app_uuid, act.payload)
                    else:
                        client.update_env(plan.app_uuid, act.payload)
                    reconciliation["env_states"][act.key]["state"] = RECONCILE_SENT
                except CoolifyValidationError as exc:
                    reconciliation["env_states"][act.key]["state"] = RECONCILE_REJECTED
                    after_err_envs = client.list_envs(plan.app_uuid)
                    reconciliation["env_states"].update(_reconcile_envs(plan, after_err_envs))
                    raise CoolifyPartialApplyError(
                        client._redact(f"Variável '{act.key}' rejeitada durante aplicação: {exc}"),
                        reconciliation,
                    ) from exc
                except CoolifyClientError as exc:
                    try:
                        after_err_envs = client.list_envs(plan.app_uuid)
                        reconciliation["env_states"].update(_reconcile_envs(plan, after_err_envs))
                    except CoolifyClientError:
                        reconciliation["env_states"][act.key]["state"] = RECONCILE_UNKNOWN
                    raise CoolifyPartialApplyError(
                        client._redact(f"Falha ao aplicar '{act.key}'; estado remoto reconciliado: {exc}"),
                        reconciliation,
                    ) from exc
        except CoolifyClientError as exc:
            # Timeout / 500 / 503 / 422 no bulk: NUNCA reenviar em cego — reconciliar imediatamente
            for act in plan.env_actions:
                reconciliation["env_states"][act.key]["state"] = RECONCILE_UNKNOWN
            try:
                after_envs = client.list_envs(plan.app_uuid)
                reconciliation["env_states"].update(_reconcile_envs(plan, after_envs))
            except CoolifyClientError:
                pass
            raise CoolifyPartialApplyError(
                client._redact(f"Falha durante bulk upsert; estado remoto consultado para reconciliação: {exc}"),
                reconciliation,
            ) from exc

        confirmed_envs = client.list_envs(plan.app_uuid)
        post_states = _reconcile_envs(plan, confirmed_envs)
        reconciliation["env_states"].update(post_states)
        confirmed_count = sum(
            1
            for v in post_states.values()
            if v["state"] in (RECONCILE_CONFIRMED, RECONCILE_PARTIAL_FLAGS_MASKED)
        )
        masked_keys = sorted(
            k for k, v in post_states.items() if v["state"] == RECONCILE_PARTIAL_FLAGS_MASKED
        )
        not_applied = sorted(
            k
            for k, v in post_states.items()
            if v["state"] not in (RECONCILE_CONFIRMED, RECONCILE_PARTIAL_FLAGS_MASKED)
        )
        result["envs_applied"] = confirmed_count
        result["masked_value_verification_pending"] = masked_keys
        if not_applied:
            raise CoolifyPartialApplyError(
                f"Reconciliação pós-escrita detectou variáveis não confirmadas no Coolify: {', '.join(not_applied)}.",
                reconciliation,
            )

    if plan.app_updates:
        remaining = dict(plan.app_updates)
        for prop in remaining:
            reconciliation["app_states"][prop] = RECONCILE_SENT
        while remaining:
            try:
                client.update_application(plan.app_uuid, remaining)
                break
            except CoolifyValidationError as exc:
                rejected = set(exc.errors.keys()) if exc.errors else set()
                if not rejected:
                    raise CoolifyPartialApplyError(client._redact(str(exc)), reconciliation) from exc
                progressed = False
                for key in list(rejected):
                    if key in remaining:
                        reason = ", ".join(str(x) for x in exc.errors.get(key, ["não suportado pela API"]))
                        safe_reason = client._redact(reason)
                        plan.unsupported_app_fields[key] = safe_reason
                        result["unsupported_app_fields"][key] = safe_reason
                        reconciliation["app_states"][key] = RECONCILE_MANUAL_REQUIRED
                        remaining.pop(key)
                        progressed = True
                if not progressed:
                    raise CoolifyPartialApplyError(client._redact(str(exc)), reconciliation) from exc
            except CoolifyClientError as exc:
                for prop in remaining:
                    reconciliation["app_states"][prop] = RECONCILE_UNKNOWN
                try:
                    fresh_app = client.get_application(plan.app_uuid)
                    for prop, expected in remaining.items():
                        cur_prop = _extract_app_setting(fresh_app, prop)
                        reconciliation["app_states"][prop] = (
                            RECONCILE_CONFIRMED if cur_prop == expected else RECONCILE_NOT_APPLIED
                        )
                except CoolifyClientError:
                    pass
                raise CoolifyPartialApplyError(
                    client._redact(f"Falha ao atualizar propriedades da aplicação; estado reconciliado: {exc}"),
                    reconciliation,
                ) from exc

        fresh_app_final = client.get_application(plan.app_uuid)
        applied_confirmed: list[str] = []
        silent_unapplied: list[str] = []
        for prop, expected in plan.app_updates.items():
            if prop in plan.unsupported_app_fields:
                continue
            cur_prop = _extract_app_setting(fresh_app_final, prop)
            if cur_prop == expected:
                reconciliation["app_states"][prop] = RECONCILE_CONFIRMED
                applied_confirmed.append(prop)
            else:
                reconciliation["app_states"][prop] = RECONCILE_NOT_APPLIED
                silent_unapplied.append(prop)
        result["app_fields_applied"] = sorted(applied_confirmed)
        if silent_unapplied:
            raise CoolifyPartialApplyError(
                f"Propriedades da aplicação não persistidas após PATCH Coolify: {', '.join(sorted(silent_unapplied))}.",
                reconciliation,
            )

    return result


def run_coolify_preflight(
    *,
    application: dict[str, Any],
    remote_envs: list[dict[str, Any]],
    schema: dict[str, Any] | None = None,
    app_defaults: dict[str, Any] | None = None,
    repo_root: Path | None = None,
    unsupported_app_fields: dict[str, str] | None = None,
    adopt_existing: bool = False,
    hardware_profile: str = "nvidia",
) -> list[PreflightItem]:
    """Executa verificações unificadas pós-aplicação no Coolify distinguindo FAIL / MANUAL ACTION / HOST VALIDATION."""
    sch = schema or load_variables_schema(repo_root)
    app_def = app_defaults or load_application_defaults(repo_root)
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    policy: dict[str, Any] = dict(app_def.get("application_settings_policy") or {})
    policy["docker_compose_location"] = "/compose.coolify.cpu.yml" if hardware_profile == "cpu" else "/compose.coolify.yml"
    unsupported = unsupported_app_fields or {}

    items: list[PreflightItem] = []
    identity, id_errors, id_warnings = verify_application_identity(
        application,
        adopt_existing=adopt_existing,
    )
    app_uuid = identity["uuid"]
    app_name = identity["name"]

    if app_uuid:
        items.append(PreflightItem("PASS", "Aplicação Coolify localizada", f"uuid={app_uuid}"))
        if id_errors:
            items.append(PreflightItem("FAIL", "Identidade da aplicação compatível", "; ".join(id_errors), mandatory=True))
        elif id_warnings:
            items.append(PreflightItem("WARN", "Identidade da aplicação confirmada", "; ".join(id_warnings)))
        else:
            items.append(
                PreflightItem(
                    "PASS",
                    "Identidade da aplicação confirmada",
                    f"name={app_name or '<sem nome>'}, build_pack={identity['build_pack']!r}",
                )
            )
    else:
        items.append(PreflightItem("FAIL", "Aplicação Coolify localizada", "UUID da aplicação ausente.", mandatory=True))
        return items

    branch = _extract_app_setting(application, "git_branch")
    items.append(
        PreflightItem(
            "PASS" if branch == policy.get("git_branch", "main") else "FAIL",
            "Branch de produção correta",
            f"git_branch={branch!r} (esperado {policy.get('git_branch', 'main')!r})",
            mandatory=True,
        )
    )

    build_pack = _extract_app_setting(application, "build_pack")
    base_dir = _extract_app_setting(application, "base_directory")
    compose_loc = _extract_app_setting(application, "docker_compose_location")
    raw_compose = _extract_app_setting(application, "is_raw_compose_deployment_enabled")
    compose_ok = (
        build_pack == policy.get("build_pack")
        and base_dir == policy.get("base_directory")
        and compose_loc == policy.get("docker_compose_location")
        and raw_compose is False
    )
    items.append(
        PreflightItem(
            "PASS" if compose_ok else "FAIL",
            "Compose correto",
            f"build_pack={build_pack!r}, base_directory={base_dir!r}, docker_compose_location={compose_loc!r}, raw_compose={raw_compose!r}",
            mandatory=True,
        )
    )

    prod, preview, duplicates = _index_remote_envs(remote_envs)
    if duplicates:
        items.append(PreflightItem("FAIL", "Sem variáveis duplicadas", f"Duplicatas: {', '.join(duplicates)}", mandatory=True))

    locked_prod_keys = {k for k, v in prod.items() if bool(v.get("is_shown_once", False))}
    readable_prod_values = normalize_legacy_aliases(
        {
            k: str(v.get("value") or "")
            for k, v in prod.items()
            if k not in locked_prod_keys and v.get("value") is not None
        }
    )

    # Regra unificada + Política obrigatória de produção (`FINAL-04`):
    # APP_ENV=development/test nunca relaxa HTTPS/ClamAV/montagem dedicada no Coolify
    unified_errors = validate_env_bundle(
        readable_prod_values,
        sch,
        locked_remote_keys=locked_prod_keys,
        strict_https=True,
        enforce_production_policy=True,
    )
    if unified_errors:
        items.append(
            PreflightItem(
                "FAIL",
                "Regras declarativas e dependências condicionais",
                "; ".join(unified_errors),
                mandatory=True,
            )
        )
    else:
        items.append(
            PreflightItem(
                "PASS",
                "Regras declarativas e dependências condicionais",
                "Variáveis legíveis conformes com o schema único e regras condicionais (OIDC/OpenBao/Backup/Crypto/SurrealDB).",
            )
        )

    buildtime_leaks: list[str] = []
    runtime_issues: list[str] = []
    lock_warnings: list[str] = []
    locked_secret_count = 0
    readable_secret_count = 0
    seen_secret_vals: dict[str, str] = {}
    secret_issues: list[str] = []

    for sec_name in INDEPENDENT_CREDENTIAL_NAMES:
        env_obj = prod.get(sec_name)
        if not env_obj:
            continue
        if bool(env_obj.get("is_buildtime", True)):
            buildtime_leaks.append(sec_name)
        if not bool(env_obj.get("is_runtime", False)) or not bool(env_obj.get("is_literal", False)):
            runtime_issues.append(sec_name)
        if bool(env_obj.get("is_shown_once", False)):
            locked_secret_count += 1
            continue
        readable_secret_count += 1
        lock_warnings.append(sec_name)
        val = str(env_obj.get("value") or "").strip()
        if len(val) < 16:
            secret_issues.append(f"{sec_name} (<16 chars)")
        elif val in seen_secret_vals:
            secret_issues.append(f"{sec_name}=={seen_secret_vals[val]}")
        else:
            seen_secret_vals[val] = sec_name

    for name, spec in variables.items():
        if not spec.get("coolify_managed") or name not in prod:
            continue
        env_obj = prod[name]
        if bool(env_obj.get("is_buildtime", False)) != bool(spec.get("is_buildtime", False)):
            if name not in buildtime_leaks:
                buildtime_leaks.append(name)
        if not bool(env_obj.get("is_runtime", True)) or not bool(env_obj.get("is_literal", True)):
            if name not in runtime_issues:
                runtime_issues.append(name)

    if secret_issues:
        items.append(PreflightItem("FAIL", "Segredos independentes", ", ".join(secret_issues), mandatory=True))
    elif locked_secret_count > 0:
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Segredos independentes (valores bloqueados na API)",
                f"{readable_secret_count}/{len(INDEPENDENT_CREDENTIAL_NAMES)} legíveis validados como distintos; "
                f"{locked_secret_count} protegidos por is_shown_once=true (valores não legíveis via GET /envs — "
                "confirmar independência contra arquivo protegido local).",
            )
        )
    else:
        items.append(PreflightItem("PASS", "Segredos independentes", "Todos os 11 segredos legíveis possuem >=16 chars e valores distintos."))

    sync_errors = validate_schema_sync(repo_root)
    if buildtime_leaks or sync_errors:
        detail = ", ".join(sorted(set(buildtime_leaks))) if buildtime_leaks else "; ".join(sync_errors)
        items.append(PreflightItem("FAIL", "Segredos excluídos do build", detail, mandatory=True))
    else:
        items.append(PreflightItem("PASS", "Segredos excluídos do build", "is_buildtime=false verificado em todos os segredos e Dockerfiles."))

    if lock_warnings:
        items.append(
            PreflightItem(
                "WARN",
                "Bloqueio is_shown_once nos segredos",
                f"Segredos legíveis na API (is_shown_once=false): {', '.join(sorted(lock_warnings))}.",
            )
        )

    items.append(
        PreflightItem(
            "FAIL" if runtime_issues else "PASS",
            "Runtime e literal habilitados",
            f"Ajustar flags: {', '.join(sorted(runtime_issues))}" if runtime_issues else "is_runtime=true e is_literal=true conformes.",
            mandatory=bool(runtime_issues),
        )
    )

    web_port_val = str(readable_prod_values.get("WEB_PORT") or "3010").strip()
    port_in_range = web_port_val.isdigit() and 1024 <= int(web_port_val) <= 65535
    ports_exposes = str(_extract_app_setting(application, "ports_exposes") or "")
    exposed_list = [p.strip() for p in ports_exposes.split(",") if p.strip()] if ports_exposes else []
    port_matches = port_in_range and (not exposed_list or web_port_val in exposed_list)
    items.append(
        PreflightItem(
            "PASS" if port_matches else "FAIL",
            f"Porta interna bucketows-web ({web_port_val})",
            f"WEB_PORT={web_port_val!r}, ports_exposes={ports_exposes!r} (faixa permitida 1024-65535)",
            mandatory=True,
        )
    )

    preview_enabled = _extract_app_setting(application, "is_preview_deployments_enabled")
    preview_violations, preview_warnings = _detect_preview_isolation_issues(
        prod, preview, readable_prod_values
    )
    if preview_enabled is True or preview_violations:
        detail = "; ".join((["is_preview_deployments_enabled=true"] if preview_enabled is True else []) + preview_violations)
        items.append(PreflightItem("FAIL", "Preview desabilitado e isolado", detail, mandatory=True))
    elif preview_enabled is None:
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Preview desabilitado e isolado",
                "Propriedade is_preview_deployments_enabled ausente da resposta da API; confirme manualmente no painel do Coolify."
                + (f" ({'; '.join(preview_warnings)})" if preview_warnings else ""),
                mandatory=True,
            )
        )
    elif preview_warnings:
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Isolamento de variáveis Preview",
                "; ".join(preview_warnings) + " (verificar no painel que Preview não herda valores de Production).",
                mandatory=True,
            )
        )
    else:
        items.append(PreflightItem("PASS", "Preview desabilitado e isolado", "is_preview_deployments_enabled=false confirmado e sem variáveis sensíveis em Preview."))

    auto_deploy = _extract_app_setting(application, "is_auto_deploy_enabled")
    if auto_deploy is False:
        items.append(PreflightItem("PASS", "Auto Deploy desabilitado", "is_auto_deploy_enabled=False", mandatory=True))
    elif "is_auto_deploy_enabled" in unsupported:
        items.append(
            PreflightItem(
                "UNSUPPORTED",
                "Auto Deploy desabilitado",
                f"{unsupported['is_auto_deploy_enabled']} (atual={auto_deploy!r}; desabilite manualmente no painel do Coolify antes do deploy).",
                mandatory=True,
            )
        )
    elif auto_deploy is None:
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Auto Deploy desabilitado",
                "is_auto_deploy_enabled ausente na resposta da API; confirme desativação manual no painel.",
                mandatory=True,
            )
        )
    else:
        items.append(
            PreflightItem(
                "FAIL",
                "Auto Deploy desabilitado",
                f"is_auto_deploy_enabled={auto_deploy!r} (obrigatório false).",
                mandatory=True,
            )
        )

    redact_logs = _extract_app_setting(application, "redact_all_env_values_in_logs")
    if "redact_all_env_values_in_logs" in unsupported and redact_logs is not True:
        items.append(
            PreflightItem(
                "UNSUPPORTED",
                "Mascaramento de env nos logs",
                unsupported["redact_all_env_values_in_logs"] + " (recomendado ativar manualmente no painel).",
                mandatory=False,
            )
        )
    elif redact_logs is None:
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Environment values in logs ocultos",
                "redact_all_env_values_in_logs omitido pela API Coolify; confirme manualmente no painel.",
            )
        )
    else:
        items.append(
            PreflightItem(
                "PASS" if redact_logs is True else "WARN",
                "Environment values in logs ocultos",
                f"redact_all_env_values_in_logs={redact_logs!r}",
            )
        )

    fqdn_val = str(_extract_app_setting(application, "fqdn") or "").strip()
    if fqdn_val:
        if fqdn_val.lower().startswith("http://"):
            items.append(
                PreflightItem("FAIL", "Domínio HTTPS no Coolify", f"fqdn={fqdn_val!r} usa http:// em produção.", mandatory=True)
            )
        else:
            items.append(PreflightItem("PASS", "Domínio configurado no Coolify", f"fqdn={fqdn_val}"))
    else:
        items.append(
            PreflightItem("NOT VERIFIED", "Domínio configurado no Coolify", "fqdn ausente da resposta da API; conferir proxy/domínio no painel.")
        )

    flash_val = str(readable_prod_values.get("OLLAMA_FLASH_ATTENTION") or "").strip()
    if hardware_profile == "cpu" and flash_val == "1":
        items.append(
            PreflightItem(
                "FAIL",
                "Perfil de hardware Coolify (CPU)",
                "OLLAMA_FLASH_ATTENTION='1' divergente do perfil CPU (esperado '0' com /compose.coolify.cpu.yml).",
                mandatory=True,
            )
        )

    connect_net = _extract_app_setting(application, "connect_to_docker_network")
    if connect_net is False:
        items.append(
            PreflightItem(
                "PASS",
                "Connect to Predefined Network desabilitado (connect_to_docker_network)",
                "connect_to_docker_network=False",
                mandatory=True,
            )
        )
    elif "connect_to_docker_network" in unsupported:
        items.append(
            PreflightItem(
                "UNSUPPORTED",
                "Connect to Predefined Network desabilitado (connect_to_docker_network)",
                unsupported["connect_to_docker_network"] + f" (atual={connect_net!r}; desabilite no painel).",
                mandatory=True,
            )
        )
    elif connect_net is None:
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Connect to Predefined Network desabilitado (connect_to_docker_network)",
                "connect_to_docker_network ausente na resposta da API; confirme no painel.",
                mandatory=True,
            )
        )
    else:
        items.append(
            PreflightItem(
                "FAIL",
                "Connect to Predefined Network desabilitado (connect_to_docker_network)",
                f"connect_to_docker_network={connect_net!r}",
                mandatory=True,
            )
        )

    storage_root_val = str(readable_prod_values.get("STORAGE_HOST_ROOT") or "").strip()
    req_ded_val = str(readable_prod_values.get("REQUIRE_DEDICATED_MOUNT") or "true").strip().lower()
    exp_id_val = str(readable_prod_values.get("EXPECTED_STORAGE_ID") or "").strip()
    storage_cfg_ok = bool(storage_root_val) and (req_ded_val == "true") and bool(exp_id_val)
    items.append(
        PreflightItem(
            "PASS" if storage_cfg_ok else "FAIL",
            "Storage configurado no Coolify",
            f"STORAGE_HOST_ROOT={storage_root_val or '<ausente>'}, REQUIRE_DEDICATED_MOUNT={req_ded_val}, EXPECTED_STORAGE_ID={'<definido>' if exp_id_val else '<ausente>'}",
            mandatory=not storage_cfg_ok,
        )
    )

    secret_provider = str(readable_prod_values.get("SECRET_PROVIDER") or "environment").strip().lower()
    if secret_provider == "openbao":
        items.append(
            PreflightItem(
                "WARN",
                "Provedor OpenBao externo em topologia isolada (FINAL-05)",
                "Experimental/pendente de homologação: bucketows-api/worker/transcriber participam apenas de redes Docker internal:true sem rota direta para internet externa; não ative Connect to Predefined Network para contornar.",
            )
        )

    items.append(
        PreflightItem(
            "NOT VERIFIED",
            "Identidade física e montagem no servidor host",
            "Requer verificação direta no servidor alvo (.bucketows-storage-identity e dispositivo dedicado fora de '/').",
        )
    )
    items.append(
        PreflightItem(
            "WARN",
            "Certificado HTTPS e domínio único em bucketows-web",
            f"Validar no Traefik/Coolify que somente bucketows-web está publicado na porta {web_port_val} com TLS válido.",
        )
    )
    trusted_ips = str(readable_prod_values.get("TRUSTED_PROXY_IPS") or "127.0.0.1/32").strip()
    items.append(
        PreflightItem(
            "WARN" if trusted_ips in ("127.0.0.1/32", "") else "NOT VERIFIED",
            "IP confiável do proxy requer validação",
            f"TRUSTED_PROXY_IPS={trusted_ips!r} — confirmar CIDR real do proxy no servidor.",
        )
    )
    backup_enabled = str(readable_prod_values.get("BACKUP_ENABLED") or "false").strip().lower()
    items.append(
        PreflightItem(
            "WARN",
            "Backup periódico e destino independente 3-2-1",
            f"BACKUP_ENABLED={backup_enabled}; habilitar BACKUP_ENABLED=true somente após homologar repositório Restic e restore.",
        )
    )

    for key, reason in sorted(unsupported.items()):
        if key not in ("is_auto_deploy_enabled", "redact_all_env_values_in_logs", "connect_to_docker_network"):
            items.append(PreflightItem("UNSUPPORTED", f"Propriedade '{key}' via API", reason))

    return items


def format_plan_summary(plan: CoolifyPlan, schema: dict[str, Any]) -> str:
    lines = [
        "",
        f"=== PLANO COOLIFY ({plan.mode}) — {plan.app_name} [{plan.app_uuid}] ===",
    ]
    if plan.app_identity:
        lines.append(
            "Identidade do alvo: "
            f"name={plan.app_identity.get('name')!r}, "
            f"repo={plan.app_identity.get('git_repository') or '<não informado>'!r}, "
            f"branch={plan.app_identity.get('git_branch')!r}, "
            f"build_pack={plan.app_identity.get('build_pack')!r}, "
            f"compose={plan.app_identity.get('docker_compose_location')!r}"
        )
    for warn in plan.identity_warnings:
        lines.append(f"[AVISO IDENTIDADE] {warn}")

    if plan.env_actions:
        lines.append(f"Variáveis a criar/atualizar ({len(plan.env_actions)}):")
        for act in plan.env_actions:
            val_preview = (
                mask_secret_value(act.key, act.payload.get("value"), schema)
                if "value" in act.payload
                else "<preservado>"
            )
            lines.append(f"  - [{act.operation}] {act.key}={val_preview} ({act.reason})")
    else:
        lines.append("Variáveis: nenhuma alteração necessária.")

    if plan.app_updates:
        lines.append(f"Propriedades da aplicação a ajustar ({len(plan.app_updates)}):")
        for prop, reason in sorted(plan.app_update_reasons.items()):
            lines.append(f"  - {prop}: {reason}")
    else:
        lines.append("Propriedades da aplicação: conformes.")

    if plan.locked_preserved_keys:
        lines.append(f"Segredos trancados preservados ({len(plan.locked_preserved_keys)}): {', '.join(plan.locked_preserved_keys)}")
    if plan.secret_conflicts:
        lines.append(f"[AVISO CONFLITO] {'; '.join(plan.secret_conflicts)}")
    if plan.recoverable_empty_secrets:
        lines.append(
            "[RECUPERAÇÃO PENDENTE] Segredos vazios no Coolify com valor no arquivo local "
            f"(use --recover-empty-secrets): {', '.join(plan.recoverable_empty_secrets)}"
        )
    if plan.unknown_existing_keys:
        lines.append(f"Variáveis externas ao schema preservadas ({len(plan.unknown_existing_keys)}): {', '.join(plan.unknown_existing_keys)}")
    if plan.duplicate_keys:
        lines.append(f"[ALERTA] Chaves duplicadas no Coolify: {', '.join(plan.duplicate_keys)}")
    if plan.preview_warnings:
        lines.append(f"[AVISO PREVIEW] {'; '.join(plan.preview_warnings)}")
    if plan.preview_violations:
        lines.append(f"[BLOQUEIO] Contaminação Production/Preview: {'; '.join(plan.preview_violations)}")
    if plan.validation_errors:
        lines.append(f"[ALERTA VALIDAÇÃO] {'; '.join(plan.validation_errors)}")
    lines.append("")
    return "\n".join(lines)
