"""Adaptador opcional para Coolify (Developer View, API v1 e verificação de compatibilidade)."""

from __future__ import annotations

import getpass
import os
import stat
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
            formatted = format_env_value(val)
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
    env_actions: list[EnvAction] = field(default_factory=list)
    app_updates: dict[str, Any] = field(default_factory=dict)
    app_update_reasons: dict[str, str] = field(default_factory=dict)
    unknown_existing_keys: list[str] = field(default_factory=list)
    duplicate_keys: list[str] = field(default_factory=list)
    preview_violations: list[str] = field(default_factory=list)
    locked_preserved_keys: list[str] = field(default_factory=list)
    validation_errors: list[str] = field(default_factory=list)
    unsupported_app_fields: dict[str, str] = field(default_factory=dict)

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
) -> list[str]:
    issues: list[str] = []
    prod_secret_vals = {
        str(bundle.get(k) or prod.get(k, {}).get("value") or "").strip()
        for k in INDEPENDENT_CREDENTIAL_NAMES
    }
    prod_secret_vals.discard("")

    for key, env_obj in sorted(preview.items()):
        val = str(env_obj.get("value") or "").strip()
        if key in PREVIEW_FORBIDDEN_KEYS:
            issues.append(f"Variável de Preview '{key}' duplica chave sensível/exclusiva de Production.")
        elif val and val in prod_secret_vals:
            issues.append(f"Variável de Preview '{key}' reutiliza o mesmo valor secreto de Production.")
    return issues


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
) -> CoolifyPlan:
    """Planeja alterações idempotentes no Coolify preservando segredos existentes."""
    sch = schema or load_variables_schema()
    app_def = app_defaults or load_application_defaults()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}

    prod, preview, duplicates = _index_remote_envs(remote_envs)
    locked_remote_keys = {k for k, v in prod.items() if bool(v.get("is_shown_once", False))}

    existing_values: dict[str, str] = {}
    for k, env_obj in prod.items():
        if not bool(env_obj.get("is_shown_once", False)) and env_obj.get("value") is not None:
            existing_values[k] = str(env_obj["value"])
    for lk, lv in (local_import or {}).items():
        if lv != "":
            existing_values[lk] = lv

    ovr = dict(overrides or {})
    bundle, _meta = build_env_bundle(
        mode=mode,
        existing_values=existing_values,
        locked_remote_keys=locked_remote_keys,
        overrides=ovr,
        schema=sch,
        allow_generate_missing_secrets_on_update=allow_generate_missing_secrets_on_update,
    )

    strict_https = (bundle.get("APP_ENV") or "production").strip().lower() in ("production", "prod", "staging")
    val_errors = validate_env_bundle(
        bundle,
        sch,
        locked_remote_keys=locked_remote_keys,
        strict_https=strict_https,
    )

    plan = CoolifyPlan(
        app_uuid=str(application.get("uuid") or ""),
        app_name=str(application.get("name") or ""),
        mode=mode,
        duplicate_keys=duplicates,
        preview_violations=_detect_preview_isolation_issues(prod, preview, bundle),
        validation_errors=val_errors,
    )

    for key in sorted(prod):
        if key not in variables:
            plan.unknown_existing_keys.append(key)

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

        explicit_value_change = False
        if name in ovr and ovr[name] != "":
            if cur_locked or ovr[name] != cur_val:
                explicit_value_change = True
        elif (not is_secret) and (not spec.get("preserve_existing")) and desired_val != cur_val:
            explicit_value_change = True
        elif (not is_secret) and spec.get("preserve_existing") and name in (local_import or {}) and desired_val != cur_val:
            explicit_value_change = True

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
                op = "update_value_and_flags"
                reason = ", ".join(flag_diffs + ["valor atualizado explicitamente"])
            else:
                op = "update_flags"
                reason = ", ".join(flag_diffs) + " (valor existente preservado)"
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

    policy: dict[str, Any] = app_def.get("application_settings_policy") or {}
    for prop, expected in policy.items():
        current = _extract_app_setting(application, prop)
        if current != expected:
            plan.app_updates[prop] = expected
            plan.app_update_reasons[prop] = f"{current!r} -> {expected!r}"

    return plan


def apply_plan(
    client: CoolifyClient,
    plan: CoolifyPlan,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Aplica alterações planejadas via API oficial do Coolify sem disparar deploy."""
    result: dict[str, Any] = {
        "dry_run": dry_run,
        "envs_applied": 0,
        "app_fields_applied": [],
        "unsupported_app_fields": {},
    }
    if dry_run:
        return result

    if plan.env_actions:
        items = [act.payload for act in plan.env_actions]
        try:
            client.bulk_upsert_envs(plan.app_uuid, items)
            result["envs_applied"] = len(items)
        except CoolifyClientError:
            applied = 0
            for act in plan.env_actions:
                if act.operation == "create":
                    client.create_env(plan.app_uuid, act.payload)
                else:
                    client.update_env(plan.app_uuid, act.payload)
                applied += 1
            result["envs_applied"] = applied

    if plan.app_updates:
        remaining = dict(plan.app_updates)
        while remaining:
            try:
                client.update_application(plan.app_uuid, remaining)
                result["app_fields_applied"] = sorted(remaining.keys())
                break
            except CoolifyValidationError as exc:
                rejected = set(exc.errors.keys()) if exc.errors else set()
                if not rejected:
                    raise
                progressed = False
                for key in list(rejected):
                    if key in remaining:
                        reason = ", ".join(str(x) for x in exc.errors.get(key, ["não suportado pela API"]))
                        plan.unsupported_app_fields[key] = reason
                        result["unsupported_app_fields"][key] = reason
                        remaining.pop(key)
                        progressed = True
                if not progressed:
                    raise

    return result


def run_coolify_preflight(
    *,
    application: dict[str, Any],
    remote_envs: list[dict[str, Any]],
    schema: dict[str, Any] | None = None,
    app_defaults: dict[str, Any] | None = None,
    repo_root: Path | None = None,
    unsupported_app_fields: dict[str, str] | None = None,
) -> list[PreflightItem]:
    """Executa verificações objetivas pós-aplicação no Coolify (PASS/WARN/FAIL/NOT VERIFIED/UNSUPPORTED)."""
    sch = schema or load_variables_schema(repo_root)
    app_def = app_defaults or load_application_defaults(repo_root)
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    policy: dict[str, Any] = app_def.get("application_settings_policy") or {}
    unsupported = unsupported_app_fields or {}

    items: list[PreflightItem] = []
    app_uuid = str(application.get("uuid") or "")
    app_name = str(application.get("name") or "")

    if app_uuid:
        items.append(PreflightItem("PASS", "Aplicação Coolify localizada", f"uuid={app_uuid}"))
        items.append(PreflightItem("PASS", "Identidade da aplicação confirmada", f"name={app_name or '<sem nome>'}"))
    else:
        items.append(PreflightItem("FAIL", "Aplicação Coolify localizada", "UUID da aplicação ausente."))
        return items

    branch = _extract_app_setting(application, "git_branch")
    items.append(
        PreflightItem(
            "PASS" if branch == policy.get("git_branch", "main") else "FAIL",
            "Branch de produção correta",
            f"git_branch={branch!r} (esperado {policy.get('git_branch', 'main')!r})",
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
        )
    )

    prod, preview, duplicates = _index_remote_envs(remote_envs)
    if duplicates:
        items.append(PreflightItem("FAIL", "Sem variáveis duplicadas", f"Duplicatas: {', '.join(duplicates)}"))

    missing_required = [
        name
        for name, spec in variables.items()
        if spec.get("coolify_managed") and spec.get("required") and name not in prod
    ]
    empty_unlocked_required = [
        name
        for name, spec in variables.items()
        if spec.get("coolify_managed")
        and spec.get("required")
        and name in prod
        and not bool(prod[name].get("is_shown_once", False))
        and not str(prod[name].get("value") or "").strip()
    ]
    if missing_required or empty_unlocked_required:
        detail_parts = []
        if missing_required:
            detail_parts.append(f"ausentes: {', '.join(sorted(missing_required))}")
        if empty_unlocked_required:
            detail_parts.append(f"vazias: {', '.join(sorted(empty_unlocked_required))}")
        items.append(PreflightItem("FAIL", "Variáveis obrigatórias presentes", "; ".join(detail_parts)))
    else:
        items.append(PreflightItem("PASS", "Variáveis obrigatórias presentes", "Todas as variáveis obrigatórias cadastradas."))

    secret_issues: list[str] = []
    buildtime_leaks: list[str] = []
    runtime_issues: list[str] = []
    locked_count = 0
    seen_secret_vals: dict[str, str] = {}

    for sec_name in INDEPENDENT_CREDENTIAL_NAMES:
        env_obj = prod.get(sec_name)
        if not env_obj:
            continue
        if bool(env_obj.get("is_buildtime", True)):
            buildtime_leaks.append(sec_name)
        if not bool(env_obj.get("is_runtime", False)) or not bool(env_obj.get("is_literal", False)):
            runtime_issues.append(sec_name)
        if bool(env_obj.get("is_shown_once", False)):
            locked_count += 1
            continue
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
            buildtime_leaks.append(name)
        if not bool(env_obj.get("is_runtime", True)) or not bool(env_obj.get("is_literal", True)):
            if name not in runtime_issues:
                runtime_issues.append(name)

    if secret_issues:
        items.append(PreflightItem("FAIL", "Segredos independentes", ", ".join(secret_issues)))
    elif locked_count == len(INDEPENDENT_CREDENTIAL_NAMES):
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Segredos independentes (valores bloqueados na API)",
                f"{locked_count}/{len(INDEPENDENT_CREDENTIAL_NAMES)} segredos trancados com is_shown_once=true; unicidade não é legível via GET /envs.",
            )
        )
    elif locked_count > 0:
        items.append(
            PreflightItem(
                "PASS",
                "Segredos independentes (parcialmente trancados)",
                f"{len(INDEPENDENT_CREDENTIAL_NAMES) - locked_count} legíveis validados como distintos; {locked_count} protegidos por is_shown_once=true.",
            )
        )
    else:
        items.append(PreflightItem("PASS", "Segredos independentes", "Todos os 11 segredos possuem >=16 chars e valores distintos."))

    sync_errors = validate_schema_sync(repo_root)
    if buildtime_leaks or sync_errors:
        detail = ", ".join(sorted(set(buildtime_leaks))) if buildtime_leaks else "; ".join(sync_errors)
        items.append(PreflightItem("FAIL", "Segredos excluídos do build", detail))
    else:
        items.append(PreflightItem("PASS", "Segredos excluídos do build", "is_buildtime=false verificado em todos os segredos e Dockerfiles."))

    items.append(
        PreflightItem(
            "FAIL" if runtime_issues else "PASS",
            "Runtime e literal habilitados",
            f"Ajustar flags: {', '.join(sorted(runtime_issues))}" if runtime_issues else "is_runtime=true e is_literal=true conformes.",
        )
    )

    web_port_val = str(prod.get("WEB_PORT", {}).get("value") or "3010").strip()
    ports_exposes = str(_extract_app_setting(application, "ports_exposes") or "")
    port_ok = web_port_val == "3010" and (not ports_exposes or "3010" in ports_exposes.split(","))
    items.append(
        PreflightItem(
            "PASS" if port_ok else "FAIL",
            "Porta interna 3010",
            f"WEB_PORT={web_port_val!r}, ports_exposes={ports_exposes!r}",
        )
    )

    preview_enabled = _extract_app_setting(application, "is_preview_deployments_enabled")
    preview_leaks = _detect_preview_isolation_issues(
        prod, preview, {k: str(v.get("value") or "") for k, v in prod.items()}
    )
    if preview_enabled is True or preview_leaks:
        detail = "; ".join((["is_preview_deployments_enabled=true"] if preview_enabled is True else []) + preview_leaks)
        items.append(PreflightItem("FAIL", "Preview desabilitado e isolado", detail))
    else:
        items.append(PreflightItem("PASS", "Preview desabilitado", "Preview Deployments desabilitado e sem contaminação de produção."))

    auto_deploy = _extract_app_setting(application, "is_auto_deploy_enabled")
    if "is_auto_deploy_enabled" in unsupported:
        items.append(PreflightItem("UNSUPPORTED", "Auto Deploy desabilitado", unsupported["is_auto_deploy_enabled"]))
    else:
        items.append(
            PreflightItem(
                "PASS" if auto_deploy is False else "FAIL",
                "Auto Deploy desabilitado",
                f"is_auto_deploy_enabled={auto_deploy!r}",
            )
        )

    redact_logs = _extract_app_setting(application, "redact_all_env_values_in_logs")
    if "redact_all_env_values_in_logs" in unsupported:
        items.append(PreflightItem("UNSUPPORTED", "Mascaramento de env nos logs", unsupported["redact_all_env_values_in_logs"]))
    else:
        items.append(
            PreflightItem(
                "PASS" if redact_logs is True else "WARN",
                "Environment values in logs ocultos",
                f"redact_all_env_values_in_logs={redact_logs!r}",
            )
        )

    connect_net = _extract_app_setting(application, "connect_to_docker_network")
    items.append(
        PreflightItem(
            "PASS" if connect_net is False else ("NOT VERIFIED" if connect_net is None else "FAIL"),
            "Connect to Predefined Network desabilitado",
            f"connect_to_docker_network={connect_net!r}",
        )
    )

    storage_root_val = str(prod.get("STORAGE_HOST_ROOT", {}).get("value") or "").strip()
    req_ded_val = str(prod.get("REQUIRE_DEDICATED_MOUNT", {}).get("value") or "true").strip().lower()
    exp_id_val = str(prod.get("EXPECTED_STORAGE_ID", {}).get("value") or "").strip()
    storage_cfg_ok = bool(storage_root_val) and (req_ded_val != "true" or bool(exp_id_val))
    items.append(
        PreflightItem(
            "PASS" if storage_cfg_ok else "FAIL",
            "Storage configurado no Coolify",
            f"STORAGE_HOST_ROOT={storage_root_val or '<ausente>'}, REQUIRE_DEDICATED_MOUNT={req_ded_val}, EXPECTED_STORAGE_ID={'<definido>' if exp_id_val else '<ausente>'}",
        )
    )

    items.append(
        PreflightItem(
            "NOT VERIFIED",
            "Identidade física e montagem no servidor host",
            "Requer verificação direta no servidor alvo (.bucketows-storage-identity e mountinfo).",
        )
    )
    items.append(
        PreflightItem(
            "WARN",
            "Certificado HTTPS e domínio único em bucketows-web",
            "Validar no Traefik/Coolify que somente bucketows-web está publicado na porta 3010 com TLS válido.",
        )
    )
    trusted_ips = str(prod.get("TRUSTED_PROXY_IPS", {}).get("value") or "127.0.0.1/32").strip()
    items.append(
        PreflightItem(
            "WARN" if trusted_ips in ("127.0.0.1/32", "") else "NOT VERIFIED",
            "IP confiável do proxy requer validação",
            f"TRUSTED_PROXY_IPS={trusted_ips!r} — confirmar CIDR real do proxy no servidor.",
        )
    )
    backup_enabled = str(prod.get("BACKUP_ENABLED", {}).get("value") or "false").strip().lower()
    items.append(
        PreflightItem(
            "WARN",
            "Backup periódico e destino independente 3-2-1",
            f"BACKUP_ENABLED={backup_enabled}; habilitar BACKUP_ENABLED=true somente após homologar repositório Restic e restore.",
        )
    )

    for key, reason in sorted(unsupported.items()):
        if key not in ("is_auto_deploy_enabled", "redact_all_env_values_in_logs"):
            items.append(PreflightItem("UNSUPPORTED", f"Propriedade '{key}' via API", reason))

    return items


def format_plan_summary(plan: CoolifyPlan, schema: dict[str, Any]) -> str:
    lines = [
        "",
        f"=== PLANO COOLIFY ({plan.mode}) — {plan.app_name} [{plan.app_uuid}] ===",
    ]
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
    if plan.unknown_existing_keys:
        lines.append(f"Variáveis externas ao schema preservadas ({len(plan.unknown_existing_keys)}): {', '.join(plan.unknown_existing_keys)}")
    if plan.duplicate_keys:
        lines.append(f"[ALERTA] Chaves duplicadas no Coolify: {', '.join(plan.duplicate_keys)}")
    if plan.preview_violations:
        lines.append(f"[BLOQUEIO] Contaminação Production/Preview: {'; '.join(plan.preview_violations)}")
    if plan.validation_errors:
        lines.append(f"[ALERTA VALIDAÇÃO] {'; '.join(plan.validation_errors)}")
    lines.append("")
    return "\n".join(lines)
