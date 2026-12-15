"""Assistente oficial BucketOWS de provisionamento, recuperação, plano/aplicação e preflight no Coolify."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES  # noqa: E402
from scripts.coolify.client import (  # noqa: E402
    CoolifyClient,
    CoolifyClientError,
    CoolifyValidationError,
    load_coolify_token,
)
from scripts.coolify.generate_env import (  # noqa: E402
    EnvValidationError,
    ExistingSecretMissingError,
    build_env_bundle,
    mask_value,
    render_developer_view,
    validate_env_bundle,
    write_protected_env_file,
)
from scripts.coolify.schema import (  # noqa: E402
    load_application_defaults,
    load_variables_schema,
    parse_env_file_vars,
    validate_schema_sync,
)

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


@dataclass
class EnvAction:
    key: str
    operation: str  # "create" | "update_flags" | "update_value_and_flags"
    is_secret: bool
    is_locked_remote: bool
    payload: dict[str, Any]
    reason: str


@dataclass
class PreflightItem:
    status: str  # "PASS" | "WARN" | "FAIL" | "NOT VERIFIED" | "UNSUPPORTED"
    label: str
    detail: str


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


def resolve_application(client: CoolifyClient, *, app_uuid: str | None = None, app_name: str | None = None) -> dict[str, Any]:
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
            issues.append(
                f"Variável de Preview '{key}' duplica chave sensível/exclusiva de Production."
            )
        elif val and val in prod_secret_vals:
            issues.append(
                f"Variável de Preview '{key}' reutiliza o mesmo valor secreto de Production."
            )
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

    # Importa valores remotos não trancados e combina com arquivo local opcional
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
                # Variável opcional vazia e ausente: não cria ruído desnecessário se opcional vazia,
                # exceto quando o schema define explicitamente um default não vazio ou override.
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

        # Regra de preservação: NUNCA sobrescrever segredo existente sem override explícito do operador!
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
            # Fallback unitário se endpoint bulk não estiver disponível ou falhar em lote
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


def run_preflight(
    *,
    application: dict[str, Any],
    remote_envs: list[dict[str, Any]],
    schema: dict[str, Any] | None = None,
    app_defaults: dict[str, Any] | None = None,
    repo_root: Path | None = None,
    unsupported_app_fields: dict[str, str] | None = None,
) -> list[PreflightItem]:
    """Executa verificações objetivas pós-aplicação classificando PASS/WARN/FAIL/NOT VERIFIED/UNSUPPORTED."""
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

    # Segredos independentes e exclusão de buildtime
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

    # Checa também demais variáveis gerenciadas quanto a runtime/literal/buildtime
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

    # Itens que dependem do host Linux / Traefik / homologação operacional (NUNCA forjar PASS via API!)
    items.append(
        PreflightItem(
            "NOT VERIFIED",
            "Identidade física e montagem XFS no servidor host",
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
            f"TRUSTED_PROXY_IPS={trusted_ips!r} — confirmar CIDR real do Traefik no servidor.",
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


def format_preflight_report(items: list[PreflightItem]) -> tuple[str, int]:
    """Formata relatório preflight e calcula código de saída (1 se houver qualquer FAIL)."""
    lines = ["", "BUCKETOWS — COOLIFY PREFLIGHT", ""]
    has_fail = False
    for it in items:
        if it.status == "FAIL":
            has_fail = True
        tag = f"[{it.status}]"
        lines.append(f"{tag:<14} {it.label} — {it.detail}")
    lines.append("")
    if has_fail:
        lines.append("Resultado: NOT READY (corrija os itens [FAIL] antes do deploy)")
        return "\n".join(lines), 1
    lines.append("Resultado: READY FOR CONTROLLED DEPLOYMENT (confirme avisos [WARN]/[NOT VERIFIED] no host/painel)")
    return "\n".join(lines), 0


def format_plan_summary(plan: CoolifyPlan, schema: dict[str, Any]) -> str:
    lines = [
        "",
        f"=== PLANO COOLIFY ({plan.mode}) — {plan.app_name} [{plan.app_uuid}] ===",
    ]
    if plan.env_actions:
        lines.append(f"Variáveis a criar/atualizar ({len(plan.env_actions)}):")
        for act in plan.env_actions:
            val_preview = (
                mask_value(act.key, act.payload.get("value"), schema)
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


def _prompt_with_default(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"{label}{suffix}: ").strip()
    return raw if raw else default


def _load_local_overrides(args: argparse.Namespace) -> tuple[dict[str, str], dict[str, str]]:
    local_import: dict[str, str] = {}
    config_file = getattr(args, "config_file", None)
    if config_file:
        path = Path(config_file)
        if not path.is_file():
            raise FileNotFoundError(f"Arquivo de configuração local não encontrado: {path}")
        if path.suffix.lower() == ".json":
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                local_import = {str(k): str(v) for k, v in loaded.items() if v is not None}
        else:
            local_import = parse_env_file_vars(path)

    overrides: dict[str, str] = {}
    mapping = {
        "base_url": "APP_BASE_URL",
        "storage_root": "STORAGE_HOST_ROOT",
        "expected_storage_id": "EXPECTED_STORAGE_ID",
        "web_port": "WEB_PORT",
        "chat_model": "DEFAULT_CHAT_MODEL",
        "embedding_model": "DEFAULT_EMBEDDING_MODEL",
        "whisper_model": "WHISPER_MODEL",
        "trusted_proxy_ips": "TRUSTED_PROXY_IPS",
    }
    for attr, env_key in mapping.items():
        val = getattr(args, attr, None)
        if val is not None and str(val) != "":
            overrides[env_key] = str(val)
    return local_import, overrides


def _make_client(args: argparse.Namespace, *, interactive: bool) -> CoolifyClient:
    token_file = Path(args.token_file) if getattr(args, "token_file", None) else None
    token = load_coolify_token(token_file=token_file, interactive=interactive)
    return CoolifyClient(
        args.coolify_url,
        token,
        allow_insecure_http=bool(getattr(args, "allow_insecure_http", False)),
        ca_bundle=Path(args.ca_bundle) if getattr(args, "ca_bundle", None) else None,
    )


def _cmd_generate(args: argparse.Namespace) -> int:
    schema = load_variables_schema(REPO_ROOT)
    local_import, overrides = _load_local_overrides(args)

    if not getattr(args, "non_interactive", False):
        if "APP_BASE_URL" not in overrides and not local_import.get("APP_BASE_URL"):
            overrides["APP_BASE_URL"] = _prompt_with_default("Domínio/URL HTTPS da aplicação (APP_BASE_URL)", "https://bucket.example.com")
        if "STORAGE_HOST_ROOT" not in overrides and not local_import.get("STORAGE_HOST_ROOT"):
            overrides["STORAGE_HOST_ROOT"] = _prompt_with_default("Diretório persistente no host", "/mnt/storage-dockers/SISTEMAS/bucketows")
        if "EXPECTED_STORAGE_ID" not in overrides and not local_import.get("EXPECTED_STORAGE_ID"):
            overrides["EXPECTED_STORAGE_ID"] = _prompt_with_default("Identidade física do disco (EXPECTED_STORAGE_ID)")
        if "WEB_PORT" not in overrides and not local_import.get("WEB_PORT"):
            overrides["WEB_PORT"] = _prompt_with_default("Porta interna do frontend", "3010")
        if "DEFAULT_CHAT_MODEL" not in overrides and not local_import.get("DEFAULT_CHAT_MODEL"):
            overrides["DEFAULT_CHAT_MODEL"] = _prompt_with_default("Modelo chat Ollama", "gemma4:e2b-it-qat")
        if "DEFAULT_EMBEDDING_MODEL" not in overrides and not local_import.get("DEFAULT_EMBEDDING_MODEL"):
            overrides["DEFAULT_EMBEDDING_MODEL"] = _prompt_with_default("Modelo embeddings Ollama", "embeddinggemma")
        if "WHISPER_MODEL" not in overrides and not local_import.get("WHISPER_MODEL"):
            overrides["WHISPER_MODEL"] = _prompt_with_default("Modelo Faster Whisper", "small")

    bundle, meta = build_env_bundle(
        mode=args.mode,
        existing_values=local_import,
        overrides=overrides,
        schema=schema,
    )
    errors = validate_env_bundle(bundle, schema, strict_https=not getattr(args, "allow_http_base_url", False))
    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    dev_text = render_developer_view(bundle, schema)
    if args.output:
        out_path = Path(args.output)
        write_protected_env_file(out_path, dev_text)
        print(
            f"[OK] Configuração Developer View ({args.mode}) gravada em '{out_path}' "
            f"(gerados={len(meta['generated_keys'])}, preservados={len(meta['preserved_keys'])})."
        )
        print("AVISO DE SEGURANÇA: o arquivo exportado contém credenciais reais. Nunca comite no Git.", file=sys.stderr)
    else:
        print(dev_text)
    return 0


def _cmd_plan_apply_verify(args: argparse.Namespace, action: str) -> int:
    schema = load_variables_schema(REPO_ROOT)
    app_defaults = load_application_defaults(REPO_ROOT)
    local_import, overrides = _load_local_overrides(args)
    interactive = not getattr(args, "non_interactive", False)

    with _make_client(args, interactive=interactive) as client:
        app = resolve_application(client, app_uuid=args.app_uuid, app_name=args.app_name)
        envs = client.list_envs(str(app["uuid"]))

        if action == "verify":
            items = run_preflight(
                application=app,
                remote_envs=envs,
                schema=schema,
                app_defaults=app_defaults,
                repo_root=REPO_ROOT,
            )
            report, code = format_preflight_report(items)
            print(report)
            return code

        mode = getattr(args, "mode", "recover")
        plan = build_plan(
            application=app,
            remote_envs=envs,
            mode=mode,
            overrides=overrides,
            local_import=local_import,
            schema=schema,
            app_defaults=app_defaults,
            allow_generate_missing_secrets_on_update=bool(getattr(args, "generate_missing", False)),
        )
        print(format_plan_summary(plan, schema))

        if plan.validation_errors:
            print("Abortando: corrija os erros de validação acima antes de prosseguir.", file=sys.stderr)
            return 1
        if plan.preview_violations:
            print("Abortando: violação de isolamento Production vs Preview detectada.", file=sys.stderr)
            return 1

        if action == "plan":
            return 0

        if getattr(args, "dry_run", False):
            print("[DRY-RUN] Nenhuma alteração enviada à API do Coolify.")
            return 0

        if not plan.has_changes:
            print("Nenhuma alteração pendente no Coolify.")
        else:
            if not getattr(args, "yes", False):
                confirm = input("Digite APLICAR para confirmar as alterações acima no Coolify (sem deploy automático): ").strip()
                if confirm != "APLICAR":
                    print("Operação cancelada pelo operador.")
                    return 1
            res = apply_plan(client, plan, dry_run=False)
            print(
                f"[APLICADO] Variáveis atualizadas/criadas: {res['envs_applied']}; "
                f"propriedades ajustadas: {', '.join(res['app_fields_applied']) or 'nenhuma'}."
            )

        # Reconsulta estado efetivo para confirmação objetiva
        fresh_app = client.get_application(plan.app_uuid)
        fresh_envs = client.list_envs(plan.app_uuid)
        items = run_preflight(
            application=fresh_app,
            remote_envs=fresh_envs,
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
            unsupported_app_fields=plan.unsupported_app_fields,
        )
        report, code = format_preflight_report(items)
        print(report)
        return code


def _run_interactive_menu() -> int:
    print("\nBUCKETOWS — COOLIFY CONFIGURATION ASSISTANT\n")
    print("1. Configurar nova instalação")
    print("2. Recuperar implantação interrompida")
    print("3. Atualizar configuração existente")
    print("4. Gerar bloco para Developer View")
    print("5. Auditar configuração existente")
    print("6. Sair\n")

    choice = input("Escolha uma opção [1-6]: ").strip()
    if choice == "6":
        return 0
    if choice in ("1", "4"):
        mode = "new" if choice == "1" else _prompt_with_default("Modo (new|recover|update)", "new")
        out = _prompt_with_default("Arquivo protegido de saída (ex: .coolify.local.env; vazio = stdout)", ".coolify.local.env")
        ns = argparse.Namespace(
            mode=mode,
            output=out or None,
            config_file=None,
            base_url=None,
            storage_root=None,
            expected_storage_id=None,
            web_port=None,
            chat_model=None,
            embedding_model=None,
            whisper_model=None,
            trusted_proxy_ips=None,
            non_interactive=False,
            allow_http_base_url=False,
        )
        return _cmd_generate(ns)

    if choice in ("2", "3", "5"):
        coolify_url = _prompt_with_default("URL do Coolify (HTTPS)", "https://coolify.example.com")
        app_uuid = _prompt_with_default("UUID da aplicação no Coolify (ou vazio para buscar por nome)")
        app_name = "" if app_uuid else _prompt_with_default("Nome da aplicação no Coolify", "bucketows-prod")
        cfg = _prompt_with_default("Arquivo local com valores/segredos existentes (opcional)")
        allow_gen = choice == "2" and _prompt_with_default("Gerar apenas segredos ainda ausentes na aplicação? (s/N)", "n").lower() == "s"
        action = "verify" if choice == "5" else "apply"
        mode = "recover" if choice == "2" else "update"
        ns = argparse.Namespace(
            coolify_url=coolify_url,
            app_uuid=app_uuid or None,
            app_name=app_name or None,
            config_file=cfg or None,
            token_file=None,
            allow_insecure_http=False,
            ca_bundle=None,
            mode=mode,
            dry_run=False,
            yes=False,
            generate_missing=allow_gen,
            non_interactive=False,
            base_url=None,
            storage_root=None,
            expected_storage_id=None,
            web_port=None,
            chat_model=None,
            embedding_model=None,
            whisper_model=None,
            trusted_proxy_ips=None,
        )
        return _cmd_plan_apply_verify(ns, action)

    print("Opção inválida.", file=sys.stderr)
    return 1


def _add_common_value_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--config-file", help="Arquivo local .env ou .json para importar valores existentes.")
    sub.add_argument("--base-url", help="URL HTTPS pública (APP_BASE_URL).")
    sub.add_argument("--storage-root", help="Caminho físico persistente no host (STORAGE_HOST_ROOT).")
    sub.add_argument("--expected-storage-id", help="Identificador físico EXPECTED_STORAGE_ID.")
    sub.add_argument("--web-port", type=int, help="Porta interna do bucketows-web (padrão 3010).")
    sub.add_argument("--chat-model", help="Modelo padrão de chat Ollama.")
    sub.add_argument("--embedding-model", help="Modelo padrão de embeddings Ollama.")
    sub.add_argument("--whisper-model", help="Modelo padrão Faster Whisper.")
    sub.add_argument("--trusted-proxy-ips", help="CIDR/IP exato do Traefik/proxy reverso.")
    sub.add_argument("--non-interactive", action="store_true", help="Não solicita entradas interativas.")


def _add_api_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--coolify-url", required=True, help="URL base da instância Coolify (ex: https://coolify.example.com).")
    sub.add_argument("--app-uuid", help="UUID da aplicação no Coolify.")
    sub.add_argument("--app-name", help="Nome da aplicação no Coolify (caso não informe --app-uuid).")
    sub.add_argument("--token-file", help="Arquivo protegido com token Bearer (recomendado chmod 600).")
    sub.add_argument("--allow-insecure-http", action="store_true", help="Permite http:// interno explicitamente (não recomendado).")
    sub.add_argument("--ca-bundle", help="Caminho de CA privada para validar certificado HTTPS do Coolify.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="BucketOWS — Assistente declarativo e automatizado para Coolify (COOLIFY-OPS-02)."
    )
    subparsers = parser.add_subparsers(dest="subcommand")

    gen_p = subparsers.add_parser("generate", help="Gera segredos e bloco para Developer View do Coolify.")
    gen_p.add_argument("--mode", choices=["new", "recover", "update"], default="new")
    gen_p.add_argument("--output", help="Grava em arquivo protegido local (ex: .coolify.local.env).")
    gen_p.add_argument("--allow-http-base-url", action="store_true", help="Permite APP_BASE_URL http:// em laboratório.")
    _add_common_value_args(gen_p)

    for cmd in ("plan", "apply", "verify", "preflight"):
        p = subparsers.add_parser(cmd, help=f"Executa '{cmd}' na API oficial do Coolify.")
        _add_api_args(p)
        _add_common_value_args(p)
        if cmd in ("plan", "apply"):
            p.add_argument("--mode", choices=["new", "recover", "update"], default="recover")
            p.add_argument("--dry-run", action="store_true", help="Simula sem enviar POST/PATCH.")
            p.add_argument("--yes", action="store_true", help="Confirma aplicação sem prompt interativo.")
            p.add_argument(
                "--generate-missing",
                action="store_true",
                help="Gera apenas segredos ausentes (nunca sobrescreve existentes).",
            )

    args = parser.parse_args(argv)
    try:
        if args.subcommand is None:
            return _run_interactive_menu()
        if args.subcommand == "generate":
            return _cmd_generate(args)
        if args.subcommand in ("plan", "apply"):
            return _cmd_plan_apply_verify(args, args.subcommand)
        if args.subcommand in ("verify", "preflight"):
            return _cmd_plan_apply_verify(args, "verify")
    except (CoolifyClientError, EnvValidationError, ExistingSecretMissingError, FileNotFoundError) as exc:
        print(f"ERRO COOLIFY-OPS: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
