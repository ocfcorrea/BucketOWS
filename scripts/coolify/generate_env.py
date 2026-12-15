"""Gerador seguro de segredos e configurações Developer View para Coolify (COOLIFY-OPS-02.3)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from open_notebook.security.crypto import _validate_key_id
from open_notebook.security.secrets import (
    INDEPENDENT_CREDENTIAL_NAMES,
    INSECURE_PLACEHOLDERS,
)
from scripts.coolify.schema import load_variables_schema

HEADER_LABELS = {
    "aplicacao": "Aplicação e Rede Pública",
    "banco": "Banco de Dados (SurrealDB v2)",
    "segredos": "Segredos Independentes (Runtime Only — NUNCA marcar Build Variable)",
    "seguranca": "Segurança, Cookies, Proxies e Rotação de Chaves",
    "armazenamento": "Armazenamento Persistente (OWS / Disco Dedicado)",
    "antivirus": "Quarentena e Antivírus (ClamAV)",
    "ia_local": "IA Local e Workers (Ollama)",
    "transcricao": "Transcrição Local (Faster Whisper)",
    "privacidade": "Privacidade e Gateway de Egresso",
    "oidc": "Google OIDC (Desabilitado por Padrão)",
    "segredos_provider": "Provedor de Segredos (OpenBao)",
    "backup": "Backup Criptografado 3-2-1 (Restic)",
}


class ExistingSecretMissingError(RuntimeError):
    """Levantado quando uma recuperação/atualização não consegue obter segredos existentes."""


class EnvValidationError(ValueError):
    """Levantado quando a configuração fornecida viola o schema declarativo."""


def generate_independent_secret(existing_values: set[str] | None = None) -> str:
    """Gera segredo criptograficamente seguro (hex 64 chars) único no conjunto."""
    seen = existing_values if existing_values is not None else set()
    for _ in range(32):
        candidate = secrets.token_hex(32)
        if candidate not in seen and candidate.lower() not in INSECURE_PLACEHOLDERS:
            seen.add(candidate)
            return candidate
    raise RuntimeError("Falha ao gerar segredo único após 32 tentativas.")


def mask_value(name: str, value: str | None, schema: dict[str, Any]) -> str:
    """Mascara valores confidenciais sem vazar segredos em logs ou relatórios."""
    spec = (schema.get("variables") or {}).get(name, {})
    is_secret = bool(spec.get("secret")) or name in INDEPENDENT_CREDENTIAL_NAMES
    if value is None or value == "":
        return "<vazio>"
    if is_secret:
        return f"<oculto:{len(value)} chars>"
    return value


def _validate_single_var(name: str, value: str, spec: dict[str, Any], *, require_prod_https: bool) -> str | None:
    validation = spec.get("validation") or {}
    vtype = str(spec.get("type") or "string")
    clean = value.strip()

    if spec.get("secret") and value:
        if "\n" in value or "\r" in value:
            return f"{name}: valor multiline não permitido para variável single-line."
        if clean.lower() in INSECURE_PLACEHOLDERS:
            return f"{name}: placeholder inseguro rejeitado."

    if not clean:
        if spec.get("required"):
            return f"{name}: variável obrigatória sem valor definido."
        return None

    min_len = validation.get("min_length")
    if isinstance(min_len, int) and len(clean) < min_len:
        return f"{name}: exige ao menos {min_len} caracteres (atual={len(clean)})."

    allowed_enum = validation.get("enum")
    if isinstance(allowed_enum, list) and clean not in allowed_enum:
        return f"{name}: valor inválido {clean!r}; esperado um de {allowed_enum}."

    pattern = validation.get("pattern")
    if isinstance(pattern, str) and not re.match(pattern, clean):
        return f"{name}: formato inválido para padrão {pattern!r}."

    if vtype == "int":
        try:
            num = int(clean)
        except ValueError:
            return f"{name}: deve ser número inteiro."
        min_i = validation.get("min_int")
        max_i = validation.get("max_int")
        if isinstance(min_i, int) and num < min_i:
            return f"{name}: valor mínimo permitido é {min_i}."
        if isinstance(max_i, int) and num > max_i:
            return f"{name}: valor máximo permitido é {max_i}."

    rule = validation.get("rule")
    if rule == "https_url_in_prod":
        parsed = urlparse(clean)
        if not parsed.scheme or not parsed.netloc:
            return f"{name}: URL inválida ({clean!r})."
        if require_prod_https and parsed.scheme.lower() != "https":
            return f"{name}: em produção recomenda-se/exige-se esquema https:// (encontrado {parsed.scheme}://)."

    if rule == "no_wildcard_proxy":
        tokens = [t.strip() for t in clean.split(",") if t.strip()]
        if not tokens:
            return f"{name}: não pode ser vazio quando informado."
        for tok in tokens:
            if tok in ("*", "0.0.0.0/0", "::/0"):
                return f"{name}: wildcard '{tok}' proibido por segurança."
            if name == "TRUSTED_PROXY_IPS":
                try:
                    ipaddress.ip_network(tok, strict=False)
                except ValueError:
                    return f"{name}: IP/CIDR inválido ({tok!r})."

    if rule == "no_colon_or_space_in_key_id":
        try:
            _validate_key_id(clean, name)
        except Exception as exc:
            return f"{name}: {exc}"

    return None


def validate_env_bundle(
    values: dict[str, str],
    schema: dict[str, Any],
    *,
    locked_remote_keys: set[str] | None = None,
    strict_https: bool = True,
) -> list[str]:
    """Valida completude, independência dos 11 segredos e regras condicionais."""
    errors: list[str] = []
    variables: dict[str, dict[str, Any]] = schema.get("variables") or {}
    locked = locked_remote_keys or set()

    app_env = (values.get("APP_ENV") or "production").strip().lower()
    require_https = strict_https and app_env in ("production", "prod", "staging")

    for name, spec in variables.items():
        if not spec.get("coolify_managed"):
            continue
        val = values.get(name, "")
        if not val and name in locked:
            continue
        err = _validate_single_var(name, val, spec, require_prod_https=require_https)
        if err:
            errors.append(err)

    # Regra estrita de independência dos 11 segredos
    seen_secrets: dict[str, str] = {}
    for sec_name in schema.get("independent_secret_group") or INDEPENDENT_CREDENTIAL_NAMES:
        val = values.get(sec_name, "")
        if not val:
            if sec_name not in locked:
                errors.append(f"Segredo obrigatório '{sec_name}' ausente.")
            continue
        cleaned = val.strip()
        if cleaned in seen_secrets:
            other = seen_secrets[cleaned]
            errors.append(f"Segredo '{sec_name}' reutiliza exatamente o mesmo valor de '{other}'.")
        else:
            seen_secrets[cleaned] = sec_name

    # Regras condicionais entre variáveis
    if (values.get("REQUIRE_DEDICATED_MOUNT") or "true").strip().lower() == "true":
        if not (values.get("EXPECTED_STORAGE_ID") or "").strip():
            errors.append("EXPECTED_STORAGE_ID é obrigatório quando REQUIRE_DEDICATED_MOUNT=true.")

    if (values.get("GOOGLE_AUTH_ENABLED") or "false").strip().lower() == "true":
        if not (values.get("GOOGLE_CLIENT_ID") or "").strip():
            errors.append("GOOGLE_CLIENT_ID é obrigatório quando GOOGLE_AUTH_ENABLED=true.")
        if not (values.get("GOOGLE_CLIENT_SECRET") or "").strip() and "GOOGLE_CLIENT_SECRET" not in locked:
            errors.append("GOOGLE_CLIENT_SECRET é obrigatório quando GOOGLE_AUTH_ENABLED=true.")

    if (values.get("SECRET_PROVIDER") or "environment").strip().lower() == "openbao":
        if not (values.get("OPENBAO_ADDR") or "").strip():
            errors.append("OPENBAO_ADDR é obrigatório quando SECRET_PROVIDER=openbao.")
        if not (values.get("OPENBAO_ROLE_ID") or "").strip():
            errors.append("OPENBAO_ROLE_ID é obrigatório quando SECRET_PROVIDER=openbao.")
        if not (values.get("OPENBAO_SECRET_ID") or "").strip() and "OPENBAO_SECRET_ID" not in locked:
            errors.append("OPENBAO_SECRET_ID é obrigatório quando SECRET_PROVIDER=openbao.")

    if (values.get("BACKUP_ENABLED") or "false").strip().lower() == "true":
        if not (values.get("RESTIC_REPOSITORY") or "").strip():
            errors.append("RESTIC_REPOSITORY é obrigatório quando BACKUP_ENABLED=true.")

    if (values.get("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS") or "").strip():
        raw_prev = values["OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"].strip()
        if raw_prev.startswith("{"):
            try:
                parsed = json.loads(raw_prev)
                if not isinstance(parsed, dict):
                    errors.append("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS JSON deve ser um objeto {kid: secret}.")
            except json.JSONDecodeError as exc:
                errors.append(f"OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS JSON inválido: {exc}")

    return errors


def build_env_bundle(
    *,
    mode: str,
    existing_values: dict[str, str] | None = None,
    locked_remote_keys: set[str] | None = None,
    overrides: dict[str, str] | None = None,
    schema: dict[str, Any] | None = None,
    allow_generate_missing_secrets_on_update: bool = False,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Constrói mapa completo respeitando políticas de preservação por modo (new|recover|update)."""
    if mode not in ("new", "recover", "update"):
        raise ValueError(f"Modo inválido '{mode}'. Use new, recover ou update.")

    sch = schema or load_variables_schema()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    existing = dict(existing_values or {})
    locked = set(locked_remote_keys or set())
    ovr = dict(overrides or {})

    bundle: dict[str, str] = {}
    used_secrets: set[str] = {
        v.strip()
        for k, v in list(existing.items()) + list(ovr.items())
        if k in INDEPENDENT_CREDENTIAL_NAMES and v and v.strip()
    }
    generated_keys: list[str] = []
    preserved_keys: list[str] = []
    missing_locked_keys: list[str] = []
    missing_preserved_secrets: list[str] = []

    for name, spec in variables.items():
        if not spec.get("coolify_managed"):
            continue

        if name in ovr and ovr[name] != "":
            bundle[name] = ovr[name]
            if name in existing and existing[name] == ovr[name]:
                preserved_keys.append(name)
            continue

        if name in existing and existing[name] != "":
            bundle[name] = existing[name]
            if spec.get("preserve_existing"):
                preserved_keys.append(name)
            continue

        if name in locked:
            # Variável trancada remotamente no Coolify (is_shown_once=true): preservar!
            missing_locked_keys.append(name)
            bundle[name] = ""
            continue

        if spec.get("generate") == "hex32":
            if mode == "new" or allow_generate_missing_secrets_on_update:
                bundle[name] = generate_independent_secret(used_secrets)
                generated_keys.append(name)
            else:
                missing_preserved_secrets.append(name)
                bundle[name] = ""
            continue

        default_val = spec.get("recommended") if "recommended" in spec else spec.get("default")
        bundle[name] = "" if default_val is None else str(default_val)

    if missing_preserved_secrets and mode == "recover":
        raise ExistingSecretMissingError(
            "Recuperação bloqueada: segredos existentes ausentes da origem informada e não trancados na API: "
            + ", ".join(sorted(missing_preserved_secrets))
            + ". Forneça os valores existentes via arquivo protegido ou prompt seguro (nunca substituir silenciosamente)."
        )

    metadata = {
        "mode": mode,
        "generated_keys": generated_keys,
        "preserved_keys": preserved_keys,
        "locked_remote_keys": missing_locked_keys,
        "missing_preserved_secrets": missing_preserved_secrets,
    }
    return bundle, metadata


def _format_dev_view_value(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise EnvValidationError("Valor multiline não é compatível com linha única do Developer View.")
    if value == "":
        return ""
    needs_quotes = any(ch.isspace() or ch in ('"', "'", "#", "$") for ch in value)
    if not needs_quotes:
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_developer_view(
    values: dict[str, str],
    schema: dict[str, Any] | None = None,
    *,
    include_empty_optional: bool = True,
    locked_remote_keys: set[str] | None = None,
) -> str:
    """Renderiza bloco 100% compatível com o parser Developer View oficial do Coolify.

    Nota: no parser `parseEnvDevView()` do Coolify, a linha `# coolify: ...` DEVE estar
    imediatamente acima da respectiva linha `KEY=value` (sem linhas em branco ou comentários
    entre a diretiva e a variável) e suporta apenas `literal`, `buildtime` e `runtime`.
    """
    sch = schema or load_variables_schema()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    locked = locked_remote_keys or set()

    if any(k in locked and not values.get(k) for k in variables):
        missing = sorted(k for k in locked if not values.get(k))
        raise ExistingSecretMissingError(
            "Não é possível exportar bloco Developer View completo sem os valores reais de variáveis "
            f"trancadas (`is_shown_once=true`) no Coolify: {', '.join(missing)}. "
            "Use o fluxo via API (`configure.py apply`) para preservar segredos trancados ou informe-os via arquivo local protegido."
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

        # Sempre imediatamente acima de KEY=value (exigido pelo parseEnvDevView do Coolify)
        lines.append(f"# coolify: {' '.join(flags)}")
        lines.append(f"{name}={_format_dev_view_value(val)}")

    lines.append("")
    return "\n".join(lines)


def write_protected_env_file(path: Path, content: str) -> None:
    """Grava arquivo local com permissões restritivas e sem CRLF."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
