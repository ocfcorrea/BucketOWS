"""Construção, validação e gravação protegida de mapas de variáveis de ambiente."""

from __future__ import annotations

import ipaddress
import json
import os
import posixpath
import re
import secrets
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from open_notebook.cli.db import SURREAL_IDENT_PATTERN
from open_notebook.security.crypto import (
    _validate_key_id,
    parse_previous_encryption_keys_raw,
)
from open_notebook.security.secrets import (
    INDEPENDENT_CREDENTIAL_NAMES,
    INSECURE_PLACEHOLDERS,
    SecretConfigurationError,
    validate_openbao_addr,
)
from scripts.setup.schema import load_variables_schema, parse_env_file_vars
from scripts.setup.secrets import (
    ExistingSecretMissingError,
    generate_independent_secret,
    validate_independent_secrets_map,
)

HEADER_LABELS = {
    "aplicacao": "Aplicação e Rede Pública",
    "banco": "Banco de Dados (SurrealDB v2)",
    "segredos": "Segredos Independentes (Runtime Only — NUNCA marcar Build Variable)",
    "seguranca": "Segurança, Cookies, Proxies e Rotação de Chaves",
    "armazenamento": "Armazenamento Persistente (Volume / Disco Dedicado)",
    "antivirus": "Quarentena e Antivírus (ClamAV)",
    "ia_local": "IA Local e Workers (Ollama)",
    "transcricao": "Transcrição Local (Faster Whisper)",
    "privacidade": "Privacidade e Gateway de Egresso",
    "oidc": "Google OIDC (Desabilitado por Padrão)",
    "segredos_provider": "Provedor de Segredos (OpenBao)",
    "backup": "Backup Criptografado 3-2-1 (Restic)",
}

FIXED_OR_ALIAS_CATEGORIES = frozenset({"internal_fixed", "build_internal", "compat_alias"})


def is_configurable_env_var(spec: dict[str, Any]) -> bool:
    """Identifica variáveis configuráveis no Compose/runtime independentemente do Coolify."""
    if spec.get("category") in FIXED_OR_ALIAS_CATEGORIES:
        return False
    return spec.get("compose_interpolation") != "none" or bool(spec.get("coolify_managed"))


class EnvValidationError(ValueError):
    """Levantado quando a configuração viola regras do schema declarativo."""


def normalize_legacy_aliases(values: dict[str, str]) -> dict[str, str]:
    """Normaliza aliases legados preservando precedência explícita do nome canônico."""
    normalized = dict(values)
    canonical = (normalized.get("MODEL_PREP_RETRIES") or "").strip()
    legacy = (normalized.get("MODEL_PULL_RETRIES") or "").strip()
    if not canonical and legacy:
        normalized["MODEL_PREP_RETRIES"] = legacy
    return normalized


def _validate_single_var(name: str, value: str, spec: dict[str, Any], *, require_prod_https: bool) -> str | None:
    validation = spec.get("validation") or {}
    vtype = str(spec.get("type") or "string")
    clean = value.strip()

    if spec.get("secret") and value:
        if not spec.get("is_multiline", False) and ("\n" in value or "\r" in value):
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
        if not parsed.scheme or not parsed.netloc or not parsed.hostname:
            return f"{name}: URL inválida ({clean!r})."
        if parsed.username or parsed.password:
            return f"{name}: credenciais embutidas na URL são proibidas."
        if require_prod_https and parsed.scheme.lower() != "https":
            return f"{name}: em produção/staging exige-se esquema https:// (encontrado {parsed.scheme}://)."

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

    if rule == "absolute_host_path":
        is_posix_abs = clean.startswith("/")
        is_win_abs = bool(re.match(r"^[A-Za-z]:[/\\]", clean))
        if not (is_posix_abs or is_win_abs):
            return f"{name}: exige caminho absoluto no host (ex.: /srv/bucketows/storage)."
        if any(tok in clean for tok in ("\n", "\r", "\t", "\x00", "`", "$(", "${", ";", "|", "&", ">", "<")):
            return f"{name}: caminho contém sequência ou metacaractere proibido."
        norm_slashes = clean.replace("\\", "/")
        if ".." in [seg for seg in norm_slashes.split("/") if seg]:
            return f"{name}: caminho não pode conter componentes de navegação '..'."
        if is_posix_abs and posixpath.normpath(clean) in ("/", "//"):
            return f"{name}: não pode apontar diretamente para a raiz '/' do sistema operacional."
        if is_win_abs and posixpath.normpath(norm_slashes[2:]) in ("/", "//"):
            return f"{name}: não pode apontar diretamente para a raiz de unidade."

    return None


def validate_env_bundle(
    values: dict[str, str],
    schema: dict[str, Any] | None = None,
    *,
    locked_remote_keys: set[str] | None = None,
    strict_https: bool = True,
    enforce_production_policy: bool = False,
) -> list[str]:
    """Valida completude, independência dos 11 segredos e regras condicionais (núcleo único)."""
    sch = schema or load_variables_schema()
    errors: list[str] = []
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    locked = locked_remote_keys or set()
    normalized = normalize_legacy_aliases(values)

    app_env = (normalized.get("APP_ENV") or "production").strip().lower()
    is_prod_like = app_env in ("production", "prod", "staging") or enforce_production_policy
    require_https = enforce_production_policy or (strict_https and is_prod_like)

    if enforce_production_policy and app_env not in ("production", "prod", "staging"):
        errors.append(
            f"APP_ENV={app_env!r} não é permitido em instalação/reconciliação de produção (exigido 'production' ou 'staging')."
        )

    for name, spec in variables.items():
        if not is_configurable_env_var(spec):
            continue
        val = normalized.get(name, "")
        if not val and name in locked:
            continue
        err = _validate_single_var(name, val, spec, require_prod_https=require_https)
        if err:
            errors.append(err)

    for ident_name in (
        "SURREAL_NAMESPACE",
        "SURREAL_DATABASE",
        "SURREAL_ROOT_USER",
        "SURREAL_MIGRATION_USER",
        "SURREAL_USER",
        "SURREAL_BACKUP_USER",
    ):
        raw_ident = (normalized.get(ident_name) or "").strip()
        if raw_ident and not re.match(SURREAL_IDENT_PATTERN, raw_ident):
            msg = f"{ident_name}: identificador incompatível com bootstrap ({SURREAL_IDENT_PATTERN})."
            if msg not in errors:
                errors.append(msg)

    raw_pull_retries = (values.get("MODEL_PULL_RETRIES") or "").strip()
    if raw_pull_retries:
        alias_spec = variables.get("MODEL_PULL_RETRIES") or variables.get("MODEL_PREP_RETRIES") or {}
        err_alias = _validate_single_var(
            "MODEL_PULL_RETRIES",
            raw_pull_retries,
            alias_spec,
            require_prod_https=require_https,
        )
        if err_alias and err_alias not in errors:
            errors.append(err_alias)

    errors.extend(validate_independent_secrets_map(normalized, locked_keys=locked))

    req_ded_val = (normalized.get("REQUIRE_DEDICATED_MOUNT") or "true").strip().lower()
    if is_prod_like and req_ded_val != "true":
        errors.append(
            "REQUIRE_DEDICATED_MOUNT=false não é permitido em produção/staging (regra always_true_in_production)."
        )

    if req_ded_val == "true" or is_prod_like:
        if not (normalized.get("EXPECTED_STORAGE_ID") or "").strip():
            errors.append("EXPECTED_STORAGE_ID é obrigatório quando REQUIRE_DEDICATED_MOUNT=true.")

    if enforce_production_policy:
        if (normalized.get("CLAMAV_REQUIRED") or "true").strip().lower() != "true":
            errors.append("CLAMAV_REQUIRED=false não é permitido pela política obrigatória de produção.")
        if (normalized.get("COOKIE_SECURE") or "true").strip().lower() != "true":
            errors.append("COOKIE_SECURE=false não é permitido pela política obrigatória de produção.")

    if (normalized.get("GOOGLE_AUTH_ENABLED") or "false").strip().lower() == "true":
        if not (normalized.get("GOOGLE_CLIENT_ID") or "").strip():
            errors.append("GOOGLE_CLIENT_ID é obrigatório quando GOOGLE_AUTH_ENABLED=true.")
        if not (normalized.get("GOOGLE_CLIENT_SECRET") or "").strip() and "GOOGLE_CLIENT_SECRET" not in locked:
            errors.append("GOOGLE_CLIENT_SECRET é obrigatório quando GOOGLE_AUTH_ENABLED=true.")

    secret_provider = (normalized.get("SECRET_PROVIDER") or "environment").strip().lower()
    openbao_addr = (normalized.get("OPENBAO_ADDR") or "").strip()
    if secret_provider == "openbao" or openbao_addr:
        if secret_provider == "openbao" and not openbao_addr:
            errors.append("OPENBAO_ADDR é obrigatório quando SECRET_PROVIDER=openbao.")
        elif openbao_addr:
            try:
                validate_openbao_addr(
                    openbao_addr,
                    app_env=(app_env if strict_https else "development"),
                )
            except SecretConfigurationError as exc:
                msg = f"OPENBAO_ADDR: {exc}"
                if not any("OPENBAO_ADDR" in e for e in errors):
                    errors.append(msg)
        if secret_provider == "openbao":
            if not (normalized.get("OPENBAO_ROLE_ID") or "").strip():
                errors.append("OPENBAO_ROLE_ID é obrigatório quando SECRET_PROVIDER=openbao.")
            if not (normalized.get("OPENBAO_SECRET_ID") or "").strip() and "OPENBAO_SECRET_ID" not in locked:
                errors.append("OPENBAO_SECRET_ID é obrigatório quando SECRET_PROVIDER=openbao.")

    if (normalized.get("BACKUP_ENABLED") or "false").strip().lower() == "true":
        if not (normalized.get("RESTIC_REPOSITORY") or "").strip():
            errors.append("RESTIC_REPOSITORY é obrigatório quando BACKUP_ENABLED=true.")

    raw_prev = normalized.get("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS") or ""
    if raw_prev.strip():
        active_id = (normalized.get("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID") or "k1").strip() or "k1"
        active_secret: str | None = None
        if "OPEN_NOTEBOOK_ENCRYPTION_KEY" not in locked:
            candidate_active = normalized.get("OPEN_NOTEBOOK_ENCRYPTION_KEY") or ""
            if candidate_active:
                active_secret = candidate_active
        try:
            parsed_prev = parse_previous_encryption_keys_raw(
                raw_prev,
                active_key_id=active_id,
                active_secret=active_secret,
            )
            for pk, pv in parsed_prev.items():
                if pv.strip().lower() in INSECURE_PLACEHOLDERS:
                    errors.append(
                        f"OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS: chave anterior '{pk}' usa placeholder inseguro."
                    )
        except Exception as exc:
            errors.append(f"OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS inválida (KeyRing): {exc}")

    return errors


def build_env_bundle(
    *,
    mode: str,
    existing_values: dict[str, str] | None = None,
    locked_remote_keys: set[str] | None = None,
    overrides: dict[str, str] | None = None,
    schema: dict[str, Any] | None = None,
    allow_generate_missing_secrets_on_update: bool = False,
    allow_missing_secrets_report: bool = False,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Constrói mapa completo respeitando aliases legados e políticas de preservação (new|recover|update)."""
    if mode not in ("new", "recover", "update"):
        raise ValueError(f"Modo inválido '{mode}'. Use new, recover ou update.")

    sch = schema or load_variables_schema()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}
    existing = normalize_legacy_aliases(dict(existing_values or {}))
    locked = set(locked_remote_keys or set())
    ovr = normalize_legacy_aliases(dict(overrides or {}))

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
        if not is_configurable_env_var(spec):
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

    if missing_preserved_secrets and mode == "recover" and not allow_missing_secrets_report:
        raise ExistingSecretMissingError(
            "Recuperação bloqueada: segredos existentes ausentes da origem informada e não trancados remotamente: "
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


def format_env_value(
    value: str,
    *,
    allow_multiline: bool = False,
    target_format: str = "compose",
) -> str:
    """Formata valor para `.env` Docker Compose (`$$` literal) ou Coolify Developer View (`target_format='coolify'`)."""
    if target_format not in ("compose", "coolify"):
        raise ValueError(f"target_format inválido: {target_format!r}. Use 'compose' ou 'coolify'.")
    if "\n" in value or "\r" in value:
        if not allow_multiline:
            raise EnvValidationError("Valor multiline não é compatível com formato single-line.")
    if value == "":
        return ""
    needs_quotes = any(ch.isspace() or ch in ('"', "'", "#", "$", "=", "\\", "\n", "\r", "\t") for ch in value)
    if not needs_quotes:
        return value
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    if target_format == "compose":
        # Docker Compose interpola $VAR / ${VAR} mesmo dentro de aspas duplas; `$$` preserva '$' literal.
        escaped = escaped.replace("$", "$$")
    return f'"{escaped}"'


def format_dotenv_file(
    values: dict[str, str],
    schema: dict[str, Any] | None = None,
    *,
    include_empty_optional: bool = True,
    preserve_unknown: dict[str, str] | None = None,
) -> str:
    """Renderiza arquivo `.env` padrão para Docker Compose preservando variáveis extras desconhecidas."""
    sch = schema or load_variables_schema()
    variables: dict[str, dict[str, Any]] = sch.get("variables") or {}

    lines: list[str] = [
        "# BucketOWS — Configuração de Ambiente (Docker Engine + Docker Compose)",
        "# ATENÇÃO: Este arquivo contém segredos criptográficos e senhas reais de produção.",
        "# Proteja com chmod 600 e NUNCA comite este arquivo no Git.",
        "",
    ]

    last_category: str | None = None
    for name, spec in variables.items():
        if not is_configurable_env_var(spec):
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
        lines.append(
            f"{name}={format_env_value(val, allow_multiline=bool(spec.get('is_multiline', False)), target_format='compose')}"
        )

    unknown_items = [
        (k, v)
        for k, v in (preserve_unknown or {}).items()
        if k not in variables and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k)
    ]
    if unknown_items:
        lines.append("")
        lines.append("# === Variáveis Adicionais Preservadas ===")
        for k, v in unknown_items:
            lines.append(f"{k}={format_env_value(str(v), target_format='compose')}")

    lines.append("")
    return "\n".join(lines)


def _resolve_windows_account() -> str:
    whoami = shutil.which("whoami")
    if whoami:
        proc = subprocess.run([whoami], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    principal = os.environ.get("USERNAME", "").strip()
    domain = os.environ.get("USERDOMAIN", "").strip()
    account = f"{domain}\\{principal}" if domain and principal else principal
    if not account:
        raise PermissionError("Não foi possível identificar o usuário proprietário para ACL no Windows.")
    return account


def _verify_windows_owner_acl(target: Path, expected_account: str) -> None:
    icacls = shutil.which("icacls")
    if not icacls:
        raise PermissionError("Utilitário 'icacls' indisponível para verificar ACL no Windows.")
    proc = subprocess.run(
        [icacls, str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise PermissionError(f"Falha ao inspecionar ACL de '{target}' via icacls (código {proc.returncode}).")

    target_str = str(target)
    owner_ok = False
    forbidden_principals = ("everyone", "todos", "builtin\\users", "nt authority\\authenticated users", "usuários")
    for raw_ln in proc.stdout.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.lower().startswith(target_str.lower()):
            entry = ln[len(target_str) :].strip()
        elif ":" in ln and "(" in ln:
            entry = ln
        else:
            continue
        lowered = entry.lower()
        if any(fp in lowered for fp in forbidden_principals):
            raise PermissionError(f"Arquivo '{target}' mantém ACE permissiva inesperada ({entry!r}).")
        if expected_account.lower() in lowered and "(f)" in lowered:
            owner_ok = True
    if not owner_ok:
        raise PermissionError(
            f"Não foi possível confirmar DACL restritiva ao proprietário '{expected_account}' em '{target}' "
            "(sistema de arquivos sem suporte a ACL NTFS?)."
        )


def _apply_windows_owner_acl(target: Path) -> str:
    """Restringe DACL NTFS no Windows para o usuário atual (remove herança permissiva) e valida efetividade."""
    icacls = shutil.which("icacls")
    if not icacls:
        raise PermissionError(
            "Não foi possível restringir ACLs do arquivo no Windows: utilitário 'icacls' indisponível."
        )
    account = _resolve_windows_account()
    proc = subprocess.run(
        [icacls, str(target), "/inheritance:r", "/grant:r", f"{account}:(F)"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise PermissionError(
            f"Falha ao restringir ACL do arquivo protegido '{target}' via icacls (código {proc.returncode})."
        )
    _verify_windows_owner_acl(target, account)
    return account


def _ensure_safe_secret_destination(path: Path) -> None:
    """Rejeita links simbólicos e pastas rastreadas óbvias de código-fonte/docs."""
    if path.is_symlink():
        raise PermissionError(f"Destino '{path}' é link simbólico; gravação de segredos recusada.")
    repo_root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    target_abs = os.path.abspath(os.path.normpath(str(path)))
    try:
        rel = os.path.relpath(target_abs, repo_root)
    except ValueError:
        return
    if not rel.startswith("..") and rel != ".":
        top = rel.replace("\\", "/").split("/", 1)[0].lower()
        if top in ("api", "open_notebook", "commands", "frontend", "docs", "scripts"):
            raise PermissionError(
                f"Destino inseguro '{path}': nunca grave segredos dentro de diretórios rastreados ({top}/). Use deploy/private/."
            )


def write_protected_env_file(path: Path, content: str, *, overwrite: bool = False) -> None:
    """Grava arquivo sensível em temporário pré-restrito (`0600` POSIX / ACL Windows pré-escrita) com troca atômica."""
    _ensure_safe_secret_destination(path)
    if path.exists() and not overwrite:
        raise FileExistsError(
            f"Arquivo '{path}' já existe. Use --force (ou modo update/recover no mesmo destino) para evitar sobrescrita acidental."
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise PermissionError(f"Diretório pai '{path.parent}' é link simbólico; gravação recusada.")

    tmp_path = path.parent / f".{path.name}.tmp.{secrets.token_hex(8)}"
    flags_create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    win_account: str | None = None
    try:
        fd = os.open(str(tmp_path), flags_create, 0o600)
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
            actual_mode = stat.S_IMODE(tmp_path.lstat().st_mode)
            if actual_mode & 0o077:
                raise PermissionError(
                    f"Não foi possível garantir modo 0600 antes da escrita em '{tmp_path}' (atual={oct(actual_mode)})."
                )
        elif os.name == "nt":
            os.close(fd)
            fd = None
            win_account = _apply_windows_owner_acl(tmp_path)
            flags_reopen = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(tmp_path), flags_reopen, 0o600)

        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = None
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())

        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
            post_mode = stat.S_IMODE(tmp_path.lstat().st_mode)
            if post_mode & 0o077:
                raise PermissionError(
                    f"Falha ao verificar proteção 0600 no arquivo temporário '{tmp_path}' (atual={oct(post_mode)})."
                )
        elif os.name == "nt" and win_account is not None:
            _verify_windows_owner_acl(tmp_path, win_account)

        if path.is_symlink():
            raise PermissionError(f"Destino '{path}' tornou-se link simbólico durante a gravação.")

        if overwrite:
            os.replace(str(tmp_path), str(path))
        else:
            try:
                os.link(str(tmp_path), str(path))
            except FileExistsError:
                raise FileExistsError(f"Destino '{path}' foi criado concorrentemente durante a gravação.") from None
            except OSError as link_exc:
                if path.exists():
                    raise FileExistsError(f"Destino '{path}' já existe.") from None
                # Sistemas de arquivos sem suporte a hard link não devem fazer fallback para os.replace()
                excl_fd: int | None = None
                try:
                    excl_fd = os.open(str(path), flags_create, 0o600)
                    if os.name == "posix":
                        os.chmod(path, 0o600)
                    elif os.name == "nt":
                        os.close(excl_fd)
                        excl_fd = None
                        win_account = _apply_windows_owner_acl(path)
                        excl_fd = os.open(
                            str(path),
                            os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                            0o600,
                        )
                    with os.fdopen(excl_fd, "w", encoding="utf-8", newline="\n") as dst_fh:
                        excl_fd = None
                        dst_fh.write(content)
                        dst_fh.flush()
                        os.fsync(dst_fh.fileno())
                except FileExistsError:
                    raise FileExistsError(f"Destino '{path}' foi criado concorrentemente durante a gravação.") from None
                except OSError as exc:
                    if excl_fd is not None:
                        try:
                            os.close(excl_fd)
                        except OSError:
                            pass
                    raise PermissionError(
                        f"Não foi possível publicar '{path}' atomicamente sem risco de sobrescrita ({link_exc}; {exc})."
                    ) from exc
            finally:
                tmp_path.unlink(missing_ok=True)

        if os.name == "posix":
            os.chmod(path, 0o600)
            final_mode = stat.S_IMODE(path.lstat().st_mode)
            if final_mode & 0o077:
                raise PermissionError(
                    f"Arquivo final '{path}' ficou com permissões permissivas ({oct(final_mode)})."
                )
        elif os.name == "nt" and win_account is not None:
            _verify_windows_owner_acl(path, win_account)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def validate_imported_file_protection(path: Path) -> None:
    """Valida segurança básica de arquivos locais importados (recusa symlink e alerta permissões amplas em POSIX)."""
    if path.is_symlink():
        raise PermissionError(f"Arquivo de entrada '{path}' é link simbólico; leitura recusada por segurança.")
    if os.name == "posix":
        mode = stat.S_IMODE(path.lstat().st_mode)
        if mode & 0o077:
            raise PermissionError(
                f"Arquivo '{path}' possui permissões permissivas ({oct(mode)}); restrinja para 0600 antes de importar."
            )


def load_env_or_json(path: Path, *, check_permissions: bool = False) -> dict[str, str]:
    if not path.is_file() or path.is_symlink():
        if path.is_symlink():
            raise PermissionError(f"Arquivo '{path}' é link simbólico; leitura recusada.")
        raise FileNotFoundError(f"Arquivo de configuração local não encontrado: {path}")
    if check_permissions:
        validate_imported_file_protection(path)
    if path.suffix.lower() == ".json":
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            return normalize_legacy_aliases({str(k): str(v) for k, v in loaded.items() if v is not None})
        return {}
    return normalize_legacy_aliases(parse_env_file_vars(path))
