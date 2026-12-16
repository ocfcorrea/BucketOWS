"""Validação YAML estrita, auditoria de contratos Compose e equivalência Docker-native <-> Coolify."""

from __future__ import annotations

import copy
import pathlib
import posixpath
import re
import sys
from typing import Any

import yaml  # type: ignore[import-untyped]


class StrictDuplicateKeyLoader(yaml.SafeLoader):
    """Loader YAML que rejeita chaves duplicadas em qualquer nível do documento."""


def _construct_mapping_no_duplicates(
    loader: StrictDuplicateKeyLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"chave YAML duplicada detectada: {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


StrictDuplicateKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_duplicates,
)
StrictDuplicateKeyLoader.add_constructor(
    "!override",
    lambda loader, node: loader.construct_object(node, deep=True)
    if not isinstance(node, yaml.SequenceNode)
    else loader.construct_sequence(node, deep=True),
)
StrictDuplicateKeyLoader.add_constructor(
    "!reset",
    lambda loader, node: loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.MappingNode)
    else (
        loader.construct_sequence(node, deep=True)
        if isinstance(node, yaml.SequenceNode)
        else loader.construct_scalar(node)
    ),
)

REQUIRED_COOLIFY_SERVICES = (
    "bucketows-init",
    "bucketows-db",
    "bucketows-db-migrate",
    "bucketows-web",
    "bucketows-api",
    "bucketows-worker",
    "bucketows-transcriber",
    "bucketows-ollama",
    "bucketows-model-init",
    "bucketows-whisper-init",
    "bucketows-clamav",
    "bucketows-clamav-updater",
    "bucketows-egress",
    "bucketows-backup",
)

REQUIRED_INTERNAL_NETWORKS = (
    "bucketows-edge-net",
    "bucketows-db-net",
    "bucketows-ai-net",
    "bucketows-scan-net",
    "bucketows-egress-net",
)

REQUIRED_INDEPENDENT_CREDS = (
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

FORBIDDEN_CHECKOUT_ROOT_COMPONENTS = frozenset(
    {"scripts", "api", "open_notebook", "commands", "frontend"}
)

COOLIFY_DANGEROUS_SHELL_TOKENS: tuple[tuple[str, str], ...] = (
    ("`", "backtick (command substitution)"),
    ("$(", "command substitution"),
    ("${", "variable substitution with potential command injection"),
    ("|", "pipe operator"),
    ("&", "background/AND operator"),
    (";", "command separator"),
    ("\n", "newline (command separator)"),
    ("\r", "carriage return"),
    ("\t", "tab (token separator)"),
    (">", "output redirection"),
    ("<", "input redirection"),
)
_COOLIFY_SIMPLE_OR_SUBPATH_VAR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}[/\w.\-]*$")
_COOLIFY_DEFAULT_VAR_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}$")
_COOLIFY_SHORT_SIMPLE_VAR_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_COOLIFY_SHORT_DEFAULT_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}")
_COOLIFY_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1F\x7F]")
_COOLIFY_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
_COOLIFY_VALID_SHORT_MODES = frozenset(
    {
        "ro",
        "rw",
        "z",
        "Z",
        "rslave",
        "rprivate",
        "rshared",
        "slave",
        "private",
        "shared",
        "cached",
        "delegated",
        "consistent",
    }
)
_STORAGE_REQUIRED_EXPR = "${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}"


def parse_strict_yaml(path: pathlib.Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = yaml.load(raw, Loader=StrictDuplicateKeyLoader)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: raiz YAML inválida (esperado dict).")
    return data


def _env_to_dict(env_spec: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(env_spec, dict):
        return {str(k): str(v) for k, v in env_spec.items()}
    if isinstance(env_spec, list):
        for item in env_spec:
            text = str(item)
            if "=" in text:
                k, v = text.split("=", 1)
                out[k] = v
    return out


def _service_has_nvidia(svc_cfg: dict[str, Any]) -> bool:
    deploy = svc_cfg.get("deploy") or {}
    resources = deploy.get("resources") or {}
    reservations = resources.get("reservations") or {}
    devices = reservations.get("devices") or []
    return any(isinstance(d, dict) and d.get("driver") == "nvidia" for d in devices)


def is_forbidden_runtime_source_mount(vol_src: str) -> bool:
    """Detecta bind mounts de código-fonte/scripts do checkout normalizando separadores e componentes."""
    cleaned = vol_src.strip().replace("\\", "/")
    if not cleaned or "://" in cleaned:
        return False
    normalized = posixpath.normpath(cleaned)
    parts = [part for part in normalized.split("/") if part and part != "."]
    if not parts:
        return False
    for idx, part in enumerate(parts):
        if part in FORBIDDEN_CHECKOUT_ROOT_COMPONENTS:
            if idx == 0 or parts[idx - 1] == "..":
                return True
            if part == "scripts" and idx > 0:
                return True
    return False


def _extract_volume_source(vol: Any) -> str:
    if isinstance(vol, dict):
        return str(vol.get("source") or "")
    return str(vol).split(":", 1)[0]


def _validate_coolify_shell_safe_path(value: str, context: str) -> None:
    """Espelha `validateShellSafePath()` do Coolify (bootstrap/helpers/shared.php)."""
    for token, desc in COOLIFY_DANGEROUS_SHELL_TOKENS:
        if token in value:
            raise ValueError(
                f"Invalid {context}: contains forbidden character '{token}' ({desc}). "
                "Shell metacharacters are not allowed for security reasons."
            )


def _split_coolify_short_volume(volume_str: str) -> tuple[str, str, str | None]:
    """Divide sintaxe curta preservando `${...}` como faz `parseDockerVolumeString()` do Coolify."""
    masked_vars: list[str] = []

    def _mask(match: re.Match[str]) -> str:
        masked_vars.append(match.group(0))
        return f"\x00{len(masked_vars) - 1}\x00"

    masked = re.sub(r"\$\{[^}]*\}", _mask, volume_str.strip())

    def _restore(part: str | None) -> str:
        if part is None:
            return ""
        return re.sub(r"\x00(\d+)\x00", lambda m: masked_vars[int(m.group(1))], part)

    colon_count = masked.count(":")
    if colon_count == 0:
        restored = _restore(masked)
        return restored, restored, None
    if colon_count == 1:
        raw_src, raw_tgt = masked.split(":", 1)
        return _restore(raw_src), _restore(raw_tgt), None

    first_colon = masked.find(":")
    raw_src = masked[:first_colon]
    remaining = masked[first_colon + 1 :]
    last_colon = remaining.rfind(":")
    mode: str | None = None
    if last_colon != -1:
        candidate_mode = remaining[last_colon + 1 :]
        mode_tokens = [m.strip() for m in candidate_mode.split(",") if m.strip()]
        if mode_tokens and all(m in _COOLIFY_VALID_SHORT_MODES for m in mode_tokens):
            mode = _restore(candidate_mode)
            raw_tgt = remaining[:last_colon]
        else:
            raw_tgt = remaining
    else:
        raw_tgt = remaining
    return _restore(raw_src), _restore(raw_tgt), mode


def validate_coolify_compose_parser_compatibility(path: pathlib.Path) -> list[str]:
    """Reproduz regras do validador Coolify (`parsers.php`) e impede regressão para volume nomeado."""
    errors: list[str] = []
    data = parse_strict_yaml(path)
    services = data.get("services") or {}
    if not isinstance(services, dict) or not services:
        return [f"{path.name}: seção 'services' ausente ou inválida."]

    for svc_name, svc_cfg in services.items():
        svc_str = str(svc_name)
        try:
            _validate_coolify_shell_safe_path(svc_str, "service name")
        except ValueError as exc:
            errors.append(f"Service {svc_str} ({path.name}): {exc}")
        if not _COOLIFY_SERVICE_NAME_RE.match(svc_str):
            errors.append(f"Service {svc_str} ({path.name}): nome de serviço inválido para o Coolify/Docker.")
        if not isinstance(svc_cfg, dict):
            continue

        for vol in (svc_cfg.get("volumes") or []):
            if isinstance(vol, str):
                src, tgt, _mode = _split_coolify_short_volume(vol)
                if "${" in tgt:
                    errors.append(
                        f"Service {svc_str} ({path.name}): target '{tgt}' não pode conter variável no Coolify."
                    )
                try:
                    _validate_coolify_shell_safe_path(tgt, "volume target")
                    resolved_src = _COOLIFY_SHORT_DEFAULT_VAR_RE.sub(
                        lambda m: m.group(2) if m.group(2) else f"${{{m.group(1)}}}",
                        src,
                    )
                    cleaned_src = _COOLIFY_SHORT_SIMPLE_VAR_RE.sub("", resolved_src)
                    _validate_coolify_shell_safe_path(cleaned_src, "volume source")
                except ValueError as exc:
                    errors.append(
                        f"Service {svc_str} ({path.name}): Invalid Docker volume definition: {exc}"
                    )
                if "${STORAGE_HOST_ROOT" in src:
                    errors.append(
                        f"Service {svc_str} ({path.name}): sintaxe curta com STORAGE_HOST_ROOT ({vol!r}) faz o "
                        "Coolify classificar como volume nomeado; utilize type: bind com bind.create_host_path: false."
                    )
            elif isinstance(vol, dict):
                vtype = str(vol.get("type") or "")
                src = str(vol.get("source") or "")
                tgt = str(vol.get("target") or "")
                if _COOLIFY_CONTROL_CHAR_RE.search(src):
                    errors.append(f"Service {svc_str} ({path.name}): caractere de controle proibido em volume.source.")
                elif src:
                    if _COOLIFY_SIMPLE_OR_SUBPATH_VAR_RE.match(src):
                        pass
                    elif m_def := _COOLIFY_DEFAULT_VAR_RE.match(src):
                        try:
                            _validate_coolify_shell_safe_path(m_def.group(1), "volume source")
                        except ValueError as exc:
                            errors.append(
                                f"Service {svc_str} ({path.name}): Invalid Docker volume definition (array syntax): {exc}"
                            )
                    else:
                        try:
                            _validate_coolify_shell_safe_path(src, "volume source")
                        except ValueError as exc:
                            errors.append(
                                f"Service {svc_str} ({path.name}): Invalid Docker volume definition (array syntax): {exc}"
                            )
                if "${" in tgt:
                    errors.append(
                        f"Service {svc_str} ({path.name}): Invalid Docker volume definition (array syntax): target '{tgt}' contém variável."
                    )
                try:
                    _validate_coolify_shell_safe_path(tgt, "volume target")
                except ValueError as exc:
                    errors.append(
                        f"Service {svc_str} ({path.name}): Invalid Docker volume definition (array syntax): {exc}"
                    )
                if "${STORAGE_HOST_ROOT" in src:
                    if vtype != "bind":
                        errors.append(
                            f"Service {svc_str} ({path.name}): mount STORAGE_HOST_ROOT deve declarar type: bind."
                        )
                    raw_bind_cfg = vol.get("bind")
                    create_hp = raw_bind_cfg.get("create_host_path") if isinstance(raw_bind_cfg, dict) else None
                    if tgt == "/storage-root":
                        if create_hp is not False:
                            errors.append(
                                f"Service {svc_str} ({path.name}): mount principal /storage-root ({src}) deve definir bind.create_host_path: false."
                            )
                    elif create_hp is False:
                        errors.append(
                            f"Service {svc_str} ({path.name}): subdiretório {tgt} ({src}) não deve definir bind.create_host_path: false "
                            "(impediria criação na inicialização antes de bucketows-init executar)."
                        )
            else:
                errors.append(f"Service {svc_str} ({path.name}): definição de volume inválida ({type(vol).__name__}).")

    init_env = _env_to_dict((services.get("bucketows-init") or {}).get("environment"))
    if init_env.get("STORAGE_HOST_ROOT") != _STORAGE_REQUIRED_EXPR:
        errors.append(
            f"Service bucketows-init ({path.name}): environment deve declarar STORAGE_HOST_ROOT={_STORAGE_REQUIRED_EXPR}."
        )

    return errors


_SHORT_PROPAGATION_MODES = frozenset({"rslave", "rprivate", "rshared", "slave", "private", "shared"})
_SHORT_CONSISTENCY_MODES = frozenset({"cached", "delegated", "consistent"})
_SHORT_SELINUX_MODES = frozenset({"z", "Z"})


def _canonicalize_volume(vol: Any, *, normalize_coolify_storage: bool) -> dict[str, Any]:
    """Normaliza volume curto ou longo preservando opções semânticas para comparação estrutural."""
    if isinstance(vol, dict):
        vtype = str(vol.get("type") or "volume")
        src = str(vol.get("source") or "")
        tgt = str(vol.get("target") or "")
        read_only = bool(vol.get("read_only", False))
        raw_bind = vol.get("bind")
        bind_opts: dict[str, Any] = copy.deepcopy(raw_bind) if isinstance(raw_bind, dict) else {}
        create_host_path = bind_opts.pop("create_host_path", None)
        consistency = vol.get("consistency")
        extra_opts = {
            k: copy.deepcopy(v)
            for k, v in vol.items()
            if k not in ("type", "source", "target", "read_only", "bind", "consistency")
        }
        selinux = bind_opts.pop("selinux", None)
    else:
        src, tgt, mode = _split_coolify_short_volume(str(vol))
        vtype = "bind" if (src.startswith(("/", "./", "../", "~", "${STORAGE_HOST_ROOT"))) else "volume"
        mode_tokens = [m.strip() for m in (mode or "").split(",") if m.strip()]
        read_only = "ro" in mode_tokens
        create_host_path = None
        bind_opts = {}
        consistency = None
        selinux = None
        extra_opts = {}
        unknown_tokens: list[str] = []
        for tok in mode_tokens:
            if tok in ("ro", "rw"):
                continue
            elif tok in _SHORT_PROPAGATION_MODES:
                bind_opts["propagation"] = tok
            elif tok in _SHORT_CONSISTENCY_MODES:
                consistency = tok
            elif tok in _SHORT_SELINUX_MODES:
                selinux = tok
            elif tok == "nocopy" and vtype == "volume":
                extra_opts["volume"] = {"nocopy": True}
            else:
                unknown_tokens.append(tok)
        if unknown_tokens:
            extra_opts["unknown_short_modes"] = unknown_tokens

    if normalize_coolify_storage and src.startswith("${STORAGE_HOST_ROOT}") and (
        src == "${STORAGE_HOST_ROOT}" or src.startswith("${STORAGE_HOST_ROOT}/")
    ):
        src = _STORAGE_REQUIRED_EXPR + src[len("${STORAGE_HOST_ROOT}") :]

    return {
        "type": vtype,
        "source": src,
        "target": tgt,
        "read_only": read_only,
        "create_host_path": create_host_path,
        "bind_opts": bind_opts,
        "selinux": selinux,
        "consistency": consistency,
        "extra_opts": extra_opts,
    }


def _canonicalize_volumes_for_equivalence(vols: Any, *, is_coolify: bool) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for vol in (vols or []):
        norm = _canonicalize_volume(vol, normalize_coolify_storage=is_coolify)
        # Somente `/storage-root` exige explicitamente `create_host_path: false`; nos demais
        # subdiretórios preserva-se o comportamento default (`None`/`True`) do Compose nativo.
        if norm["target"] != "/storage-root" and norm["create_host_path"] in (None, True):
            norm.pop("create_host_path", None)
        result.append(norm)
    return result


def _compare_service_subset_equivalence(
    prod_services: dict[str, Any],
    target_services: dict[str, Any],
    *,
    target_name: str,
) -> list[str]:
    """Compara 1:1 os serviços entre `compose.production.yml` e derivado Coolify com diferenças justificadas."""
    errors: list[str] = []
    for svc_name in sorted(prod_services):
        p_svc = copy.deepcopy(prod_services[svc_name])
        c_svc = copy.deepcopy(target_services[svc_name])
        p_env = _env_to_dict(p_svc.get("environment"))
        c_env = _env_to_dict(c_svc.get("environment"))
        if svc_name == "bucketows-init":
            if c_env.get("STORAGE_HOST_ROOT") != _STORAGE_REQUIRED_EXPR:
                errors.append(
                    f"Variável STORAGE_HOST_ROOT ausente/divergente em 'bucketows-init' de {target_name}."
                )
            c_env.pop("STORAGE_HOST_ROOT", None)
        if p_env != c_env:
            errors.append(f"Variáveis de '{svc_name}' divergem entre compose.production.yml e {target_name}.")
        p_svc.pop("environment", None)
        c_svc.pop("environment", None)
        p_vols = _canonicalize_volumes_for_equivalence(p_svc.pop("volumes", None), is_coolify=False)
        c_vols = _canonicalize_volumes_for_equivalence(c_svc.pop("volumes", None), is_coolify=True)
        if p_vols != c_vols:
            errors.append(f"Volumes de '{svc_name}' em {target_name} divergem de compose.production.yml.")
        if p_svc != c_svc:
            errors.append(f"Configuração do serviço '{svc_name}' em {target_name} diverge de compose.production.yml.")
    return errors


def validate_production_compose(path: pathlib.Path) -> list[str]:
    """Valida invariantes de segurança, serviços, redes, credenciais e inicializadores autocontidos."""
    errors: list[str] = []
    data = parse_strict_yaml(path)
    services = data.get("services") or {}
    networks = data.get("networks") or {}

    missing = [svc for svc in REQUIRED_COOLIFY_SERVICES if svc not in services]
    if missing:
        errors.append(f"Serviços obrigatórios ausentes em {path.name}: {', '.join(missing)}")

    for net_name in REQUIRED_INTERNAL_NETWORKS:
        net_cfg = networks.get(net_name)
        if not isinstance(net_cfg, dict) or net_cfg.get("internal") is not True:
            errors.append(f"Rede {net_name} em {path.name} deve estar marcada com internal: true")

    web = services.get("bucketows-web", {})
    web_build = web.get("build", {})
    if web_build.get("dockerfile") != "docker/web.Dockerfile":
        errors.append(f"{path.name}: bucketows-web deve utilizar exclusivamente docker/web.Dockerfile")
    web_nets = set(web.get("networks") or [])
    if web_nets != {"bucketows-public-net", "bucketows-edge-net"}:
        errors.append(f"{path.name}: bucketows-web em redes inválidas: {sorted(web_nets)}")
    web_deps = web.get("depends_on") or {}
    if not isinstance(web_deps, dict) or web_deps.get("bucketows-api", {}).get("condition") != "service_healthy":
        errors.append(f"{path.name}: bucketows-web deve depender de bucketows-api com condition: service_healthy")
    if web.get("ports"):
        errors.append(f"{path.name}: bucketows-web não deve publicar portas diretas no host")
    web_env = _env_to_dict(web.get("environment"))
    if web_env.get("PORT") != "${WEB_PORT:-3010}":
        errors.append(f"{path.name}: bucketows-web deve configurar PORT=${{WEB_PORT:-3010}}")

    for svc_name, svc_cfg in services.items():
        for vol in (svc_cfg.get("volumes") or []):
            vol_src = _extract_volume_source(vol)
            if is_forbidden_runtime_source_mount(vol_src):
                errors.append(
                    f"Serviço '{svc_name}' em {path.name} não pode montar script/código-fonte do host via volume ({vol_src})"
                )

    init_svc = services.get("bucketows-init", {})
    if (init_svc.get("build") or {}).get("dockerfile") != "docker/init.Dockerfile":
        errors.append(f"{path.name}: bucketows-init deve utilizar imagem autocontida (docker/init.Dockerfile)")
    init_vols = init_svc.get("volumes") or []
    has_no_create = any(
        isinstance(v, dict)
        and v.get("target") == "/storage-root"
        and (v.get("bind") or {}).get("create_host_path") is False
        for v in init_vols
    )
    if not has_no_create:
        errors.append(f"{path.name}: bucketows-init deve montar /storage-root com bind.create_host_path: false")

    model_init = services.get("bucketows-model-init", {})
    if (model_init.get("build") or {}).get("dockerfile") != "docker/model-init.Dockerfile":
        errors.append(f"{path.name}: bucketows-model-init deve utilizar imagem autocontida (docker/model-init.Dockerfile)")
    whisper_init = services.get("bucketows-whisper-init", {})
    if (whisper_init.get("build") or {}).get("dockerfile") != "docker/transcriber.Dockerfile":
        errors.append(f"{path.name}: bucketows-whisper-init deve utilizar imagem autocontida (docker/transcriber.Dockerfile)")
    for prep_name in ("bucketows-model-init", "bucketows-whisper-init"):
        prep = services.get(prep_name, {})
        if prep.get("profiles"):
            errors.append(f"{path.name}: {prep_name} não deve depender de profile manual ('profiles')")
        prep_vols = " ".join(str(v) for v in (prep.get("volumes") or []))
        if "/data/vault" in prep_vols or "/mydata" in prep_vols:
            errors.append(f"{path.name}: {prep_name} não pode montar vault nem banco de dados")

    for internal_svc in ("bucketows-db", "bucketows-api", "bucketows-worker", "bucketows-transcriber", "bucketows-ollama", "bucketows-clamav"):
        svc_nets = set((services.get(internal_svc) or {}).get("networks") or [])
        if "bucketows-public-net" in svc_nets or "bucketows-outbound-net" in svc_nets:
            errors.append(f"{path.name}: {internal_svc} não pode estar conectado a bucketows-public-net ou bucketows-outbound-net")

    raw_text = path.read_text(encoding="utf-8")
    for cred in REQUIRED_INDEPENDENT_CREDS:
        if f"${{{cred}:?" not in raw_text:
            errors.append(f"{path.name}: variável obrigatória {cred} deve falhar se ausente (${{{cred}:?...}})")
    if "${SURREAL_MIGRATION_PASSWORD:-${SURREAL_PASSWORD" in raw_text or "${SURREAL_BACKUP_PASSWORD:-${SURREAL_PASSWORD" in raw_text:
        errors.append(f"{path.name}: proibido fallback de SURREAL_MIGRATION_PASSWORD/SURREAL_BACKUP_PASSWORD para SURREAL_PASSWORD")
    if "${EGRESS_SHARED_TOKEN:-${APP_SECRET" in raw_text:
        errors.append(f"{path.name}: proibido fallback de EGRESS_SHARED_TOKEN para APP_SECRET")
    if "/mnt/storage-dockers/SISTEMAS/bucketows" in raw_text:
        errors.append(f"{path.name}: caminho específico do mantenedor proibido no Compose oficial")

    is_coolify_file = path.name in ("compose.coolify.yml", "compose.coolify.cpu.yml")
    if is_coolify_file:
        errors.extend(validate_coolify_compose_parser_compatibility(path))
    else:
        init_src = _extract_volume_source((init_vols or [{}])[0]) if init_vols else ""
        if _STORAGE_REQUIRED_EXPR not in init_src:
            errors.append(
                f"{path.name}: bucketows-init no Compose Docker-Native deve exigir {_STORAGE_REQUIRED_EXPR}"
            )

    return errors


def validate_coolify_compose(path: pathlib.Path) -> list[str]:
    """Alias preservado para compatibilidade com testes existentes."""
    return validate_production_compose(path)


def validate_compose_equivalence(
    production_path: pathlib.Path,
    coolify_path: pathlib.Path,
    nvidia_override_path: pathlib.Path,
) -> list[str]:
    """Garante equivalência arquitetural estrita entre compose.production.yml e compose.coolify.yml."""
    errors: list[str] = []
    prod = parse_strict_yaml(production_path)
    coolify = parse_strict_yaml(coolify_path)
    nvidia = parse_strict_yaml(nvidia_override_path)

    if prod.get("networks") != coolify.get("networks"):
        errors.append("Definição de redes em compose.coolify.yml diverge de compose.production.yml.")

    prod_services = copy.deepcopy(prod.get("services") or {})
    cool_services = copy.deepcopy(coolify.get("services") or {})

    # Diferença legítima conhecida: compose.coolify.yml incorpora o perfil NVIDIA em bucketows-ollama
    nvidia_ollama = (nvidia.get("services") or {}).get("bucketows-ollama") or {}
    if "bucketows-ollama" in prod_services:
        prod_ollama = prod_services["bucketows-ollama"]
        if "deploy" in nvidia_ollama:
            prod_ollama["deploy"] = copy.deepcopy(nvidia_ollama["deploy"])
        prod_env = _env_to_dict(prod_ollama.get("environment"))
        nv_env = _env_to_dict(nvidia_ollama.get("environment"))
        if "OLLAMA_FLASH_ATTENTION" in nv_env:
            prod_env["OLLAMA_FLASH_ATTENTION"] = nv_env["OLLAMA_FLASH_ATTENTION"]
            prod_ollama["environment"] = [f"{k}={v}" for k, v in prod_env.items()]

    if set(prod_services.keys()) != set(cool_services.keys()):
        errors.append(
            f"Conjunto de serviços diverge entre compose.production.yml ({sorted(prod_services)}) e compose.coolify.yml ({sorted(cool_services)})."
        )
        return errors

    errors.extend(
        _compare_service_subset_equivalence(
            prod_services,
            cool_services,
            target_name="compose.coolify.yml",
        )
    )

    # Confirma perfil CPU explícito sem reservas GPU
    cpu_path = production_path.parent / "compose.production.cpu.yml"
    if cpu_path.exists():
        cpu_raw = cpu_path.read_text(encoding="utf-8")
        if "nvidia" in cpu_raw.lower():
            errors.append("compose.production.cpu.yml não pode conter reservas de GPU NVIDIA.")

    # Confirma equivalência 1:1 entre compose.production.yml e compose.coolify.cpu.yml (sem GPU)
    coolify_cpu_path = production_path.parent / "compose.coolify.cpu.yml"
    if coolify_cpu_path.exists():
        cool_cpu = parse_strict_yaml(coolify_cpu_path)
        if prod.get("networks") != cool_cpu.get("networks"):
            errors.append("Definição de redes em compose.coolify.cpu.yml diverge de compose.production.yml.")
        raw_prod_services = prod.get("services") or {}
        cool_cpu_services = cool_cpu.get("services") or {}
        if set(raw_prod_services.keys()) != set(cool_cpu_services.keys()):
            errors.append("Conjunto de serviços em compose.coolify.cpu.yml diverge de compose.production.yml.")
        else:
            errors.extend(
                _compare_service_subset_equivalence(
                    raw_prod_services,
                    cool_cpu_services,
                    target_name="compose.coolify.cpu.yml",
                )
            )
        if any(_service_has_nvidia(s) for s in cool_cpu_services.values()):
            errors.append("compose.coolify.cpu.yml não pode conter reservas de GPU NVIDIA.")

    # Confirma loopback estrito em compose.production.localhost.yml (STAB-18)
    lh_path = production_path.parent / "compose.production.localhost.yml"
    if lh_path.exists():
        lh_yaml = parse_strict_yaml(lh_path)
        lh_svcs = lh_yaml.get("services") or {}
        if set(lh_svcs.keys()) != {"bucketows-web"}:
            errors.append("compose.production.localhost.yml só pode configurar portas em bucketows-web.")
        lh_ports = (lh_svcs.get("bucketows-web") or {}).get("ports") or []
        non_comment_lh = "\n".join(
            ln for ln in lh_path.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#")
        )
        if not lh_ports or any(not str(p).startswith("127.0.0.1:") for p in lh_ports) or "WEB_BIND_HOST" in non_comment_lh:
            errors.append("compose.production.localhost.yml deve fixar exclusivamente 127.0.0.1:${WEB_PORT:-3010}:${WEB_PORT:-3010}.")

    # Confirma que compose.production.bind-interface.yml expõe somente bucketows-web
    bind_path = production_path.parent / "compose.production.bind-interface.yml"
    if bind_path.exists():
        bind_yaml = parse_strict_yaml(bind_path)
        bind_svcs = bind_yaml.get("services") or {}
        if set(bind_svcs.keys()) != {"bucketows-web"}:
            errors.append("compose.production.bind-interface.yml só pode publicar bucketows-web.")

    return errors


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    deploy_dir = root / "deploy"
    compose_files = sorted(deploy_dir.glob("compose*.yml"))
    if not compose_files:
        print("ERRO: Nenhum arquivo Compose encontrado em deploy/.", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    for cfile in compose_files:
        try:
            parsed = parse_strict_yaml(cfile)
            for svc_name, svc_cfg in (parsed.get("services") or {}).items():
                for vol in (svc_cfg.get("volumes") or []):
                    vol_src = _extract_volume_source(vol)
                    if is_forbidden_runtime_source_mount(vol_src):
                        all_errors.append(
                            f"{cfile.name} ({svc_name}): bind mount de script/código-fonte do host proibido em runtime ({vol_src})"
                        )
        except Exception as exc:
            all_errors.append(f"{cfile.name}: {exc}")

    prod_file = deploy_dir / "compose.production.yml"
    coolify_file = deploy_dir / "compose.coolify.yml"
    coolify_cpu_file = deploy_dir / "compose.coolify.cpu.yml"
    nvidia_file = deploy_dir / "compose.production.nvidia.yml"
    for target in (prod_file, coolify_file, coolify_cpu_file):
        if target.exists():
            try:
                all_errors.extend(validate_production_compose(target))
            except Exception as exc:
                all_errors.append(f"{target.name}: {exc}")
        else:
            all_errors.append(f"Arquivo obrigatório ausente: deploy/{target.name}")

    if prod_file.exists() and coolify_file.exists() and nvidia_file.exists():
        try:
            all_errors.extend(validate_compose_equivalence(prod_file, coolify_file, nvidia_file))
        except Exception as exc:
            all_errors.append(f"Equivalência Compose: {exc}")

    workflow_files = sorted((root / ".github" / "workflows").glob("*.yml"))
    for wfile in workflow_files:
        try:
            parse_strict_yaml(wfile)
        except Exception as exc:
            all_errors.append(f".github/workflows/{wfile.name}: {exc}")

    if all_errors:
        for err in all_errors:
            print(f"ERRO COMPOSE: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(compose_files)} arquivos Compose e {len(workflow_files)} workflows validados com YAML estrito, "
        "equivalência Docker-Native <-> Coolify e regras de segurança."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
