"""Validação YAML estrita (sem chaves duplicadas) e auditoria de contratos Compose."""

from __future__ import annotations

import pathlib
import posixpath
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
)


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


FORBIDDEN_CHECKOUT_ROOT_COMPONENTS = frozenset(
    {"scripts", "api", "open_notebook", "commands", "frontend"}
)


def is_forbidden_runtime_source_mount(vol_src: str) -> bool:
    """Detecta bind mounts de código-fonte/scripts do checkout normalizando separadores e componentes."""
    cleaned = vol_src.strip().replace("\\", "/")
    if not cleaned or "://" in cleaned:
        return False
    # Remove prefixo de variável Compose apenas se precedido de '/', mantendo detecção para caminhos relativos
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


def validate_coolify_compose(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    data = parse_strict_yaml(path)
    services = data.get("services") or {}
    networks = data.get("networks") or {}

    missing = [svc for svc in REQUIRED_COOLIFY_SERVICES if svc not in services]
    if missing:
        errors.append(f"Serviços obrigatórios ausentes em {path}: {', '.join(missing)}")

    for net_name in REQUIRED_INTERNAL_NETWORKS:
        net_cfg = networks.get(net_name)
        if not isinstance(net_cfg, dict) or net_cfg.get("internal") is not True:
            errors.append(f"Rede {net_name} deve estar marcada com internal: true")

    web = services.get("bucketows-web", {})
    web_build = web.get("build", {})
    if web_build.get("dockerfile") != "docker/web.Dockerfile":
        errors.append("bucketows-web deve utilizar exclusivamente docker/web.Dockerfile")
    web_nets = set(web.get("networks") or [])
    if web_nets != {"bucketows-public-net", "bucketows-edge-net"}:
        errors.append(f"bucketows-web em redes inválidas: {sorted(web_nets)}")
    web_deps = web.get("depends_on") or {}
    if not isinstance(web_deps, dict) or web_deps.get("bucketows-api", {}).get("condition") != "service_healthy":
        errors.append("bucketows-web deve depender de bucketows-api com condition: service_healthy")
    if web.get("ports"):
        errors.append("bucketows-web em deploy/compose.coolify.yml não deve publicar portas diretas no host")
    web_env = _env_to_dict(web.get("environment"))
    if web_env.get("PORT") != "${WEB_PORT:-3010}":
        errors.append("bucketows-web deve configurar PORT=${WEB_PORT:-3010}")

    # Inicializadores e demais serviços de produção não podem depender de bind mounts de scripts/código-fonte do checkout
    for svc_name, svc_cfg in services.items():
        for vol in (svc_cfg.get("volumes") or []):
            vol_src = _extract_volume_source(vol)
            if is_forbidden_runtime_source_mount(vol_src):
                errors.append(
                    f"Serviço '{svc_name}' em {path.name} não pode montar script/código-fonte do host via volume ({vol_src})"
                )

    init_svc = services.get("bucketows-init", {})
    if (init_svc.get("build") or {}).get("dockerfile") != "docker/init.Dockerfile":
        errors.append("bucketows-init deve utilizar imagem autocontida (docker/init.Dockerfile)")
    init_vols = init_svc.get("volumes") or []
    has_no_create = any(
        isinstance(v, dict)
        and v.get("target") == "/storage-root"
        and (v.get("bind") or {}).get("create_host_path") is False
        for v in init_vols
    )
    if not has_no_create:
        errors.append("bucketows-init deve montar /storage-root com bind.create_host_path: false")

    # Model prep automático sem profiles manuais e isolado de vault/db/segredos
    model_init = services.get("bucketows-model-init", {})
    if (model_init.get("build") or {}).get("dockerfile") != "docker/model-init.Dockerfile":
        errors.append("bucketows-model-init deve utilizar imagem derivada autocontida (docker/model-init.Dockerfile)")
    whisper_init = services.get("bucketows-whisper-init", {})
    if (whisper_init.get("build") or {}).get("dockerfile") != "docker/transcriber.Dockerfile":
        errors.append("bucketows-whisper-init deve utilizar imagem autocontida (docker/transcriber.Dockerfile)")
    for prep_name in ("bucketows-model-init", "bucketows-whisper-init"):
        prep = services.get(prep_name, {})
        if prep.get("profiles"):
            errors.append(f"{prep_name} não deve depender de profile manual ('profiles')")
        prep_vols = " ".join(str(v) for v in (prep.get("volumes") or []))
        if "/data/vault" in prep_vols or "/mydata" in prep_vols:
            errors.append(f"{prep_name} não pode montar vault nem banco de dados")

    # Serviços internos não podem ter bucketows-public-net nem bucketows-outbound-net
    for internal_svc in ("bucketows-db", "bucketows-api", "bucketows-worker", "bucketows-transcriber", "bucketows-ollama", "bucketows-clamav"):
        svc_nets = set((services.get(internal_svc) or {}).get("networks") or [])
        if "bucketows-public-net" in svc_nets or "bucketows-outbound-net" in svc_nets:
            errors.append(f"{internal_svc} não pode estar conectado a bucketows-public-net ou bucketows-outbound-net")

    # Credenciais independentes obrigatórias sem fallback entre funções
    all_envs: dict[str, list[str]] = {}
    for svc_name, svc_cfg in services.items():
        for k, v in _env_to_dict(svc_cfg.get("environment")).items():
            all_envs.setdefault(k, []).append(f"{svc_name}:{v}")

    raw_text = path.read_text(encoding="utf-8")
    for cred in REQUIRED_INDEPENDENT_CREDS:
        if f"${{{cred}:?" not in raw_text:
            errors.append(f"Variável obrigatória {cred} deve falhar se ausente (${{{cred}:?...}})")
    if "${SURREAL_MIGRATION_PASSWORD:-${SURREAL_PASSWORD" in raw_text or "${SURREAL_BACKUP_PASSWORD:-${SURREAL_PASSWORD" in raw_text:
        errors.append("Proibido fallback de SURREAL_MIGRATION_PASSWORD/SURREAL_BACKUP_PASSWORD para SURREAL_PASSWORD")
    if "${EGRESS_SHARED_TOKEN:-${APP_SECRET" in raw_text:
        errors.append("Proibido fallback de EGRESS_SHARED_TOKEN para APP_SECRET")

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

    coolify_file = deploy_dir / "compose.coolify.yml"
    if coolify_file.exists():
        try:
            all_errors.extend(validate_coolify_compose(coolify_file))
        except Exception as exc:
            all_errors.append(f"compose.coolify.yml: {exc}")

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
        f"OK: {len(compose_files)} arquivos Compose e {len(workflow_files)} workflows validados com YAML estrito e regras de segurança."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
