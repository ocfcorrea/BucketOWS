"""Adaptador oficial para Docker Engine + Docker Compose (sem dependência de Coolify)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES
from scripts.setup.environment import (
    build_env_bundle,
    format_dotenv_file,
    validate_env_bundle,
)
from scripts.setup.preflight import PreflightItem
from scripts.setup.schema import (
    PRODUCTION_COMPOSE_REL,
    PRODUCTION_CPU_REL,
    PRODUCTION_LOCALHOST_REL,
    PRODUCTION_NVIDIA_REL,
    default_repo_root,
    load_variables_schema,
    validate_schema_sync,
)
from scripts.setup.storage import inspect_storage


def compose_files_for(
    *,
    target: str = "production",
    hardware_profile: str = "cpu",
    expose_localhost: bool = False,
) -> list[str]:
    """Seleciona os arquivos Docker Compose para o modo e perfil de hardware escolhidos."""
    if target not in ("production", "development"):
        raise ValueError(f"Target inválido: {target!r}. Use 'production' ou 'development'.")
    if hardware_profile not in ("cpu", "nvidia"):
        raise ValueError(f"Perfil de hardware inválido: {hardware_profile!r}. Use 'cpu' ou 'nvidia'.")

    if target == "development":
        files = ["deploy/compose.development.yml"]
        if hardware_profile == "cpu":
            files.append("deploy/compose.cpu.yml")
        return files

    files = [PRODUCTION_COMPOSE_REL]
    if hardware_profile == "cpu":
        files.append(PRODUCTION_CPU_REL)
    else:
        files.append(PRODUCTION_NVIDIA_REL)
    if expose_localhost:
        files.append(PRODUCTION_LOCALHOST_REL)
    return files


def render_compose_commands(
    *,
    env_file: Path | str,
    target: str = "production",
    hardware_profile: str = "cpu",
    expose_localhost: bool = False,
    project_name: str | None = None,
) -> dict[str, str]:
    """Gera comandos reproduzíveis e explícitos de validação, subida e encerramento."""
    files = compose_files_for(
        target=target,
        hardware_profile=hardware_profile,
        expose_localhost=expose_localhost,
    )
    proj = project_name or ("bucketows-dev" if target == "development" else "bucketows-prod")
    f_flags = " ".join(f"-f {f}" for f in files)
    env_str = str(env_file)
    base = f"docker compose --env-file {env_str} -p {proj} {f_flags}"
    return {
        "validate": f"{base} config --quiet",
        "up": f"{base} up -d --build",
        "ps": f"{base} ps",
        "logs_init": f"{base} logs bucketows-init bucketows-model-init bucketows-whisper-init bucketows-db-migrate",
        "down": f"{base} down",
    }


def generate_compose_env(
    *,
    mode: str,
    hardware_profile: str,
    existing_values: dict[str, str] | None = None,
    overrides: dict[str, str] | None = None,
    schema: dict[str, Any] | None = None,
    allow_generate_missing_secrets_on_update: bool = False,
) -> tuple[dict[str, str], dict[str, Any], str]:
    """Gera mapa + texto `.env` agnóstico com perfil CPU ou NVIDIA."""
    ovr = dict(overrides or {})
    if hardware_profile == "cpu":
        ovr.setdefault("OLLAMA_FLASH_ATTENTION", "0")
        ovr.setdefault("WHISPER_DEVICE", "cpu")
        ovr.setdefault("WHISPER_ALLOW_EXPERIMENTAL_GPU", "false")
    elif hardware_profile == "nvidia":
        ovr.setdefault("OLLAMA_FLASH_ATTENTION", "1")
        ovr.setdefault("WHISPER_DEVICE", "cpu")
        ovr.setdefault("WHISPER_ALLOW_EXPERIMENTAL_GPU", "false")
    bundle, meta = build_env_bundle(
        mode=mode,
        existing_values=existing_values,
        overrides=ovr,
        schema=schema,
        allow_generate_missing_secrets_on_update=allow_generate_missing_secrets_on_update,
    )
    text = format_dotenv_file(bundle, schema=schema)
    return bundle, meta, text


def run_docker_compose_preflight(
    *,
    values: dict[str, str],
    env_file: Path | None = None,
    target: str = "production",
    hardware_profile: str = "cpu",
    expose_localhost: bool = False,
    repo_root: Path | None = None,
    run_docker_config: bool = False,
) -> list[PreflightItem]:
    """Executa preflight completo para implantação Docker Compose independente."""
    root = repo_root or default_repo_root()
    sch = load_variables_schema(root)
    items: list[PreflightItem] = []

    files = compose_files_for(
        target=target,
        hardware_profile=hardware_profile,
        expose_localhost=expose_localhost,
    )
    missing_files = [f for f in files if not (root / f).is_file()]
    if missing_files:
        items.append(PreflightItem("FAIL", "Arquivos Compose presentes", f"Ausentes: {', '.join(missing_files)}"))
    else:
        items.append(PreflightItem("PASS", "Arquivos Compose selecionados", f"{' + '.join(files)} (perfil={hardware_profile})"))

    sync_errors = validate_schema_sync(root)
    if sync_errors:
        items.append(PreflightItem("FAIL", "Schema declarativo sincronizado", "; ".join(sync_errors)))
    else:
        items.append(PreflightItem("PASS", "Schema declarativo sincronizado", "Compose, schema, .env.example e Dockerfiles consistentes."))

    app_env = (values.get("APP_ENV") or "production").strip().lower()
    strict_https = target == "production" and app_env in ("production", "prod", "staging")
    val_errors = validate_env_bundle(values, sch, strict_https=strict_https)
    if val_errors:
        items.append(PreflightItem("FAIL", "Configuração e segredos independentes", "; ".join(val_errors)))
    else:
        present_sec = sum(1 for k in INDEPENDENT_CREDENTIAL_NAMES if (values.get(k) or "").strip())
        items.append(
            PreflightItem(
                "PASS",
                "Segredos independentes e variáveis obrigatórias",
                f"{present_sec}/{len(INDEPENDENT_CREDENTIAL_NAMES)} segredos distintos e parâmetros válidos.",
            )
        )

    cookie_secure = (values.get("COOKIE_SECURE") or "true").strip().lower()
    if strict_https and cookie_secure != "true":
        items.append(PreflightItem("FAIL", "COOKIE_SECURE em produção", "COOKIE_SECURE deve permanecer 'true' em produção HTTPS."))
    else:
        items.append(PreflightItem("PASS", "Política de cookies de sessão", f"COOKIE_SECURE={cookie_secure}"))

    web_port = (values.get("WEB_PORT") or "3010").strip()
    port_valid = web_port.isdigit() and 1024 <= int(web_port) <= 65535
    items.append(
        PreflightItem(
            "PASS" if port_valid else "FAIL",
            "Porta interna bucketows-web",
            f"WEB_PORT={web_port} (faixa permitida 1024-65535; padrão 3010; apenas frontend publicado)",
            mandatory=not port_valid,
        )
    )

    storage_root = (values.get("STORAGE_HOST_ROOT") or "").strip()
    req_ded = (values.get("REQUIRE_DEDICATED_MOUNT") or "true").strip().lower() == "true"
    exp_id = (values.get("EXPECTED_STORAGE_ID") or "").strip()
    if not storage_root:
        items.append(PreflightItem("FAIL", "Armazenamento persistente", "STORAGE_HOST_ROOT não definido."))
    else:
        insp = inspect_storage(Path(storage_root))
        if os.name == "posix" and Path("/proc/self/mountinfo").is_file():
            if not insp.exists or not insp.is_dir:
                items.append(PreflightItem("FAIL", "Diretório de armazenamento no host", f"'{storage_root}' não existe no host."))
            elif req_ded and insp.dedicated_mount is False:
                items.append(PreflightItem("FAIL", "Montagem física dedicada", insp.mount_detail))
            elif req_ded and not insp.identity_id:
                items.append(PreflightItem("FAIL", "Identidade do armazenamento", f"Arquivo {insp.identity_file} ausente."))
            elif req_ded and insp.identity_id != exp_id:
                items.append(
                    PreflightItem(
                        "FAIL",
                        "Identidade do armazenamento",
                        f"Divergente (arquivo={insp.identity_id!r}, EXPECTED_STORAGE_ID={exp_id!r}).",
                    )
                )
            else:
                items.append(
                    PreflightItem(
                        "PASS",
                        "Armazenamento e identidade física",
                        f"path={storage_root}, livre={insp.free_mb} MB, {insp.mount_detail}",
                    )
                )
        else:
            items.append(
                PreflightItem(
                    "NOT VERIFIED",
                    "Montagem física e identidade no host destino",
                    f"Execução fora do host Linux destino (STORAGE_HOST_ROOT={storage_root}); validar no servidor antes do deploy.",
                )
            )

    if run_docker_config and env_file is not None:
        cmd = ["docker", "compose", "--env-file", str(env_file)]
        for f in files:
            cmd.extend(["-f", str(root / f)])
        cmd.extend(["config", "--quiet"])
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True)
        if proc.returncode == 0:
            items.append(PreflightItem("PASS", "Validação `docker compose config`", "Sintaxe e interpolações resolvidas sem erro."))
        else:
            items.append(PreflightItem("FAIL", "Validação `docker compose config`", (proc.stderr or proc.stdout).strip()))

    if hardware_profile == "nvidia":
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Driver NVIDIA e NVIDIA Container Toolkit",
                "Validar no servidor de destino: `nvidia-smi` e `docker run --rm --gpus all ...`.",
            )
        )
    else:
        items.append(PreflightItem("PASS", "Perfil de hardware CPU", "Sem reserva obrigatória de GPU; Ollama e Whisper em CPU."))

    backup_enabled = (values.get("BACKUP_ENABLED") or "false").strip().lower()
    items.append(
        PreflightItem(
            "WARN",
            "Backup periódico e destino independente 3-2-1",
            f"BACKUP_ENABLED={backup_enabled}; homologar `scripts/backup` + `scripts/verify-backup` e restore antes de ativar.",
        )
    )
    items.append(
        PreflightItem(
            "WARN",
            "Proxy reverso HTTPS externo e TRUSTED_PROXY_IPS",
            "Publicar somente `bucketows-web` atrás de TLS válido (Traefik/Nginx/Caddy) e ajustar TRUSTED_PROXY_IPS ao IP/CIDR do proxy.",
        )
    )
    return items
