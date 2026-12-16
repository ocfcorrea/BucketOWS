"""Adaptador oficial para Docker Engine + Docker Compose (sem dependência de Coolify)."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES
from scripts.setup.environment import (
    build_env_bundle,
    format_dotenv_file,
    validate_env_bundle,
)
from scripts.setup.preflight import VALID_VALIDATION_SCOPES, PreflightItem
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
from scripts.validate_compose import parse_strict_yaml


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


def _ps_quote(arg: str) -> str:
    """Escapa argumento para PowerShell usando aspas simples literais."""
    return "'" + arg.replace("'", "''") + "'"


def render_compose_commands(
    *,
    env_file: Path | str,
    target: str = "production",
    hardware_profile: str = "cpu",
    expose_localhost: bool = False,
    project_name: str | None = None,
) -> dict[str, Any]:
    """Gera comandos portáveis (Bash com `shlex.quote`, PowerShell e listas `argv` sem shell)."""
    files = compose_files_for(
        target=target,
        hardware_profile=hardware_profile,
        expose_localhost=expose_localhost,
    )
    proj = project_name or ("bucketows-dev" if target == "development" else "bucketows-prod")
    env_str = str(env_file)
    base_argv: list[str] = ["docker", "compose", "--env-file", env_str, "-p", proj]
    for f in files:
        base_argv.extend(["-f", f])

    actions_argv: dict[str, list[str]] = {
        "validate": [*base_argv, "config", "--quiet"],
        "up": [*base_argv, "up", "-d", "--build"],
        "ps": [*base_argv, "ps"],
        "logs_init": [
            *base_argv,
            "logs",
            "bucketows-init",
            "bucketows-model-init",
            "bucketows-whisper-init",
            "bucketows-db-migrate",
        ],
        "down": [*base_argv, "down"],
    }
    bash_cmds = {k: " ".join(shlex.quote(a) for a in argv) for k, argv in actions_argv.items()}
    ps_cmds = {
        k: f"{argv[0]} " + " ".join(_ps_quote(a) for a in argv[1:])
        for k, argv in actions_argv.items()
    }
    return {
        **bash_cmds,
        "powershell": ps_cmds,
        "argv": actions_argv,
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
    text = format_dotenv_file(
        bundle,
        schema=schema,
        preserve_unknown=(existing_values if mode in ("update", "recover") else None),
    )
    return bundle, meta, text


def _has_nvidia_reservation(compose_obj: dict[str, Any]) -> bool:
    services = compose_obj.get("services") or {}
    ollama = services.get("bucketows-ollama") or {}
    deploy_cfg = ollama.get("deploy") or {}
    resources = deploy_cfg.get("resources") or {}
    reservations = resources.get("reservations") or {}
    devices = reservations.get("devices") or []
    return any(isinstance(d, dict) and d.get("driver") == "nvidia" for d in devices)


def _check_hardware_profile(
    *,
    values: dict[str, str],
    hardware_profile: str,
    files: list[str],
    root: Path,
    rendered_compose: dict[str, Any] | None,
) -> list[PreflightItem]:
    items: list[PreflightItem] = []
    flash_attn = (values.get("OLLAMA_FLASH_ATTENTION") or "0").strip()
    whisper_dev = (values.get("WHISPER_DEVICE") or "cpu").strip().lower()
    whisper_gpu = (values.get("WHISPER_ALLOW_EXPERIMENTAL_GPU") or "false").strip().lower()

    if hardware_profile == "cpu":
        if flash_attn != "0" or whisper_dev != "cpu" or whisper_gpu == "true":
            items.append(
                PreflightItem(
                    "FAIL",
                    "Perfil de hardware CPU",
                    "Divergência entre perfil 'cpu' e variáveis do .env "
                    f"(OLLAMA_FLASH_ATTENTION={flash_attn!r}, WHISPER_DEVICE={whisper_dev!r}, "
                    f"WHISPER_ALLOW_EXPERIMENTAL_GPU={whisper_gpu!r}).",
                    scope="configuration",
                )
            )
        else:
            has_nvidia_cfg = False
            if rendered_compose is not None:
                has_nvidia_cfg = _has_nvidia_reservation(rendered_compose)
            elif any("nvidia" in f for f in files):
                has_nvidia_cfg = True
            else:
                for rel in files:
                    p = root / rel
                    if p.is_file():
                        loaded = parse_strict_yaml(p)
                        if isinstance(loaded, dict) and _has_nvidia_reservation(loaded):
                            has_nvidia_cfg = True
                            break
            if has_nvidia_cfg:
                items.append(
                    PreflightItem(
                        "FAIL",
                        "Perfil de hardware CPU",
                        "Compose selecionado contém reserva de dispositivo NVIDIA incompatível com o perfil CPU.",
                        scope="configuration",
                    )
                )
            else:
                items.append(
                    PreflightItem(
                        "PASS",
                        "Perfil de hardware CPU",
                        "Sem reserva obrigatória de GPU no Compose; Ollama e Whisper configurados para CPU.",
                        scope="configuration",
                    )
                )
    else:
        if flash_attn != "1":
            items.append(
                PreflightItem(
                    "FAIL",
                    "Perfil de hardware NVIDIA",
                    f"Divergência entre perfil 'nvidia' e .env: OLLAMA_FLASH_ATTENTION={flash_attn!r} (esperado '1').",
                    scope="configuration",
                )
            )
        else:
            has_nvidia_cfg = False
            if rendered_compose is not None:
                has_nvidia_cfg = _has_nvidia_reservation(rendered_compose)
            else:
                for rel in files:
                    p = root / rel
                    if p.is_file():
                        loaded = parse_strict_yaml(p)
                        if isinstance(loaded, dict) and _has_nvidia_reservation(loaded):
                            has_nvidia_cfg = True
                            break
            if not has_nvidia_cfg:
                items.append(
                    PreflightItem(
                        "FAIL",
                        "Perfil de hardware NVIDIA",
                        "Compose selecionado não define reserva de GPU NVIDIA em bucketows-ollama.",
                        scope="configuration",
                    )
                )
            else:
                items.append(
                    PreflightItem(
                        "PASS",
                        "Perfil de hardware NVIDIA",
                        "Reserva NVIDIA em bucketows-ollama e OLLAMA_FLASH_ATTENTION=1 consistentes (Whisper mantido em CPU).",
                        scope="configuration",
                    )
                )
    return items


def run_docker_compose_preflight(
    *,
    values: dict[str, str],
    env_file: Path | None = None,
    target: str = "production",
    hardware_profile: str = "cpu",
    expose_localhost: bool = False,
    repo_root: Path | None = None,
    run_docker_config: bool = False,
    validation_scope: str = "configuration",
    remote_host_probe: dict[str, Any] | None = None,
) -> list[PreflightItem]:
    """Executa preflight com separação explícita entre escopo administrativo e host destino."""
    if validation_scope not in VALID_VALIDATION_SCOPES:
        raise ValueError(
            f"Escopo de validação inválido: {validation_scope!r}. Use {', '.join(VALID_VALIDATION_SCOPES)}."
        )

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
        items.append(
            PreflightItem("FAIL", "Arquivos Compose presentes", f"Ausentes: {', '.join(missing_files)}", scope="configuration")
        )
    else:
        items.append(
            PreflightItem(
                "PASS",
                "Arquivos Compose selecionados",
                f"{' + '.join(files)} (perfil={hardware_profile})",
                scope="configuration",
            )
        )

    sync_errors = validate_schema_sync(root)
    if sync_errors:
        items.append(PreflightItem("FAIL", "Schema declarativo sincronizado", "; ".join(sync_errors), scope="configuration"))
    else:
        items.append(
            PreflightItem(
                "PASS",
                "Schema declarativo sincronizado",
                "Compose, schema, .env.example e Dockerfiles consistentes.",
                scope="configuration",
            )
        )

    app_env = (values.get("APP_ENV") or "production").strip().lower()
    if target == "production" and app_env not in ("production", "prod", "staging"):
        items.append(
            PreflightItem(
                "FAIL",
                "Contrato de ambiente em produção",
                f"APP_ENV={app_env!r} é incompatível com --target production (proibido rebaixar políticas de produção para development).",
                mandatory=True,
                scope="configuration",
            )
        )
    strict_https = target == "production"
    val_errors = validate_env_bundle(values, sch, strict_https=strict_https)
    if val_errors:
        items.append(
            PreflightItem("FAIL", "Configuração e segredos independentes", "; ".join(val_errors), scope="configuration")
        )
    else:
        present_sec = sum(1 for k in INDEPENDENT_CREDENTIAL_NAMES if (values.get(k) or "").strip())
        items.append(
            PreflightItem(
                "PASS",
                "Segredos independentes e variáveis obrigatórias",
                f"{present_sec}/{len(INDEPENDENT_CREDENTIAL_NAMES)} segredos distintos e parâmetros válidos.",
                scope="configuration",
            )
        )

    cookie_secure = (values.get("COOKIE_SECURE") or "true").strip().lower()
    if strict_https and cookie_secure != "true":
        items.append(
            PreflightItem("FAIL", "COOKIE_SECURE em produção", "COOKIE_SECURE deve permanecer 'true' em produção HTTPS.", scope="configuration")
        )
    else:
        items.append(PreflightItem("PASS", "Política de cookies de sessão", f"COOKIE_SECURE={cookie_secure}", scope="configuration"))

    clamav_req = (values.get("CLAMAV_REQUIRED") or "true").strip().lower()
    if target == "production" and clamav_req != "true":
        items.append(
            PreflightItem("FAIL", "Quarentena ClamAV em produção", "CLAMAV_REQUIRED deve permanecer 'true' em produção.", scope="configuration")
        )

    secret_provider = (values.get("SECRET_PROVIDER") or "environment").strip().lower()
    if secret_provider == "openbao":
        items.append(
            PreflightItem(
                "WARN",
                "Provedor de segredos (openbao — experimental)",
                "Experimental/pendente de homologação: API, worker e transcriber participam apenas de redes Docker internal:true sem rota direta para OpenBao externo, e SurrealDB/Restic/Egress/`${VAR:?}` ainda exigem variáveis de ambiente.",
                scope="advisory",
            )
        )
    elif secret_provider == "docker_secrets":
        items.append(
            PreflightItem(
                "WARN",
                "Provedor de segredos (docker_secrets)",
                "Suporte parcial: apenas serviços Python leem <NAME>_FILE; SurrealDB, Restic, Egress e `${VAR:?}` no Compose ainda exigem variáveis de ambiente.",
                scope="advisory",
            )
        )

    web_port = (values.get("WEB_PORT") or "3010").strip()
    port_valid = web_port.isdigit() and 1024 <= int(web_port) <= 65535
    items.append(
        PreflightItem(
            "PASS" if port_valid else "FAIL",
            "Porta interna bucketows-web",
            f"WEB_PORT={web_port} (faixa permitida 1024-65535; padrão 3010; apenas frontend publicado)",
            mandatory=not port_valid,
            scope="configuration",
        )
    )

    rendered_compose: dict[str, Any] | None = None
    if run_docker_config and env_file is not None:
        cmd = ["docker", "compose", "--env-file", str(env_file)]
        for f in files:
            cmd.extend(["-f", str(root / f)])
        cmd.extend(["config", "--format", "json"])
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode == 0:
            parsed_cfg = json.loads(proc.stdout) if proc.stdout.strip() else None
            if isinstance(parsed_cfg, dict):
                rendered_compose = parsed_cfg
            items.append(
                PreflightItem(
                    "PASS",
                    "Validação `docker compose config`",
                    "Sintaxe, interpolações e serviços efetivos resolvidos sem erro.",
                    scope="configuration",
                )
            )
        else:
            items.append(
                PreflightItem(
                    "FAIL",
                    "Validação `docker compose config`",
                    (proc.stderr or proc.stdout).strip(),
                    scope="configuration",
                )
            )

    items.extend(
        _check_hardware_profile(
            values=values,
            hardware_profile=hardware_profile,
            files=files,
            root=root,
            rendered_compose=rendered_compose,
        )
    )

    storage_root = (values.get("STORAGE_HOST_ROOT") or "").strip()
    req_ded = (values.get("REQUIRE_DEDICATED_MOUNT") or "true").strip().lower() == "true"
    exp_id = (values.get("EXPECTED_STORAGE_ID") or "").strip()
    raw_min_mb = (values.get("MIN_FREE_SPACE_MB") or "2048").strip()
    min_free_mb = int(raw_min_mb) if raw_min_mb.isdigit() else 2048

    if not storage_root:
        items.append(PreflightItem("FAIL", "Armazenamento persistente", "STORAGE_HOST_ROOT não definido.", scope="configuration"))
    elif validation_scope == "configuration":
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Montagem física, permissões e identidade no host destino",
                f"Escopo 'configuration' não inspeciona STORAGE_HOST_ROOT={storage_root} nem /proc/self/mountinfo no servidor destino.",
                scope="host",
            )
        )
        items.append(
            PreflightItem(
                "NOT VERIFIED",
                "Docker Engine e contexto no host destino",
                "Executar `--validation-scope local-host` no servidor destino para comprovar Docker Engine, permissões e espaço livre.",
                scope="host",
            )
        )
        if hardware_profile == "nvidia":
            items.append(
                PreflightItem(
                    "NOT VERIFIED",
                    "Driver NVIDIA e NVIDIA Container Toolkit",
                    "Executar `--validation-scope local-host --hardware nvidia` no servidor destino (`nvidia-smi` + runtime NVIDIA).",
                    scope="host",
                )
            )
    elif validation_scope == "remote-host":
        if not remote_host_probe:
            items.append(
                PreflightItem(
                    "NOT VERIFIED",
                    "Armazenamento, mountpoint e identidade no host remoto",
                    f"Nenhuma sonda autorizada do host remoto fornecida para STORAGE_HOST_ROOT={storage_root} (SSH não é dependência obrigatória).",
                    scope="host",
                )
            )
            items.append(
                PreflightItem(
                    "NOT VERIFIED",
                    "Docker Engine e contexto no host remoto",
                    "Validação remota pendente: executar `--validation-scope local-host` no servidor de destino ou fornecer payload autorizado.",
                    scope="host",
                )
            )
            if hardware_profile == "nvidia":
                items.append(
                    PreflightItem(
                        "NOT VERIFIED",
                        "Driver NVIDIA e NVIDIA Container Toolkit no host remoto",
                        "Validação remota de GPU pendente.",
                        scope="host",
                    )
                )
        else:
            def _strict_bool(key: str) -> bool | None:
                v = remote_host_probe.get(key)
                return v if isinstance(v, bool) else None

            def _strict_int(key: str) -> int | None:
                v = remote_host_probe.get(key)
                if isinstance(v, bool):
                    return None
                return v if isinstance(v, int) else None

            def _norm_probe_path(p: str) -> str:
                return str(p).strip().rstrip("/\\")

            probe_path_raw = remote_host_probe.get("storage_root")
            probe_path_ok = (
                isinstance(probe_path_raw, str)
                and bool(probe_path_raw.strip())
                and _norm_probe_path(probe_path_raw) == _norm_probe_path(storage_root)
            )
            free_mb_val = _strict_int("free_mb")
            b_exists = _strict_bool("storage_exists")
            b_dir = _strict_bool("storage_is_dir")
            b_sym = _strict_bool("storage_is_symlink")
            b_wr = _strict_bool("storage_writable")
            b_ded = _strict_bool("dedicated_mount")
            probe_types_ok = (
                b_exists is not None
                and b_dir is not None
                and b_sym is not None
                and b_wr is not None
                and (not req_ded or b_ded is not None)
                and free_mb_val is not None
            )
            probe_storage_ok = (
                probe_path_ok
                and probe_types_ok
                and b_exists is True
                and b_dir is True
                and b_sym is False
                and b_wr is True
                and (not req_ded or b_ded is True)
                and (not req_ded or remote_host_probe.get("identity_id") == exp_id)
                and (free_mb_val is not None and free_mb_val >= min_free_mb)
            )
            items.append(
                PreflightItem(
                    "PASS" if probe_storage_ok else "FAIL",
                    "Armazenamento e identidade física no host remoto",
                    f"path={storage_root}, probe_path={probe_path_raw!r}, probe_ok={probe_storage_ok}, id={remote_host_probe.get('identity_id')!r}",
                    scope="host",
                )
            )
            docker_ok_raw = _strict_bool("docker_ok")
            docker_ok = docker_ok_raw is True
            items.append(
                PreflightItem(
                    "PASS" if docker_ok else "FAIL",
                    "Docker Engine e contexto no host remoto",
                    f"contexto={remote_host_probe.get('docker_context', 'desconhecido')}",
                    scope="host",
                )
            )
            if hardware_profile == "nvidia":
                gpu_ok_raw = _strict_bool("nvidia_ok")
                gpu_ok = gpu_ok_raw is True
                items.append(
                    PreflightItem(
                        "PASS" if gpu_ok else "FAIL",
                        "Driver NVIDIA e NVIDIA Container Toolkit no host remoto",
                        f"nvidia_ok={gpu_ok}",
                        scope="host",
                    )
                )
    else:
        # validation_scope == "local-host"
        storage_path = Path(storage_root)
        insp = inspect_storage(storage_path, expected_id=(exp_id or None))
        if insp.is_symlink or insp.identity_status == "symlink":
            items.append(
                PreflightItem(
                    "FAIL",
                    "Diretório ou sentinela de armazenamento",
                    insp.identity_detail if insp.identity_status == "symlink" else f"'{storage_root}' é um link simbólico proibido.",
                    scope="host",
                )
            )
        elif not insp.exists or not insp.is_dir:
            items.append(
                PreflightItem("FAIL", "Diretório de armazenamento no host", f"'{storage_root}' não existe no host local.", scope="host")
            )
        elif not insp.writable:
            items.append(
                PreflightItem("FAIL", "Permissões de escrita no armazenamento", f"Diretório '{storage_root}' não gravável pelo usuário atual.", scope="host")
            )
        elif insp.free_mb is None or insp.free_mb < min_free_mb:
            items.append(
                PreflightItem(
                    "FAIL",
                    "Espaço disponível no armazenamento",
                    f"Espaço livre ({insp.free_mb} MB) abaixo do mínimo exigido ({min_free_mb} MB).",
                    scope="host",
                )
            )
        elif req_ded and insp.dedicated_mount is None:
            items.append(
                PreflightItem(
                    "FAIL",
                    "Montagem física dedicada",
                    f"Não foi possível comprovar mountpoint dedicado neste SO ({insp.mount_detail}).",
                    scope="host",
                )
            )
        elif req_ded and insp.dedicated_mount is False:
            items.append(PreflightItem("FAIL", "Montagem física dedicada", insp.mount_detail, scope="host"))
        elif req_ded and insp.identity_status != "valid":
            items.append(
                PreflightItem(
                    "FAIL",
                    f"Identidade do armazenamento ({insp.identity_status})",
                    insp.identity_detail,
                    scope="host",
                )
            )
        else:
            items.append(
                PreflightItem(
                    "PASS",
                    "Armazenamento e identidade física",
                    f"path={storage_root}, livre={insp.free_mb} MB (>= {min_free_mb} MB), gravável=True, status={insp.identity_status}, {insp.mount_detail}",
                    scope="host",
                )
            )

        docker_bin = shutil.which("docker")
        docker_endpoint_remote = False
        if not docker_bin:
            items.append(PreflightItem("FAIL", "Docker Engine no host", "Binário `docker` não encontrado no PATH.", scope="host"))
        else:
            ctx_proc = subprocess.run([docker_bin, "context", "show"], capture_output=True, text=True, check=False)
            ctx_name = (ctx_proc.stdout or "default").strip()
            ep_proc = subprocess.run(
                [docker_bin, "context", "inspect", ctx_name, "--format", "{{.Endpoints.docker.Host}}"],
                capture_output=True,
                text=True,
                check=False,
            )
            docker_host_env = os.environ.get("DOCKER_HOST", "").strip()
            effective_ep = docker_host_env or (ep_proc.stdout or "").strip()
            if effective_ep.lower().startswith(("ssh://", "tcp://", "http://", "https://")):
                docker_endpoint_remote = True

            info_proc = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                check=False,
            )
            if docker_endpoint_remote:
                items.append(
                    PreflightItem(
                        "FAIL",
                        "Docker Engine e contexto no host",
                        f"Endpoint Docker aponta para daemon remoto ({effective_ep!r}, contexto={ctx_name}); "
                        "proibido combinar armazenamento local com daemon remoto em `--validation-scope local-host`. Execute no host destino ou use `--validation-scope remote-host`.",
                        scope="host",
                    )
                )
            elif info_proc.returncode != 0:
                items.append(
                    PreflightItem(
                        "FAIL",
                        "Docker Engine no host",
                        (info_proc.stderr or info_proc.stdout or "Daemon Docker inacessível").strip(),
                        scope="host",
                    )
                )
            else:
                items.append(
                    PreflightItem(
                        "PASS",
                        "Docker Engine e contexto no host",
                        f"Docker {info_proc.stdout.strip()} (contexto={ctx_name})",
                        scope="host",
                    )
                )

        if hardware_profile == "nvidia":
            if docker_endpoint_remote:
                items.append(
                    PreflightItem(
                        "FAIL",
                        "Driver NVIDIA e NVIDIA Container Toolkit no host",
                        "Endpoint Docker remoto detectado em `local-host`; execute `preflight` diretamente no servidor com GPU ou forneça sonda remota.",
                        scope="host",
                    )
                )
            else:
                nvidia_smi = shutil.which("nvidia-smi")
                smi_ok = False
                if nvidia_smi:
                    smi_proc = subprocess.run([nvidia_smi, "-L"], capture_output=True, text=True, check=False)
                    smi_ok = smi_proc.returncode == 0 and bool(smi_proc.stdout.strip())
                runtime_ok = False
                if docker_bin:
                    rt_proc = subprocess.run(
                        [docker_bin, "info", "--format", "{{json .Runtimes}}"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    runtime_ok = rt_proc.returncode == 0 and "nvidia" in rt_proc.stdout.lower()
                if smi_ok and runtime_ok:
                    items.append(
                        PreflightItem(
                            "PASS",
                            "Driver NVIDIA e NVIDIA Container Toolkit no host",
                            "GPU detectada via nvidia-smi e runtime 'nvidia' ativo no Docker.",
                            scope="host",
                        )
                    )
                else:
                    items.append(
                        PreflightItem(
                            "FAIL",
                            "Driver NVIDIA e NVIDIA Container Toolkit no host",
                            f"smi_ok={smi_ok}, docker_nvidia_runtime={runtime_ok}.",
                            scope="host",
                        )
                    )

    backup_enabled = (values.get("BACKUP_ENABLED") or "false").strip().lower()
    items.append(
        PreflightItem(
            "WARN",
            "Backup periódico e destino independente 3-2-1",
            f"BACKUP_ENABLED={backup_enabled}; homologar `scripts/backup` + `scripts/verify-backup` e restore antes de ativar.",
            scope="advisory",
        )
    )
    items.append(
        PreflightItem(
            "WARN",
            "Proxy reverso HTTPS externo e TRUSTED_PROXY_IPS",
            "Publicar somente `bucketows-web` atrás de TLS válido (Traefik/Nginx/Caddy) e ajustar TRUSTED_PROXY_IPS ao IP/CIDR do proxy.",
            scope="advisory",
        )
    )
    return items
