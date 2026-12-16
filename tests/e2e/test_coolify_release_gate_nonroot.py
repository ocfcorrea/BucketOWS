"""Release Gate obrigatório (COOLIFY-OPS-02.10 + INC-11): valida inicializadores autocontidos,
bind mount real `database:/mydata`, shell `-ec`, falhas estritas e SurrealDB v2.7.0 RocksDB não-root (UID 10001).
"""

from __future__ import annotations

import os
import subprocess
import time
import uuid
from pathlib import Path

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or REPO_ROOT),
        env=merged_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Comando falhou (rc={proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _ensure_release_gate_enabled() -> None:
    if os.environ.get("BUCKETOWS_RUN_DEPLOY_RELEASE_GATE") != "1":
        pytest.skip("Defina BUCKETOWS_RUN_DEPLOY_RELEASE_GATE=1 para executar o release gate Docker não-root.")


def test_coolify_release_gate_nonroot_initializers_paths_and_rocksdb_migrations(tmp_path: Path) -> None:
    """Valida FIX-08/09 com `-ec`, negativos estritos reais, bind mount `database:/mydata` e RocksDB UID 10001."""
    _ensure_release_gate_enabled()

    suffix = uuid.uuid4().hex[:8]
    init_img = f"bucketows-rg-init:{suffix}"
    model_init_img = f"bucketows-rg-model-init:{suffix}"
    whisper_img = f"bucketows-rg-transcriber:{suffix}"
    api_img = f"bucketows-rg-api:{suffix}"
    net_name = f"bucketows-rg-net-{suffix}"
    db_name = f"bucketows-rg-db-{suffix}"

    host_storage = tmp_path / "host_bind_storage"
    host_db_dir = host_storage / "database"
    host_vault_orig = host_storage / "vault" / "originals"
    host_db_dir.mkdir(parents=True)
    host_vault_orig.mkdir(parents=True)
    (host_vault_orig / "pre.txt").write_text("dado-preexistente", encoding="utf-8")

    try:
        # 1. Build real das imagens dos inicializadores e da API (sem bind mounts de scripts)
        _run(["docker", "build", "-f", "docker/init.Dockerfile", "-t", init_img, "."])
        _run(["docker", "build", "-f", "docker/model-init.Dockerfile", "-t", model_init_img, "."])
        _run(["docker", "build", "-f", "docker/transcriber.Dockerfile", "-t", whisper_img, "."])
        _run(["docker", "build", "-f", "docker/api.Dockerfile", "-t", api_img, "."])

        # 2. FIX-08 & FIX-09: `/bin/sh -ec` interrompe imediatamente em falha intermediária
        fix08_cmd = (
            'ROOT="/tmp/storage \'teste\' com espaco"; '
            'mkdir -p "${ROOT}/database" "${ROOT}/vault/originals"; '
            'chmod 700 "${ROOT}"; '
            'echo "keep-me" > "${ROOT}/database/sentinel.keep"; '
            'echo "keep-vault" > "${ROOT}/vault/originals/existing.txt"; '
            '/bin/sh /usr/local/bin/init-stack "${ROOT}"; '
            'test "$(cat "${ROOT}/database/sentinel.keep")" = "keep-me"; '
            'test "$(cat "${ROOT}/vault/originals/existing.txt")" = "keep-vault"; '
            'test "$(stat -c %u:%g "${ROOT}/database")" = "10001:10001"; '
            'test "$(stat -c %u:%g "${ROOT}/clamav")" = "1000:1000"; '
            'echo "FIX08_09_OK"'
        )
        res_fix = _run(
            [
                "docker",
                "run",
                "--rm",
                "-w",
                "/tmp",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=false",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                "--entrypoint",
                "/bin/sh",
                init_img,
                "-ec",
                fix08_cmd,
            ],
            cwd=tmp_path,
        )
        assert "FIX08_09_OK" in res_fix.stdout

        # Regressão negativa (`INC-11`): falha intermediária com `-ec` impede `echo FIX08_09_OK`
        neg_fix = _run(
            [
                "docker",
                "run",
                "--rm",
                "-w",
                "/tmp",
                "--entrypoint",
                "/bin/sh",
                init_img,
                "-ec",
                'false; echo "FIX08_09_OK"',
            ],
            cwd=tmp_path,
            check=False,
        )
        assert neg_fix.returncode != 0
        assert "FIX08_09_OK" not in neg_fix.stdout

        # 3. Rede isolada e bind mount real reproduzindo produção (`STORAGE_HOST_ROOT:/storage-root` -> `database:/mydata`)
        _run(["docker", "network", "create", net_name])

        # Contamina subdiretórios como root:root
        _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{host_storage}:/storage-root",
                "--entrypoint",
                "/bin/sh",
                init_img,
                "-ec",
                "chown -R 0:0 /storage-root/database /storage-root/vault && chmod 755 /storage-root/database",
            ],
            cwd=tmp_path,
        )

        # Falha explícita quando REQUIRE_DEDICATED_MOUNT=true sem identidade esperada
        bad_init = _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{host_storage}:/storage-root",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=missing-id",
                init_img,
                "/storage-root",
            ],
            cwd=tmp_path,
            check=False,
        )
        assert bad_init.returncode == 1
        assert "[BucketOWS Init]" in bad_init.stdout
        assert "Identidade do armazenamento físico ausente" in bad_init.stderr

        # Cria sentinela explícita e executa init-stack com capabilities restritas idênticas ao Compose de produção
        from scripts.setup.storage import create_storage_identity

        sid, created = create_storage_identity(host_storage, storage_id=f"rg-bind-{suffix}", authorize_create=True)
        assert created is True

        ok_init = _run(
            [
                "docker",
                "run",
                "--rm",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHOWN",
                "--cap-add",
                "DAC_OVERRIDE",
                "--cap-add",
                "DAC_READ_SEARCH",
                "--cap-add",
                "FOWNER",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--security-opt",
                "no-new-privileges:true",
                "-v",
                f"{host_storage}:/storage-root",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                f"EXPECTED_STORAGE_ID={sid}",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                init_img,
                "/storage-root",
            ],
            cwd=tmp_path,
        )
        assert "UID 10001 e UID 1000 verificados" in ok_init.stdout

        # Confirma preservação do dado preexistente em UID 10001 após reparo
        chk_pre = _run(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "10001:10001",
                "-v",
                f"{host_storage}:/storage-root",
                "--entrypoint",
                "/bin/sh",
                init_img,
                "-ec",
                "cat /storage-root/vault/originals/pre.txt",
            ],
            cwd=tmp_path,
        )
        assert chk_pre.stdout.strip() == "dado-preexistente"

        # 4. SurrealDB v2.7.0 com bind mount EXATO de produção (`database:/mydata`), UID 10001:10001, cap_drop ALL, no-new-privileges
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                db_name,
                "--network",
                net_name,
                "--network-alias",
                "bucketows-db",
                "--user",
                "10001:10001",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "-v",
                f"{host_db_dir}:/mydata",
                "surrealdb/surrealdb:v2.7.0",
                "start",
                "--log",
                "warn",
                "--user",
                "root",
                "--pass",
                "rg-root-password-0123456789",
                "rocksdb:/mydata/bucketows.db",
            ],
            cwd=tmp_path,
        )

        ready = False
        for _ in range(30):
            chk = _run(
                ["docker", "exec", db_name, "/surreal", "isready", "--conn", "http://127.0.0.1:8000"],
                cwd=tmp_path,
                check=False,
            )
            if chk.returncode == 0:
                ready = True
                break
            time.sleep(1)
        assert ready, "SurrealDB não-root (UID 10001) com bind mount RocksDB `database:/mydata` não ficou pronto em 30s"

        # 5. Bootstrap e migrations (v36) executados pela imagem real docker/api.Dockerfile
        mig_env = [
            "-e", "APP_ENV=production",
            "-e", "SURREAL_URL=ws://bucketows-db:8000/rpc",
            "-e", "SURREAL_STORAGE_ENGINE=rocksdb",
            "-e", "SURREAL_NAMESPACE=bucketows",
            "-e", "SURREAL_DATABASE=bucketows",
            "-e", "SURREAL_USER=root",
            "-e", "SURREAL_PASSWORD=rg-root-password-0123456789",
            "-e", "SURREAL_ROOT_PASSWORD=rg-root-password-0123456789",
            "-e", "SURREAL_MIGRATION_USER=bucketows_migrator",
            "-e", "SURREAL_MIGRATION_PASSWORD=rg-migrator-password-0123456789",
            "-e", "SURREAL_APP_USER=bucketows_app",
            "-e", "SURREAL_APP_PASSWORD=rg-app-password-0123456789",
            "-e", "SURREAL_BACKUP_USER=bucketows_backup",
            "-e", "SURREAL_BACKUP_PASSWORD=rg-backup-password-0123456789",
        ]
        _run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                net_name,
                *mig_env,
                "--entrypoint",
                "/bin/sh",
                api_img,
                "-ec",
                "python -m open_notebook.cli.db bootstrap && SURREAL_USER=$SURREAL_MIGRATION_USER SURREAL_PASSWORD=$SURREAL_MIGRATION_PASSWORD python -m open_notebook.cli.db migrate",
            ],
            cwd=tmp_path,
        )

        # 6. Verificação estrita offline dos inicializadores Ollama e Whisper validando causa exata (`INC-11`)
        strict_ollama = _run(
            [
                "docker",
                "run",
                "--rm",
                "-w",
                "/tmp",
                "-e",
                "AUTO_PREPARE_MODELS=true",
                "-e",
                "OLLAMA_ALLOW_MODEL_DOWNLOAD=false",
                "-e",
                "PREPARE_MODELS_STRICT=true",
                model_init_img,
            ],
            cwd=tmp_path,
            check=False,
        )
        assert strict_ollama.returncode == 1
        assert "[BucketOWS Models] Iniciando preparação dos modelos Ollama" in strict_ollama.stdout
        assert "Download automático desabilitado" in strict_ollama.stdout
        assert "Pré-condições de modelos Ollama não satisfeitas com PREPARE_MODELS_STRICT=true" in strict_ollama.stderr

        strict_whisper = _run(
            [
                "docker",
                "run",
                "--rm",
                "-w",
                "/tmp",
                "-e",
                "AUTO_PREPARE_MODELS=true",
                "-e",
                "WHISPER_ALLOW_MODEL_DOWNLOAD=false",
                "-e",
                "PREPARE_MODELS_STRICT=true",
                "--entrypoint",
                "/bin/sh",
                whisper_img,
                "/usr/local/bin/prepare-whisper-model",
            ],
            cwd=tmp_path,
            check=False,
        )
        assert strict_whisper.returncode == 1
        assert "[BucketOWS Whisper Init] Verificando modelo Faster Whisper" in strict_whisper.stdout
        assert "ERRO CRÍTICO: Modelo Whisper offline inválido/ausente em modo estrito" in strict_whisper.stderr

        # Confirma que whisper-init roda efetivamente como UID 10001 não-root dentro da imagem
        uid_check = _run(
            [
                "docker",
                "run",
                "--rm",
                "--entrypoint",
                "/usr/bin/id",
                whisper_img,
                "-u",
            ],
            cwd=tmp_path,
        )
        assert uid_check.stdout.strip() == "10001"

    finally:
        _run(["docker", "rm", "-f", db_name], check=False)
        _run(["docker", "network", "rm", net_name], check=False)
        for img in (init_img, model_init_img, whisper_img, api_img):
            _run(["docker", "rmi", "-f", img], check=False)


def test_standalone_docker_compose_production_cpu_and_nvidia_without_coolify(tmp_path: Path) -> None:
    """Valida geração .env via scripts/setup e resolução real `docker compose config` CPU, NVIDIA e portas."""
    _ensure_release_gate_enabled()

    from scripts.setup.cli import main as setup_main

    env_path = tmp_path / "standalone-prod.env"
    storage_dir = tmp_path / "host-storage"
    storage_dir.mkdir()

    assert (
        setup_main(
            [
                "storage",
                "--storage-root",
                str(storage_dir),
                "--init-identity",
                "--storage-id",
                "standalone-rg-disk",
                "--authorize",
            ]
        )
        == 0
    )

    assert (
        setup_main(
            [
                "generate",
                "--adapter",
                "compose",
                "--target",
                "production",
                "--hardware",
                "cpu",
                "--mode",
                "new",
                "--non-interactive",
                "--base-url",
                "https://kb.standalone.invalid",
                "--storage-root",
                storage_dir.as_posix(),
                "--expected-storage-id",
                "standalone-rg-disk",
                "--web-port",
                "3100",
                "--output",
                str(env_path),
            ]
        )
        == 0
    )

    for files in (
        ["deploy/compose.production.yml", "deploy/compose.production.cpu.yml"],
        ["deploy/compose.production.yml", "deploy/compose.production.nvidia.yml"],
        ["deploy/compose.production.yml", "deploy/compose.production.cpu.yml", "deploy/compose.production.localhost.yml"],
    ):
        cmd = ["docker", "compose", "--env-file", str(env_path)]
        for f in files:
            cmd.extend(["-f", f])
        cmd.extend(["config", "--quiet"])
        _run(cmd)


def test_production_compose_cpu_standalone_14_services_without_coolify(tmp_path: Path) -> None:
    """Valida subida integral dos 14 serviços de produção Docker-Native (CPU) estritamente não-root sem Coolify."""
    if os.environ.get("BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E") != "1":
        pytest.skip("Defina BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1 para executar o teste completo de 14 serviços.")

    from scripts.setup.cli import main as setup_main

    project = f"bucketows-prod-e2e-{uuid.uuid4().hex[:6]}"
    storage_dir = tmp_path / "prod_storage"
    storage_dir.mkdir()
    env_path = tmp_path / "prod.e2e.env"

    assert (
        setup_main(
            [
                "storage",
                "--storage-root",
                str(storage_dir),
                "--init-identity",
                "--storage-id",
                f"prod-e2e-{project}",
                "--authorize",
            ]
        )
        == 0
    )
    assert (
        setup_main(
            [
                "generate",
                "--adapter",
                "compose",
                "--target",
                "production",
                "--hardware",
                "cpu",
                "--mode",
                "new",
                "--non-interactive",
                "--base-url",
                "https://e2e.standalone.invalid",
                "--storage-root",
                storage_dir.as_posix(),
                "--expected-storage-id",
                f"prod-e2e-{project}",
                "--web-port",
                "23110",
                "--chat-model",
                "qwen2.5:0.5b",
                "--embedding-model",
                "all-minilm",
                "--whisper-model",
                "tiny",
                "--output",
                str(env_path),
            ]
        )
        == 0
    )

    # Ajustes mínimos via .env (SEM override root!) para espaço compacto e modelos reduzidos no teste local
    extra_lines = env_path.read_text(encoding="utf-8") + "\nMIN_FREE_SPACE_MB=64\nPREPARE_MODELS_STRICT=false\n"
    env_path.write_text(extra_lines, encoding="utf-8")

    compose_args = [
        "docker",
        "compose",
        "--env-file",
        str(env_path),
        "-p",
        project,
        "-f",
        "deploy/compose.production.yml",
        "-f",
        "deploy/compose.production.cpu.yml",
        "-f",
        "deploy/compose.production.localhost.yml",
    ]
    try:
        _run([*compose_args, "up", "-d", "--build", "--wait", "--wait-timeout", "300"])
        ps = _run([*compose_args, "ps", "--all", "--format", "json"])
        assert "bucketows-web" in ps.stdout
        resp = httpx.get("http://127.0.0.1:23110/api/config", timeout=15.0)
        assert resp.status_code == 200
        assert resp.json().get("dbStatus") == "online"
    finally:
        _run([*compose_args, "down", "-v", "--remove-orphans"], check=False)
