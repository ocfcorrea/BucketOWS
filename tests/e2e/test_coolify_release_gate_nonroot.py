"""Release Gate obrigatório (COOLIFY-OPS-02.10): valida inicializadores autocontidos,
FIX-08..FIX-11 e SurrealDB v2.7.0 RocksDB não-root (UID 10001) no Docker real.
"""

from __future__ import annotations

import os
import subprocess
import time
import uuid
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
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
    """Valida FIX-08, FIX-09, imagens autocontidas, CWD independente e SurrealDB RocksDB como UID 10001."""
    _ensure_release_gate_enabled()

    suffix = uuid.uuid4().hex[:8]
    init_img = f"bucketows-rg-init:{suffix}"
    model_init_img = f"bucketows-rg-model-init:{suffix}"
    whisper_img = f"bucketows-rg-transcriber:{suffix}"
    api_img = f"bucketows-rg-api:{suffix}"
    net_name = f"bucketows-rg-net-{suffix}"
    vol_name = f"bucketows-rg-storage-{suffix}"
    db_name = f"bucketows-rg-db-{suffix}"

    try:
        # 1. Build real das imagens dos inicializadores e da API (sem bind mounts de scripts)
        _run(["docker", "build", "-f", "docker/init.Dockerfile", "-t", init_img, "."])
        _run(["docker", "build", "-f", "docker/model-init.Dockerfile", "-t", model_init_img, "."])
        _run(["docker", "build", "-f", "docker/transcriber.Dockerfile", "-t", whisper_img, "."])
        _run(["docker", "build", "-f", "docker/api.Dockerfile", "-t", api_img, "."])

        # 2. FIX-08 & FIX-09: executa bucketows-init a partir de CWD fora do checkout (/tmp) com:
        #    - caminho contendo espaços e apóstrofos
        #    - diretório raiz chmod 700 root:root (sem permissão de travessia da raiz)
        #    - subdiretórios pré-contaminados como root:root preservando arquivo sentinela preexistente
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
                "-c",
                fix08_cmd,
            ],
            cwd=tmp_path,
        )
        assert "FIX08_09_OK" in res_fix.stdout

        # 3. Rede isolada e volume ext4 Linux real populado pelo bucketows-init real
        _run(["docker", "network", "create", net_name])
        _run(["docker", "volume", "create", vol_name])

        # Contamina volume com root:root e dados preexistentes, e verifica que bucketows-init repara e aplica 10001:10001
        _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{vol_name}:/storage-root",
                "--entrypoint",
                "/bin/sh",
                init_img,
                "-c",
                "mkdir -p /storage-root/database /storage-root/vault/originals && chmod 755 /storage-root/database && printf 'dado-preexistente' > /storage-root/vault/originals/pre.txt",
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
                f"{vol_name}:/storage-root",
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
        assert bad_init.returncode != 0

        # Execução válida de init-stack em volume vazio/contaminado
        ok_init = _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{vol_name}:/storage-root",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=false",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                init_img,
                "/storage-root",
            ],
            cwd=tmp_path,
        )
        assert "UID 10001 e UID 1000 verificados" in ok_init.stdout

        # Confirma preservação do dado preexistente após reparo de permissões
        chk_pre = _run(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "10001:10001",
                "-v",
                f"{vol_name}:/storage-root",
                "--entrypoint",
                "/bin/sh",
                init_img,
                "-c",
                "cat /storage-root/vault/originals/pre.txt",
            ],
            cwd=tmp_path,
        )
        assert chk_pre.stdout.strip() == "dado-preexistente"

        # 4. SurrealDB v2.7.0 executando ESTRITAMENTE como UID 10001:10001 (NÃO-ROOT) com RocksDB!
        # Nota: usamos subpath via --mount ou volume compartilhado montado em subdiretório Linux real;
        # para isolar apenas database/ dentro do SurrealDB usamos symlink/subpath ou bind Linux na VM.
        # Em Docker Desktop / Linux CI usamos /storage-root/database criado por bucketows-init (10001:10001 modo 750)!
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
                "-v",
                f"{vol_name}:/storage-root",
                "surrealdb/surrealdb:v2.7.0",
                "start",
                "--log",
                "warn",
                "--user",
                "root",
                "--pass",
                "rg-root-password-0123456789",
                "rocksdb:/storage-root/database/bucketows.db",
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
        assert ready, "SurrealDB não-root (UID 10001) com RocksDB não ficou pronto em 30s"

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
                "-c",
                "python -m open_notebook.cli.db bootstrap && SURREAL_USER=$SURREAL_MIGRATION_USER SURREAL_PASSWORD=$SURREAL_MIGRATION_PASSWORD python -m open_notebook.cli.db migrate",
            ],
            cwd=tmp_path,
        )

        # 6. Verificação dos inicializadores Ollama e Whisper sem checkout e em modo estrito offline (fail-closed)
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
        assert strict_ollama.returncode != 0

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
        assert strict_whisper.returncode != 0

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
        _run(["docker", "volume", "rm", "-f", vol_name], check=False)
        _run(["docker", "network", "rm", net_name], check=False)
        for img in (init_img, model_init_img, whisper_img, api_img):
            _run(["docker", "rmi", "-f", img], check=False)


def test_standalone_docker_compose_production_cpu_and_nvidia_without_coolify(tmp_path: Path) -> None:
    """Valida geração .env via scripts/setup e resolução real `docker compose config` CPU e NVIDIA sem Coolify."""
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
                "--output",
                str(env_path),
            ]
        )
        == 0
    )

    # Validação real contra binário Docker Compose para perfil CPU, perfil NVIDIA e exposição loopback
    _run(
        [
            "docker",
            "compose",
            "--env-file",
            str(env_path),
            "-f",
            "deploy/compose.production.yml",
            "-f",
            "deploy/compose.production.cpu.yml",
            "config",
            "--quiet",
        ]
    )
    _run(
        [
            "docker",
            "compose",
            "--env-file",
            str(env_path),
            "-f",
            "deploy/compose.production.yml",
            "-f",
            "deploy/compose.production.nvidia.yml",
            "config",
            "--quiet",
        ]
    )
    _run(
        [
            "docker",
            "compose",
            "--env-file",
            str(env_path),
            "-f",
            "deploy/compose.production.yml",
            "-f",
            "deploy/compose.production.cpu.yml",
            "-f",
            "deploy/compose.production.localhost.yml",
            "config",
            "--quiet",
        ]
    )

    assert (
        setup_main(
            [
                "preflight",
                "--env-file",
                str(env_path),
                "--target",
                "production",
                "--hardware",
                "cpu",
                "--check-docker-config",
            ]
        )
        == 0
    )
