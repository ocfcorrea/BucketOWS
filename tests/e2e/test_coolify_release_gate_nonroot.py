"""Release Gate obrigatório (COOLIFY-OPS-02.10 + INC-11): valida inicializadores autocontidos,
bind mount real `database:/mydata`, shell `-ec`, falhas estritas e SurrealDB v2.7.0 RocksDB não-root (UID 10001).
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

APP_STORAGE_REL_DIRS = (
    "database",
    "vault",
    "vault/originals",
    "vault/quarantine",
    "vault/derivatives",
    "vault/extracted",
    "vault/transcripts",
    "vault/previews",
    "vault/exports",
    "vault/tmp",
    "models/whisper",
    "models/embeddings",
    "models/ocr",
    "backups",
    "backups/staging",
    "backups/manifests",
    "backups/restic-repo",
    "config",
    "logs",
)
CLAMAV_STORAGE_REL_DIRS = ("clamav",)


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


def _storage_contract_script(
    rel_dirs: tuple[str, ...],
    *,
    expected_uid: int,
    expected_gid: int,
    expected_files: dict[str, str] | None = None,
) -> str:
    lines = [
        "set -eu",
        f'EXPECTED_UID="{expected_uid}"',
        f'EXPECTED_GID="{expected_gid}"',
        'fail() { echo "ERRO_GATE_STORAGE: $*" >&2; exit 1; }',
        "check_dir() {",
        '  rel="$1"',
        '  target="/storage-root/${rel}"',
        '  if [ -L "${target}" ] || [ ! -d "${target}" ]; then',
        '    fail "diretório ausente ou link simbólico: ${rel}"',
        "  fi",
        '  actual_uid="$(stat -c "%u" "${target}")" || fail "stat UID falhou: ${rel}"',
        '  actual_gid="$(stat -c "%g" "${target}")" || fail "stat GID falhou: ${rel}"',
        '  actual_mode="$(stat -c "%a" "${target}")" || fail "stat modo falhou: ${rel}"',
        '  [ "${actual_uid}" = "${EXPECTED_UID}" ] || fail "UID divergente em ${rel}: ${actual_uid} != ${EXPECTED_UID}"',
        '  [ "${actual_gid}" = "${EXPECTED_GID}" ] || fail "GID divergente em ${rel}: ${actual_gid} != ${EXPECTED_GID}"',
        '  [ "${actual_mode}" = "750" ] || fail "modo divergente em ${rel}: ${actual_mode} != 750"',
        '  ( cd "${target}" && [ -r . ] && [ -w . ] && [ -x . ] ) || fail "sem acesso efetivo em ${rel}"',
        '  probe="$(umask 077; mktemp "${target}/.bucketows-gate-probe.XXXXXX")" || fail "sem escrita efetiva em ${rel}"',
        '  if ! printf "ok" > "${probe}"; then rm -f "${probe}"; fail "falha ao escrever em ${rel}"; fi',
        '  if [ "$(cat "${probe}")" != "ok" ]; then rm -f "${probe}"; fail "falha ao reler em ${rel}"; fi',
        '  rm -f "${probe}" || fail "falha ao remover probe em ${rel}"',
        "}",
    ]
    for rel_dir in rel_dirs:
        lines.append(f"check_dir {shlex.quote(rel_dir)}")
    for rel_file, content in (expected_files or {}).items():
        lines.extend(
            [
                f'target="/storage-root/{rel_file}"',
                f'if [ -L "$target" ] || [ ! -f "$target" ]; then fail "arquivo preservado ausente: {rel_file}"; fi',
                f'actual="$(cat "$target")" || fail "falha ao ler arquivo preservado: {rel_file}"',
                f'[ "$actual" = {shlex.quote(content)} ] || fail "conteúdo divergente em {rel_file}"',
            ]
        )
    return "\n".join(lines)


def _root_storage_contract_script(expected_storage_id: str | None) -> str:
    lines = [
        "set -eu",
        'fail() { echo "ERRO_GATE_STORAGE: $*" >&2; exit 1; }',
        'models_dir="/storage-root/models"',
        'if [ -L "${models_dir}" ] || [ ! -d "${models_dir}" ]; then fail "diretório models ausente ou link simbólico"; fi',
        'models_mode="$(stat -c "%a" "${models_dir}")" || fail "stat modo falhou: models"',
        '[ "${models_mode}" = "755" ] || fail "modo divergente em models: ${models_mode} != 755"',
        'ollama_dir="/storage-root/models/ollama"',
        'if [ -L "${ollama_dir}" ] || [ ! -d "${ollama_dir}" ]; then fail "models/ollama ausente ou link simbólico"; fi',
        'ollama_mode="$(stat -c "%a" "${ollama_dir}")" || fail "stat modo falhou: models/ollama"',
        'probe="$(umask 077; mktemp "${ollama_dir}/.bucketows-gate-probe.XXXXXX")" || fail "models/ollama sem escrita efetiva para UID 0 (Ollama)"',
        'if ! printf "ok" > "${probe}"; then rm -f "${probe}"; fail "falha ao escrever em models/ollama"; fi',
        'if [ "$(cat "${probe}")" != "ok" ]; then rm -f "${probe}"; fail "falha ao reler em models/ollama"; fi',
        'rm -f "${probe}" || fail "falha ao remover probe em models/ollama"',
        '[ "${ollama_mode}" = "750" ] || fail "modo divergente em models/ollama: ${ollama_mode} != 750"',
    ]
    if expected_storage_id is not None:
        expected_line = f"BUCKETOWS_STORAGE_ID={expected_storage_id}"
        lines.extend(
            [
                'identity="/storage-root/.bucketows-storage-identity"',
                'if [ -L "${identity}" ] || [ ! -f "${identity}" ]; then fail "identidade de armazenamento ausente ou link simbólico"; fi',
                f'grep -qx {shlex.quote(expected_line)} "$identity" || fail "identidade de armazenamento não preservada"',
            ]
        )
    return "\n".join(lines)


def _run_storage_verification_container(
    image: str,
    storage_root: Path,
    script: str,
    *,
    user: str,
    cwd: Path,
) -> None:
    _run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            user,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "-v",
            f"{storage_root}:/storage-root",
            "--entrypoint",
            "/bin/sh",
            image,
            "-ec",
            script,
        ],
        cwd=cwd,
    )


def _assert_storage_contract(
    image: str,
    storage_root: Path,
    *,
    cwd: Path,
    expected_files: dict[str, str] | None = None,
    expected_storage_id: str | None = None,
) -> None:
    app_files = {k: v for k, v in (expected_files or {}).items() if not k.startswith("clamav/")}
    clamav_files = {k: v for k, v in (expected_files or {}).items() if k.startswith("clamav/")}
    _run_storage_verification_container(
        image,
        storage_root,
        _storage_contract_script(
            APP_STORAGE_REL_DIRS,
            expected_uid=10001,
            expected_gid=10001,
            expected_files=app_files,
        ),
        user="10001:10001",
        cwd=cwd,
    )
    _run_storage_verification_container(
        image,
        storage_root,
        _storage_contract_script(
            CLAMAV_STORAGE_REL_DIRS,
            expected_uid=1000,
            expected_gid=1000,
            expected_files=clamav_files,
        ),
        user="1000:1000",
        cwd=cwd,
    )
    root_result = _run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "0:0",
            "--security-opt",
            "no-new-privileges:true",
            "-v",
            f"{storage_root}:/storage-root",
            "--entrypoint",
            "/bin/sh",
            image,
            "-ec",
            _root_storage_contract_script(expected_storage_id),
        ],
        cwd=cwd,
        check=False,
    )
    if root_result.returncode != 0:
        raise AssertionError(
            "Contrato de models/ollama ou identidade não preservado:\n"
            f"STDOUT:\n{root_result.stdout}\nSTDERR:\n{root_result.stderr}"
        )


def _cleanup_storage_root(storage_root: Path, *, image: str, cwd: Path) -> None:
    """Limpa somente o conteúdo do diretório temporário exclusivo desta execução.

    A remoção ocorre em container isolado para não exigir que o usuário do runner
    atravesse diretórios pertencentes aos UIDs 10001/1000 criados pelo init.
    """
    if not storage_root.exists():
        return
    inspect_img = _run(["docker", "image", "inspect", image], cwd=cwd, check=False)
    if inspect_img.returncode == 0:
        cleanup_cmd = (
            "for entry in /cleanup-target/* /cleanup-target/.[!.]* /cleanup-target/..?*; do "
            '[ -e "$entry" ] || [ -L "$entry" ] || continue; '
            'rm -rf -- "$entry"; '
            "done"
        )
        cleanup_result = _run(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "0:0",
                "-v",
                f"{storage_root}:/cleanup-target",
                "--entrypoint",
                "/bin/sh",
                image,
                "-ec",
                cleanup_cmd,
            ],
            cwd=cwd,
            check=False,
        )
        if cleanup_result.returncode != 0:
            raise AssertionError(
                f"Falha ao limpar diretório temporário {storage_root}:\n"
                f"STDOUT:\n{cleanup_result.stdout}\nSTDERR:\n{cleanup_result.stderr}"
            )
        storage_root.rmdir()
        return
    shutil.rmtree(storage_root)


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
    clean_only_root = tmp_path / "clean_only_root"
    host_db_dir = host_storage / "database"
    preserved_files = {
        "database/sentinel.keep": "dado-banco",
        "vault/originals/pre.txt": "dado-preexistente",
        "models/whisper/sentinel.keep": "dado-whisper",
        "models/embeddings/sentinel.keep": "dado-embeddings",
        "models/ocr/sentinel.keep": "dado-ocr",
        "backups/manifests/sentinel.keep": "dado-backups",
        "config/sentinel.keep": "dado-config",
        "logs/sentinel.keep": "dado-logs",
        "clamav/sentinel.keep": "dado-clamav",
    }
    for rel_file, content in preserved_files.items():
        fixture = host_storage / rel_file
        fixture.parent.mkdir(parents=True, exist_ok=True)
        fixture.write_text(content, encoding="utf-8")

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
                "chown -R 0:0 /storage-root/database /storage-root/vault /storage-root/models "
                "/storage-root/clamav /storage-root/logs /storage-root/backups /storage-root/config "
                "&& chmod 755 /storage-root/database",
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
        _assert_storage_contract(
            init_img,
            host_storage,
            cwd=tmp_path,
            expected_files=preserved_files,
            expected_storage_id=sid,
        )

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

        # 3b. HOTFIX-COOLIFY-03.1: validações estritas de STORAGE_HOST_ROOT, identidade divergente e raiz limpa sem subdiretórios
        for bad_env_val, expected_msg in (
            ("", "STORAGE_HOST_ROOT informado está vazio"),
            ("relative/storage", "caminho absoluto"),
            ("/", "não pode apontar para '/'"),
            ("/././", "não pode apontar para '/'"),
            ("/srv/../etc", "componentes de navegação '..'"),
            ("${EVIL_EXPR}", "metacaractere incompatível"),
            ("$(id)", "metacaractere incompatível"),
            ("/srv/bad;id", "metacaractere incompatível"),
        ):
            bad_hr = _run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{host_storage}:/storage-root",
                    "-e",
                    f"STORAGE_HOST_ROOT={bad_env_val}",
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
                check=False,
            )
            assert bad_hr.returncode == 1, f"STORAGE_HOST_ROOT={bad_env_val!r} deveria falhar"
            assert expected_msg in bad_hr.stderr, (bad_env_val, bad_hr.stderr)

        div_id = _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{host_storage}:/storage-root",
                "-e",
                f"STORAGE_HOST_ROOT={host_storage.as_posix()}",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=divergent-storage-id",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                init_img,
                "/storage-root",
            ],
            cwd=tmp_path,
            check=False,
        )
        assert div_id.returncode == 1
        assert "Identidade do armazenamento divergente" in div_id.stderr

        # Instalação nova contendo somente o diretório raiz e a identidade (zero subdiretórios pré-criados)
        clean_only_root.mkdir()
        clean_sid, _ = create_storage_identity(clean_only_root, storage_id=f"clean-{suffix}", authorize_create=True)
        clean_init = _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{clean_only_root}:/storage-root",
                "-e",
                f"STORAGE_HOST_ROOT={clean_only_root.as_posix()}",
                "-e",
                "BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true",
                "-e",
                "APP_ENV=production",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                f"EXPECTED_STORAGE_ID={clean_sid}",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                init_img,
                "/storage-root",
            ],
            cwd=tmp_path,
        )
        assert "UID 10001 e UID 1000 verificados" in clean_init.stdout
        _assert_storage_contract(
            init_img,
            clean_only_root,
            cwd=tmp_path,
            expected_storage_id=clean_sid,
        )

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
        for storage_root in (host_storage, clean_only_root):
            _cleanup_storage_root(storage_root, image=init_img, cwd=tmp_path)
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

    # Gate A: valida sintaxe + JSON renderizado efetivo CPU vs NVIDIA + publicação restrita a loopback
    cpu_cfg = json.loads(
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
                "--format",
                "json",
            ]
        ).stdout
    )
    ollama_cpu = (cpu_cfg.get("services") or {}).get("bucketows-ollama") or {}
    assert "nvidia" not in json.dumps(ollama_cpu).lower(), "Perfil CPU não pode conter reserva NVIDIA"

    nv_cfg = json.loads(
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
                "--format",
                "json",
            ]
        ).stdout
    )
    nv_devices = (
        (((nv_cfg.get("services") or {}).get("bucketows-ollama") or {}).get("deploy") or {})
        .get("resources", {})
        .get("reservations", {})
        .get("devices", [])
    )
    assert any(isinstance(d, dict) and d.get("driver") == "nvidia" for d in nv_devices), (
        f"Perfil NVIDIA sem reserva driver=nvidia em bucketows-ollama: {nv_devices}"
    )

    lh_cfg = json.loads(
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
                "--format",
                "json",
            ]
        ).stdout
    )
    lh_services = lh_cfg.get("services") or {}
    web_ports = (lh_services.get("bucketows-web") or {}).get("ports") or []
    assert any(
        isinstance(p, dict) and str(p.get("host_ip")) == "127.0.0.1" and str(p.get("published")) == "3100"
        for p in web_ports
    ), f"Publicação localhost inválida: {web_ports}"
    for internal_svc in ("bucketows-db", "bucketows-api", "bucketows-ollama", "bucketows-clamav", "bucketows-egress"):
        assert not (lh_services.get(internal_svc) or {}).get("ports"), (
            f"Serviço interno {internal_svc} não deve publicar portas no host"
        )

    # Gate A (Coolify CPU & NVIDIA + inicialização real em raiz limpa somente com identidade)
    coolify_cpu_cfg = json.loads(
        _run(
            [
                "docker",
                "compose",
                "--env-file",
                str(env_path),
                "-f",
                "deploy/compose.coolify.cpu.yml",
                "config",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert "nvidia" not in json.dumps((coolify_cpu_cfg.get("services") or {}).get("bucketows-ollama") or {}).lower()

    coolify_nv_cfg = json.loads(
        _run(
            [
                "docker",
                "compose",
                "--env-file",
                str(env_path),
                "-f",
                "deploy/compose.coolify.yml",
                "config",
                "--format",
                "json",
            ]
        ).stdout
    )
    coolify_nv_devs = (
        ((((coolify_nv_cfg.get("services") or {}).get("bucketows-ollama") or {}).get("deploy") or {})
        .get("resources", {})
        .get("reservations", {})
        .get("devices", []))
    )
    assert any(isinstance(d, dict) and d.get("driver") == "nvidia" for d in coolify_nv_devs)

    # Verifica inicialização real (bucketows-init -> bucketows-db) em instalação limpa contendo somente raiz + identidade
    # sem pré-criar subdiretórios (confirmando que os binds de subdiretórios não bloqueiam o init antes de executá-lo).
    fresh_coolify_root = tmp_path / "fresh-coolify-only-identity"
    fresh_coolify_root.mkdir()
    from scripts.setup.storage import create_storage_identity

    fresh_sid, _ = create_storage_identity(fresh_coolify_root, storage_id="coolify-fresh-id", authorize_create=True)
    fresh_env = tmp_path / "fresh-coolify.env"
    env_text = env_path.read_text(encoding="utf-8")
    env_text = env_text.replace(f"STORAGE_HOST_ROOT={storage_dir.as_posix()}", f"STORAGE_HOST_ROOT={fresh_coolify_root.as_posix()}")
    env_text = env_text.replace("EXPECTED_STORAGE_ID=standalone-rg-disk", f"EXPECTED_STORAGE_ID={fresh_sid}")
    env_text += "\nMIN_FREE_SPACE_MB=64\n"
    fresh_env.write_text(env_text, encoding="utf-8")

    # Confirma também que diretório inexistente falha fechado no create_host_path: false de bucketows-init
    # e que nenhum subdiretório é criado fora da raiz autorizada durante a criação dos containers
    # consumidores (bucketows-db) antes de o inicializador executar.
    missing_root = (
        Path(f"/tmp/bucketows-missing-root-gate-{uuid.uuid4().hex[:8]}")
        if os.name == "nt"
        else tmp_path / "missing-coolify-only-identity"
    )
    missing_env = tmp_path / "missing-coolify.env"
    missing_env.write_text(
        env_text.replace(
            f"STORAGE_HOST_ROOT={fresh_coolify_root.as_posix()}",
            f"STORAGE_HOST_ROOT={missing_root.as_posix()}",
        ),
        encoding="utf-8",
    )
    miss_proj = f"bws-coolify-miss-{uuid.uuid4().hex[:6]}"
    miss_init_img = f"{miss_proj}-bucketows-init:latest"
    assert not missing_root.exists()
    try:
        _run(["docker", "build", "-f", "docker/init.Dockerfile", "-t", miss_init_img, "."])
        if _run(["docker", "image", "inspect", "surrealdb/surrealdb:v2.7.0"], check=False).returncode != 0:
            _run(["docker", "pull", "surrealdb/surrealdb:v2.7.0"])
        miss_up = _run(
            [
                "docker",
                "compose",
                "--env-file",
                str(missing_env),
                "-p",
                miss_proj,
                "-f",
                "deploy/compose.coolify.cpu.yml",
                "up",
                "--no-build",
                "--no-start",
                "bucketows-db",
            ],
            check=False,
        )
        assert miss_up.returncode != 0
        assert "bind source path does not exist" in miss_up.stderr or "invalid mount config" in miss_up.stderr
        assert not missing_root.exists(), "STORAGE_HOST_ROOT inválido produziu mutação fora da raiz autorizada"
    finally:
        _run(
            [
                "docker",
                "compose",
                "--env-file",
                str(missing_env),
                "-p",
                miss_proj,
                "-f",
                "deploy/compose.coolify.cpu.yml",
                "down",
                "-v",
                "--remove-orphans",
            ],
            check=False,
        )
        _cleanup_storage_root(missing_root, image="alpine:3.21", cwd=tmp_path)
        _run(["docker", "rmi", "-f", miss_init_img], check=False)

    coolify_proj = f"bws-coolify-fresh-{uuid.uuid4().hex[:6]}"
    try:
        assert not (fresh_coolify_root / "database").exists()
        up_fresh = _run(
            [
                "docker",
                "compose",
                "--env-file",
                str(fresh_env),
                "-p",
                coolify_proj,
                "-f",
                "deploy/compose.coolify.cpu.yml",
                "up",
                "-d",
                "--wait",
                "--wait-timeout",
                "90",
                "bucketows-db",
            ],
            check=False,
        )
        assert up_fresh.returncode == 0, f"Falha em instalação limpa Coolify:\nSTDOUT:{up_fresh.stdout}\nSTDERR:{up_fresh.stderr}"
        _assert_storage_contract(
            "alpine:3.21",
            fresh_coolify_root,
            cwd=tmp_path,
            expected_storage_id=fresh_sid,
        )
    finally:
        _run(
            [
                "docker",
                "compose",
                "--env-file",
                str(fresh_env),
                "-p",
                coolify_proj,
                "-f",
                "deploy/compose.coolify.cpu.yml",
                "down",
                "-v",
                "--remove-orphans",
            ],
            check=False,
        )
        _cleanup_storage_root(fresh_coolify_root, image="alpine:3.21", cwd=tmp_path)
        _cleanup_storage_root(storage_dir, image="alpine:3.21", cwd=tmp_path)


def _csrf(client: httpx.Client) -> dict[str, str]:
    tok = client.cookies.get("bucketows_csrf") or ""
    return {"X-CSRF-Token": tok}


def _wait_doc_ready(client: httpx.Client, doc_id: str, timeout: float = 180.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get("/api/v1/documents")
        r.raise_for_status()
        for item in r.json():
            if item.get("id") == doc_id:
                if item.get("status") == "ready":
                    return item
                if item.get("status") in ("failed", "quarantined"):
                    raise AssertionError(f"Documento {doc_id} terminou com erro: {item}")
        time.sleep(2.0)
    raise AssertionError(f"Timeout aguardando documento {doc_id} ficar ready.")


def test_production_compose_cpu_standalone_14_services_without_coolify(tmp_path: Path) -> None:
    """Gate B: subida integral dos 14 serviços Docker-Native (CPU) não-root com PREPARE_MODELS_STRICT=true e E2E real."""
    if os.environ.get("BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E") != "1":
        pytest.skip("Defina BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1 para executar o Gate B completo de 14 serviços.")

    from scripts.setup.cli import main as setup_main
    from scripts.setup.environment import parse_env_file_vars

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
                "--allow-http-base-url",
                "--base-url",
                "http://127.0.0.1:23110",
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

    # Ajustes mínimos em .env mantendo PREPARE_MODELS_STRICT=true, não-root e downloads habilitados para modelos compactos
    raw_lines = env_path.read_text(encoding="utf-8").splitlines()
    overrides_e2e = {
        "MIN_FREE_SPACE_MB": "64",
        "PREPARE_MODELS_STRICT": "true",
        "AUTO_PREPARE_MODELS": "true",
        "OLLAMA_ALLOW_MODEL_DOWNLOAD": "true",
        "WHISPER_ALLOW_MODEL_DOWNLOAD": "true",
        "COOKIE_SECURE": "false",
        "ALLOW_PUBLIC_REGISTRATION": "false",
        "ALLOW_EXTERNAL_AI": "false",
        "CLAMAV_REQUIRED": "true",
    }
    updated_lines: list[str] = []
    seen_keys: set[str] = set()
    for ln in raw_lines:
        if "=" in ln and not ln.lstrip().startswith("#"):
            k = ln.split("=", 1)[0].strip()
            if k in overrides_e2e:
                updated_lines.append(f"{k}={overrides_e2e[k]}")
                seen_keys.add(k)
                continue
        updated_lines.append(ln)
    for k, v in overrides_e2e.items():
        if k not in seen_keys:
            updated_lines.append(f"{k}={v}")
    env_path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    parsed_env = parse_env_file_vars(env_path)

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
    init_services = (
        "bucketows-init",
        "bucketows-model-init",
        "bucketows-whisper-init",
        "bucketows-db-migrate",
    )
    permanent_services = (
        "bucketows-db",
        "bucketows-clamav-updater",
        "bucketows-clamav",
        "bucketows-ollama",
        "bucketows-api",
        "bucketows-web",
        "bucketows-worker",
        "bucketows-transcriber",
        "bucketows-egress",
        "bucketows-backup",
    )
    try:
        _run([*compose_args, "up", "-d", "--build", "--wait", "--wait-timeout", "420"])

        # 1. Inspeciona todos os 14 containers via `docker compose ps -a --format json` e `docker inspect`
        ps_raw = _run([*compose_args, "ps", "--all", "--format", "json"]).stdout
        ps_rows = [json.loads(line) for line in ps_raw.splitlines() if line.strip()]
        by_service = {row["Service"]: row for row in ps_rows}
        assert set(by_service.keys()) == set(init_services) | set(permanent_services), (
            f"Serviços inesperados no Gate B: {sorted(by_service.keys())}"
        )

        for init_svc in init_services:
            cid = by_service[init_svc]["ID"]
            insp = json.loads(_run(["docker", "inspect", cid]).stdout)[0]
            assert insp["State"]["Status"] == "exited", f"{init_svc} status={insp['State']}"
            assert insp["State"]["ExitCode"] == 0, f"{init_svc} exit={insp['State']}"

        for perm_svc in permanent_services:
            cid = by_service[perm_svc]["ID"]
            insp = json.loads(_run(["docker", "inspect", cid]).stdout)[0]
            assert insp["State"]["Running"] is True, f"{perm_svc} não está em execução: {insp['State']}"
            health_status = ((insp["State"].get("Health") or {}).get("Status")) or ""
            assert health_status == "healthy", f"{perm_svc} health={health_status}"
            ports_map = insp["NetworkSettings"].get("Ports") or {}
            if perm_svc == "bucketows-web":
                bindings = ports_map.get("23110/tcp") or []
                assert any(b.get("HostIp") == "127.0.0.1" and b.get("HostPort") == "23110" for b in bindings), (
                    f"bucketows-web ports inválidas: {ports_map}"
                )
            else:
                exposed_on_host = {k: v for k, v in ports_map.items() if v}
                assert not exposed_on_host, f"Serviço interno {perm_svc} expôs porta no host: {exposed_on_host}"

        # Confirma modelos reais instalados pelo model-init e whisper-init
        ollama_list = _run([*compose_args, "exec", "-T", "bucketows-ollama", "ollama", "list"]).stdout
        assert "qwen2.5:0.5b" in ollama_list and "all-minilm" in ollama_list
        whisper_chk = _run(
            [
                *compose_args,
                "exec",
                "-T",
                "bucketows-transcriber",
                "test",
                "-f",
                "/models/whisper/local-tiny/SHA256SUMS",
            ],
            cwd=tmp_path,
            check=False,
        )
        assert whisper_chk.returncode == 0, "Modelo Whisper não validado em /models/whisper/local-tiny/SHA256SUMS"

        # 2. Fluxo E2E completo através de http://127.0.0.1:23110
        base_url = "http://127.0.0.1:23110"
        with httpx.Client(base_url=base_url, timeout=60.0) as client:
            cfg = client.get("/api/config")
            assert cfg.status_code == 200
            assert cfg.json().get("dbStatus") == "online"
            assert cfg.json().get("maxUploadMb") == 2000
            assert cfg.json().get("maxUploadBytes") == 2000 * 1024 * 1024

            admin_user = "gateb_admin"
            admin_pass = "GateB-StrongPass!2026"
            boot = client.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": admin_user,
                    "password": admin_pass,
                    "full_name": "Admin Gate B",
                    "bootstrap_token": parsed_env["BOOTSTRAP_TOKEN"],
                },
            )
            assert boot.status_code in (200, 201), boot.text
            login = client.post(
                "/api/v1/auth/login",
                json={"username": admin_user, "password": admin_pass},
            )
            assert login.status_code == 200, login.text

            lib_r = client.post(
                "/api/v1/libraries",
                json={"name": "Biblioteca Gate B", "kind": "private"},
                headers=_csrf(client),
            )
            assert lib_r.status_code == 201, lib_r.text
            lib_id = lib_r.json()["id"]

            doc_text = (
                "Protocolo de auditoria criptografica do BucketOWS com quarentena ClamAV e armazenamento RocksDB."
            ).encode("utf-8")
            up_doc = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_id, "title": "Protocolo Gate B"},
                files={"file": ("protocolo_gate_b.txt", doc_text, "text/plain")},
                headers=_csrf(client),
            )
            assert up_doc.status_code == 201, up_doc.text
            doc_id = up_doc.json()["document"]["id"]

            wav_bytes = (REPO_ROOT / "tests" / "fixtures" / "fala_ptbr_bucketows.wav").read_bytes()
            up_aud = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_id, "title": "Audio PT-BR Gate B"},
                files={"file": ("fala_ptbr_bucketows.wav", wav_bytes, "audio/wav")},
                headers=_csrf(client),
            )
            assert up_aud.status_code == 201, up_aud.text
            aud_id = up_aud.json()["document"]["id"]

            _wait_doc_ready(client, doc_id)
            _wait_doc_ready(client, aud_id)

            search_r = client.post(
                "/api/v1/search",
                json={"query": "quarentena ClamAV RocksDB", "library_ids": [lib_id], "limit": 5},
                headers=_csrf(client),
            )
            assert search_r.status_code == 200, search_r.text
            hits = search_r.json().get("hits") or []
            assert any(h.get("document_id") == doc_id for h in hits), f"Busca sem hit esperado: {hits}"

            chat_r = client.post(
                "/api/v1/chats",
                json={"title": "Chat Gate B", "library_ids": [lib_id], "mode": "library_only"},
                headers=_csrf(client),
            )
            assert chat_r.status_code == 201, chat_r.text
            sess_id = chat_r.json()["id"]

            stream_body = ""
            with client.stream(
                "POST",
                "/api/v1/chats/execute/stream",
                json={"session_id": sess_id, "question": "O que o protocolo cita sobre quarentena e banco?"},
                headers=_csrf(client),
            ) as sse:
                assert sse.status_code == 200
                for chunk in sse.iter_text():
                    stream_body += chunk
            assert '"type": "done"' in stream_body, f"SSE incompleto: {stream_body[:400]}"
            assert '"type": "error"' not in stream_body, f"SSE com erro: {stream_body[:400]}"

            # 3. Reinicialização dos containers críticos comprovando persistência real em RocksDB + Vault
            _run([*compose_args, "restart", "bucketows-db", "bucketows-api"])
            for _ in range(30):
                try:
                    if client.get("/api/config").json().get("dbStatus") == "online":
                        break
                except Exception:
                    pass
                time.sleep(2.0)

            search_after = client.post(
                "/api/v1/search",
                json={"query": "Protocolo Gate B", "library_ids": [lib_id], "limit": 5},
                headers=_csrf(client),
            )
            assert search_after.status_code == 200, search_after.text
            assert any(h.get("document_id") == doc_id for h in (search_after.json().get("hits") or []))
    finally:
        _run([*compose_args, "down", "-v", "--remove-orphans"], check=False)
        _cleanup_storage_root(storage_dir, image="alpine:3.21", cwd=tmp_path)
