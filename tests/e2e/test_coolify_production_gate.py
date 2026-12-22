"""Testes E2E do Release Gate 02 executando o próprio `deploy/compose.coolify.yml` + override.

Valida RELEASE-002, RELEASE-003, RELEASE-004, RELEASE-005, RELEASE-006, RELEASE-007 e RELEASE-008
contra containers reais no Docker Desktop (perfil CPU).
Ativado via `BUCKETOWS_RUN_COOLIFY_E2E=1`.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import shutil
import struct
import subprocess
import time
import uuid
import wave

import httpx
import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
COOLIFY_COMPOSE = ROOT / "deploy" / "compose.coolify.yml"
COOLIFY_OVERRIDE = ROOT / "deploy" / "compose.coolify.test-override.yml"
PTBR_WAV_FIXTURE = ROOT / "tests" / "fixtures" / "fala_ptbr_bucketows.wav"

pytestmark = pytest.mark.skipif(
    os.environ.get("BUCKETOWS_RUN_COOLIFY_E2E", "0") != "1",
    reason="Defina BUCKETOWS_RUN_COOLIFY_E2E=1 para rodar o gate completo do Compose Coolify.",
)


def _run(cmd: list[str], *, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(cmd, cwd=str(ROOT), check=check, capture_output=True, text=True, env=merged)


def _cleanup_storage_root(storage_root: pathlib.Path, *, image: str) -> None:
    """Remove somente o conteúdo do diretório temporário exclusivo desta execução via container."""
    if not storage_root.exists():
        return
    inspect_img = _run(["docker", "image", "inspect", image], check=False)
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


def _assert_file_preserved_in_container(
    image: str,
    storage_root: pathlib.Path,
    rel_path: str,
    *,
    expected: str,
    user: str = "10001:10001",
) -> None:
    result = _run(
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
            f'cat "/storage-root/{rel_path}"',
        ],
        check=False,
    )
    assert result.returncode == 0, f"Falha ao ler {rel_path} como {user}: {result.stderr}"
    assert result.stdout.strip() == expected


def _csrf(client: httpx.Client) -> dict[str, str]:
    tok = client.cookies.get("bucketows_csrf", "")
    return {"X-CSRF-Token": tok} if tok else {}


def _make_pdf(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        ),
        b"4 0 obj << /Length " + str(len(stream)).encode() + b" >> stream\n" + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode())
    return bytes(out)


def _make_silent_wav(seconds: float = 1.0, rate: int = 16000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        n_frames = int(seconds * rate)
        wf.writeframes(struct.pack("<" + "h" * n_frames, *([0] * n_frames)))
    return buf.getvalue()


def _parse_json_object(text: str) -> dict:
    start = text.find("{")
    end = text.rfind("}")
    assert start >= 0 and end > start, f"Saída sem JSON: {text!r}"
    return json.loads(text[start : end + 1])


def _persisted_verification_record_in_container(
    db_container_id: str, db_name: str
) -> dict | None:
    """Lê diretamente system_state:audit_verification no container SurrealDB real."""
    query = (
        "SELECT state, details, run_id, generation, fence, version "
        "FROM system_state:audit_verification LIMIT 1;\n"
    )
    result = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            db_container_id,
            "/surreal",
            "sql",
            "--conn",
            "http://127.0.0.1:8000",
            "--user",
            "root",
            "--pass",
            "root-gate-pass-0123456789",
            "--ns",
            db_name,
            "--db",
            db_name,
            "--json",
        ],
        input=query,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, list):
                for row in item:
                    if isinstance(row, dict):
                        return row
            elif isinstance(item, dict):
                return item
    return None


def _inject_historical_pending_outbox(
    compose_fn, proj: str, env_file: pathlib.Path, outbox_id: str
) -> None:
    """Insere e adia pendência histórica real na outbox na mesma transação (epoch 1)."""
    script = (
        "from datetime import datetime, timezone; "
        "from open_notebook.database.state_store import build_backend_from_env, to_record_id; "
        "from open_notebook.security.audit import AuditLogger; "
        "b = build_backend_from_env(require_for_prod=False); "
        f"sql, params = AuditLogger.build_outbox_upsert(outbox_id={outbox_id!r}, "
        "action='gate.restore.historical_event', resource_type='system', "
        "resource_id='system', outcome='success', actor_id='user:gate_hist', "
        "details={'origem': 'pre-restore'}, "
        "occurred_at=datetime(2026, 12, 1, 10, 30, 0, tzinfo=timezone.utc)); "
        f"params['outbox_rid'] = to_record_id('audit_outbox', {outbox_id!r}); "
        "b.run_transaction("
        "'BEGIN TRANSACTION; ' + sql + "
        "\" UPDATE $outbox_rid SET next_attempt_at = time::now() + 24h, "
        "last_error = 'HISTORICAL_PENDING_HOLD'; COMMIT TRANSACTION;\", "
        "params); "
        "b.reset_connection()"
    )
    injected = compose_fn(
        proj,
        env_file,
        ["exec", "-T", "bucketows-api", "python", "-c", script],
        check=False,
    )
    assert injected.returncode == 0, (
        f"Falha ao injetar pendência histórica na outbox:\n"
        f"STDOUT:{injected.stdout}\nSTDERR:{injected.stderr}"
    )


def _wait_doc_ready(client: httpx.Client, doc_id: str, timeout: float = 120.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get("/api/v1/documents")
        r.raise_for_status()
        for item in r.json():
            if item["id"] == doc_id:
                if item["status"] == "ready":
                    return item
                if item["status"] in ("failed", "quarantined"):
                    raise AssertionError(f"Documento {doc_id} terminou com erro: {item}")
        time.sleep(1.5)
    raise AssertionError(f"Timeout aguardando documento {doc_id} ficar ready.")


def test_release_003_init_stack_requires_physical_identity_and_space(tmp_path: pathlib.Path) -> None:
    storage_dir = tmp_path / "host_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    init_image = f"bucketows-init-test:{uuid.uuid4().hex[:8]}"
    build_res = _run(
        ["docker", "build", "-f", "docker/init.Dockerfile", "-t", init_image, "."],
        check=False,
    )
    assert build_res.returncode == 0, build_res.stderr

    try:
        # 1. Sem arquivo sentinela e REQUIRE_DEDICATED_MOUNT=true -> DEVE falhar e NÃO criar sentinela
        res_missing = _run(
            [
                "docker",
                "run",
                "--rm",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-v",
                f"{storage_dir}:/storage-root",
                init_image,
                "/storage-root",
            ],
            check=False,
        )
        assert res_missing.returncode != 0
        assert not (storage_dir / ".bucketows-storage-identity").exists()
        assert not (storage_dir / "database").exists()

        # 2. Com sentinela criada previamente pelo operador, porém EXPECTED_STORAGE_ID divergente -> DEVE falhar
        (storage_dir / ".bucketows-storage-identity").write_text(
            "BUCKETOWS_STORAGE_ID=bucketows-gate-disk-01\n", encoding="utf-8"
        )
        res_mismatch = _run(
            [
                "docker",
                "run",
                "--rm",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=outro-disco-invalido",
                "-v",
                f"{storage_dir}:/storage-root",
                init_image,
                "/storage-root",
            ],
            check=False,
        )
        assert res_mismatch.returncode != 0

        # 3. Espaço mínimo insuficiente -> DEVE falhar
        res_space = _run(
            [
                "docker",
                "run",
                "--rm",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=bucketows-gate-disk-01",
                "-e",
                "MIN_FREE_SPACE_MB=999999999",
                "-v",
                f"{storage_dir}:/storage-root",
                init_image,
                "/storage-root",
            ],
            check=False,
        )
        assert res_space.returncode != 0

        # 4. Armazenamento válido com sentinela + espaço suficiente + capabilities restritas -> sucesso, 10001/1000 e 750
        res_ok = _run(
            [
                "docker",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--cap-add=CHOWN",
                "--cap-add=DAC_OVERRIDE",
                "--cap-add=DAC_READ_SEARCH",
                "--cap-add=FOWNER",
                "--cap-add=SETUID",
                "--cap-add=SETGID",
                "--security-opt=no-new-privileges:true",
                "--entrypoint",
                "/bin/sh",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=bucketows-gate-disk-01",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                "-v",
                f"{storage_dir}:/storage-root",
                init_image,
                "-c",
                "/usr/local/bin/init-stack /storage-root && stat -c '%u:%g %a' /storage-root/vault/originals && stat -c '%u:%g %a' /storage-root/clamav",
            ],
            check=False,
        )
        assert res_ok.returncode == 0, res_ok.stderr
        lines = [ln.strip() for ln in res_ok.stdout.strip().splitlines() if ln.strip()]
        assert lines[-2] == "10001:10001 750"
        assert lines[-1] == "1000:1000 750"
    finally:
        _cleanup_storage_root(storage_dir, image=init_image)
        _run(["docker", "rmi", "-f", init_image], check=False)


def test_coolify_deployment_fix01_self_contained_initializers_and_recovery(tmp_path: pathlib.Path) -> None:
    """FIX-01..07: reproduz causa raiz, valida inicializadores autocontidos fora do checkout, recuperação root:root e falhas estritas."""
    suffix = uuid.uuid4().hex[:8]
    init_img = f"bkt-fix01-init:{suffix}"
    model_img = f"bkt-fix01-model:{suffix}"
    whisper_img = f"bkt-fix01-whisper:{suffix}"
    remote_cwd = tmp_path / "remote_daemon_no_checkout"
    remote_cwd.mkdir(parents=True, exist_ok=True)
    # Copia apenas compose.coolify.yml para diretório isolado sem ../scripts para provar compatibilidade com daemon remoto
    (remote_cwd / "docker-compose.yml").write_text(COOLIFY_COMPOSE.read_text(encoding="utf-8"), encoding="utf-8")

    b_init = _run(["docker", "build", "-f", "docker/init.Dockerfile", "-t", init_img, "."], check=False)
    assert b_init.returncode == 0, b_init.stderr
    b_model = _run(["docker", "build", "-f", "docker/model-init.Dockerfile", "-t", model_img, "."], check=False)
    assert b_model.returncode == 0, b_model.stderr
    b_whisp = _run(["docker", "build", "-f", "docker/transcriber.Dockerfile", "-t", whisper_img, "."], check=False)
    assert b_whisp.returncode == 0, b_whisp.stderr

    empty_script_dir = tmp_path / "empty_dir_mount"
    empty_script_dir.mkdir(parents=True, exist_ok=True)
    storage_dir = tmp_path / "recovered_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    ro_whisper = tmp_path / "ro_whisper"
    surreal_cname = f"bkt-fix01-db-{suffix}"

    try:
        # 1. Reprodução técnica da falha original: /bin/sh em diretório vazio retorna ExitCode=0 sem logs
        repro = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{empty_script_dir}:/usr/local/bin/init-stack:ro",
                "alpine:3.21",
                "/bin/sh",
                "/usr/local/bin/init-stack",
                "/storage-root",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert repro.returncode == 0
        assert repro.stdout == "" and repro.stderr == ""

        # 2. Simula storage parcialmente criado e pertencente a root:root (como após deploy interrompido) + dados existentes
        for rel in ("database", "clamav", "vault/originals", "models/whisper"):
            p = storage_dir / rel
            p.mkdir(parents=True, exist_ok=True)
        (storage_dir / "vault" / "originals" / "dado-preservado.txt").write_text("integridade-ok-2026", encoding="utf-8")
        (storage_dir / ".bucketows-storage-identity").write_text("BUCKETOWS_STORAGE_ID=fix01-disk-ok\n", encoding="utf-8")

        # Força propriedade root:root modo 755 em subdiretórios no filesystem Linux do container e verifica recuperação
        prep_root = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{storage_dir}:/storage-root",
                "alpine:3.21",
                "/bin/sh",
                "-c",
                "chown -R 0:0 /storage-root/database /storage-root/clamav /storage-root/vault /storage-root/models && chmod -R 755 /storage-root/database /storage-root/clamav /storage-root/vault /storage-root/models",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert prep_root.returncode == 0, prep_root.stderr

        # Executa bucketows-init autocontido A PARTIR de remote_cwd (sem checkout e sem bind mount de scripts)
        recover = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--cap-add=CHOWN",
                "--cap-add=DAC_OVERRIDE",
                "--cap-add=DAC_READ_SEARCH",
                "--cap-add=FOWNER",
                "--cap-add=SETUID",
                "--cap-add=SETGID",
                "--security-opt=no-new-privileges:true",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=fix01-disk-ok",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                "-v",
                f"{storage_dir}:/storage-root",
                init_img,
                "/storage-root",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert recover.returncode == 0, f"Recuperação init falhou:\nSTDOUT:{recover.stdout}\nSTDERR:{recover.stderr}"
        assert "UID 10001 e UID 1000 verificados" in recover.stdout
        _assert_file_preserved_in_container(
            init_img,
            storage_dir,
            "vault/originals/dado-preservado.txt",
            expected="integridade-ok-2026",
        )

        # 3. Confirma que SurrealDB RocksDB sobe estritamente como user 10001:10001 (sem root) no storage recuperado
        db_start = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                surreal_cname,
                "--user",
                "10001:10001",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-v",
                f"{storage_dir}/database:/mydata",
                "surrealdb/surrealdb:v2.7.0",
                "start",
                "--log",
                "warn",
                "--user",
                "root",
                "--pass",
                "fix01-root-pass",
                "rocksdb:/mydata/bucketows.db",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert db_start.returncode == 0, db_start.stderr
        db_ready = False
        for _ in range(30):
            chk = _run(["docker", "exec", surreal_cname, "/surreal", "isready", "--conn", "http://127.0.0.1:8000"], check=False)
            if chk.returncode == 0:
                db_ready = True
                break
            time.sleep(0.5)
        assert db_ready, _run(["docker", "logs", surreal_cname], check=False).stdout

        # 4. Redeploy idempotente de init-stack preserva dados no RocksDB e vault sem erro
        redeploy_init = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-e",
                "REQUIRE_DEDICATED_MOUNT=true",
                "-e",
                "EXPECTED_STORAGE_ID=fix01-disk-ok",
                "-e",
                "MIN_FREE_SPACE_MB=64",
                "-v",
                f"{storage_dir}:/storage-root",
                init_img,
                "/storage-root",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert redeploy_init.returncode == 0, redeploy_init.stderr
        _assert_file_preserved_in_container(
            init_img,
            storage_dir,
            "vault/originals/dado-preservado.txt",
            expected="integridade-ok-2026",
        )

        # 5. Pós-condições Ollama e Whisper em volume vazio: modo estrito FALHA; modo não-estrito respeita contrato
        # 5a. Ollama download desabilitado + estrito -> exit != 0
        m_strict_off = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-e",
                "AUTO_PREPARE_MODELS=false",
                "-e",
                "PREPARE_MODELS_STRICT=true",
                "-v",
                f"{storage_dir}/models/ollama:/root/.ollama",
                model_img,
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert m_strict_off.returncode != 0

        # 5b. Ollama falha de rede (--network=none) + estrito -> exit != 0; não-estrito -> aviso + exit 0
        m_net_fail = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "-e",
                "MODEL_PULL_RETRIES=1",
                "-e",
                "PREPARE_MODELS_STRICT=true",
                "-v",
                f"{storage_dir}/models/ollama:/root/.ollama",
                model_img,
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert m_net_fail.returncode != 0
        m_degraded = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "-e",
                "MODEL_PULL_RETRIES=1",
                "-e",
                "PREPARE_MODELS_STRICT=false",
                "-v",
                f"{storage_dir}/models/ollama:/root/.ollama",
                model_img,
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert m_degraded.returncode == 0
        assert "Inicialização degradada autorizada" in m_degraded.stderr or "Inicialização degradada autorizada" in m_degraded.stdout

        # 5c. Whisper download desabilitado + estrito (não-root 10001:10001) -> exit != 0; falha de rede + estrito -> exit != 0
        w_strict_off = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--entrypoint",
                "/bin/sh",
                "-e",
                "AUTO_PREPARE_MODELS=false",
                "-e",
                "PREPARE_MODELS_STRICT=true",
                "-e",
                "WHISPER_MODEL=tiny",
                "-v",
                f"{storage_dir}/models/whisper:/models/whisper",
                whisper_img,
                "/usr/local/bin/prepare-whisper-model",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert w_strict_off.returncode != 0
        w_net_fail = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--entrypoint",
                "/bin/sh",
                "-e",
                "MODEL_PULL_RETRIES=1",
                "-e",
                "PREPARE_MODELS_STRICT=true",
                "-e",
                "WHISPER_MODEL=tiny",
                "-v",
                f"{storage_dir}/models/whisper:/models/whisper",
                whisper_img,
                "/usr/local/bin/prepare-whisper-model",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert w_net_fail.returncode != 0
        w_degraded = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--entrypoint",
                "/bin/sh",
                "-e",
                "MODEL_PULL_RETRIES=1",
                "-e",
                "PREPARE_MODELS_STRICT=false",
                "-e",
                "WHISPER_MODEL=tiny",
                "-v",
                f"{storage_dir}/models/whisper:/models/whisper",
                whisper_img,
                "/usr/local/bin/prepare-whisper-model",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert w_degraded.returncode == 0

        # 6. Diretório /models/whisper pertencente a root:root 755 (legível, sem escrita para UID 10001) -> falha imediata
        ro_whisper.mkdir(parents=True, exist_ok=True)
        _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{ro_whisper}:/models/whisper",
                "alpine:3.21",
                "/bin/sh",
                "-c",
                "chown 0:0 /models/whisper && chmod 755 /models/whisper",
            ]
        )
        w_perm_fail = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--entrypoint",
                "/bin/sh",
                "-e",
                "PREPARE_MODELS_STRICT=false",
                "-e",
                "WHISPER_MODEL=tiny",
                "-v",
                f"{ro_whisper}:/models/whisper",
                whisper_img,
                "/usr/local/bin/prepare-whisper-model",
            ],
            cwd=str(remote_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert w_perm_fail.returncode != 0
        assert "sem permissão de escrita efetiva" in w_perm_fail.stderr
    finally:
        _run(["docker", "rm", "-f", surreal_cname], check=False)
        _cleanup_storage_root(storage_dir, image=init_img)
        _cleanup_storage_root(ro_whisper, image=init_img)
        for img in (init_img, model_img, whisper_img):
            _run(["docker", "rmi", "-f", img], check=False)


def _write_coolify_env(
    env_path: pathlib.Path,
    *,
    storage_root: pathlib.Path,
    web_port: int,
    api_port: int,
    db_port: int,
    db_name: str,
    bootstrap_token: str,
    restic_pass: str,
) -> None:
    lines = [
        "APP_NAME=BucketOWS",
        "APP_ENV=production",
        "APP_LOCALE=pt-BR",
        "APP_TIMEZONE=America/Sao_Paulo",
        f"APP_BASE_URL=http://127.0.0.1:{web_port}",
        f"COOLIFY_TEST_WEB_PORT={web_port}",
        f"COOLIFY_TEST_API_PORT={api_port}",
        f"COOLIFY_TEST_DB_PORT={db_port}",
        f"STORAGE_HOST_ROOT={storage_root.as_posix()}",
        f"SURREAL_NAMESPACE={db_name}",
        f"SURREAL_DATABASE={db_name}",
        "SURREAL_ROOT_USER=root",
        "SURREAL_ROOT_PASSWORD=root-gate-pass-0123456789",
        "SURREAL_MIGRATION_USER=bucketows_migrator",
        "SURREAL_MIGRATION_PASSWORD=mig-gate-pass-0123456789",
        "SURREAL_USER=bucketows_app",
        "SURREAL_PASSWORD=app-gate-pass-0123456789",
        "SURREAL_BACKUP_USER=bucketows_backup",
        "SURREAL_BACKUP_PASSWORD=bkp-gate-pass-0123456789",
        f"BOOTSTRAP_TOKEN={bootstrap_token}",
        "BOOTSTRAP_TOKEN_TTL_HOURS=24",
        "APP_SECRET=app-gate-secret-0123456789abcdef",
        "SESSION_SECRET=ses-gate-secret-0123456789abcdef",
        "OPEN_NOTEBOOK_ENCRYPTION_KEY=enc-gate-secret-0123456789abcdef",
        f"RESTIC_PASSWORD={restic_pass}",
        "BACKUP_COORD_TOKEN=coord-gate-secret-0123456789abcdef",
        "EGRESS_SHARED_TOKEN=egress-gate-secret-0123456789abcdef",
        "COOLIFY_TEST_CHAT_MODEL=qwen2.5:0.5b",
        "COOLIFY_TEST_EMBEDDING_MODEL=all-minilm",
        "COOLIFY_TEST_WHISPER_MODEL=tiny",
        "CLAMAV_REQUIRED=true",
        "ALLOW_EXTERNAL_AI=false",
    ]
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore(tmp_path: pathlib.Path) -> None:
    proj_orig = f"bkt-gate-{uuid.uuid4().hex[:6]}"
    proj_rest = f"bkt-rest-{uuid.uuid4().hex[:6]}"
    orig_storage = tmp_path / "orig_storage"
    rest_storage = tmp_path / "rest_storage"
    restic_export_dir = tmp_path / "exported_restic_repo"
    orig_storage.mkdir(parents=True, exist_ok=True)
    rest_storage.mkdir(parents=True, exist_ok=True)

    orig_env = tmp_path / "orig.env"
    rest_env = tmp_path / "rest.env"
    boot_token = "gate-boot-token-seguro-2026"
    restic_pass = "gate-restic-pass-seguro-2026"

    _write_coolify_env(
        orig_env,
        storage_root=orig_storage,
        web_port=24100,
        api_port=26155,
        db_port=29100,
        db_name="bucketows_gate",
        bootstrap_token=boot_token,
        restic_pass=restic_pass,
    )
    _write_coolify_env(
        rest_env,
        storage_root=rest_storage,
        web_port=24200,
        api_port=26255,
        db_port=29200,
        db_name="bucketows_restored",
        bootstrap_token="rest-boot-token-seguro-2026",
        restic_pass=restic_pass,
    )

    def _compose(proj: str, env_file: pathlib.Path, args: list[str], *, check: bool = True):
        return _run(
            [
                "docker",
                "compose",
                "-p",
                proj,
                "-f",
                str(COOLIFY_COMPOSE),
                "-f",
                str(COOLIFY_OVERRIDE),
                "--env-file",
                str(env_file),
                *args,
            ],
            check=check,
        )

    try:
        # 1. RELEASE-002 & RELEASE-008: Sobe o próprio compose.coolify.yml com override de teste (CPU + init-models automático)
        up = _compose(proj_orig, orig_env, ["up", "-d", "--build", "--wait"], check=False)
        assert up.returncode == 0, f"Falha no startup do compose.coolify.yml:\nSTDOUT:{up.stdout}\nSTDERR:{up.stderr}"

        # Comprova ausência de bind mounts de scripts e isolamento de mounts nos 3 inicializadores
        for prep_svc in ("bucketows-init", "bucketows-model-init", "bucketows-whisper-init", "bucketows-db-migrate"):
            insp = _compose(proj_orig, orig_env, ["ps", "-a", "-q", prep_svc])
            cid = insp.stdout.strip()
            assert cid, f"Container {prep_svc} não foi criado automaticamente sem --profile"
            state_json = json.loads(_run(["docker", "inspect", cid]).stdout)[0]
            assert state_json["State"]["ExitCode"] == 0
            mounts_str = json.dumps(state_json.get("Mounts") or [])
            assert "/usr/local/bin/" not in mounts_str
            assert "scripts" not in mounts_str
            if prep_svc in ("bucketows-model-init", "bucketows-whisper-init"):
                assert "/data/vault" not in mounts_str and "/mydata" not in mounts_str
            logs_out = _run(["docker", "logs", cid], check=False)
            combined_logs = (logs_out.stdout or "") + (logs_out.stderr or "")
            assert len(combined_logs.strip()) > 0, f"Container {prep_svc} encerrou sem logs!"

        # Confirma os 10 serviços permanentes healthy e web na porta interna 3010
        for perm_svc in (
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
        ):
            cid = _compose(proj_orig, orig_env, ["ps", "-q", perm_svc]).stdout.strip()
            assert cid, f"Serviço permanente {perm_svc} não encontrado"
            health = _run(["docker", "inspect", "-f", "{{.State.Health.Status}}", cid]).stdout.strip()
            assert health == "healthy", f"{perm_svc} health={health}"
        web_cid = _compose(proj_orig, orig_env, ["ps", "-q", "bucketows-web"]).stdout.strip()
        assert _run(["docker", "exec", web_cid, "printenv", "PORT"]).stdout.strip() == "3010"

        # Segunda execução dos inicializadores de modelos NÃO baixa novamente (idempotência)
        re_init = _compose(proj_orig, orig_env, ["run", "--rm", "bucketows-model-init"])
        assert "pulando download" in re_init.stdout.lower()
        re_whisper = _compose(proj_orig, orig_env, ["run", "--rm", "bucketows-whisper-init"])
        assert "validado" in re_whisper.stdout.lower() or "reutiliz" in re_whisper.stdout.lower()

        base_url = "http://127.0.0.1:24100"
        admin_user = "admin.gate"
        admin_pass = "frase-superadmin-coolify-gate-2026"
        user2_name = "leitor.gate"
        user2_pass = "frase-leitor-coolify-gate-2026"

        with httpx.Client(base_url=base_url, timeout=90.0) as client:
            # Bootstrap + Login
            b_resp = client.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": admin_user,
                    "full_name": "Admin Coolify Gate",
                    "password": admin_pass,
                    "bootstrap_token": boot_token,
                },
            )
            assert b_resp.status_code == 201, b_resp.text
            l_resp = client.post("/api/v1/auth/login", json={"username": admin_user, "password": admin_pass})
            assert l_resp.status_code == 200, l_resp.text
            assert "bucketows_session" in l_resp.cookies and "bucketows_csrf" in l_resp.cookies
            pre_backup_session_cookie = client.cookies.get("bucketows_session")
            assert pre_backup_session_cookie

            # Valida páginas Next.js 16.5.1 standalone, proxy interno e proteção CSRF
            for ui_route in ("/login", "/library", "/admin/security"):
                ui_page = client.get(ui_route)
                assert ui_page.status_code == 200, f"Falha UI Next.js {ui_route}: {ui_page.status_code}"
                assert "text/html" in ui_page.headers.get("content-type", "")
            csrf_block = client.post("/api/v1/libraries", json={"name": "SemCSRF", "kind": "private"})
            assert csrf_block.status_code == 403
            sec_center = client.get("/api/v1/admin/security-center")
            assert sec_center.status_code == 200
            routes_inv = client.get("/api/v1/admin/security/routes-inventory")
            assert routes_inv.status_code == 200 and routes_inv.json()["total"] >= 20

            # Cria 2º usuário sem acesso à biblioteca restrita
            u2_resp = client.post(
                "/api/v1/admin/users",
                json={
                    "username": user2_name,
                    "full_name": "Leitor Gate",
                    "password": user2_pass,
                    "role_ids": ["role:reader"],
                },
                headers=_csrf(client),
            )
            assert u2_resp.status_code == 201, u2_resp.text
            user2_id = u2_resp.json()["id"]

            # Bibliotecas e diretórios
            lib_a = client.post(
                "/api/v1/libraries",
                json={"name": "Biblioteca Geral Segura", "kind": "private"},
                headers=_csrf(client),
            ).json()["id"]
            lib_b = client.post(
                "/api/v1/libraries",
                json={"name": "Cofre Restrito Admin", "kind": "private"},
                headers=_csrf(client),
            ).json()["id"]
            folder_a = client.post(
                "/api/v1/folders",
                json={"library_id": lib_a, "name": "Politicas"},
                headers=_csrf(client),
            ).json()["id"]

            # Credencial criptografada para validar persistência e criptografia pós-restore
            cred_resp = client.post(
                "/api/v1/admin/providers/credentials",
                json={
                    "name": "OpenAI Gate Criptografada",
                    "provider": "openai",
                    "api_key": "sk-gate-encrypted-secret-0123456789",
                    "is_local": False,
                    "enabled": False,
                    "models": ["gpt-4o-mini"],
                },
                headers=_csrf(client),
            )
            assert cred_resp.status_code == 201, cred_resp.text

            # RELEASE-006: Upload de 2 documentos complementares na Lib A + 1 documento restrito na Lib B
            pdf1_bytes = _make_pdf(
                "Arquitetura de cofres digitais isolados com criptografia Argon2id e quarentena obrigatoria."
            )
            pdf2_bytes = _make_pdf(
                "Auditoria imutavel de registros noturnos e retencao criptografada com Restic por dez anos."
            )
            pdf3_secret = _make_pdf("Segredo exclusivo administrativo: codigo alfa-centauri-7788.")

            up1 = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "folder_id": folder_a, "title": "Manual Cofre"},
                files={"file": ("manual_cofre.pdf", pdf1_bytes, "application/pdf")},
                headers=_csrf(client),
            )
            up2 = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "folder_id": folder_a, "title": "Politica Retencao"},
                files={"file": ("politica_retencao.pdf", pdf2_bytes, "application/pdf")},
                headers=_csrf(client),
            )
            up3 = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_b, "title": "Segredo Exclusivo"},
                files={"file": ("segredo_b.pdf", pdf3_secret, "application/pdf")},
                headers=_csrf(client),
            )
            assert up1.status_code == 201 and up2.status_code == 201 and up3.status_code == 201
            doc1_id = up1.json()["document"]["id"]
            doc2_id = up2.json()["document"]["id"]
            doc3_id = up3.json()["document"]["id"]

            _wait_doc_ready(client, doc1_id)
            _wait_doc_ready(client, doc2_id)
            _wait_doc_ready(client, doc3_id)

            # Verifica que embeddings reais foram gerados via Ollama (`all-minilm`) e persistidos no SurrealDB
            sql_proc = subprocess.run(
                [
                    "docker",
                    "compose",
                    "-p",
                    proj_orig,
                    "-f",
                    str(COOLIFY_COMPOSE),
                    "-f",
                    str(COOLIFY_OVERRIDE),
                    "--env-file",
                    str(orig_env),
                    "exec",
                    "-T",
                    "bucketows-db",
                    "/surreal",
                    "sql",
                    "--conn",
                    "http://127.0.0.1:8000",
                    "--user",
                    "root",
                    "--pass",
                    "root-gate-pass-0123456789",
                    "--ns",
                    "bucketows_gate",
                    "--db",
                    "bucketows_gate",
                    "--json",
                ],
                cwd=str(ROOT),
                input="SELECT embedding_model, embedding_dim, document_id FROM extracted_chunk;\n",
                capture_output=True,
                text=True,
                check=True,
            )
            parsed_chunks = json.loads(sql_proc.stdout)
            chunk_rows = (
                parsed_chunks[0]["result"]
                if isinstance(parsed_chunks[0], dict) and "result" in parsed_chunks[0]
                else parsed_chunks[0]
            )
            assert len(chunk_rows) >= 3
            assert all(r.get("embedding_model") == "all-minilm" and (r.get("embedding_dim") or 0) > 0 for r in chunk_rows)

            # Pesquisa semântica pura sem palavras idênticas às dos PDFs (comprova recuperação vetorial)
            sem_search = client.post(
                "/api/v1/search",
                json={
                    "query": "sigilo eletronico preservacao historica informacoes privadas",
                    "library_ids": [lib_a],
                    "limit": 10,
                },
                headers=_csrf(client),
            )
            assert sem_search.status_code == 200
            hits = sem_search.json()["hits"]
            assert any(h["vector_score"] > 0 for h in hits), f"Esperado vector_score > 0: {hits}"
            assert all(h["lexical_score"] == 0.0 for h in hits), f"Esperado zero overlap lexical: {hits}"
            hit_doc_ids = {h["document_id"] for h in hits}
            assert doc1_id in hit_doc_ids or doc2_id in hit_doc_ids
            assert doc3_id not in hit_doc_ids

            # Chat real com Ollama local citando múltiplos documentos
            chat_sess = client.post(
                "/api/v1/chats",
                json={"title": "Analise Integrada", "library_ids": [lib_a], "mode": "library_only"},
                headers=_csrf(client),
            )
            assert chat_sess.status_code == 201, chat_sess.text
            chat_id = chat_sess.json()["id"]

            chat_exec = client.post(
                "/api/v1/chats/execute",
                json={
                    "session_id": chat_id,
                    "question": "Resuma em uma frase os mecanismos de protecao digital e preservacao historica citados nas fontes.",
                },
                headers=_csrf(client),
            )
            assert chat_exec.status_code == 200, chat_exec.text
            assistant_msg = chat_exec.json()["assistant_message"]
            assert assistant_msg["provider_used"] == "ollama"
            assert assistant_msg["model_used"] == "qwen2.5:0.5b"
            assert len(assistant_msg["content"].strip()) > 10
            assert len(assistant_msg["source_document_ids"]) >= 1

            # Pergunta sem evidência na biblioteca restrita ao escopo -> recusa segura
            no_ev = client.post(
                "/api/v1/chats/execute",
                json={
                    "session_id": chat_id,
                    "question": "zzz_inexistente_receita_espacial_plutao_999",
                },
                headers=_csrf(client),
            )
            assert no_ev.status_code == 200
            no_ev_text = no_ev.json()["assistant_message"]["content"].lower()
            assert any(
                tok in no_ev_text
                for tok in ("evid", "não forneceu", "não há informa", "não consigo", "insuficient", "não encontr")
            ), f"Resposta inesperada sem evidências: {no_ev_text}"

            # Concede e depois revoga acesso de user2 à Lib A; verifica bloqueio de vazamento
            client.post(
                "/api/v1/admin/roles/assign",
                json={
                    "subject_type": "user",
                    "subject_id": user2_id,
                    "role_id": "role:reader",
                    "scope_type": "library",
                    "scope_id": lib_a,
                },
                headers=_csrf(client),
            )
            with httpx.Client(base_url=base_url, timeout=30.0) as u2_client:
                assert u2_client.post("/api/v1/auth/login", json={"username": user2_name, "password": user2_pass}).status_code == 200
                u2_search_a = u2_client.post(
                    "/api/v1/search",
                    json={"query": "Argon2id", "library_ids": [lib_a]},
                    headers=_csrf(u2_client),
                )
                assert u2_search_a.status_code == 200 and len(u2_search_a.json()["hits"]) >= 1
                u2_search_b = u2_client.post(
                    "/api/v1/search",
                    json={"query": "alfa-centauri-7788", "library_ids": [lib_b]},
                    headers=_csrf(u2_client),
                )
                assert u2_search_b.status_code == 200 and u2_search_b.json()["hits"] == []

                # Revoga acesso de user2 a Lib A e comprova invalidação imediata da busca
                rev = client.post(
                    "/api/v1/admin/permissions/rules",
                    json={
                        "subject_type": "user",
                        "subject_id": user2_id,
                        "scope_type": "library",
                        "scope_id": lib_a,
                        "permission": "documents.read",
                        "effect": "deny",
                    },
                    headers=_csrf(client),
                )
                assert rev.status_code == 201
                u2_revoked = u2_client.post(
                    "/api/v1/search",
                    json={"query": "Argon2id", "library_ids": [lib_a]},
                    headers=_csrf(u2_client),
                )
                assert u2_revoked.status_code == 200 and u2_revoked.json()["hits"] == []

            # RELEASE-007: Transcrição de áudio PT-BR real + WAV silencioso complementar
            assert PTBR_WAV_FIXTURE.exists()
            up_audio = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "title": "Audio Fala PTBR"},
                files={"file": ("fala_ptbr.wav", PTBR_WAV_FIXTURE.read_bytes(), "audio/wav")},
                headers=_csrf(client),
            )
            assert up_audio.status_code == 201
            audio_doc_id = up_audio.json()["document"]["id"]
            _wait_doc_ready(client, audio_doc_id, timeout=150.0)

            tr_resp = client.get(f"/api/v1/transcripts/{audio_doc_id}")
            assert tr_resp.status_code == 200
            tr_data = tr_resp.json()["transcript"]
            full_tr_text = " ".join(s["text"].lower() for s in tr_data["segments"])
            assert any(
                kw in full_tr_text
                for kw in ("bucketows", "documento", "seguran", "auditoria", "pesquisa", "plataforma")
            ), f"Texto transcrito inesperado: {full_tr_text}"
            assert all(s["end_ms"] > s["start_ms"] for s in tr_data["segments"])

            # Exportação SRT & busca sobre transcrição
            exp_srt = client.get(f"/api/v1/transcripts/{audio_doc_id}/export?fmt=srt")
            assert exp_srt.status_code == 200 and "-->" in exp_srt.text
            tr_search = client.post(
                "/api/v1/search",
                json={"query": "auditoria", "library_ids": [lib_a]},
                headers=_csrf(client),
            )
            assert any(h["document_id"] == audio_doc_id for h in tr_search.json()["hits"])

            # Exclusão definitiva (tombstone) antes do backup para comprovar persistência pós-restore
            up_purged = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "title": "Documento Excluido Definitivamente"},
                files={"file": ("para_purgar.pdf", _make_pdf("Documento que deve permanecer expurgado."), "application/pdf")},
                headers=_csrf(client),
            )
            assert up_purged.status_code == 201
            purged_doc_id = up_purged.json()["document"]["id"]
            _wait_doc_ready(client, purged_doc_id)
            assert (
                client.delete(
                    f"/api/v1/documents/{purged_doc_id}/purge?confirmed=true",
                    headers=_csrf(client),
                ).status_code
                == 200
            )

            # Áudio silencioso adicional
            up_silent = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "title": "Audio Silencioso"},
                files={"file": ("silencio.wav", _make_silent_wav(), "audio/wav")},
                headers=_csrf(client),
            )
            assert up_silent.status_code == 201
            silent_id = up_silent.json()["document"]["id"]
            _wait_doc_ready(client, silent_id, timeout=90.0)

            # RELEASE-004 / RELEASE-OPERATIONAL-CLOSURE: pendência histórica real na outbox
            # (epoch 1) para comprovar as fases do restore sem publicá-la antes da reconciliação.
            historical_outbox_id = f"gate-historical-outbox-{uuid.uuid4().hex[:10]}"
            _inject_historical_pending_outbox(
                _compose, proj_orig, orig_env, historical_outbox_id
            )

            # RELEASE-004: Backup consistente coordenado
            bkp_exec = _compose(
                proj_orig,
                orig_env,
                ["exec", "-T", "bucketows-backup", "/usr/local/bin/bucketows-backup"],
            )
            assert bkp_exec.returncode == 0, bkp_exec.stderr
            man_out = _compose(
                proj_orig,
                orig_env,
                [
                    "exec",
                    "-T",
                    "bucketows-backup",
                    "sh",
                    "-c",
                    'cat "$(ls -1 /backup/manifests/manifest-*.json | sort | tail -n 1)"',
                ],
            )
            man_data = json.loads(man_out.stdout)
            assert man_data["consistent"] is True
            assert man_data["quiesce_coordinated"] is True
            assert man_data["entity_counts"]["documents"] >= 5

            # Pós-backup na stack original: sobe doc extra para garantir que restore é point-in-time
            up_post = client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "title": "Documento Pos Backup"},
                files={"file": ("pos_backup.pdf", _make_pdf("Pos backup nao deve ir no snapshot anterior."), "application/pdf")},
                headers=_csrf(client),
            )
            assert up_post.status_code == 201
            post_doc_id = up_post.json()["document"]["id"]
            _wait_doc_ready(client, post_doc_id)

        # RELEASE-005: Sobe SEGUNDA stack Docker completamente isolada e restaura do Restic
        restic_export_dir.mkdir(parents=True, exist_ok=True)
        _compose(proj_orig, orig_env, ["cp", "bucketows-backup:/backup/restic-repo/.", str(restic_export_dir)])

        whisper_tar_path = tmp_path / "whisper-models.tar"
        _compose(
            proj_orig,
            orig_env,
            ["exec", "-T", "bucketows-transcriber", "tar", "-chf", "/tmp/whisper-models.tar", "-C", "/models/whisper", "."],
        )
        _compose(proj_orig, orig_env, ["cp", "bucketows-transcriber:/tmp/whisper-models.tar", str(whisper_tar_path)])

        # Cria volume/container inicial da stack isolada e pre-popula apenas o cache de modelo Whisper para evitar rate-limit HF
        _compose(proj_rest, rest_env, ["up", "-d", "--no-deps", "bucketows-init"])
        _compose(proj_rest, rest_env, ["up", "--no-start", "--no-deps", "bucketows-whisper-init"])
        _compose(proj_rest, rest_env, ["cp", str(whisper_tar_path), "bucketows-whisper-init:/models/whisper/whisper-models.tar"])
        _compose(
            proj_rest,
            rest_env,
            [
                "run",
                "--rm",
                "--no-deps",
                "--entrypoint",
                "/app/.venv/bin/python",
                "bucketows-whisper-init",
                "-c",
                (
                    "import os, pathlib, tarfile; "
                    "root = pathlib.Path('/models/whisper'); "
                    "tf = tarfile.open(root / 'whisper-models.tar'); "
                    "[("
                    "os.makedirs(root / m.name, exist_ok=True) if m.isdir() else "
                    "(os.makedirs((root / m.name).parent, exist_ok=True), "
                    "(root / m.name).write_bytes(tf.extractfile(m).read()))"
                    ") for m in tf.getmembers() if m.name not in ('.', './')]; "
                    "tf.close(); (root / 'whisper-models.tar').unlink()"
                ),
            ],
        )

        up_rest = _compose(proj_rest, rest_env, ["up", "-d", "--build", "--wait"], check=False)
        assert up_rest.returncode == 0, f"Falha na stack de restore:\n{up_rest.stderr}"
        _compose(proj_rest, rest_env, ["exec", "-T", "bucketows-backup", "mkdir", "-p", "/backup/restic-repo"])
        _compose(proj_rest, rest_env, ["cp", f"{restic_export_dir}/.", "bucketows-backup:/backup/restic-repo/"])

        # Interrompe realmente todos os writers antes de substituir o banco (não apenas a flag).
        for writer in ("bucketows-api", "bucketows-worker", "bucketows-transcriber"):
            stopped = _compose(proj_rest, rest_env, ["stop", writer], check=False)
            assert stopped.returncode == 0, f"Falha ao parar {writer}: {stopped.stderr}"
            running = _compose(
                proj_rest,
                rest_env,
                ["ps", "-q", "--status", "running", writer],
                check=False,
            )
            assert running.returncode == 0, running.stderr
            assert not running.stdout.strip(), f"{writer} continuou em execução durante o restore."

        rest_exec = _compose(
            proj_rest,
            rest_env,
            [
                "exec",
                "-T",
                "-e",
                "BUCKETOWS_RESTORE_ALLOW_IMPORT=true",
                "-e",
                "BUCKETOWS_RESTORE_DESTINATION_STOPPED=true",
                "-e",
                "SURREAL_USER=root",
                "-e",
                "SURREAL_PASSWORD=root-gate-pass-0123456789",
                "bucketows-backup",
                "/usr/local/bin/bucketows-restore",
                "latest",
                "/backup/restore-work",
                "--apply-to-clean-stack",
            ],
        )
        assert rest_exec.returncode == 0, rest_exec.stderr
        # 3. Inicia apenas web/API; workers/transcriber permanecem parados até o leave.
        restarted = _compose(
            proj_rest,
            rest_env,
            ["up", "-d", "--wait", "bucketows-web", "bucketows-api"],
            check=False,
        )
        assert restarted.returncode == 0, f"Falha ao reiniciar web/API pós-restore:\n{restarted.stderr}"
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            try:
                if httpx.get("http://127.0.0.1:24200/api/config", timeout=3.0).status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(1.0)

        # 4. Restore mantém manutenção obrigatória: readiness deve responder 503.
        def _readiness_rest() -> tuple[int, dict]:
            ready_exec = _compose(
                proj_rest,
                rest_env,
                [
                    "exec",
                    "-T",
                    "bucketows-api",
                    "curl",
                    "-sS",
                    "--max-time",
                    "5",
                    "-w",
                    "%{http_code}",
                    "http://127.0.0.1:5055/health/ready",
                ],
                check=False,
            )
            if ready_exec.returncode != 0:
                raise AssertionError(
                    f"Falha ao consultar readiness restaurado (rc={ready_exec.returncode}): "
                    f"{ready_exec.stdout} {ready_exec.stderr}"
                )
            body = json.loads(ready_exec.stdout[:-3])
            return int(ready_exec.stdout[-3:]), body

        ready_code, ready_body = _readiness_rest()
        assert ready_code == 503, (ready_code, ready_body)
        assert ready_body.get("ready") is False

        # 5. Valida o estado restaurado ainda em manutenção (somente leitura + chain-verify autorizado).
        rest_url = "http://127.0.0.1:24200"
        rest_db_cid = _compose(proj_rest, rest_env, ["ps", "-q", "bucketows-db"]).stdout.strip()
        assert rest_db_cid, "Container bucketows-db restaurado não encontrado."
        with httpx.Client(base_url=rest_url, timeout=30.0) as r_client:
            # Sessão antiga (capturada antes do backup) DEVE estar invalidada após restauração
            r_client.cookies.set("bucketows_session", pre_backup_session_cookie)
            stale_chk = r_client.get("/api/v1/libraries")
            assert stale_chk.status_code == 401

            # Login com senha restaurada funciona (rota segura durante manutenção)
            r_client.cookies.clear()
            assert r_client.post("/api/v1/auth/login", json={"username": admin_user, "password": admin_pass}).status_code == 200

            restored_docs = r_client.get("/api/v1/documents").json()
            restored_doc_ids = {d["id"] for d in restored_docs}
            assert doc1_id in restored_doc_ids
            assert doc2_id in restored_doc_ids
            assert audio_doc_id in restored_doc_ids
            assert purged_doc_id not in restored_doc_ids
            assert post_doc_id not in restored_doc_ids

            # Download e validação SHA-256 dos arquivos restaurados
            dl1 = r_client.get(f"/api/v1/documents/{doc1_id}/download")
            assert dl1.status_code == 200
            assert hashlib.sha256(dl1.content).hexdigest() == hashlib.sha256(pdf1_bytes).hexdigest()

            # Conversa, transcrição e credencial criptografada restauradas
            sess_msgs = r_client.get(f"/api/v1/chats/{chat_id}/messages").json()
            assert len(sess_msgs) >= 2
            assert r_client.get(f"/api/v1/transcripts/{audio_doc_id}").status_code == 200
            creds_list = r_client.get("/api/v1/admin/providers/credentials").json()
            assert any(c["name"] == "OpenAI Gate Criptografada" for c in creds_list)
            audit_payload = r_client.get("/api/v1/admin/audit").json()
            assert len(audit_payload["events"]) >= 3

            # Fase A (RELEASE-OPERATIONAL-CLOSURE): validação pré-leave com evidência durável
            # atual; a pendência histórica real permanece isolada por epoch (sem exigir outbox vazia).
            chain_resp = r_client.post(
                "/api/v1/admin/audit/chain-verify", headers=_csrf(r_client), json={}
            )
            assert chain_resp.status_code == 200, chain_resp.text
            pre_leave_chain = chain_resp.json()
            assert pre_leave_chain["valid"] is True
            assert pre_leave_chain["persisted"] is True
            assert pre_leave_chain["persisted_record_verified"] is True
            assert isinstance(pre_leave_chain.get("run_id"), str) and pre_leave_chain["run_id"].startswith("run_")
            assert isinstance(pre_leave_chain.get("generation"), int) and pre_leave_chain["generation"] >= 1
            pre_leave_run_id = pre_leave_chain["run_id"]
            pre_leave_generation = pre_leave_chain["generation"]
            assert pre_leave_chain["persisted_verification_record"]["run_id"] == pre_leave_run_id
            assert pre_leave_chain["persisted_verification_record"]["generation"] == pre_leave_generation
            assert pre_leave_chain["outbox"]["available"] is True
            assert pre_leave_chain["outbox"]["pending_count"] >= 1
            assert pre_leave_chain["chain_status"] == "intact_with_pending"
            chain_read = r_client.get("/api/v1/admin/audit/chain-verify")
            assert chain_read.status_code == 200, chain_read.text
            pre_read_data = chain_read.json()
            pre_last_verification = pre_read_data.get("last_manual_verification") or {}
            assert pre_last_verification.get("run_id") == pre_leave_run_id
            assert pre_last_verification.get("persisted") is True
            assert pre_last_verification.get("generation") == pre_leave_generation
            assert (
                pre_read_data.get("persisted_verification_record", {}).get("run_id")
                == pre_leave_run_id
            )
            pre_persisted_record = _persisted_verification_record_in_container(
                rest_db_cid, "bucketows_restored"
            )
            assert pre_persisted_record is not None
            assert pre_persisted_record["details"]["valid"] is True
            assert pre_persisted_record["run_id"] == pre_leave_run_id
            assert pre_persisted_record["generation"] == pre_leave_generation

            # Classificação dos candidatos históricos (dry-run, sem IDs).
            candidates_exec = _compose(
                proj_rest,
                rest_env,
                [
                    "exec",
                    "-T",
                    "bucketows-api",
                    "python",
                    "-m",
                    "open_notebook.cli.maintenance",
                    "reconcile-restored",
                ],
                check=False,
            )
            assert candidates_exec.returncode == 0, candidates_exec.stderr
            candidates = _parse_json_object(candidates_exec.stdout)
            assert candidates["dry_run"] is True
            assert candidates["current_restore_epoch"] >= 2
            assert candidates["maintenance_state"] == "maintenance"
            historical_rows = [
                row
                for row in candidates.get("outbox", [])
                if row.get("correlation_id") == historical_outbox_id
            ]
            assert len(historical_rows) == 1, candidates
            selected_outbox_id = str(historical_rows[0]["id"])
            expected_epoch = int(candidates["current_restore_epoch"])
            expected_revision = int(candidates["operation_revision"])

            # Fase B: leave controlado; ainda não publica intenções antigas nem libera usuários.
            leave_restored = _compose(
                proj_rest,
                rest_env,
                [
                    "exec",
                    "-T",
                    "bucketows-api",
                    "python",
                    "-m",
                    "open_notebook.cli.maintenance",
                    "leave",
                ],
                check=False,
            )
            assert leave_restored.returncode == 0, leave_restored.stderr
            deadline = time.monotonic() + 30.0
            last_ready: tuple[int, dict] | None = None
            while time.monotonic() < deadline:
                try:
                    last_ready = _readiness_rest()
                    if last_ready[0] == 200:
                        break
                except Exception:
                    pass
                time.sleep(1.0)
            else:
                raise AssertionError(
                    f"Readiness não retornou 200 após leave explícito pós-restore: {last_ready}"
                )
            isolated_outbox = r_client.get("/api/v1/admin/audit/outbox")
            assert isolated_outbox.status_code == 200, isolated_outbox.text
            assert isolated_outbox.json()["pending_count"] >= 1
            # O leave incrementa operation_revision: reavalie os candidatos após o leave
            # para usar epoch/revisão vigentes (IDs autorizados permanecem os mesmos).
            candidates_after_leave_exec = _compose(
                proj_rest,
                rest_env,
                [
                    "exec",
                    "-T",
                    "bucketows-api",
                    "python",
                    "-m",
                    "open_notebook.cli.maintenance",
                    "reconcile-restored",
                ],
                check=False,
            )
            assert candidates_after_leave_exec.returncode == 0, candidates_after_leave_exec.stderr
            candidates_after_leave = _parse_json_object(candidates_after_leave_exec.stdout)
            assert candidates_after_leave["dry_run"] is True
            assert candidates_after_leave["maintenance_state"] == "normal"
            assert candidates_after_leave["operation_revision"] > expected_revision
            historical_rows_after_leave = [
                row
                for row in candidates_after_leave.get("outbox", [])
                if row.get("correlation_id") == historical_outbox_id
            ]
            assert len(historical_rows_after_leave) == 1, candidates_after_leave
            selected_outbox_id = str(historical_rows_after_leave[0]["id"])
            expected_epoch = int(candidates_after_leave["current_restore_epoch"])
            expected_revision = int(candidates_after_leave["operation_revision"])

            # Fase C: reconciliação explícita somente do ID histórico autorizado.
            reconcile_exec = _compose(
                proj_rest,
                rest_env,
                [
                    "exec",
                    "-T",
                    "bucketows-api",
                    "python",
                    "-m",
                    "open_notebook.cli.maintenance",
                    "reconcile-restored",
                    "--outbox",
                    selected_outbox_id,
                    "--expected-epoch",
                    str(expected_epoch),
                    "--expected-operation-revision",
                    str(expected_revision),
                    "--reason",
                    "coolify-gate-historico-autorizado",
                ],
                check=False,
            )
            assert reconcile_exec.returncode == 0, reconcile_exec.stderr
            reconciled = _parse_json_object(reconcile_exec.stdout)
            assert reconciled["dry_run"] is False
            assert reconciled["outbox_reconciled"] == 1
            assert reconciled["restore_epoch"] == expected_epoch
            assert reconciled["operation_revision"] > expected_revision

            # Fase D: aguarda publicação normal e exige outbox vazia + NOVA evidência
            # persistida confirmada diretamente no registro (não em cache local).
            deadline = time.monotonic() + 30.0
            pending_after = 1
            while time.monotonic() < deadline:
                outbox_resp = r_client.get("/api/v1/admin/audit/outbox")
                assert outbox_resp.status_code == 200, outbox_resp.text
                pending_after = int(outbox_resp.json().get("pending_count") or 0)
                if pending_after == 0:
                    break
                time.sleep(1.0)
            if pending_after != 0:
                drain_exec = _compose(
                    proj_rest,
                    rest_env,
                    [
                        "exec",
                        "-T",
                        "bucketows-api",
                        "python",
                        "-c",
                        (
                            "from open_notebook.database.state_store import build_backend_from_env; "
                            "from open_notebook.security.audit import AuditLogger; "
                            "b = build_backend_from_env(require_for_prod=False); "
                            "a = AuditLogger(backend=b); print(a.drain_outbox()); b.reset_connection()"
                        ),
                    ],
                    check=False,
                )
                assert drain_exec.returncode == 0, drain_exec.stderr
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    pending_after = int(
                        r_client.get("/api/v1/admin/audit/outbox").json().get("pending_count") or 0
                    )
                    if pending_after == 0:
                        break
                    time.sleep(0.5)
            assert pending_after == 0, "Outbox permaneceu pendente após reconciliação autorizada."
            published_hist = r_client.get(
                "/api/v1/admin/audit",
                params={"action": "gate.restore.historical_event", "limit": 10},
            ).json()
            hist_events = [
                ev
                for ev in published_hist.get("events", [])
                if ev.get("action") == "gate.restore.historical_event"
            ]
            assert hist_events, published_hist
            assert any(
                str(ev.get("correlation_id") or "") == historical_outbox_id
                and str(ev.get("timestamp_utc") or "").startswith("2026-12-01T10:30:00")
                for ev in hist_events
            ), hist_events
            reconcile_events = r_client.get(
                "/api/v1/admin/audit",
                params={"action": "restore.intents.reconcile", "limit": 10},
            ).json()
            assert any(
                ev.get("action") == "restore.intents.reconcile"
                for ev in reconcile_events.get("events", [])
            )

            final_chain_resp = r_client.post(
                "/api/v1/admin/audit/chain-verify", headers=_csrf(r_client), json={}
            )
            assert final_chain_resp.status_code == 200, final_chain_resp.text
            final_chain = final_chain_resp.json()
            assert final_chain["valid"] is True
            assert final_chain["persisted"] is True
            assert final_chain["persisted_record_verified"] is True
            assert isinstance(final_chain.get("run_id"), str) and final_chain["run_id"].startswith("run_")
            assert isinstance(final_chain.get("generation"), int) and final_chain["generation"] >= 1
            assert final_chain["run_id"] != pre_leave_run_id
            assert final_chain["generation"] > pre_leave_generation
            assert final_chain["persisted_verification_record"]["run_id"] == final_chain["run_id"]
            assert (
                final_chain["persisted_verification_record"]["generation"]
                == final_chain["generation"]
            )
            assert final_chain["outbox"]["available"] is True
            assert final_chain["outbox"]["pending_count"] == 0
            assert final_chain["chain_status"] == "intact"
            final_read = r_client.get("/api/v1/admin/audit/chain-verify")
            assert final_read.status_code == 200, final_read.text
            final_read_data = final_read.json()
            final_last = final_read_data.get("last_manual_verification") or {}
            assert final_last.get("run_id") == final_chain["run_id"]
            assert final_last.get("persisted") is True
            assert final_last.get("generation") == final_chain["generation"]
            assert (
                final_read_data.get("persisted_verification_record", {}).get("run_id")
                == final_chain["run_id"]
            )
            final_persisted_record = _persisted_verification_record_in_container(
                rest_db_cid, "bucketows_restored"
            )
            assert final_persisted_record is not None
            assert final_persisted_record["state"] == "valid"
            assert final_persisted_record["details"]["valid"] is True
            assert final_persisted_record["run_id"] == final_chain["run_id"]
            assert final_persisted_record["generation"] == final_chain["generation"]
            assert final_persisted_record["run_id"] != pre_persisted_record["run_id"]

        # Fase E: só após a validação final inicia workers/transcriber e revalida readiness.
        workers_up = _compose(
            proj_rest,
            rest_env,
            ["up", "-d", "--wait", "bucketows-worker", "bucketows-transcriber"],
            check=False,
        )
        assert workers_up.returncode == 0, f"Falha ao iniciar workers pós-validação final:\n{workers_up.stderr}"
        for svc in ("bucketows-worker", "bucketows-transcriber"):
            cid = _compose(proj_rest, rest_env, ["ps", "-q", svc]).stdout.strip()
            assert cid, f"Serviço {svc} não encontrado após liberação"
            health = _run(["docker", "inspect", "-f", "{{.State.Health.Status}}", cid]).stdout.strip()
            assert health == "healthy", f"{svc} health={health}"
        deadline = time.monotonic() + 30.0
        last_ready = None
        while time.monotonic() < deadline:
            try:
                last_ready = _readiness_rest()
                if last_ready[0] == 200 and last_ready[1].get("ready") is True:
                    break
            except Exception:
                pass
            time.sleep(0.5)
        else:
            raise AssertionError(
                f"Readiness não retornou 200 após iniciar worker/transcriber: {last_ready}"
            )

        # 8. Readiness 200 e processamento funcional após liberação da manutenção.
        with httpx.Client(base_url=rest_url, timeout=30.0) as r_client:
            assert r_client.post("/api/v1/auth/login", json={"username": admin_user, "password": admin_pass}).status_code == 200
            r_tr_search = r_client.post(
                "/api/v1/search",
                json={"query": "auditoria", "library_ids": [lib_a]},
                headers=_csrf(r_client),
            )
            assert r_tr_search.status_code == 200, r_tr_search.text
            assert any(h["document_id"] == audio_doc_id for h in r_tr_search.json()["hits"])

            new_pdf = _make_pdf("Processamento funcional apos restauracao com worker ativo e auditoria.")
            up_new = r_client.post(
                "/api/v1/documents/upload",
                data={"library_id": lib_a, "title": "Documento Processado Pos Restore"},
                files={"file": ("pos_restore_funcional.pdf", new_pdf, "application/pdf")},
                headers=_csrf(r_client),
            )
            assert up_new.status_code == 201, up_new.text
            new_doc_id = up_new.json()["document"]["id"]
            _wait_doc_ready(r_client, new_doc_id, timeout=120.0)

            # Isolamento entre usuários e revogação preservados após restauração
            with httpx.Client(base_url=rest_url, timeout=30.0) as ru2:
                assert ru2.post("/api/v1/auth/login", json={"username": user2_name, "password": user2_pass}).status_code == 200
                ru2_a = ru2.post(
                    "/api/v1/search",
                    json={"query": "Argon2id", "library_ids": [lib_a]},
                    headers=_csrf(ru2),
                )
                assert ru2_a.status_code == 200 and ru2_a.json()["hits"] == []
                ru2_b = ru2.post(
                    "/api/v1/search",
                    json={"query": "alfa-centauri-7788", "library_ids": [lib_b]},
                    headers=_csrf(ru2),
                )
                assert ru2_b.status_code == 200 and ru2_b.json()["hits"] == []

    finally:
        _compose(proj_rest, rest_env, ["down", "-v"], check=False)
        _compose(proj_orig, orig_env, ["down", "-v"], check=False)
        for storage_root in (orig_storage, rest_storage, restic_export_dir):
            _cleanup_storage_root(storage_root, image="alpine:3.21")
