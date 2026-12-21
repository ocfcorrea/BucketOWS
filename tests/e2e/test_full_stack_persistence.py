"""Teste E2E integral de persistência pós-recriação, ClamAV, worker, transcriber, isolamento e Restic.

Executa os 25 passos da Seção 16 + verificações da Seção 17 contra a stack Docker `bucketows-e2e`.
"""

from __future__ import annotations

import io
import json
import os
import socket
import struct
import subprocess
import time
import uuid
import wave

import httpx
import pytest

WEB_HOST = "127.0.0.1"
WEB_PORT = int(os.environ.get("E2E_WEB_PORT", "23000"))
BASE_URL = f"http://{WEB_HOST}:{WEB_PORT}"
COMPOSE_FILE = "deploy/compose.e2e.yml"
COMPOSE_PROJECT = "bucketows-e2e"


def _first_dict(value: object) -> dict | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        for item in value:
            found = _first_dict(item)
            if found is not None:
                return found
    return None


def _persisted_verification_record() -> dict | None:
    """Lê diretamente system_state:audit_verification no SurrealDB real do E2E."""
    ps = subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            COMPOSE_PROJECT,
            "-f",
            COMPOSE_FILE,
            "ps",
            "-q",
            "bucketows-e2e-db",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    container_id = ps.stdout.strip()
    assert container_id, "Container SurrealDB do E2E não encontrado."
    query = (
        "SELECT state, details, run_id, generation, fence, version "
        "FROM system_state:audit_verification LIMIT 1;\n"
    )
    result = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            container_id,
            "/surreal",
            "sql",
            "--conn",
            "http://127.0.0.1:8000",
            "--user",
            "e2e_root",
            "--pass",
            "e2e_root_password_change",
            "--ns",
            "bucketows_e2e",
            "--db",
            "bucketows_e2e",
            "--json",
        ],
        input=query,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    return _first_dict(parsed)


def _e2e_reachable() -> bool:
    try:
        with socket.create_connection((WEB_HOST, WEB_PORT), timeout=1.5):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _e2e_reachable() or os.environ.get("BUCKETOWS_RUN_FULL_E2E", "0") != "1",
    reason="Defina BUCKETOWS_RUN_FULL_E2E=1 com stack bucketows-e2e ativa para rodar E2E completo.",
)


def _csrf(client: httpx.Client) -> dict[str, str]:
    tok = client.cookies.get("bucketows_csrf", "")
    return {"X-CSRF-Token": tok} if tok else {}


def _make_minimal_pdf(text: str) -> bytes:
    """Gera PDF válido determinístico sem dependências extras."""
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
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )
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


def test_full_stack_persistence_clamav_workers_isolation_and_backup_restore() -> None:
    bootstrap_token = os.environ.get("E2E_BOOTSTRAP_TOKEN", "e2e-bootstrap-token-secure-2026")
    admin_user = "super.persistencia"
    admin_pass = "frase-secreta-super-persistencia-2026"
    keyword = f"OrquideaPersistencia{uuid.uuid4().hex[:8]}"

    with httpx.Client(base_url=BASE_URL, timeout=30.0) as admin:
        # 1-2. Bootstrap seguro (token inválido falha; válido funciona; replay bloqueado)
        st = admin.get("/api/v1/auth/status").json()
        assert st["public_registration_enabled"] is False
        if st["bootstrap_required"]:
            assert (
                admin.post(
                    "/api/v1/auth/bootstrap",
                    json={
                        "username": admin_user,
                        "full_name": "Super Persist",
                        "password": admin_pass,
                        "bootstrap_token": "errado",
                    },
                ).status_code
                == 403
            )
            boot = admin.post(
                "/api/v1/auth/bootstrap",
                json={
                    "username": admin_user,
                    "full_name": "Super Persist",
                    "password": admin_pass,
                    "bootstrap_token": bootstrap_token,
                },
            )
            assert boot.status_code == 201

        assert (
            admin.post(
                "/api/v1/auth/login",
                json={"username": admin_user, "password": admin_pass},
            ).status_code
            == 200
        )

        # Endpoints legados sem escopo devem retornar 404
        assert admin.get("/api/notebooks").status_code == 404
        assert admin.get("/api/sources").status_code == 404

        # 3-4. Segundo usuário + papel reader
        second_user = f"leitor.{uuid.uuid4().hex[:6]}"
        second_pass = "frase-leitor-persistente-segura-2026"
        u_resp = admin.post(
            "/api/v1/admin/users",
            json={
                "username": second_user,
                "full_name": "Leitor Teste",
                "password": second_pass,
                "role_ids": ["role:reader"],
            },
            headers=_csrf(admin),
        )
        assert u_resp.status_code in (200, 201)

        # 5-6. Biblioteca privada + diretório
        lib_resp = admin.post(
            "/api/v1/libraries",
            json={"name": f"Lib Persist {keyword}", "kind": "private", "classification": "confidential"},
            headers=_csrf(admin),
        )
        assert lib_resp.status_code == 201
        lib_id = lib_resp.json()["id"]

        folder_resp = admin.post(
            "/api/v1/folders",
            json={"library_id": lib_id, "name": "Diretorio Persistente"},
            headers=_csrf(admin),
        )
        assert folder_resp.status_code == 201
        folder_id = folder_resp.json()["id"]

        # Teste real ClamAV com assinatura EICAR padrão (deve ir para quarentena, jamais ready)
        eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".encode("ascii")
        eicar_up = admin.post(
            "/api/v1/documents/upload",
            data={"library_id": lib_id, "folder_id": folder_id, "title": "Teste EICAR"},
            files={"file": ("eicar.txt", eicar, "text/plain")},
            headers=_csrf(admin),
        )
        assert eicar_up.status_code == 201
        assert eicar_up.json()["quarantine"]["status"] == "suspicious"
        assert eicar_up.json()["document"]["status"] == "quarantined"
        eicar_id = eicar_up.json()["document"]["id"]
        assert admin.get(f"/api/v1/documents/{eicar_id}/download").status_code == 403

        # 7-9. Upload de PDF válido -> enfileiramento persistido -> processamento real no worker -> pesquisa RAG
        pdf_bytes = _make_minimal_pdf(f"Politica BucketOWS {keyword} aprovada pela auditoria.")
        pdf_up = admin.post(
            "/api/v1/documents/upload",
            data={"library_id": lib_id, "folder_id": folder_id, "title": "PDF Auditado"},
            files={"file": ("auditado.pdf", pdf_bytes, "application/pdf")},
            headers=_csrf(admin),
        )
        assert pdf_up.status_code == 201
        pdf_doc_id = pdf_up.json()["document"]["id"]
        assert pdf_up.json()["quarantine"]["status"] == "approved"
        assert pdf_up.json()["quarantine"]["engine"] == "clamav"
        assert pdf_up.json()["job"] is not None

        # Aguarda worker processar PDF via fila SurrealDB
        ready = False
        for _ in range(30):
            docs_list = admin.get("/api/v1/documents", params={"library_id": lib_id}).json()
            found = [d for d in docs_list if d["id"] == pdf_doc_id]
            if found and found[0]["status"] == "ready":
                ready = True
                break
            time.sleep(1.0)
        assert ready, "Worker não concluiu indexação do PDF dentro de 30s."

        # 10-11. Upload de áudio WAV sintético -> transcriber processa
        wav_bytes = _make_silent_wav(1.0)
        wav_up = admin.post(
            "/api/v1/documents/upload",
            data={"library_id": lib_id, "folder_id": folder_id, "title": "Audio Teste"},
            files={"file": ("sintetico.wav", wav_bytes, "audio/wav")},
            headers=_csrf(admin),
        )
        assert wav_up.status_code == 201
        wav_doc_id = wav_up.json()["document"]["id"]

        audio_ready = False
        for _ in range(45):
            docs_list = admin.get("/api/v1/documents", params={"library_id": lib_id}).json()
            found = [d for d in docs_list if d["id"] == wav_doc_id]
            if found and found[0]["status"] == "ready":
                audio_ready = True
                break
            time.sleep(1.0)
        assert audio_ready, "Transcriber não concluiu áudio dentro de 45s."
        assert admin.get(f"/api/v1/transcripts/{wav_doc_id}").status_code == 200

        # 12-14. Pesquisa no documento processado, criação de chat e auditoria antes do reinício
        search_before = admin.post(
            "/api/v1/search",
            json={"query": keyword, "library_ids": [lib_id]},
            headers=_csrf(admin),
        )
        assert search_before.status_code == 200
        assert search_before.json()["total"] >= 1
        assert search_before.json()["hits"][0]["page_number"] == 1

        chat_resp = admin.post(
            "/api/v1/chats",
            json={"title": f"Chat Persist {keyword}", "library_ids": [lib_id]},
            headers=_csrf(admin),
        )
        assert chat_resp.status_code == 201
        chat_id = chat_resp.json()["id"]

        audit_before = admin.get("/api/v1/admin/audit").json()
        events_before = len(audit_before["events"])
        assert events_before >= 3
        chain_before = admin.post(
            "/api/v1/admin/audit/chain-verify", headers=_csrf(admin), json={}
        )
        assert chain_before.status_code == 200
        chain_before_data = chain_before.json()
        assert chain_before_data["valid"] is True
        assert chain_before_data["persisted"] is True
        assert isinstance(chain_before_data.get("run_id"), str) and chain_before_data["run_id"].startswith("run_")
        assert isinstance(chain_before_data.get("generation"), int) and chain_before_data["generation"] >= 1
        assert chain_before_data["outbox"]["available"] is True
        assert chain_before_data["outbox"]["pending_count"] == 0
        assert chain_before_data["chain_status"] == "intact"
        assert chain_before_data["persisted_record_verified"] is True
        assert chain_before_data["persisted_verification_record"]["run_id"] == chain_before_data["run_id"]
        assert (
            chain_before_data["persisted_verification_record"]["generation"]
            == chain_before_data["generation"]
        )
        chain_before_read = admin.get("/api/v1/admin/audit/chain-verify").json()
        before_last = chain_before_read.get("last_manual_verification") or {}
        assert before_last.get("run_id") == chain_before_data["run_id"]
        assert before_last.get("persisted") is True
        assert before_last.get("generation") == chain_before_data["generation"]
        assert (
            chain_before_read.get("persisted_verification_record", {}).get("run_id")
            == chain_before_data["run_id"]
        )
        before_record = _persisted_verification_record()
        assert before_record is not None
        assert before_record["state"] == "valid"
        assert before_record["details"]["valid"] is True
        assert before_record["run_id"] == chain_before_data["run_id"]
        assert before_record["generation"] == chain_before_data["generation"]

    # 15-16. Recria os containers de aplicação preservando volumes (simula redeploy/reinício total)
    subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            COMPOSE_PROJECT,
            "-f",
            COMPOSE_FILE,
            "up",
            "-d",
            "--force-recreate",
            "--no-deps",
            "bucketows-e2e-api",
            "bucketows-e2e-worker",
            "bucketows-e2e-transcriber",
            "bucketows-e2e-web",
        ],
        check=True,
    )

    # Aguarda API/Web saudáveis após recriação
    for _ in range(40):
        try:
            r = httpx.get(f"{BASE_URL}/api/config", timeout=3.0)
            if r.status_code == 200 and r.json().get("dbStatus") == "online":
                break
        except Exception:
            pass
        time.sleep(1.5)

    # 17-25. Validação completa pós-reinício
    with httpx.Client(base_url=BASE_URL, timeout=30.0) as admin_after:
        # 25. Bootstrap nunca reativa após recriação
        st_after = admin_after.get("/api/v1/auth/status").json()
        assert st_after["bootstrap_required"] is False

        assert (
            admin_after.post(
                "/api/v1/auth/login",
                json={"username": admin_user, "password": admin_pass},
            ).status_code
            == 200
        )

        # 18. Documentos e download íntegro sobrevivem
        dl_after = admin_after.get(f"/api/v1/documents/{pdf_doc_id}/download")
        assert dl_after.status_code == 200
        assert dl_after.content == pdf_bytes

        # 19-20. Pesquisa RAG e transcrição e chat persistem no SurrealDB
        search_after = admin_after.post(
            "/api/v1/search",
            json={"query": keyword, "library_ids": [lib_id]},
            headers=_csrf(admin_after),
        )
        assert search_after.status_code == 200
        assert search_after.json()["total"] >= 1

        chats_after = admin_after.get("/api/v1/chats").json()
        assert any(c["id"] == chat_id for c in chats_after)
        assert admin_after.get(f"/api/v1/transcripts/{wav_doc_id}").status_code == 200

        # 22-24. Cadeia de auditoria sobrevive íntegra (verificação explícita + outbox drenada)
        audit_after = admin_after.get("/api/v1/admin/audit").json()
        assert len(audit_after["events"]) >= events_before
        chain_after = admin_after.post(
            "/api/v1/admin/audit/chain-verify", headers=_csrf(admin_after), json={}
        )
        assert chain_after.status_code == 200
        chain_after_data = chain_after.json()
        assert chain_after_data["valid"] is True
        assert chain_after_data["persisted"] is True
        assert isinstance(chain_after_data.get("run_id"), str) and chain_after_data["run_id"].startswith("run_")
        assert isinstance(chain_after_data.get("generation"), int) and chain_after_data["generation"] >= 1
        assert chain_after_data["outbox"]["available"] is True
        assert chain_after_data["outbox"]["pending_count"] == 0
        assert chain_after_data["chain_status"] == "intact"
        assert chain_after_data["persisted_record_verified"] is True
        assert chain_after_data["persisted_verification_record"]["run_id"] == chain_after_data["run_id"]
        assert (
            chain_after_data["persisted_verification_record"]["generation"]
            == chain_after_data["generation"]
        )
        assert chain_after_data["run_id"] != chain_before_data["run_id"]
        assert chain_after_data["generation"] > chain_before_data["generation"]
        chain_after_read = admin_after.get("/api/v1/admin/audit/chain-verify").json()
        after_last = chain_after_read.get("last_manual_verification") or {}
        assert after_last.get("run_id") == chain_after_data["run_id"]
        assert after_last.get("persisted") is True
        assert after_last.get("generation") == chain_after_data["generation"]
        assert (
            chain_after_read.get("persisted_verification_record", {}).get("run_id")
            == chain_after_data["run_id"]
        )
        after_record = _persisted_verification_record()
        assert after_record is not None
        assert after_record["state"] == "valid"
        assert after_record["details"]["valid"] is True
        assert after_record["run_id"] == chain_after_data["run_id"]
        assert after_record["generation"] == chain_after_data["generation"]

    # 21. Segundo usuário sem acesso à biblioteca privada continua bloqueado pós-reinício
    with httpx.Client(base_url=BASE_URL, timeout=15.0) as reader:
        assert (
            reader.post(
                "/api/v1/auth/login",
                json={"username": second_user, "password": second_pass},
            ).status_code
            == 200
        )
        assert reader.get(f"/api/v1/documents/{pdf_doc_id}/download").status_code == 403
        r_search = reader.post(
            "/api/v1/search",
            json={"query": keyword},
            headers=_csrf(reader),
        )
        assert r_search.status_code == 200
        assert r_search.json()["total"] == 0

    # Valida isolamento real de rede dos containers internos (não alcançam internet direta)
    for svc in (
        f"{COMPOSE_PROJECT}-bucketows-e2e-api-1",
        f"{COMPOSE_PROJECT}-bucketows-e2e-worker-1",
        f"{COMPOSE_PROJECT}-bucketows-e2e-transcriber-1",
    ):
        probe = subprocess.run(
            [
                "docker",
                "exec",
                svc,
                "python",
                "-c",
                (
                    "import socket\n"
                    "try:\n"
                    "  socket.create_connection(('1.1.1.1', 80), timeout=2)\n"
                    "  raise SystemExit(2)\n"
                    "except OSError:\n"
                    "  raise SystemExit(0)\n"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert probe.returncode == 0, f"Container {svc} conseguiu alcançar IP externo!"

    # Backup real com Restic + Surreal export e validação de restauração em database isolado
    bkp_svc = f"{COMPOSE_PROJECT}-bucketows-e2e-backup-1"
    subprocess.run(["docker", "exec", bkp_svc, "/usr/local/bin/bucketows-backup"], check=True)
    subprocess.run(["docker", "exec", bkp_svc, "/usr/local/bin/bucketows-verify-backup"], check=True)

    # Destinos inválidos de restauração DEVEM ser rejeitados sem efeito destrutivo
    for invalid_target in ("/", "/etc", "/mnt/storage-dockers/escape", "/backup/../outside"):
        bad_restore = subprocess.run(
            ["docker", "exec", bkp_svc, "/usr/local/bin/bucketows-restore", "latest", invalid_target],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_restore.returncode != 0, f"Destino proibido aceito no restore: {invalid_target}"

    # Restaura snapshot e importa em database isolado `bucketows_restore_verify`
    subprocess.run(
        [
            "docker",
            "exec",
            "-e",
            "BUCKETOWS_RESTORE_ALLOW_IMPORT=true",
            "-e",
            "BUCKETOWS_RESTORE_DESTINATION_STOPPED=true",
            "-e",
            "SURREAL_DATABASE=bucketows_restore_verify",
            "-e",
            "SURREAL_USER=e2e_root",
            "-e",
            "SURREAL_PASSWORD=e2e_root_password_change",
            bkp_svc,
            "/usr/local/bin/bucketows-restore",
            "latest",
            "/backup/restore-verify",
            "--apply-to-clean-stack",
        ],
        check=True,
    )
    verify_sql = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            bkp_svc,
            "surreal",
            "sql",
            "--conn",
            "http://bucketows-e2e-db:8000",
            "--user",
            "e2e_root",
            "--pass",
            "e2e_root_password_change",
            "--ns",
            "bucketows_e2e",
            "--db",
            "bucketows_restore_verify",
            "--json",
            "--hide-welcome",
        ],
        input=(
            "SELECT count() AS total FROM document GROUP ALL;\n"
            "SELECT count() AS total FROM user GROUP ALL;\n"
            "SELECT count() AS total FROM extracted_chunk GROUP ALL;\n"
            "SELECT count() AS total FROM bucket_chat_session GROUP ALL;\n"
            "SELECT count() AS total FROM audit_event GROUP ALL;\n"
        ),
        capture_output=True,
        text=True,
        check=True,
    )
    json_lines = [ln.strip() for ln in verify_sql.stdout.splitlines() if ln.strip().startswith("[")]
    counts = [int(json.loads(ln)[0][0]["total"]) for ln in json_lines]
    assert len(counts) == 5, f"Saída inesperada do surreal sql: {verify_sql.stdout}"
    assert counts[0] >= 2  # documents
    assert counts[1] >= 2  # users
    assert counts[2] >= 1  # extracted_chunks
    assert counts[3] >= 1  # bucket_chat_sessions
    assert counts[4] >= 3  # audit_events
