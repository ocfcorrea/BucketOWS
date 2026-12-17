"""Suíte de regressão dedicada aos apontamentos do RELEASE GATE 05.2 (PR #12)."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.middleware import get_max_upload_size_bytes
from api.v1.runtime import BucketOWSRuntime
from open_notebook.ai.isolated_client import ProviderCredentialRecord
from open_notebook.auth.models import (
    PermissionCatalog,
    ResourcePermissionRule,
    RoleAssignment,
    ScopeType,
)
from open_notebook.auth.service import AuthenticationFailure
from open_notebook.processing.queue import (
    JobOwnershipError,
    JobStatus,
)
from open_notebook.rag.engine import IndexedChunk
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.egress import DataClassification
from open_notebook.security.headers import resolve_client_ip
from open_notebook.transcriber.service import Transcript, TranscriptSegment
from open_notebook.vault.library import (
    DocumentStatus,
    LibraryKind,
    PrivacyPolicy,
)
from open_notebook.vault.quarantine import QuarantinePipeline


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("SURREAL_URL", raising=False)
    monkeypatch.delenv("BOOTSTRAP_TOKEN", raising=False)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("COOKIE_SECURE", "false")


def _make_runtime(tmp_path: Path) -> BucketOWSRuntime:
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    return rt


def _login_client(app, username: str, password: str) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app)
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return client, {"X-CSRF-Token": resp.json()["csrf_token"]}


# ---------------------------------------------------------------------------
# 1. Fencing efetivo de workers, atomicidade READY+job, quarentena e GPU
# ---------------------------------------------------------------------------


def test_rg05_2_worker_zombie_cannot_publish_quarantine_complete_or_fail(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    sup = rt.auth.bootstrap_superadmin(
        username="sup", full_name="Sup", password="FraseWorkerFencing2026!"
    )
    lib = rt.library.create_library(actor_id=sup.id, name="Lib Fencing", kind=LibraryKind.PRIVATE)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="fencing.txt", content=b"Conteudo original ativo"
    )
    job = rt.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        document_version_id=doc.current_version_id,
        actor_id=sup.id,
        idempotency_key=f"fencing:{doc.id}",
    )

    # Worker 1 reivindica (token 1), depois perde o lease para Worker 2 (token 2)
    claimed_old = rt.queue.claim_next_job(
        worker_id="worker-old", job_types=("ingest_document",), lease_seconds=1
    )
    assert claimed_old is not None and claimed_old.fencing_token == 1
    assert claimed_old.claim_token is not None

    # Expira lease do worker antigo para que Worker 2 assuma titularidade
    claimed_old.lease_until = datetime.now(timezone.utc) - timedelta(seconds=5)
    rt.queue.jobs[claimed_old.id] = claimed_old

    # Mesmo sem novo claim, lease expirado impede complete() e fail() do worker antigo
    with pytest.raises(JobOwnershipError):
        rt.queue.complete(
            job.id,
            worker_id="worker-old",
            claim_token=claimed_old.claim_token,
            fencing_token=claimed_old.fencing_token,
        )
    with pytest.raises(JobOwnershipError):
        rt.queue.fail(
            job.id,
            "erro tardio",
            worker_id="worker-old",
            claim_token=claimed_old.claim_token,
            fencing_token=claimed_old.fencing_token,
        )

    assert rt.queue.recover_interrupted_on_startup(only_expired_leases=True) == 1
    claimed_new = rt.queue.claim_next_job(
        worker_id="worker-new", job_types=("ingest_document",), lease_seconds=60
    )
    assert claimed_new is not None and claimed_new.fencing_token == 2
    assert claimed_new.claim_token is not None

    # Worker 2 prepara e publica chunks da geração 2 com sucesso
    new_chunk = IndexedChunk(
        document_id=doc.id,
        library_id=lib.id,
        document_version_id=doc.current_version_id,
        document_title="fencing.txt",
        chunk_index=0,
        content="Conteudo legitimo do worker novo",
    )
    rt.rag.stage_chunks(
        doc.id,
        [new_chunk],
        generation_id="gen-new",
        fencing_token=claimed_new.fencing_token,
    )
    rt.queue.publish_and_complete(
        job_id=job.id,
        document_id=doc.id,
        worker_id="worker-new",
        claim_token=claimed_new.claim_token,
        fencing_token=claimed_new.fencing_token,
        generation_id="gen-new",
        library_service=rt.library,
        cleanup_chunks=True,
        rag_engine=rt.rag,
    )
    assert rt.queue.jobs[job.id].status == JobStatus.COMPLETED
    assert rt.library.documents[doc.id].status == DocumentStatus.READY
    assert [c.content for c in rt.rag.chunks_by_doc[doc.id]] == [
        "Conteudo legitimo do worker novo"
    ]

    # Worker zumbi (gen-old, fencing=1) tenta staged + publish_and_complete e quarantine_and_fail
    zombie_chunk = IndexedChunk(
        document_id=doc.id,
        library_id=lib.id,
        document_version_id=doc.current_version_id,
        document_title="fencing.txt",
        chunk_index=0,
        content="SOBRESCRITA INDEVIDA DO ZUMBI",
    )
    rt.rag.stage_chunks(
        doc.id,
        [zombie_chunk],
        generation_id="gen-old",
        fencing_token=claimed_old.fencing_token,
    )
    with pytest.raises(JobOwnershipError):
        rt.queue.publish_and_complete(
            job_id=job.id,
            document_id=doc.id,
            worker_id="worker-old",
            claim_token=claimed_old.claim_token,
            fencing_token=claimed_old.fencing_token,
            generation_id="gen-old",
            library_service=rt.library,
            cleanup_chunks=True,
            rag_engine=rt.rag,
        )
    with pytest.raises(JobOwnershipError):
        rt.queue.quarantine_and_fail(
            job_id=job.id,
            document_id=doc.id,
            worker_id="worker-old",
            claim_token=claimed_old.claim_token,
            fencing_token=claimed_old.fencing_token,
            reason="malware falso",
            library_service=rt.library,
        )

    # Estado e índice ativos do Worker 2 permanecem intactos
    assert rt.library.documents[doc.id].status == DocumentStatus.READY
    assert [c.content for c in rt.rag.chunks_by_doc[doc.id]] == [
        "Conteudo legitimo do worker novo"
    ]

    # Transcrição em staging pelo worker zumbi também NÃO substitui transcrição ativa
    tr_ok = Transcript(
        document_id=doc.id,
        document_version_id=doc.current_version_id or "",
        language="pt",
        segments=[TranscriptSegment(segment_index=0, start_ms=0, end_ms=500, text="fala valida")],
    )
    tr_ok = rt.transcriber.stage_transcript_segments(
        tr_ok, generation_id="tr-new", fencing_token=2
    )
    rt.transcriber.activate_staged_transcript(doc.id, "tr-new")

    tr_zombie = Transcript(
        document_id=doc.id,
        document_version_id=doc.current_version_id or "",
        language="pt",
        segments=[TranscriptSegment(segment_index=0, start_ms=0, end_ms=500, text="fala zumbi")],
    )
    rt.transcriber.stage_transcript_segments(tr_zombie, generation_id="tr-old", fencing_token=1)
    assert rt.transcriber.transcripts_by_doc[doc.id].segments[0].text == "fala valida"


def test_rg05_2_atomic_publish_rollback_prevents_completed_job_with_processing_doc(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    sup = rt.auth.bootstrap_superadmin(
        username="sup", full_name="Sup", password="FraseRollbackWorker2026!"
    )
    lib = rt.library.create_library(actor_id=sup.id, name="Lib Rollback", kind=LibraryKind.PRIVATE)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="atomic.txt", content=b"atomic"
    )
    rt.library.documents[doc.id].status = DocumentStatus.PROCESSING
    job = rt.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        document_version_id=doc.current_version_id,
        actor_id=sup.id,
        idempotency_key=f"rb:{doc.id}",
    )
    claimed = rt.queue.claim_next_job(
        worker_id="w1", job_types=("ingest_document",), lease_seconds=60
    )
    assert claimed is not None and claimed.claim_token is not None

    # Simula falha no meio da ativação da fila/chunks: job não pode ficar completed com doc=processing
    with patch.object(rt.rag, "activate_staged_chunks", side_effect=RuntimeError("falha simulada")):
        with pytest.raises(RuntimeError):
            rt.queue.publish_and_complete(
                job_id=job.id,
                document_id=doc.id,
                worker_id="w1",
                claim_token=claimed.claim_token,
                fencing_token=claimed.fencing_token,
                generation_id="gen-rb",
                library_service=rt.library,
                cleanup_chunks=True,
                rag_engine=rt.rag,
            )

    assert rt.queue.jobs[job.id].status == JobStatus.RUNNING
    assert rt.library.documents[doc.id].status == DocumentStatus.PROCESSING

    # Recuperação após reinicialização (only_expired_leases=False) reativa jobs em running interrompidos
    assert rt.queue.recover_interrupted_on_startup(only_expired_leases=False) == 1
    reclaimed = rt.queue.claim_next_job(
        worker_id="w2", job_types=("ingest_document",), lease_seconds=60
    )
    assert reclaimed is not None and reclaimed.fencing_token == 2
    rt.rag.stage_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                library_id=lib.id,
                document_version_id=doc.current_version_id,
                document_title="atomic.txt",
                chunk_index=0,
                content="recuperado",
            )
        ],
        generation_id="gen-ok",
        fencing_token=reclaimed.fencing_token,
    )
    rt.queue.publish_and_complete(
        job_id=job.id,
        document_id=doc.id,
        worker_id="w2",
        claim_token=reclaimed.claim_token or "",
        fencing_token=reclaimed.fencing_token,
        generation_id="gen-ok",
        library_service=rt.library,
        cleanup_chunks=True,
        rag_engine=rt.rag,
    )
    assert rt.queue.jobs[job.id].status == JobStatus.COMPLETED
    assert rt.library.documents[doc.id].status == DocumentStatus.READY


def test_rg05_2_worker_rejects_invalid_heartbeat_and_stops_gpu_child_before_release(
    tmp_path: Path, monkeypatch
):
    from commands.bucketows_worker import BucketOWSWorker
    from commands.transcriber_worker import BucketOWSTranscriberWorker

    dummy_backend = SimpleNamespace(
        select_all=lambda *a, **kw: [],
        upsert_model=lambda *a, **kw: None,
        delete_where=lambda *a, **kw: None,
        query=lambda *a, **kw: [],
        query_with_retry=lambda *a, **kw: [],
        get_by_id=lambda *a, **kw: None,
    )
    monkeypatch.setenv("WORKER_LEASE_SECONDS", "60")
    monkeypatch.setenv("TRANSCRIBER_LEASE_SECONDS", "60")
    monkeypatch.setenv("WORKER_HEARTBEAT_INTERVAL_SECONDS", "60")
    with pytest.raises(ValueError):
        BucketOWSWorker(backend=dummy_backend)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        BucketOWSTranscriberWorker(backend=dummy_backend)  # type: ignore[arg-type]

    # Garante que BucketOWSTranscriberWorker._transcribe_with_interruptible_gpu encerra filho em cancelamento
    events: list[str] = []

    class _FakeChildProc:
        def __init__(self, target, kwargs, daemon):
            self._alive = True

        def start(self):
            events.append("child_start")

        def is_alive(self):
            return self._alive

        def join(self, timeout=None):
            events.append(f"child_join:{timeout}")

        def terminate(self):
            self._alive = False
            events.append("child_terminate")

        def kill(self):
            self._alive = False
            events.append("child_kill")

    class _FakeQueue:
        def get_nowait(self):
            raise Exception("empty")

        def close(self):
            events.append("queue_close")

        def join_thread(self):
            pass

    class _FakeCtx:
        def Queue(self, maxsize=1):
            return _FakeQueue()

        def Process(self, target=None, kwargs=None, daemon=True):
            return _FakeChildProc(target, kwargs, daemon)

    tw = BucketOWSTranscriberWorker.__new__(BucketOWSTranscriberWorker)
    tw.backend = None
    tw.worker_id = "tw-gpu-cancel"
    rt_t = _make_runtime(tmp_path / "tw_gpu")
    sup_t = rt_t.auth.bootstrap_superadmin(
        username="supt", full_name="Sup T", password="FraseTranscriberSegura2026!"
    )
    lib_t = rt_t.library.create_library(actor_id=sup_t.id, name="Lib TW", kind=LibraryKind.PRIVATE)
    doc_t, _ = rt_t.library.upload_document(
        actor_id=sup_t.id, library_id=lib_t.id, filename="audio.mp3", content=b"ID3" + b"\x00" * 64
    )
    job_t = rt_t.queue.enqueue(
        job_type="transcribe_media",
        document_id=doc_t.id,
        document_version_id=doc_t.current_version_id,
        actor_id=sup_t.id,
        idempotency_key=f"tw-gpu:{doc_t.id}",
    )
    tw.audit = rt_t.audit
    tw.pdp = rt_t.pdp
    tw.storage = rt_t.storage
    tw.quarantine = rt_t.quarantine
    tw.library = rt_t.library
    tw.queue = rt_t.queue
    tw.rag = rt_t.rag
    tw.ollama_url = ""
    tw.embedding_model = "embeddinggemma"
    tw.lease_seconds = 60
    tw.heartbeat_interval_seconds = 10.0
    tw.healthcheck_file = tmp_path / "tw.hb"

    from open_notebook.processing.queue import (
        GpuLeaseLostError,
    )

    async def _abort_on_gpu(_label, coro_fn):
        task = asyncio.create_task(coro_fn())
        for _ in range(50):
            if "child_start" in events:
                break
            await asyncio.sleep(0.005)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        raise GpuLeaseLostError("GPU lease perdido em teste")

    tw.gpu = SimpleNamespace(run_exclusive=_abort_on_gpu)  # type: ignore[assignment]
    tw.transcriber = SimpleNamespace(
        model_size="tiny",
        device="cuda",
        compute_type="float16",
        model_path=str(tmp_path),
        local_files_only=True,
        extract_audio_wav=lambda media_path, out_wav: (out_wav.write_bytes(b"RIFF"), out_wav)[1],
    )

    with patch("commands.transcriber_worker.multiprocessing.get_context", return_value=_FakeCtx()):
        assert asyncio.run(tw.process_one_job()) is True
    assert "child_start" in events
    assert "child_terminate" in events
    assert "queue_close" in events
    assert rt_t.queue.jobs[job_t.id].status != JobStatus.COMPLETED


# ---------------------------------------------------------------------------
# 2. Backup, restore legado, coordenação e health API
# ---------------------------------------------------------------------------


def test_rg05_2_backup_manifest_states_legacy_restore_and_loop_script(
    tmp_path: Path, monkeypatch
):
    rt = _make_runtime(tmp_path)
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    monkeypatch.setenv("BACKUP_ENABLED", "true")

    # Manifesto legado sem schema_version ainda é aceito pelo script restore quando dump + SHA ok
    repo_root = Path(__file__).resolve().parent.parent.parent
    restore_txt = (repo_root / "scripts" / "restore").read_text(encoding="utf-8")
    assert 'if ! jq -e \'(.schema_version | tonumber >= 30)\'' in restore_txt
    assert "Manifesto legado sem 'schema_version'" in restore_txt

    backup_txt = (repo_root / "scripts" / "backup").read_text(encoding="utf-8")
    assert ".backup_status.json" in backup_txt
    assert "STAGED_MANIFEST" in backup_txt
    assert "attempt_started" in backup_txt and "snapshot_confirmed" in backup_txt

    loop_txt = (repo_root / "scripts" / "backup-loop").read_text(encoding="utf-8")
    assert "sleep_with_heartbeat" in loop_txt
    assert "while kill -0" in loop_txt

    # evaluate_backup_health não mascara falha com tentativa mais nova e propaga timestamps separados
    t_ok = (datetime.now(timezone.utc) - timedelta(hours=40)).strftime("%Y%m%dT%H%M%SZ")
    t_fail = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    (manifests / f"manifest-{t_ok}.json").write_text(
        json.dumps(
            {
                "timestamp_utc": t_ok,
                "consistent": True,
                "quiesce_coordinated": True,
                "restic_snapshot_confirmed": True,
                "integrity_verified": True,
            }
        ),
        encoding="utf-8",
    )
    (manifests / f"manifest-{t_fail}.json").write_text(
        json.dumps(
            {
                "timestamp_utc": t_fail,
                "consistent": True,
                "quiesce_coordinated": True,
                "restic_snapshot_confirmed": False,
                "status": "failed_restic_backup",
            }
        ),
        encoding="utf-8",
    )
    (manifests / ".backup_status.json").write_text(
        json.dumps({"stage": "failed_restic_backup", "timestamp_utc": t_fail}),
        encoding="utf-8",
    )
    health = rt.backup.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
    assert health["backup_stale"] is True
    assert str(health["latest_snapshot_confirmed_at"]).startswith("20")
    assert health["latest_integrity_verified_at"] == health["latest_snapshot_confirmed_at"]
    assert health["latest_attempt_status"] == "failed_restic_backup"


# ---------------------------------------------------------------------------
# 3. Auth, RBAC, Crypto, Sessions/CSRF, CLI e Upload Limits
# ---------------------------------------------------------------------------


def test_rg05_2_auth_rbac_crypto_session_and_cli_hardening(tmp_path: Path, monkeypatch):
    rt = _make_runtime(tmp_path)
    sup = rt.auth.bootstrap_superadmin(
        username="sup", full_name="Sup", password="FraseAuthRg052Segura2026!"
    )
    sys_u = rt.auth.create_user(
        actor_id=sup.id, username="sys", full_name="Sys", password="FraseSysRg052Segura2026!"
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user", subject_id=sys_u.id, role_id="role:system_admin", granted_by=sup.id
        ),
        actor_is_superadmin=True,
    )
    al = rt.auth.create_user(
        actor_id=sup.id, username="alice", full_name="Alv Test", password="FraseUsuarioAlvSegura2026!"
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user", subject_id=al.id, role_id="role:reader", granted_by=sup.id
        ),
        actor_is_superadmin=True,
    )
    secret_lib = rt.library.create_library(actor_id=al.id, name="Secreta Export", kind=LibraryKind.PRIVATE)
    doc_sec, _ = rt.library.upload_document(
        actor_id=al.id, library_id=secret_lib.id, filename="exp.txt", content=b"dados export"
    )
    # Alice ganha apenas DOCUMENTS_EXPORT (sem DOCUMENTS_READ) no documento: system_admin ainda NÃO pode recuperá-la
    rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="user",
            subject_id=al.id,
            scope_type=ScopeType.DOCUMENT,
            scope_id=doc_sec.id,
            effect="allow",
            permission=PermissionCatalog.DOCUMENTS_EXPORT,
            granted_by=sup.id,
        )
    )
    with pytest.raises(PermissionError):
        rt.auth.create_recovery_token(
            created_by=sys_u.id,
            target_user_id=al.id,
            step_up_password="FraseSysRg052Segura2026!",
        )

    # Perda de USERS_RESET_PASSWORD entre emissão e consumo do token de recuperação bloqueia consumo
    bob = rt.auth.create_user(
        actor_id=sup.id, username="bob", full_name="Usr Two", password="FraseSeguraUsuarioTwo2026!"
    )
    tok_bob = rt.auth.create_recovery_token(
        created_by=sys_u.id,
        target_user_id=bob.id,
        step_up_password="FraseSysRg052Segura2026!",
    )
    # Remove role system_admin do emissor antes do consumo (retorna AuthenticationFailure opaco)
    rt.pdp.assignments = [a for a in rt.pdp.assignments if a.subject_id != sys_u.id]
    with pytest.raises(AuthenticationFailure):
        rt.auth.consume_recovery_token(raw_token=tok_bob, new_password="NovaFraseUsuarioTwo2026!")

    # Atomicidade de create_recovery_token: erro ao persistir novo token preserva o anterior intacto
    tok_valid = rt.auth.create_recovery_token(
        created_by=sup.id,
        target_user_id=bob.id,
        step_up_password="FraseAuthRg052Segura2026!",
    )
    with patch(
        "open_notebook.database.state_store.PersistentModelMap.__setitem__",
        side_effect=RuntimeError("db fail"),
    ):
        with pytest.raises(RuntimeError):
            rt.auth.create_recovery_token(
                created_by=sup.id,
                target_user_id=bob.id,
                step_up_password="FraseAuthRg052Segura2026!",
            )
    # Token válido anterior continua funcionando
    rt.auth.consume_recovery_token(raw_token=tok_valid, new_password="SenhaPosFalhaSegura2026!")

    # Conta de serviço: delegação e update_service_account atômico inclusive ao desativar (active=False)
    lib_sup = rt.library.create_library(actor_id=sup.id, name="Lib Svc", kind=LibraryKind.PRIVATE)
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user", subject_id=sys_u.id, role_id="role:system_admin", granted_by=sup.id
        ),
        actor_is_superadmin=True,
    )
    svc, raw_api_tok, _ = rt.auth.create_service_token(
        created_by=sup.id,
        name="integracao",
        scopes={PermissionCatalog.DOCUMENTS_READ},
        library_ids={lib_sup.id},
    )
    updated_svc = rt.auth.update_service_account(
        svc.id,
        actor_id=sup.id,
        library_ids={lib_sup.id},
        scopes={PermissionCatalog.DOCUMENTS_READ, PermissionCatalog.AI_SEARCH},
        active=False,
        library_service=rt.library,
    )
    assert updated_svc.active is False
    assert PermissionCatalog.AI_SEARCH in updated_svc.scopes
    with pytest.raises(ValueError):
        rt.auth.update_service_account(
            svc.id,
            actor_id=sup.id,
            library_ids={"library:inexistente"},
            scopes={PermissionCatalog.DOCUMENTS_READ},
            active=True,
            library_service=rt.library,
        )
    # Conta segue intacta após falha de validação (active continua False)
    assert rt.auth.service_accounts[svc.id].active is False

    # Desativação da conta revoga token emitido (401); token ativo de leitura tem upload bloqueado (403)
    app = create_bucketows_app(runtime=rt)
    api_cli = TestClient(app)
    revoked_resp = api_cli.post(
        "/api/v1/documents/upload",
        data={"library_id": lib_sup.id, "title": "Revogado"},
        files={"file": ("x.txt", b"oi", "text/plain")},
        headers={"Authorization": f"Bearer {raw_api_tok}"},
    )
    assert revoked_resp.status_code == 401

    _, ro_tok, _ = rt.auth.create_service_token(
        created_by=sup.id,
        name="somente-leitura",
        scopes={PermissionCatalog.DOCUMENTS_READ},
        library_ids={lib_sup.id},
    )
    up_denied = api_cli.post(
        "/api/v1/documents/upload",
        data={"library_id": lib_sup.id, "title": "Negado"},
        files={"file": ("x.txt", b"oi", "text/plain")},
        headers={"Authorization": f"Bearer {ro_tok}"},
    )
    assert up_denied.status_code == 403

    # Sessão expirada/revogada devolve 401 (não 403 CSRF)
    bob_cli, bob_hdr = _login_client(app, "bob", "SenhaPosFalhaSegura2026!")
    for s in rt.auth.sessions_by_hash.values():
        if s.user_id == bob.id:
            s.revoked = True
    rev_res = bob_cli.post(
        "/api/v1/libraries",
        json={"name": "Apos Revogacao", "kind": "private"},
        headers=bob_hdr,
    )
    assert rev_res.status_code == 401

    # OIDC explicit empty client_secret é rejeitado (400)
    sup_cli, sup_hdr = _login_client(app, "sup", "FraseAuthRg052Segura2026!")
    bad_oidc = sup_cli.put(
        "/api/v1/auth/providers/settings",
        json={"client_secret": "   "},
        headers=sup_hdr,
    )
    assert bad_oidc.status_code == 400

    # KeyRing rejeita ':' / '=' em IDs, colisão de key_id e entradas malformadas, mas aceita base64 com '='
    with pytest.raises(ValueError):
        KeyRing.from_master_secret("segredo-forte-min-16", active_key_id="k:1")
    with pytest.raises(ValueError):
        KeyRing.from_env(
            active_secret="segredo-ativo-forte-16",
            active_key_id="k1",
            previous_raw="k1:outro-segredo-forte-16",
        )
    with pytest.raises(ValueError):
        KeyRing.from_env(
            active_secret="segredo-ativo-forte-16",
            active_key_id="k2",
            previous_raw="entrada_sem_separador",
        )
    ring_b64 = KeyRing.from_env(
        active_secret="novo-segredo-ativo-16",
        active_key_id="k2",
        previous_raw="k1=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
    )
    old_c = SecretCipher(KeyRing.from_master_secret("YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=", active_key_id="k1"))
    ct_b64 = old_c.encrypt("valor", context="provider:ollama")
    assert SecretCipher(ring_b64).decrypt(ct_b64, context="provider:ollama") == "valor"

    # resolve_client_ip: se todos os saltos XFF forem proxies confiáveis, não confia cegamente no leftmost
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "10.0.0.0/8")
    spoofed = SimpleNamespace(
        client=SimpleNamespace(host="10.0.0.2"),
        headers={"x-forwarded-for": "10.9.9.9, 10.0.0.1"},
    )
    assert resolve_client_ip(spoofed) == "10.0.0.2"

    # CLI regenerate-bootstrap-token falha quando backend=None
    from open_notebook.cli import db as cli_db

    monkeypatch.setenv("BOOTSTRAP_TOKEN", "token-de-teste-com-tamanho-seguro-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-de-teste-com-tamanho-2026")
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-de-teste-com-tamanho-2026")
    with patch("open_notebook.database.state_store.build_backend_from_env", return_value=None):
        assert asyncio.run(cli_db._regenerate_bootstrap_token(24)) == 1

    # Limites de upload rejeitam valores negativos, zero, NaN e Infinity em middleware e quarentena
    for bad_mb in ("0", "-10", "nan", "inf", "-inf", "abc", "2001", "2048", "2560"):
        monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", bad_mb)
        assert get_max_upload_size_bytes() == 2000 * 1024 * 1024
        assert QuarantinePipeline(clamav_required=False).max_upload_bytes == 2000 * 1024 * 1024


# ---------------------------------------------------------------------------
# 4. Egress live revalidation, SSE errors, Ollama NDJSON, atomic record_turn & purge
# ---------------------------------------------------------------------------


def test_rg05_2_chat_sse_egress_revalidation_and_atomic_purge(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    sup = rt.auth.bootstrap_superadmin(
        username="sup", full_name="Sup", password="FraseEgressChatSegura2026!"
    )
    lib = rt.library.create_library(actor_id=sup.id, name="Lib Reclass", kind=LibraryKind.PRIVATE)
    rt.library.libraries.patch(
        lib.id,
        {
            "privacy_policy": PrivacyPolicy(
                local_only=False,
                external_query_allowed=True,
                require_explicit_user_consent=True,
            ).model_dump(mode="python")
        },
    )
    lib.privacy_policy = PrivacyPolicy(
        local_only=False,
        external_query_allowed=True,
        require_explicit_user_consent=True,
    )
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="evidencia.txt", content=b"Evidencia principal confidencial."
    )
    rt.library.documents[doc.id].status = DocumentStatus.READY
    rt.rag.index_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                library_id=lib.id,
                document_version_id=doc.current_version_id,
                document_title="evidencia.txt",
                chunk_index=0,
                content="Evidencia principal para pergunta de teste.",
            )
        ],
    )

    # Credencial local_whisper não pode ser cadastrada nem usada para chat
    with pytest.raises(ValueError):
        rt.ai_client.register_credential(
            name="whisper-bad",
            provider="local_whisper",
            api_key="nao-usado-para-chat-1234",
            enabled=True,
            models=["small"],
            actor_id=sup.id,
        )
    cred_whisper = ProviderCredentialRecord(
        name="legacy-whisper",
        provider="local_whisper",
        is_local=True,
        enabled=True,
        models=["small"],
    )
    rt.ai_client.credentials[cred_whisper.id] = cred_whisper
    app = create_bucketows_app(runtime=rt)
    cli, hdr = _login_client(app, "sup", "FraseEgressChatSegura2026!")

    sess = cli.post(
        "/api/v1/chats",
        json={"title": "SSE Audit", "library_ids": [lib.id]},
        headers=hdr,
    )
    assert sess.status_code == 201
    sid = sess.json()["id"]

    denied_whisper = cli.post(
        "/api/v1/chats/execute/stream",
        json={"session_id": sid, "question": "pergunta", "credential_id": cred_whisper.id},
        headers=hdr,
    )
    assert denied_whisper.status_code == 400

    # Habilita egress explicitamente para testar revalidação concorrente até o envio externo
    rt.egress_guard.config.allow_external_ai = True
    rt.egress_guard.config.authorized_providers = {"openai"}
    rt.egress_guard.config.authorized_models = {"gpt-4o-mini"}
    rt.egress_guard.config.authorized_user_ids = {sup.id}
    rt.egress_guard.config.authorized_library_ids = {lib.id}

    # Credencial externa com espaços legados no nome do provedor preserva AAD compatível
    legacy_enc = rt.cipher.encrypt("sk-teste-rg052-segredo", context="provider: OpenAI ")
    cred_ext = ProviderCredentialRecord(
        name="OpenAI Spaces",
        provider=" OpenAI ",
        is_local=False,
        base_url="https://api.openai.com/v1",
        api_key_encrypted=legacy_enc,
        enabled=True,
        models=["gpt-4o-mini"],
    )
    rt.ai_client.credentials[cred_ext.id] = cred_ext
    cfg_check, _ = rt.ai_client.resolve_isolated_config(
        credential_id=cred_ext.id,
        model="gpt-4o-mini",
        user_id=sup.id,
        library_ids=[lib.id],
        classifications=[DataClassification.INTERNAL],
        resource_external_allowed=True,
        user_approved_transfer=True,
        payload_text="pergunta normal",
    )
    assert cfg_check.api_key == "sk-teste-rg052-segredo"

    # Simula reclassificação concorrente para RESTRICTED APÓS pré-checagem e ANTES de execute_external_chat
    orig_resolve = rt.ai_client.resolve_isolated_config
    resolve_calls = 0

    def _reclassify_between_checks(*args, **kwargs):
        nonlocal resolve_calls
        resolve_calls += 1
        out = orig_resolve(*args, **kwargs)
        if resolve_calls == 1:
            rt.library.change_classification(
                actor_id=sup.id,
                document_id=doc.id,
                new_classification=DataClassification.RESTRICTED,
            )
        return out

    with (
        patch.object(rt.ai_client, "resolve_isolated_config", side_effect=_reclassify_between_checks),
        patch.object(rt.ai_client, "execute_external_chat", side_effect=AssertionError("Não deveria enviar!")),
    ):
        reclass_sse = cli.post(
            "/api/v1/chats/execute/stream",
            json={
                "session_id": sid,
                "question": "Qual e a evidencia principal?",
                "credential_id": cred_ext.id,
                "user_approved_external": True,
            },
            headers=hdr,
        )
    assert reclass_sse.status_code == 200, reclass_sse.text
    assert "no-store" in reclass_sse.headers.get("cache-control", "")
    assert '"type": "error"' in reclass_sse.text
    assert '"status": 403' in reclass_sse.text

    # Pergunta sem evidências em modo library_only envia citations=[] logo no evento metadata
    no_hit_sse = cli.post(
        "/api/v1/chats/execute/stream",
        json={"session_id": sid, "question": "termo inexistente xyzabc"},
        headers=hdr,
    )
    assert no_hit_sse.status_code == 200
    first_data = next(
        json.loads(ln[6:]) for ln in no_hit_sse.text.splitlines() if ln.startswith("data: ")
    )
    assert first_data["type"] == "metadata"
    assert first_data["citations"] == []

    # Falha ao persistir turno no SSE emite evento error e NÃO deixa resposta órfã concluída
    async def _ok_stream(*args, **kwargs):
        yield "Texto gerado valido"

    with (
        patch.object(rt.ai_client, "stream_ollama_chat", side_effect=_ok_stream),
        patch.object(rt.chat, "record_turn", side_effect=RuntimeError("falha db record_turn")),
    ):
        err_persist = cli.post(
            "/api/v1/chats/execute/stream",
            json={"session_id": sid, "question": "Qual a evidencia principal?"},
            headers=hdr,
        )
    assert '"type": "error"' in err_persist.text
    assert '"status": 500' in err_persist.text
    assert '"type": "done"' not in err_persist.text

    # stream_ollama_chat rejeita payload NDJSON com error e stream truncado sem done=true
    class _FakeResp:
        def __init__(self, lines: list[str]):
            self.lines = lines

        def raise_for_status(self):
            return None

        async def aiter_lines(self):
            for ln in self.lines:
                yield ln

    class _FakeStreamCtx:
        def __init__(self, lines: list[str]):
            self.resp = _FakeResp(lines)

        async def __aenter__(self):
            return self.resp

        async def __aexit__(self, *args):
            return False

    class _FakeAsyncClient:
        def __init__(self, lines: list[str]):
            self.lines = lines

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def stream(self, *args, **kwargs):
            return _FakeStreamCtx(self.lines)

    async def _collect_stream(lines: list[str]) -> list[str]:
        out: list[str] = []
        with patch("httpx.AsyncClient", return_value=_FakeAsyncClient(lines)):
            async for d in rt.ai_client.stream_ollama_chat(
                base_url="http://bucketows-ollama:11434",
                model="gemma4:e2b-it-qat",
                prompt="oi",
                user_id=sup.id,
            ):
                out.append(d)
        return out

    with pytest.raises(RuntimeError, match="Erro no stream Ollama"):
        asyncio.run(_collect_stream(['{"error": "out of memory"}']))
    with pytest.raises(RuntimeError, match="confirmação terminal"):
        asyncio.run(_collect_stream(['{"response": "parcial", "done": false}']))

    # IsolatedChatService.record_turn em memória não grava resposta parcial caso uma etapa falhe
    before_count = len(rt.chat.messages.get(sid, []))
    assert before_count == 2  # pergunta + resposta no_hit (erro de record_turn não adicionou órfãs)

    # purge_document falha antes de apagar físico preserva ref_count == 1 e não deleta; cleanup posterior limpa órfão
    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc.id)
    v = rt.library.versions[doc.current_version_id]
    fobj = rt.library.file_objects_by_id[v.file_object_id]
    phys = rt.storage.resolve_safe_path("originals", fobj.storage_key)
    with patch.object(Path, "unlink", side_effect=OSError("busy")):
        with pytest.raises(OSError, match="busy"):
            rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)
    assert phys.exists()
    cleaned = rt.library.cleanup_pending_unlinks()
    assert cleaned >= 1
    assert not phys.exists()
