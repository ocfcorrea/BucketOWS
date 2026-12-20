"""Regressões RELEASE-REGRESSIONS (CR28) — testes unitários/dirigidos."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.processing.queue import JobAdmissionIndeterminateError
from open_notebook.security.egress import EgressPolicyViolation
from open_notebook.vault.library import LibraryKind, VaultIntegrityError


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag: str = "cr28") -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / f"vault_{tag}"), persist=False)


def _bootstrap(rt: BucketOWSRuntime) -> Any:
    return rt.auth.bootstrap_superadmin(
        username="cr28sup",
        full_name="Administrador CR28",
        password="FraseCR28Segura2026!",
    )


def _login(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "cr28sup", "password": "FraseCR28Segura2026!"},
    )
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


def test_cr28_02_upload_indeterminate_preserves_document_for_reconciliation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "indeterminate")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib CR28 Indeterminado", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _indeterminate(**_kwargs: Any) -> Any:
        raise JobAdmissionIndeterminateError("resposta perdida após possível commit")

    monkeypatch.setattr(rt.queue, "enqueue", _indeterminate)
    response = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": "Documento preservado CR28"},
        files={"file": ("indeterminado.txt", b"conteudo preservado", "text/plain")},
        headers=headers,
    )
    assert response.status_code == 503, response.text
    assert "indeterminado" in response.json().get("detail", "").lower()
    assert response.headers.get("Retry-After") == "5"
    # Resultado indeterminado não pode apagar documento/versão/arquivo.
    preserved = [d for d in rt.library.documents.values() if d.title == "Documento preservado CR28"]
    assert len(preserved) == 1
    assert preserved[0].current_version_id
    assert len(rt.library.versions) == 1
    assert len(rt.queue.jobs) == 0


def test_cr28_02_rollback_refuses_when_job_exists_and_preserves_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "job_exists")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib CR28 Job Existente", kind=LibraryKind.PRIVATE
    )
    doc, _verdict = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="com-job.txt",
        content=b"conteudo com job persistido",
    )
    assert doc.current_version_id
    version = rt.library.versions[doc.current_version_id]
    fobj = rt.library.file_objects_by_id[version.file_object_id]
    idem = f"ingest_document:{doc.id}:{version.id}"
    job = rt.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        document_version_id=version.id,
        actor_id=sup.id,
        idempotency_key=idem,
    )
    with pytest.raises(VaultIntegrityError, match="job de processamento"):
        rt.library.rollback_uploaded_document(
            document_id=doc.id,
            version_id=version.id,
            processing_queue=rt.queue,
            idempotency_key=idem,
        )
    assert doc.id in rt.library.documents
    assert version.id in rt.library.versions
    assert int(rt.library.file_objects_by_id[fobj.id].ref_count) == 1
    reconciled = rt.queue.reconcile_upload_admission(
        job_type="ingest_document",
        document_id=doc.id,
        document_version_id=version.id,
        actor_id=sup.id,
        idempotency_key=idem,
    )
    assert reconciled.id == job.id


def test_cr28_emergency_control_success_survives_egress_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "egress_unavailable")
    _bootstrap(rt)
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _fail_egress(*_args: Any, **_kwargs: Any) -> Any:
        raise EgressPolicyViolation("política de egress indisponível")

    monkeypatch.setattr(rt.egress_guard, "resolve_effective_config", _fail_egress)
    response = client.post(
        "/api/v1/admin/security-center/emergency",
        json={"uploads_blocked": True, "reason": "teste de indisponibilidade de egress"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["uploads_blocked"] is True
    assert body["external_ai_kill_switch"] is None
    assert body["egress_policy_available"] is False
    assert body["egress_state"] == "unavailable"
    assert rt.uploads_blocked is True


def _extract_file_object_jq_filter(source: str) -> str:
    anchor = "if ! FILE_OBJECT_ROWS="
    jq_anchor = "jq -er '"
    start = source.index(jq_anchor, source.index(anchor)) + len(jq_anchor)
    end = source.index("""\n')"; then""", start)
    return source[start:end]


@pytest.mark.skipif(
    shutil.which("jq") is None,
    reason="jq não está disponível no host; validação comportamental equivalente é executada na imagem Docker de backup.",
)
def test_cr28_07_backup_file_object_parser_rejects_malformed_and_accepts_empty() -> None:
    repo = Path(__file__).resolve().parent.parent.parent
    source = (repo / "scripts" / "backup").read_text(encoding="utf-8")
    jq_filter = _extract_file_object_jq_filter(source)
    jq = shutil.which("jq")
    assert jq is not None

    def _run(payload: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [jq, "-er", jq_filter],
            input=payload,
            capture_output=True,
            text=True,
            check=False,
        )

    empty = _run("[[]]")
    assert empty.returncode == 0, empty.stderr
    assert empty.stdout.strip() == ""

    malformed = _run('[["erro"]]')
    assert malformed.returncode != 0
    assert "linha malformada" in malformed.stderr.lower()

    missing_key = _run('[[{"storage_key":"","sha256":"abc"}]]')
    assert missing_key.returncode != 0
    missing_sha = _run('[[{"storage_key":"arquivo.txt","sha256":""}]]')
    assert missing_sha.returncode != 0

    valid = _run('[[{"storage_key":"arquivo.txt","sha256":"abc123"}]]')
    assert valid.returncode == 0, valid.stderr
    assert "arquivo.txt\tabc123" in valid.stdout
