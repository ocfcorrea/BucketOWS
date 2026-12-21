"""Regressões RELEASE-OPERATIONAL-CLOSURE — contratos operacionais dos 3 grupos.

Testes unitários/dirigidos (sem banco externo):
- upload: identidade estruturada da operação, compensação indeterminada honesta;
- auditoria: leitura direta do registro persistido, sem aceitar cache local;
- schema 38: preservação da revisão persistida no SQL de drenagem (comportamento real
  em SurrealDB fica na suíte de integração).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.processing.queue import JobAdmissionBlockedError
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import (
    LibraryKind,
    UploadCompensationBlockedError,
    UploadCompensationIndeterminateError,
)


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag: str) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / f"vault_{tag}"), persist=False)


def _bootstrap(rt: BucketOWSRuntime) -> Any:
    return rt.auth.bootstrap_superadmin(
        username="relopsup",
        full_name="Administrador Release Op",
        password="FraseReleaseOpSegura2026!",
    )


def _login(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "relopsup", "password": "FraseReleaseOpSegura2026!"},
    )
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


def _upload(client: TestClient, headers: dict[str, str], lib_id: str, title: str):
    return client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib_id, "title": title},
        files={"file": ("operacional.txt", b"conteudo operacional preservado", "text/plain")},
        headers=headers,
    )


def test_upload_indeterminate_response_identifies_operation_and_recovery_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.processing.queue import JobAdmissionIndeterminateError

    rt = _runtime(tmp_path, monkeypatch, "identidade")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib Release Op", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _indeterminate(**_kwargs: Any) -> Any:
        raise JobAdmissionIndeterminateError("resposta perdida após possível commit")

    monkeypatch.setattr(rt.queue, "enqueue", _indeterminate)
    response = _upload(client, headers, lib.id, "Documento Identidade Operacional")
    assert response.status_code == 503, response.text
    body = response.json()
    assert "indeterminado" in body["detail"].lower()
    assert body["document_state"] == "present"
    assert body["recovery_required"] is True
    assert body["document_id"].startswith("document:")
    assert body["document_version_id"].startswith("document_version:")
    assert body["version_id"] == body["document_version_id"]
    assert body["idempotency_key"] == body["operation_id"]
    assert body["idempotency_key"].startswith(f"ingest_document:{body['document_id']}:")
    assert "resume-upload" in body["recovery_command"]
    assert body["document_id"] in body["recovery_command"]
    assert body["document_version_id"] in body["recovery_command"]
    assert response.headers["X-BucketOWS-Operation-Id"] == body["idempotency_key"]
    assert response.headers["X-BucketOWS-Document-Id"] == body["document_id"]
    assert response.headers["X-BucketOWS-Idempotency-Key"] == body["idempotency_key"]
    assert response.headers["X-BucketOWS-Version-Id"] == body["document_version_id"]


@pytest.mark.parametrize(
    ("state", "expected_fragment", "expected_compensation_state"),
    [
        (
            "unknown",
            "não foi possível confirmar",
            "indeterminate_unverified",
        ),
        (
            "present",
            "verificação posterior confirmou",
            "indeterminate_verified_present",
        ),
        (
            "absent",
            "não encontrou documento nem versão",
            "indeterminate_verified_absent",
        ),
    ],
)
def test_upload_compensation_indeterminate_reports_observed_state_honestly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    expected_fragment: str,
    expected_compensation_state: str,
) -> None:
    rt = _runtime(tmp_path, monkeypatch, f"comp_{state}")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name=f"Lib Comp {state}", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _blocked(**_kwargs: Any) -> Any:
        raise JobAdmissionBlockedError("admissão bloqueada durante manutenção")

    def _rollback_indeterminate(**_kwargs: Any) -> Any:
        raise UploadCompensationIndeterminateError("resultado indeterminado pós-commit")

    monkeypatch.setattr(rt.queue, "enqueue", _blocked)
    monkeypatch.setattr(rt.library, "rollback_uploaded_document", _rollback_indeterminate)
    monkeypatch.setattr(
        rt.library,
        "uploaded_document_state",
        lambda **_kwargs: state,
    )
    response = _upload(client, headers, lib.id, f"Documento Comp {state}")
    assert response.status_code == 503, response.text
    body = response.json()
    assert expected_fragment in body["detail"]
    assert body["compensation_state"] == expected_compensation_state
    assert body["document_state"] == state
    assert body["recovery_required"] is (state != "absent")
    assert body["operation_id"] and body["recovery_command"].startswith(
        "python -m open_notebook.cli.maintenance resume-upload"
    )
    if state == "unknown":
        # Não pode afirmar preservação quando a compensação teve resultado indeterminado.
        assert "documento e versão preservados" not in body["detail"].lower()
        assert "não foi possível confirmar se documento e versão foram preservados" in body[
            "detail"
        ].lower()


def test_upload_compensation_blocked_reports_confirmed_job_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "blocked_job")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib Comp Bloqueada", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _blocked(**_kwargs: Any) -> Any:
        raise JobAdmissionBlockedError("admissão rejeitada")

    def _rollback_blocked(**_kwargs: Any) -> Any:
        raise UploadCompensationBlockedError(
            "já existe job confirmado para o upload; documento preservado"
        )

    monkeypatch.setattr(rt.queue, "enqueue", _blocked)
    monkeypatch.setattr(rt.library, "rollback_uploaded_document", _rollback_blocked)
    monkeypatch.setattr(rt.library, "uploaded_document_state", lambda **_kwargs: "present")
    response = _upload(client, headers, lib.id, "Documento Comp Bloqueada")
    assert response.status_code == 503, response.text
    body = response.json()
    assert body["compensation_state"] == "confirmed_job_exists"
    assert "job de processamento correspondente confirmado" in body["detail"]
    assert body["recovery_required"] is True
    assert body["operation_id"]
    assert "resume-upload" in body["recovery_command"]


class _FakeVerificationBackend:
    def __init__(self, row: Optional[dict[str, Any]], *, fail: bool = False) -> None:
        self.row = row
        self.fail = fail
        self.queries: list[str] = []

    def query(self, sql: str, params: Optional[dict[str, Any]] = None) -> list[dict[str, Any]]:
        self.queries.append(sql)
        if self.fail:
            raise RuntimeError("falha de leitura do registro persistido")
        if "system_state:audit_verification" in sql and self.row is not None:
            return [dict(self.row)]
        return []

    def list_table(self, table: str, order_by: Optional[str] = None) -> list[dict[str, Any]]:
        return []


def test_audit_get_chain_verification_reads_direct_persisted_record_not_local_cache() -> None:
    row = {
        "state": "valid",
        "details": {
            "valid": True,
            "run_id": "run_persistido_1",
            "checked_at": "2026-12-20T10:00:00.000000+00:00",
            "events_checked": 3,
            "last_seq": 3,
            "last_event_id": "audit_event:abc",
            "tail_hash": "hash_tail",
            "scope": "full_chain",
        },
        "run_id": "run_persistido_1",
        "generation": 7,
        "fence": 4,
        "version": 9,
        "updated_at": "2026-12-20T10:00:01.000000+00:00",
    }
    backend = _FakeVerificationBackend(row)
    audit = AuditLogger(backend=backend)  # type: ignore[arg-type]
    # Cache local deliberadamente obsoleto/divergente: não pode ser a autoridade.
    audit._chain_verification = {
        "valid": True,
        "run_id": "run_cache_obsoleto",
        "generation": 1,
        "last_seq": 3,
        "tail_hash": "hash_tail",
        "checked_monotonic": 0.0,
    }
    audit._manual_verification_loaded = True

    loaded = audit.get_chain_verification()
    assert loaded is not None
    assert loaded["run_id"] == "run_persistido_1"
    assert loaded["generation"] == 7
    assert loaded["persisted"] is True
    assert loaded["persisted_record"]["run_id"] == "run_persistido_1"
    assert loaded["persisted_record"]["generation"] == 7
    assert loaded["persisted_record"]["state"] == "valid"
    assert any("system_state:audit_verification" in q for q in backend.queries)

    # Falha de leitura do registro persistido -> None (fail-closed), nunca cache local.
    failing = AuditLogger(backend=_FakeVerificationBackend(row, fail=True))  # type: ignore[arg-type]
    failing._chain_verification = dict(loaded)
    failing._manual_verification_loaded = True
    assert failing.get_chain_verification() is None
    assert failing.integrity_report()["state"] in (
        "verification_required",
        "unavailable",
    )


def test_audit_direct_persisted_record_preserves_authoritative_fields() -> None:
    # Mesmo que details contenha run_id divergente, o registro persistido é a autoridade.
    row = {
        "state": "valid",
        "details": {
            "valid": True,
            "run_id": "run_em_details_antigo",
            "last_seq": 1,
            "tail_hash": "GENESIS",
        },
        "run_id": "run_registro_novo",
        "generation": 12,
        "fence": 8,
        "version": 12,
        "updated_at": "2026-12-20T11:00:00.000000+00:00",
    }
    audit = AuditLogger(backend=_FakeVerificationBackend(row))  # type: ignore[arg-type]
    loaded = audit.read_persisted_manual_verification()
    assert loaded is not None
    assert loaded["run_id"] == "run_registro_novo"
    assert loaded["generation"] == 12
    assert loaded["persisted"] is True
    assert loaded["persisted_record"]["fence"] == 8
