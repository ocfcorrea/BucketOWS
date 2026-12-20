"""Regressões unitárias/contratuais FINAL-03 encontradas na homologação."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)


def test_final03_backup_quiesce_blocks_entire_api_including_reads_and_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coord_token = "fin03-coord-token-0123456789abcdef"
    monkeypatch.setenv("BACKUP_COORD_TOKEN", coord_token)
    rt = _runtime(tmp_path, monkeypatch)
    client = TestClient(create_bucketows_app(runtime=rt))
    hdr = {"X-Backup-Coord-Token": coord_token}

    # Controle positivo antes do quiesce.
    before = client.get("/api/v1/auth/policy")
    assert before.status_code == 200, before.text

    acq = client.post("/api/v1/internal/backup/quiesce?ttl_seconds=60&holder=fin03", headers=hdr)
    assert acq.status_code == 200, acq.text
    try:
        blocked_get = client.get("/api/v1/auth/policy")
        assert blocked_get.status_code == 503
        assert blocked_get.json().get("code") == "BACKUP_QUIESCE_ACTIVE"
        assert blocked_get.headers.get("Retry-After") == "5"
        blocked_login = client.post(
            "/api/v1/auth/login",
            json={"username": "ninguem", "password": "frase-qualquer-0123456789"},
        )
        assert blocked_login.status_code == 503
        assert blocked_login.json().get("code") == "BACKUP_QUIESCE_ACTIVE"
        # Liveness/health público fora de /api continuam disponíveis.
        assert client.get("/health/live").status_code == 200
        assert client.get("/health").status_code == 200
    finally:
        rel = client.post("/api/v1/internal/backup/resume?holder=fin03", headers=hdr)
        assert rel.status_code == 200, rel.text

    after = client.get("/api/v1/auth/policy")
    assert after.status_code == 200, after.text


def test_final03_restore_requires_external_isolation_ack_and_reconciliation_cli_contract() -> None:
    repo = Path(__file__).resolve().parents[2]
    restore_src = (repo / "scripts/restore").read_text(encoding="utf-8")
    assert "BUCKETOWS_RESTORE_ALLOW_IMPORT" in restore_src
    assert "BUCKETOWS_RESTORE_DESTINATION_STOPPED" in restore_src
    assert "restore_validation_required" in restore_src

    cli_src = (repo / "open_notebook" / "cli" / "maintenance.py").read_text(encoding="utf-8")
    assert "reconcile-restored" in cli_src
    assert "reconcile_restored_intents" in cli_src

    maint_src = (repo / "open_notebook" / "database" / "maintenance.py").read_text(
        encoding="utf-8"
    )
    for marker in (
        "list_restored_intent_candidates",
        "reconcile_restored_intents",
        "RECONCILE_JOB_NOT_ELIGIBLE",
        "RECONCILE_OUTBOX_NOT_ELIGIBLE",
        "restore.intents.reconcile",
    ):
        assert marker in maint_src

    audit_src = (repo / "open_notebook" / "security" / "audit.py").read_text(
        encoding="utf-8"
    )
    assert "_canonicalize_details" in audit_src
    assert "if v is not None" in audit_src
