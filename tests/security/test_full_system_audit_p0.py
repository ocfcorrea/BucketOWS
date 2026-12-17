"""Regressões FULL-SYSTEM-AUDIT-01 P0: armazenamento multi-filesystem, fila, saúde e authz."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from open_notebook.processing.queue import JobStatus, ProcessingJob, ProcessingQueue
from open_notebook.vault.storage import StorageQuotaError, VaultStorage


def _make_storage(tmp_path: Path) -> VaultStorage:
    return VaultStorage(root=tmp_path / "vault")


def test_storage_measures_real_subdir_filesystem_not_root_overlay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """DEF-001/002: /data/vault no overlay (70G) e originals/quarantine/tmp em /dev/sdc (466G)."""
    storage = _make_storage(tmp_path)
    root = storage.root
    orig_paths = {root, root / "originals", root / "quarantine", root / "tmp"}

    def fake_disk_usage(path):
        p = Path(path)
        # overlay do container está 57% ocupado (70G/40G) e o disco documental 4% (466G/16G)
        if p == root or (str(p).startswith(str(root)) and p in (root / "originals", root / "quarantine", root / "tmp")):
            if p in orig_paths and p != root:
                return SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)
            return SimpleNamespace(total=70 * 1024**3, used=40 * 1024**3, free=31 * 1024**3)
        return SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)

    real_stat = os.stat

    def fake_stat(path, *args, **kwargs):
        p = Path(str(path))
        st = real_stat(path, *args, **kwargs)
        if p in (root / "originals", root / "quarantine", root / "tmp"):
            return SimpleNamespace(st_dev=777001)
        if p == root:
            return SimpleNamespace(st_dev=777000)
        return st

    monkeypatch.setattr("shutil.disk_usage", fake_disk_usage)
    monkeypatch.setattr("os.stat", fake_stat)

    # mede o área real, não o overlay do root
    q_status = storage.check_disk_status(area="quarantine")
    assert q_status.used_percent == pytest.approx(3.43, abs=0.1)
    assert q_status.level == "ok"
    assert q_status.path.endswith("quarantine")

    # assert_writable checa quarantine/originals/tmp (disco documental), não o root 57%
    ok = storage.assert_writable(area="quarantine")
    assert ok.level == "ok"

    # root 57% nunca aparece como uso do documentos
    default = storage.check_disk_status()
    assert default.level == "ok"
    assert default.used_percent < 10


def test_storage_detects_critical_document_disk_while_container_disk_free(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """DEF-002: disco documental em estado crítico bloqueia mesmo com overlay livre."""
    storage = _make_storage(tmp_path)
    root = storage.root

    def fake_disk_usage(path):
        p = Path(path)
        if p == root:
            return SimpleNamespace(total=70 * 1024**3, used=5 * 1024**3, free=65 * 1024**3)
        return SimpleNamespace(total=466 * 1024**3, used=460 * 1024**3, free=6 * 1024**3)

    monkeypatch.setattr("shutil.disk_usage", fake_disk_usage)
    with pytest.raises(StorageQuotaError):
        storage.assert_writable(area="quarantine")
    report = storage.storage_report()
    assert "quarantine" in report["critical_areas"]


def test_storage_unavailable_area_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Mount temporário indisponível deve bloquear com erro claro (fail-closed)."""
    storage = _make_storage(tmp_path)

    def fake_disk_usage(path):
        p = Path(path)
        if str(p).endswith("tmp"):
            raise OSError("Stale file handle")
        return SimpleNamespace(total=100 * 1024**3, used=10 * 1024**3, free=90 * 1024**3)

    monkeypatch.setattr("shutil.disk_usage", fake_disk_usage)
    status = storage.check_area_disk_status("tmp")
    assert status.available is False
    assert status.level == "critical"
    with pytest.raises(StorageQuotaError):
        storage.assert_writable(area="tmp")
    report = storage.storage_report()
    assert "tmp" in report["unavailable_areas"]


def test_storage_dedup_filesystems_capacity_not_summed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Mesmo dispositivo em várias áreas não pode somar capacidade total repetidamente."""
    storage = _make_storage(tmp_path)
    real_stat = os.stat

    def fake_stat(path, *args, **kwargs):
        st = real_stat(path, *args, **kwargs)
        return SimpleNamespace(st_dev=123456)  # tudo no mesmo device

    def fake_disk_usage(path):
        return SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)

    monkeypatch.setattr("os.stat", fake_stat)
    monkeypatch.setattr("shutil.disk_usage", fake_disk_usage)
    filesystems = storage.filesystem_report()
    assert len(filesystems) == 1
    assert filesystems[0].total_bytes == 466 * 1024**3
    assert set(filesystems[0].areas) == set(storage.SUBDIRS)
    report = storage.storage_report()
    assert sum(f["total_bytes"] for f in report["filesystems"]) == 466 * 1024**3


def test_storage_report_distinct_filesystems_dedup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    storage = _make_storage(tmp_path)
    real_stat = os.stat

    def fake_stat(path, *args, **kwargs):
        p = Path(str(path))
        st = real_stat(path, *args, **kwargs)
        if p == storage.root:
            return SimpleNamespace(st_dev=1)
        return SimpleNamespace(st_dev=2)

    def fake_disk_usage(path):
        p = Path(path)
        if p == storage.root:
            return SimpleNamespace(total=70 * 1024**3, used=40 * 1024**3, free=31 * 1024**3)
        return SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)

    monkeypatch.setattr("os.stat", fake_stat)
    monkeypatch.setattr("shutil.disk_usage", fake_disk_usage)
    report = storage.storage_report()
    devices = {f["device"] for f in report["filesystems"]}
    assert "st_dev:2" in devices
    # root não é área do vault no relatório físico do storage
    assert all("root" not in f["sample_path"].replace(str(storage.root) + os.sep, "") for f in report["filesystems"])


def test_upload_stream_checks_area_quota_and_reserves_remaining(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import asyncio

    storage = _make_storage(tmp_path)

    def fake_disk_usage(path):
        p = Path(path)
        if p == storage.root:
            return SimpleNamespace(total=70 * 1024**3, used=60 * 1024**3, free=10 * 1024**3)  # overlay ruim
        # disco documental com 500 bytes livres
        return SimpleNamespace(total=466 * 1024**3, used=466 * 1024**3 - 500, free=500)

    monkeypatch.setattr("shutil.disk_usage", fake_disk_usage)
    storage.min_free_reserve_bytes = 0

    payloads = [b"a" * 400, b"b" * 400]
    idx = {"i": 0}

    async def read_chunk(_size: int) -> bytes:
        if idx["i"] >= len(payloads):
            return b""
        chunk = payloads[idx["i"]]
        idx["i"] += 1
        return chunk

    # 800 bytes declarados, mas apenas 500 livres no disco documental → StorageQuotaError
    # (o overlay do root está com 10G livres, mas NÃO é consultado)
    with pytest.raises(StorageQuotaError):
        asyncio.run(
            storage.write_quarantine_from_stream(
                read_chunk, max_bytes=10_000, expected_size=800
            )
        )
    assert list(storage.subdir("quarantine").iterdir()) == []


def test_queue_counts_beyond_200_and_pagination(tmp_path: Path):
    """DEF-004/005: contagens reais por estado e paginação (não limitadas a 200)."""
    q = ProcessingQueue(backend=None)
    for i in range(230):
        q.enqueue(
            job_type="ingest_document",
            document_id=f"document:d{i}",
            actor_id="user:1",
            idempotency_key=f"k-pend-{i}",
        )
    # 230 pendentes + alguns estados variados
    for i in range(5):
        job = q.enqueue(
            job_type="transcribe_media",
            document_id=f"document:t{i}",
            actor_id="user:1",
            idempotency_key=f"k-run-{i}",
        )
        job.status = JobStatus.RUNNING
        job.worker_id = "transcriber:1"
        q.jobs[job.id] = job
    q.enqueue(
        job_type="ingest_document",
        document_id="document:err",
        actor_id="user:1",
        idempotency_key="k-err",
    )
    err_job = [j for j in q.jobs.values() if j.document_id == "document:err"][0]
    err_job.status = JobStatus.ERROR
    q.jobs[err_job.id] = err_job

    counts = q.count_jobs_by_status()
    assert counts["pending"] == 230
    assert counts["running"] == 5
    assert counts["error"] == 1
    assert counts["completed"] == 0
    assert set(counts.keys()) == {s.value for s in JobStatus}

    total_pending = q.count_jobs(status=JobStatus.PENDING)
    assert total_pending == 230  # não 200

    page = q.list_jobs(status=JobStatus.PENDING, limit=50, offset=200)
    assert len(page) == 30  # 230 - 200
    page1 = q.list_jobs(status=JobStatus.PENDING, limit=50, offset=0)
    assert len(page1) == 50

    # filtro por tipo/ busca
    assert q.count_jobs(job_type="transcribe_media") == 5
    assert q.count_jobs(search="document:t1") == 1


def test_queue_sql_aggregates_used_for_backend():
    """Verifica que o backend persistente usa agregação GROUP ALL / GROUP BY (sem LIMIT 200)."""
    calls = []

    class FakeBackend:
        def query(self, sql, params=None):
            calls.append((sql, params or {}))
            if "GROUP BY status" in sql:
                return [
                    {"status": "pending", "total": 250},
                    {"status": "running", "total": 3},
                ]
            if "count() AS total" in sql:
                return [{"total": 250}]
            return []

    q = ProcessingQueue(backend=FakeBackend())  # type: ignore[arg-type]
    counts = q.count_jobs_by_status()
    assert counts["pending"] == 250
    assert counts["running"] == 3
    assert q.count_jobs(status=JobStatus.PENDING) == 250
    q.list_jobs(status=JobStatus.PENDING, limit=25, offset=50, search="abc", order="priority_asc")
    assert any("GROUP BY status" in c[0] for c in calls)
    assert any("LIMIT $lim START $off" in c[0] for c in calls)
    list_call = [c for c in calls if "LIMIT $lim START $off" in c[0]][0]
    assert list_call[1]["lim"] == 25 and list_call[1]["off"] == 50


def test_admin_health_and_storage_endpoints_real(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from api.bucketows_app import create_bucketows_app
    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.vault.quarantine import QuarantinePipeline

    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    rt.auth.bootstrap_superadmin(
        username="sup_audit", full_name="Sup Audit", password="FraseAuditoriaSegura2026!"
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    login = client.post("/api/v1/auth/login", json={"username": "sup_audit", "password": "FraseAuditoriaSegura2026!"})
    assert login.status_code == 200
    headers = {"X-CSRF-Token": login.json()["csrf_token"]}

    health = client.get("/api/v1/admin/system/health", headers=headers)
    assert health.status_code == 200, health.text
    data = health.json()
    # status não é mais "healthy" fixo
    assert data["status"] in {"available", "degraded", "unavailable", "unknown"}
    assert isinstance(data["components"], dict)
    for comp in ("api", "database", "ollama", "clamav", "worker", "transcriber", "storage", "egress", "backup", "frontend"):
        assert comp in data["components"]
        assert data["components"][comp]["status"] in {"available", "degraded", "unavailable", "disabled", "unknown"}
    assert "checked_at" in data
    assert data["jobs_pending"] == 0
    assert isinstance(data["jobs_by_status"], dict)

    storage = client.get("/api/v1/admin/storage", headers=headers)
    assert storage.status_code == 200
    rep = storage.json()
    assert "filesystems" in rep and "logical_usage" in rep and "measured_at" in rep
    assert any(a["area"] == "originals" for a in rep["areas"])

    jobs = client.get("/api/v1/admin/jobs", headers=headers)
    assert jobs.status_code == 200
    payload = jobs.json()
    assert payload["total"] == 0 and payload["items"] == []
    assert "counts" in payload

    # validação de parâmetros
    bad = client.get("/api/v1/admin/jobs?status=nao-existe", headers=headers)
    assert bad.status_code == 400
    bad_order = client.get("/api/v1/admin/jobs?order=drop", headers=headers)
    assert bad_order.status_code == 400


def test_health_aggregate_never_green_when_dependency_down():
    from open_notebook.admin_health import aggregate_status

    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "unavailable"}}) == "unavailable"
    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "degraded"}}) == "degraded"
    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "disabled"}, "c": {"status": "unknown"}}) == "available"
    assert aggregate_status({"a": {"status": "disabled"}}) == "unknown"
