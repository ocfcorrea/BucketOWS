"""Regressões FULL-SYSTEM-AUDIT-01 P0: armazenamento multi-filesystem, fila, saúde e authz."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from open_notebook.processing.queue import JobStatus, ProcessingQueue
from open_notebook.vault.storage import StorageQuotaError, VaultStorage

_REAL_DISK_USAGE = shutil.disk_usage


def _make_storage(tmp_path: Path) -> VaultStorage:
    return VaultStorage(root=tmp_path / "vault")


def _patch_disk_usage(monkeypatch: pytest.MonkeyPatch, overrides: dict[Path, SimpleNamespace], fallback=None) -> None:
    """Restringe o patch de ``shutil.disk_usage`` aos caminhos do vault; o resto usa o real."""
    root = next(iter(overrides)).parent if overrides else None

    def _fake(path):
        p = Path(path)
        if p in overrides:
            return overrides[p]
        if fallback is not None and root is not None and (p == root or root in p.parents):
            return fallback
        return _REAL_DISK_USAGE(path)

    monkeypatch.setattr("shutil.disk_usage", _fake)


def _patch_devices(monkeypatch: pytest.MonkeyPatch, mapping: dict[Path, str]) -> None:
    """Injeta apenas a identidade de dispositivo (ponto de injeção ``VaultStorage._device_of``)."""
    def _fake_device_of(path):
        p = Path(path)
        key = mapping.get(p)
        return key, None

    monkeypatch.setattr(VaultStorage, "_device_of", staticmethod(_fake_device_of))


def test_storage_measures_real_subdir_filesystem_not_root_overlay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """DEF-001/002: /data/vault no overlay (70G) e originals/quarantine/tmp em /dev/sdc (466G)."""
    storage = _make_storage(tmp_path)
    root = storage.root
    overlay = SimpleNamespace(total=70 * 1024**3, used=40 * 1024**3, free=31 * 1024**3)
    data_disk = SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)
    overrides = {root: overlay}
    for area in ("originals", "quarantine", "tmp"):
        overrides[root / area] = data_disk
    _patch_disk_usage(monkeypatch, overrides, fallback=data_disk)
    _patch_devices(
        monkeypatch,
        {root: "dev:overlay", root / "originals": "dev:sdc", root / "quarantine": "dev:sdc", root / "tmp": "dev:sdc"},
    )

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
    disk = SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)
    overrides = {storage.root / a: disk for a in storage.SUBDIRS}
    overrides[storage.root] = disk
    _patch_disk_usage(monkeypatch, overrides, fallback=disk)
    _patch_devices(monkeypatch, {storage.root / a: "dev:same" for a in storage.SUBDIRS})
    filesystems = storage.filesystem_report()
    assert len(filesystems) == 1
    assert filesystems[0].total_bytes == 466 * 1024**3
    assert set(filesystems[0].areas) == set(storage.SUBDIRS)
    report = storage.storage_report()
    assert sum(f["total_bytes"] for f in report["filesystems"]) == 466 * 1024**3


def test_storage_report_distinct_filesystems_across_areas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Duas áreas em dispositivos diferentes geram duas entradas deduplicadas e distintas."""
    storage = _make_storage(tmp_path)
    root = storage.root
    overlay = SimpleNamespace(total=70 * 1024**3, used=40 * 1024**3, free=31 * 1024**3)
    sdc = SimpleNamespace(total=466 * 1024**3, used=16 * 1024**3, free=450 * 1024**3)
    sdd = SimpleNamespace(total=932 * 1024**3, used=19 * 1024**3, free=913 * 1024**3)
    overrides = {root: overlay, root / "quarantine": sdc}
    for a in storage.SUBDIRS:
        overrides.setdefault(root / a, sdd)
    _patch_disk_usage(monkeypatch, overrides, fallback=sdd)
    _patch_devices(
        monkeypatch,
        {root / "quarantine": "dev:sdc", **{root / a: "dev:sdd" for a in storage.SUBDIRS if a != "quarantine"}},
    )
    report = storage.storage_report()
    devices = {f["device"]: f for f in report["filesystems"]}
    assert set(devices) == {"dev:sdc", "dev:sdd"}
    assert devices["dev:sdc"]["areas"] == ["quarantine"]
    assert devices["dev:sdd"]["total_bytes"] == 932 * 1024**3
    assert "quarantine" not in devices["dev:sdd"]["areas"]
    # root (overlay) nunca está entre os filesystems das áreas do vault
    assert all(f["device"] != "dev:overlay" for f in report["filesystems"])
    # maior gravidade usa a amostra correspondente (quando um disco cruza o limite crítico)
    critical_sdc = SimpleNamespace(total=466 * 1024**3, used=460 * 1024**3, free=6 * 1024**3)
    _patch_disk_usage(monkeypatch, {root / "quarantine": critical_sdc, **{root / a: sdd for a in storage.SUBDIRS if a != "quarantine"}}, fallback=sdd)
    report2 = storage.storage_report()
    q_fs = {f["device"]: f for f in report2["filesystems"]}["dev:sdc"]
    assert q_fs["level"] == "critical"
    assert q_fs["sample_path"].endswith("quarantine")
    assert q_fs["free_bytes"] == 6 * 1024**3


def test_upload_stream_checks_area_quota_and_reserves_remaining(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Preflight passa e o espaço cai antes do primeiro bloco: a reserva por bloco precisa bloquear."""
    import asyncio

    storage = _make_storage(tmp_path)
    storage.min_free_reserve_bytes = 0
    q_dir = storage.root / "quarantine"
    overlay = SimpleNamespace(total=70 * 1024**3, used=60 * 1024**3, free=10 * 1024**3)
    free_holder = {"free": 2000}
    total_disk = 466 * 1024**3

    def _quarantine_disk() -> SimpleNamespace:
        # used_percent ~3.4% (ok); apenas o espaço livre cai entre o preflight e o 1º bloco
        return SimpleNamespace(total=total_disk, used=16 * 1024**3, free=free_holder["free"])

    calls = {"disk": 0}

    def _fake_disk_usage(path: Path) -> SimpleNamespace:
        p = Path(path)
        if p == storage.root:
            return overlay
        calls["disk"] += 1
        # 1ª chamada: preflight também faz assert_writable(incoming_bytes=800) → passa com 2000 livres
        if calls["disk"] == 1:
            return _quarantine_disk()
        # A partir da 1ª verificação por bloco, o espaço caiu para 500 bytes
        free_holder["free"] = 500
        return _quarantine_disk()

    monkeypatch.setattr("shutil.disk_usage", _fake_disk_usage)

    payloads = [b"a" * 400, b"b" * 400]
    idx = {"i": 0}
    read_calls = {"n": 0}

    async def read_chunk(_size: int) -> bytes:
        read_calls["n"] += 1
        if idx["i"] >= len(payloads):
            return b""
        chunk = payloads[idx["i"]]
        idx["i"] += 1
        return chunk

    # 800 bytes declarados, preflight ok (2000 livres); após ler o 1º bloco o espaço cai a 500
    # e o pendente real é 400(bloco) + 400(restante) = 800 > 500 → StorageQuotaError antes de gravar.
    with pytest.raises(StorageQuotaError):
        asyncio.run(
            storage.write_quarantine_from_stream(
                read_chunk, max_bytes=10_000, expected_size=800
            )
        )
    assert read_calls["n"] >= 1, "o callback de leitura deve ter sido chamado antes da reserva falhar"
    assert list(q_dir.iterdir()) == []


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

    # Contrato histórico preservado: /jobs continua retornando array
    legacy_jobs = client.get("/api/v1/admin/jobs", headers=headers)
    assert legacy_jobs.status_code == 200
    assert isinstance(legacy_jobs.json(), list)

    # Contrato novo paginado em endpoint próprio
    jobs = client.get("/api/v1/admin/jobs/page", headers=headers)
    assert jobs.status_code == 200
    payload = jobs.json()
    assert payload["total"] == 0 and payload["items"] == []
    assert "counts" in payload

    # validação de parâmetros
    bad = client.get("/api/v1/admin/jobs?status=nao-existe", headers=headers)
    assert bad.status_code == 400
    bad_order = client.get("/api/v1/admin/jobs/page?order=drop", headers=headers)
    assert bad_order.status_code == 400


def test_health_aggregate_never_green_when_dependency_down():
    from open_notebook.admin_health import aggregate_status

    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "unavailable"}}) == "unavailable"
    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "degraded"}}) == "degraded"
    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "disabled"}, "c": {"status": "unknown"}}) == "available"
    assert aggregate_status({"a": {"status": "disabled"}}) == "unknown"
