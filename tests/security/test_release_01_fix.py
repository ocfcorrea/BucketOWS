"""Regressões RELEASE-01-FIX (apontamentos CodeRabbit PR #27).

Testes unitários/dirigidos sem banco externo para:
- persistência explícita da política de egress e resposta confirmada;
- disponibilidade: slot devolvido em cancelamento/timeout e singleflight preservado;
- compensação de upload quando a admissão de processamento é rejeitada;
- projeção efetiva de permissões de sistema e autorização por biblioteca;
- compatibilidade de hash de manifestos históricos;
- verificação autorizada da auditoria durante a barreira de manutenção.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.admin_router import _apply_egress_policy_update
from api.v1.runtime import BucketOWSRuntime
from open_notebook import availability
from open_notebook.auth.models import (
    PermissionCatalog,
    ResourcePermissionRule,
    Role,
    RoleAssignment,
    ScopeType,
)
from open_notebook.backup.service import BackupManifest, BackupService
from open_notebook.processing.queue import JobAdmissionBlockedError
from open_notebook.security.egress import EgressPolicyConfig
from open_notebook.vault.library import LibraryKind


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag: str = "relfix") -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / f"vault_{tag}"), persist=False)


def _reset_pools() -> None:
    with availability._POOL_LOCK:
        pools = list(availability._POOLS.values())
        availability._POOLS.clear()
    for pool, _sem in pools:
        pool.shutdown(wait=False)


def _bootstrap(rt: BucketOWSRuntime, username: str = "relfixsup") -> Any:
    return rt.auth.bootstrap_superadmin(
        username=username,
        full_name="Administrador Release Fix",
        password="FraseReleaseFixSegura2026!",
    )


def _login(client: TestClient, username: str, password: str) -> Dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


class _BlockingEgressBackend:
    """Persistência fake com leitura concorrente enquanto a transação está em voo."""

    def __init__(self, row: Dict[str, Any]) -> None:
        self.row = dict(row)
        self.started = threading.Event()
        self.release = threading.Event()
        self.committed: Dict[str, Any] | None = None

    def get_by_id(self, _record_id: str, table: str | None = None) -> Dict[str, Any]:
        return dict(self.row)

    def run_transaction(self, _sql: str, params: Dict[str, Any]) -> list:
        self.started.set()
        assert self.release.wait(timeout=5.0)
        next_version = int(self.row.get("config_version") or 0) + 1
        persisted = {
            **dict(params["data"]),
            "id": "egress_policy:singleton",
            "config_version": next_version,
        }
        self.committed = dict(persisted)
        self.row = dict(persisted)
        return [{"config_version": next_version}]


def test_release01_egress_explicit_candidate_survives_concurrent_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "egress")
    initial = EgressPolicyConfig(
        allow_external_ai=True,
        authorized_providers={"openai"},
        authorized_models={"gpt-4o-mini"},
        authorized_user_ids={"user:1"},
        authorized_library_ids={"library:1"},
        require_explicit_approval=True,
        emergency_kill_switch=False,
        config_version=1,
    )
    backend = _BlockingEgressBackend(initial.model_dump(mode="python"))
    rt.egress_guard.backend = backend  # type: ignore[assignment]
    rt.egress_guard.config = initial.model_copy(deep=True)

    async def _scenario() -> None:
        put_task = asyncio.create_task(
            _apply_egress_policy_update(rt, {"emergency_kill_switch": True})
        )
        assert await asyncio.to_thread(backend.started.wait, 2.0)
        # Leitura concorrente durante a persistência não pode substituir o candidato.
        observed = await asyncio.to_thread(rt.egress_guard.resolve_effective_config)
        assert observed.emergency_kill_switch is False
        backend.release.set()
        saved = await put_task
        assert saved.emergency_kill_switch is True
        assert saved.config_version == 2
        assert backend.committed is not None
        assert backend.committed["emergency_kill_switch"] is True
        assert backend.committed["config_version"] == 2
        assert rt.egress_guard.config.emergency_kill_switch is True
        assert rt.egress_guard.config.config_version == 2

    try:
        asyncio.run(_scenario())
    finally:
        backend.release.set()


def test_release01_egress_http_requires_permission_and_returns_confirmed_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "egress_http")
    sup = _bootstrap(rt)
    reader = rt.auth.create_user(
        username="relfix_reader",
        full_name="Leitor Release Fix",
        password="FraseReleaseFixLeitor2026!",
        actor_id=sup.id,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=reader.id,
            role_id="role:reader",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    sup_headers = _login(client, "relfixsup", "FraseReleaseFixSegura2026!")
    updated = client.put(
        "/api/v1/admin/egress",
        json={"emergency_kill_switch": True},
        headers=sup_headers,
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["emergency_kill_switch"] is True
    assert body["config_version"] == rt.egress_guard.config.config_version
    assert rt.egress_guard.config.emergency_kill_switch is True

    with TestClient(create_bucketows_app(runtime=rt)) as reader_client:
        reader_headers = _login(reader_client, "relfix_reader", "FraseReleaseFixLeitor2026!")
        denied = reader_client.put(
            "/api/v1/admin/egress",
            json={"emergency_kill_switch": False},
            headers=reader_headers,
        )
        assert denied.status_code == 403
        assert rt.egress_guard.config.emergency_kill_switch is True


def test_release01_run_bounded_returns_slot_on_timeout_and_cancellation_before_start() -> None:
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="relfix-test")
    semaphore = threading.BoundedSemaphore(1)
    blocker_started = threading.Event()
    release_blocker = threading.Event()

    def _blocker() -> None:
        blocker_started.set()
        release_blocker.wait(timeout=5.0)

    pool.submit(_blocker)
    assert blocker_started.wait(timeout=2.0)
    original_get_pool = availability._get_pool
    availability._get_pool = lambda _name: (pool, semaphore)  # type: ignore[assignment]
    ran = threading.Event()

    async def _scenario() -> None:
        with pytest.raises(availability.ExecutorDeadlineExceeded):
            await availability.run_bounded("health", lambda: ran.set(), timeout=0.05)
        # Cancelamento da task antes de iniciar o trabalho enfileirado.
        task = asyncio.create_task(availability.run_bounded("health", lambda: ran.set()))
        await asyncio.sleep(0.03)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    try:
        asyncio.run(_scenario())
        # O trabalho enfileirado nunca iniciou (worker único ocupado), mas o slot voltou.
        assert ran.is_set() is False
        assert semaphore.acquire(blocking=False) is True
        semaphore.release()
    finally:
        availability._get_pool = original_get_pool  # type: ignore[assignment]
        release_blocker.set()
        pool.shutdown(wait=True)


def test_release01_readiness_singleflight_lasts_until_sync_check_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reset_pools()
    monkeypatch.setenv("READINESS_EXECUTOR_MAX_WORKERS", "1")
    rt = _runtime(tmp_path, monkeypatch, "singleflight")
    entered = threading.Event()
    release = threading.Event()
    calls = {"count": 0}
    lock = threading.Lock()

    def _slow_readiness() -> Dict[str, Any]:
        with lock:
            calls["count"] += 1
        entered.set()
        release.wait(timeout=5.0)
        return {"status": "ready", "ready": True, "liveness": "alive"}

    rt.readiness_status = _slow_readiness  # type: ignore[method-assign]

    async def _scenario() -> None:
        first = asyncio.create_task(rt.readiness_status_bounded(timeout=0.05))
        assert await asyncio.to_thread(entered.wait, 2.0)
        second = await rt.readiness_status_bounded(timeout=0.05)
        first_result = await first
        assert second["reason_code"] == "readiness_timeout"
        assert first_result["reason_code"] == "readiness_timeout"
        assert calls["count"] == 1
        # A operação síncrona continua em execução e o singleflight permanece armado.
        assert rt._readiness_inflight is not None
        assert await rt.readiness_status_bounded(timeout=0.05) is not None
        assert calls["count"] == 1
        release.set()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and rt._readiness_inflight is not None:
            await asyncio.sleep(0.01)
        assert rt._readiness_inflight is None
        fresh = await rt.readiness_status_bounded(timeout=1.0)
        assert fresh["ready"] is True
        assert calls["count"] == 2

    try:
        asyncio.run(_scenario())
    finally:
        release.set()
        _reset_pools()


def test_release01_upload_admission_rejection_compensates_orphan_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "upload")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib Upload Rollback", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "relfixsup", "FraseReleaseFixSegura2026!")

    def _reject_enqueue(**_kwargs: Any) -> Any:
        raise JobAdmissionBlockedError("Admissão bloqueada durante draining.")

    monkeypatch.setattr(rt.queue, "enqueue", _reject_enqueue)
    response = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": "Documento sem job"},
        files={"file": ("rollback.txt", b"conteudo sintetico", "text/plain")},
        headers=headers,
    )
    assert response.status_code == 503, response.text
    assert "não admitido" in response.json().get("detail", "").lower()
    assert response.headers.get("Retry-After") == "5"
    # Documento/versão não ficam órfãos em `queued` sem processing_job.
    assert all(doc.title != "Documento sem job" for doc in rt.library.documents.values())
    assert len(rt.library.versions) == 0
    assert len(rt.queue.jobs) == 0


def test_release01_update_service_account_checks_system_scopes_globally_and_document_scopes_per_library(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "svc")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(actor_id=sup.id, name="Lib Servico", kind=LibraryKind.PRIVATE)
    svc, _raw, _tok = rt.auth.create_service_token(
        name="svc-release-fix",
        scopes={
            PermissionCatalog.LIBRARIES_READ,
            PermissionCatalog.DOCUMENTS_READ,
        },
        library_ids={lib.id},
        created_by=sup.id,
    )
    op = rt.auth.create_user(
        username="relfix_op",
        full_name="Operador Servico",
        password="FraseReleaseFixOperador2026!",
        actor_id=sup.id,
    )
    role = Role(
        id="role:relfix_token_creator",
        name="Criador de tokens Release Fix",
        description="",
        permissions={PermissionCatalog.API_TOKENS_CREATE},
        applicable_scopes={ScopeType.SYSTEM},
    )
    rt.pdp.add_role(role)
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op.id,
            role_id=role.id,
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    lib_node = rt.library.library_node(lib.id)
    for permission in (PermissionCatalog.LIBRARIES_READ, PermissionCatalog.DOCUMENTS_READ):
        rt.pdp.add_rule(
            ResourcePermissionRule(
                subject_type="user",
                subject_id=op.id,
                scope_type=ScopeType.LIBRARY,
                scope_id=lib.id,
                permission=permission,
                effect="allow",
                granted_by=sup.id,
            )
        )
    # Escopos documentais são validados no bloco por biblioteca (não globalmente).
    updated = rt.auth.update_service_account(
        svc.id,
        actor_id=op.id,
        scopes={PermissionCatalog.LIBRARIES_READ, PermissionCatalog.DOCUMENTS_READ},
        library_ids={lib.id},
        library_service=rt.library,
    )
    assert updated.id == svc.id
    assert PermissionCatalog.DOCUMENTS_READ in updated.scopes

    # Escopo de sistema permitido exige autorização global; sem ela, nega fail-closed.
    with pytest.raises(PermissionError):
        rt.auth.update_service_account(
            svc.id,
            actor_id=op.id,
            scopes={
                PermissionCatalog.AI_SEARCH,
                PermissionCatalog.DOCUMENTS_READ,
            },
            library_ids={lib.id},
            library_service=rt.library,
        )
    rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="user",
            subject_id=op.id,
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            permission=PermissionCatalog.AI_SEARCH,
            effect="allow",
            granted_by=sup.id,
        )
    )
    updated_system = rt.auth.update_service_account(
        svc.id,
        actor_id=op.id,
        scopes={PermissionCatalog.AI_SEARCH, PermissionCatalog.DOCUMENTS_READ},
        library_ids={lib.id},
        library_service=rt.library,
    )
    assert PermissionCatalog.AI_SEARCH in updated_system.scopes
    assert lib_node is not None


def test_release01_historical_manifest_canonicalization_and_invalid_rejection() -> None:
    legacy_payload = {
        "backup_id": "backup_record:legacy",
        "timestamp_utc": "2026-01-01T00:00:00+00:00",
        "app_version": "1.0.0-bucketows",
        "schema_version": 38,
        "key_id": "k1",
        "database_dump_sha256": "a" * 64,
        "file_hashes": {},
        "document_count": 0,
        "user_count": 0,
        "encrypted": True,
    }
    legacy_canonical = json.dumps(legacy_payload, sort_keys=True, separators=(",", ":"))
    legacy_hash = hashlib.sha256(legacy_canonical.encode("utf-8")).hexdigest()
    legacy = BackupManifest.model_validate(
        {
            **legacy_payload,
            "snapshot_id": "backup_record:legacy",
            "status": "completed",
            "manifest_sha256": legacy_hash,
        }
    )
    service = BackupService(
        library_service=None,  # type: ignore[arg-type]
        auth_service=None,  # type: ignore[arg-type]
        audit=None,  # type: ignore[arg-type]
    )
    assert legacy.manifest_canonicalization_version() == 1
    assert legacy.compute_manifest_hash() == legacy_hash
    assert service.verify_manifest(legacy) is True
    tampered_legacy = legacy.model_copy(update={"database_dump_sha256": "b" * 64})
    assert service.verify_manifest(tampered_legacy) is False

    current = BackupManifest(
        database_dump_sha256="c" * 64,
        consistent=True,
        quiesce_coordinated=True,
        quiesce_fencing_token=5,
        restore_epoch=2,
    )
    current.snapshot_id = current.backup_id
    current.manifest_sha256 = current.compute_manifest_hash()
    assert current.manifest_canonicalization_version() == 2
    assert service.verify_manifest(current) is True
    altered = current.model_copy(update={"restore_epoch": 3})
    assert service.verify_manifest(altered) is False


def test_release01_audit_chain_verify_allowed_during_maintenance_with_permission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "audit_maint")
    _bootstrap(rt)
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "relfixsup", "FraseReleaseFixSegura2026!")
    from types import SimpleNamespace

    # Backend fake apenas para o guard da barreira; auditoria continua em memória.
    monkeypatch.setattr(rt, "backend", SimpleNamespace(get_by_id=lambda *_a, **_k: None))
    monkeypatch.setattr(rt, "mutations_allowed", lambda: False)
    verified = client.post("/api/v1/admin/audit/chain-verify", json={}, headers=headers)
    assert verified.status_code == 200, verified.text
    assert verified.json()["valid"] is True
    # Mutações gerais continuam bloqueadas na barreira.
    blocked = client.post(
        "/api/v1/admin/groups",
        json={"name": "Bloqueado", "description": "", "member_user_ids": []},
        headers=headers,
    )
    assert blocked.status_code == 503
    assert blocked.json().get("code") == "MAINTENANCE_MODE"
