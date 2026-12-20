"""Regressões FULL-SYSTEM-AUDIT-01-P0.4 — controles P04-01..P04-08 e RG-P04-01..24.

Testes unitários/contratuais (sem banco externo) complementares à suíte de integração
SurrealDB real (`tests/integration/test_p04_*.py`).
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import (
    Group,
    PermissionCatalog,
    Role,
    RoleAssignment,
    ScopeType,
    UserStatus,
)
from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database import async_migrate
from open_notebook.database.async_migrate import (
    MAX_SUPPORTED_SCHEMA_VERSION,
    MIN_SUPPORTED_SCHEMA_VERSION,
    _atomic_up_sql,
    _mark_recovery_sql,
    _premark_sql,
)
from open_notebook.database.maintenance import (
    DowngradeBlockedError,
    evaluate_compatibility,
    perform_guarded_schema_downgrade,
)
from open_notebook.security.audit import (
    AuditLogger,
    AuditOutboxReconciler,
)
from open_notebook.vault.storage import VaultStorage


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    monkeypatch.delenv("BUCKETOWS_STORAGE_WRITABLE_AREAS", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    return rt


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


# ---------------------------------------------------------------------------
# RG-P04-01/02/03/04 — Schema 38, migrations atômicas, manutenção e downgrade
# ---------------------------------------------------------------------------
def test_rg_p04_01_38_schema_constants_and_published_37_intact():
    assert MIN_SUPPORTED_SCHEMA_VERSION == 38
    assert MAX_SUPPORTED_SCHEMA_VERSION == 40
    base = Path("open_notebook/database/migrations")
    up38 = (base / "38.surrealql").read_text(encoding="utf-8")
    down38 = (base / "38_down.surrealql").read_text(encoding="utf-8")
    assert "system_state" in up38 and "bucketows_active_superadmin_ids_after_group" in up38
    assert "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX" in down38
    assert "ROLLBACK_38_REQUIRES_MAINTENANCE_GUARD" in down38
    # Migration 37 publicada permanece com o marcador original de bloqueio de rollback.
    down37 = (base / "37_down.surrealql").read_text(encoding="utf-8")
    assert "ROLLBACK_37_BLOCKED_PENDING_AUDIT_OUTBOX" in down37
    up37 = (base / "37.surrealql").read_text(encoding="utf-8")
    assert "user_group" in up37 and "audit_outbox" in up37


def test_rg_p04_02_atomic_migration_sql_guards_and_recovery_markers():
    pre = _premark_sql(38, 37, "migrator:test")
    atomic = _atomic_up_sql("DEFINE TABLE IF NOT EXISTS t;", 38, 37, "migrator:test")
    recovery = _mark_recovery_sql(37, 38, "falha injetada")
    for sql in (pre, atomic, recovery):
        assert "BEGIN TRANSACTION;" in sql and "COMMIT TRANSACTION;" in sql
    assert 'THROW "MIGRATION_VERSION_CONFLICT"' in pre
    assert "state = 'migrating'" in pre
    # P0.5: migration termina em 'validating', maintenance em 'migrating', policy em 'normal'
    assert "state = 'validating'" in atomic
    assert "state = 'migrating'" in atomic
    assert "state = 'completed'" not in atomic
    # Verifica que 'state = normal' não aparece no UPSERT de migration/maintenance
    import re
    migration_upserts = re.findall(r"UPSERT system_state:migration[^;]+;", atomic)
    for upsert in migration_upserts:
        assert "state = 'normal'" not in upsert
    maintenance_upserts = re.findall(r"UPSERT system_state:maintenance[^;]+;", atomic)
    for upsert in maintenance_upserts:
        assert "state = 'normal'" not in upsert
    assert "UPSERT _sbl_migrations:38" in atomic
    assert "state = 'recovery_required'" in recovery
    assert async_migrate.ATOMIC_MIGRATION_MIN_VERSION == 37


def test_rg_p04_03_maintenance_state_matrix_and_fail_closed_compat():
    def state(schema: int, maint: str, mig: str = "idle") -> Dict[str, Any]:
        return {
            "schema_version": schema,
            "maintenance_state": maint,
            "migration_state": mig,
        }

    ok = evaluate_compatibility(state(38, "normal"))
    assert ok["schema_compatible"] and ok["mutations_allowed"] and ok["ready"] and ok["read_available"]

    old = evaluate_compatibility(state(37, "normal"))
    assert old["schema_compatible"] is False and old["mutations_allowed"] is False
    assert old["read_available"] is False and old["ready"] is False
    future = evaluate_compatibility(state(39, "normal"))
    assert future["schema_compatible"] is True and future["mutations_allowed"] is True

    draining = evaluate_compatibility(state(38, "draining"))
    assert draining["mutations_allowed"] is False and draining["ready"] is False
    assert draining["read_available"] is True
    maint = evaluate_compatibility(state(38, "maintenance"))
    assert maint["mutations_allowed"] is False and maint["read_available"] is True
    migrating = evaluate_compatibility(state(38, "migrating", "migrating"))
    assert migrating["mutations_allowed"] is False and migrating["ready"] is False
    rec = evaluate_compatibility(state(38, "recovery_required", "recovery_required"))
    assert rec["mutations_allowed"] is False and rec["read_available"] is False
    assert "recovery_required" in (rec["readiness_reason"] or "")


def test_rg_p04_04_downgrade_only_38_to_37_and_cli_status_contract(monkeypatch, capsys):
    # Qualquer outro par é recusado antes de tocar o banco.
    with pytest.raises(DowngradeBlockedError):
        perform_guarded_schema_downgrade(
            None, current_version=37, target_version=36, down_sql="RETURN true;"
        )  # type: ignore[arg-type]
    # 39 -> 38 é agora um downgrade suportado (não deve levantar erro apenas por versão)
    # O erro viria apenas se o backend fosse None ou outros validadores falhassem
    # Não testamos o caminho feliz aqui pois requer banco real

    from open_notebook.cli import maintenance as cli_maint

    fake_backend = SimpleNamespace(
        query=lambda sql, *a, **k: {
            "SELECT version FROM _sbl_migrations ORDER BY version DESC LIMIT 1;": [{"version": 38}],
            "SELECT * FROM system_state;": [
                {"key": "maintenance", "state": "normal"},
                {"key": "migration", "state": "completed"},
                {"key": "policy", "version": 7},
            ],
        }.get(sql, []),
        reset_connection=lambda: None,
    )
    monkeypatch.setattr(cli_maint, "_backend", lambda: fake_backend)
    assert cli_maint.main(["status"]) == 0
    out = capsys.readouterr().out
    assert '"schema_version": 38' in out
    assert '"maintenance_state": "normal"' in out


# ---------------------------------------------------------------------------
# RG-P04-05/06 — Integridade canônica e exportação consistente (memória)
# ---------------------------------------------------------------------------
def test_rg_p04_05_integrity_states_legacy_mapping_and_manual_evidence():
    audit = AuditLogger(backend=None)
    rep = audit.integrity_report()
    assert rep["state"] == "verification_required"
    assert rep["legacy_chain_status"] == "unknown"
    assert rep["chain_status_version"] == "p0.4"

    v0 = audit.verify_chain_full(actor_id="user:manual")
    assert v0["valid"] is True and v0["last_seq"] == 0 and v0["tail_hash"] == "GENESIS"
    rep_intact = audit.integrity_report()
    assert rep_intact["state"] == "intact"
    assert rep_intact["legacy_chain_status"] == "intact"
    assert rep_intact["last_manual_verification"]["checked_at"] == v0["checked_at"]

    ev = audit.record(action="groups.update", resource_type="group", outcome="success")
    rep_stale = audit.integrity_report()
    assert rep_stale["state"] == "verification_required"
    # Evidência manual histórica/horário permanecem preservados mesmo após nova publicação.
    assert rep_stale["last_manual_verification"]["checked_at"] == v0["checked_at"]

    v1 = audit.verify_chain_full()
    assert v1["last_seq"] == 1 and v1["tail_hash"] == ev.event_hash
    assert audit.integrity_report()["state"] == "intact"

    # Matriz de precedência de chain_integrity_status.
    current = {"last_seq": 1, "last_event_id": ev.id, "tail_hash": ev.event_hash}
    outbox_ok = {"available": True, "pending_count": 0}
    outbox_pending = {"available": True, "pending_count": 2}
    outbox_down = {"available": False, "pending_count": None}
    assert (
        AuditLogger.chain_integrity_status({"valid": False}, outbox_ok, current_tail=current)
        == "compromised"
    )
    assert (
        AuditLogger.chain_integrity_status(
            {"valid": True, "last_seq": 1, "tail_hash": ev.event_hash},
            outbox_ok,
            current_tail=current,
            tail_error="erro",
        )
        == "unavailable"
    )
    assert (
        AuditLogger.chain_integrity_status(None, outbox_down, current_tail=current)
        == "unavailable"
    )
    assert (
        AuditLogger.chain_integrity_status(None, outbox_ok, current_tail=current)
        == "verification_required"
    )
    assert (
        AuditLogger.chain_integrity_status(
            {"valid": True, "last_seq": 0, "tail_hash": "GENESIS"},
            outbox_ok,
            current_tail=current,
        )
        == "verification_required"
    )
    assert (
        AuditLogger.chain_integrity_status(
            {"valid": True, "last_seq": 1, "last_event_id": ev.id, "tail_hash": ev.event_hash},
            outbox_pending,
            current_tail=current,
        )
        == "intact_with_pending"
    )
    assert (
        AuditLogger.chain_integrity_status(
            {"valid": True, "last_seq": 1, "last_event_id": ev.id, "tail_hash": ev.event_hash},
            outbox_ok,
            current_tail=current,
        )
        == "intact"
    )
    assert AuditLogger.legacy_chain_status("compromised") == "violated"
    assert AuditLogger.legacy_chain_status("verification_required") == "unknown"
    assert AuditLogger.legacy_chain_status("unavailable") == "unknown"


def test_rg_p04_06_export_snapshot_memory_boundary_filters_and_truncation():
    audit = AuditLogger(backend=None)
    assert audit.export_snapshot()["consistency"]["complete"] is True
    assert audit.export_snapshot()["consistency"]["snapshot"] == "memory_lock"
    a = audit.record(
        action="groups.create",
        resource_type="group",
        resource_id="group:a",
        outcome="success",
        actor_id="user:u1",
        timestamp_utc="2026-06-01T10:00:00.000000+00:00",
    )
    b = audit.record(
        action="users.update",
        resource_type="user",
        resource_id="user:u1",
        outcome="denied",
        actor_id="user:u2",
        timestamp_utc="2026-06-02T10:00:00.000000+00:00",
    )
    snap = audit.export_snapshot()
    assert snap["consistency"]["complete"] is True
    assert snap["consistency"]["boundary_seq"] == 2
    assert snap["consistency"]["boundary_event_id"] == b.id
    assert snap["consistency"]["boundary_tail_hash"] == b.event_hash
    assert snap["exported"] == 2 and snap["total_matched"] == 2
    assert [e.seq for e in snap["events"]] == [2, 1]  # padrão desc
    asc = audit.export_snapshot(order="asc")
    assert [e.seq for e in asc["events"]] == [1, 2]
    trunc = audit.export_snapshot(limit=1)
    assert trunc["truncated"] is True
    assert trunc["consistency"]["complete"] is False
    assert trunc["consistency"]["reason"] == "truncated_by_limit"
    assert trunc["exported"] == 1 and trunc["total_matched"] == 2
    filt = audit.export_snapshot(action="groups.create")
    assert filt["total_matched"] == 1 and filt["events"][0].id == a.id
    assert filt["consistency"]["complete"] is True
    assert filt["boundary_seq"] == 2  # fronteira é a cauda global no snapshot
    denied = audit.export_snapshot(actor_id="user:u2", outcome="denied")
    assert denied["total_matched"] == 1 and denied["events"][0].id == b.id
    ranged = audit.export_snapshot(since="2026-06-01T09:00", until="2026-06-01T11:00")
    assert ranged["total_matched"] == 1 and ranged["events"][0].id == a.id
    assert ranged["outbox_snapshot"]["available"] is True
    assert ranged["outbox_snapshot"]["pending_count"] == 0


def test_rg_p04_06_export_rbac_and_endpoint_contract(tmp_path: Path, monkeypatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="exp.sup", full_name="Export Sup", password="FraseExportSuperSegura2026!"
    )
    op = rt.auth.create_user(
        username="exp.reader",
        full_name="Export Reader",
        password="FraseExportReaderSegura2026!",
        actor_id=sup.id,
    )
    rt.pdp.add_role(
        Role(
            id="role:p04_audit_reader",
            name="Leitor de Auditoria",
            description="",
            permissions={PermissionCatalog.AUDIT_READ},
            applicable_scopes={ScopeType.SYSTEM},
        )
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op.id,
            role_id="role:p04_audit_reader",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    op_client = TestClient(create_bucketows_app(runtime=rt))
    op_headers = _login(op_client, "exp.reader", "FraseExportReaderSegura2026!")
    assert op_client.get("/api/v1/admin/audit", headers=op_headers).status_code == 200
    denied = op_client.get("/api/v1/admin/audit/export", headers=op_headers)
    assert denied.status_code == 403

    sup_client = TestClient(create_bucketows_app(runtime=rt))
    sup_headers = _login(sup_client, "exp.sup", "FraseExportSuperSegura2026!")
    # Gera evento real via mutação administrativa e aguarda reconciliação da outbox.
    created = sup_client.post(
        "/api/v1/admin/groups",
        json={"name": "Export Group", "description": "", "member_user_ids": []},
        headers=sup_headers,
    )
    assert created.status_code == 201, created.text
    export = sup_client.get("/api/v1/admin/audit/export", headers=sup_headers)
    assert export.status_code == 200, export.text
    body = export.json()
    assert body["chain_status_version"] == "p0.4"
    assert "legacy_chain_status" in body and "integrity_state" in body
    assert body["consistency"]["snapshot"] == "memory_lock"
    assert body["complete"] is True
    assert "boundary_seq" in body and "boundary_tail_hash" in body
    assert "outbox_snapshot" in body and "reference_time" in body
    assert body["exported"] == body["total_matched"] == len(body["events"])


# ---------------------------------------------------------------------------
# RG-P04-07/08 — Superadmin canônico e reconciler (unitário)
# ---------------------------------------------------------------------------
def test_rg_p04_07_superadmin_canonical_direct_group_status_and_numeric_ids():
    pdp = PolicyDecisionPoint(backend=None)
    # Papéis nativos padrão (incluindo role:superadmin) já são inicializados pelo PDP.
    assert pdp.roles.get("role:superadmin") is not None
    active = SimpleNamespace(id="user:123456", status=UserStatus.ACTIVE)
    blocked = SimpleNamespace(id="user:654321", status=UserStatus.BLOCKED)
    users = {active.id: active, blocked.id: blocked}
    pdp.set_user_lookup(users)
    pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=active.id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=active.id,
        ),
        actor_is_superadmin=True,
    )
    pdp.assign_role(
        RoleAssignment(
            subject_type="group",
            subject_id="user_group:g1",
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=active.id,
        ),
        actor_is_superadmin=True,
    )
    grp = Group(id="user_group:g1", name="G1", description="", member_user_ids={active.id, blocked.id})
    pdp.groups[grp.id] = grp
    assert pdp.is_superadmin(active.id) is True
    assert pdp.is_superadmin(blocked.id) is False
    assert pdp.active_superadmin_user_ids() == {active.id}
    # Sobrevivente direto ativo: exclusão do grupo superadmin é permitida (bug after_set=set()).
    assert pdp._active_superadmins_after_group_change(grp.id, after_members=set()) == {active.id}

    # PDP com superadmin sustentado APENAS pelo grupo: excluir/remover sem substituto bloqueia.
    pdp_group_only = PolicyDecisionPoint(backend=None)
    pdp_group_only.set_user_lookup(users)
    pdp_group_only.groups[grp.id] = grp
    pdp_group_only.assign_role(
        RoleAssignment(
            subject_type="group",
            subject_id=grp.id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=active.id,
        ),
        actor_is_superadmin=True,
    )
    assert pdp_group_only.is_superadmin(active.id) is True
    assert pdp_group_only.active_superadmin_user_ids() == {active.id}
    assert pdp_group_only._active_superadmins_after_group_change(grp.id, after_members=set()) == set()
    assert pdp_group_only._active_superadmins_after_group_change(
        grp.id, after_members={active.id}
    ) == {active.id}
    with pytest.raises(PermissionError):
        pdp_group_only.authorize_group_change(
            active.id,
            group_id=grp.id,
            before_members={active.id},
            after_members=set(),
            is_delete=True,
        )
    # Atualização (PATCH) mantendo o membro ativo superadmin é permitida.
    pdp_group_only.authorize_group_change(
        active.id,
        group_id=grp.id,
        before_members={active.id},
        after_members={active.id},
        is_delete=False,
    )


def test_rg_p04_07_lookup_failure_is_fail_closed_for_superadmin_checks():
    class FailingLookup(dict):
        def values(self):
            raise RuntimeError("lookup indisponível")

    pdp = PolicyDecisionPoint(backend=None)
    pdp.set_user_lookup(FailingLookup())
    pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id="user:failclosed",
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by="user:failclosed",
        ),
        actor_is_superadmin=True,
    )
    assert pdp.is_superadmin("user:failclosed") is False
    assert pdp.active_superadmin_user_ids() == set()


def test_rg_p04_01_policy_guard_sql_is_fail_closed_and_outbox_params_unique():
    import inspect

    from open_notebook.auth.service import AuthService

    guard_src = inspect.getsource(PolicyDecisionPoint._append_policy_guard)
    assert "array::len($policy_state) != 1" in guard_src
    assert "array::len($maintenance_state) != 1" in guard_src
    assert '"?? \\"normal\\""' not in guard_src
    stmts: list[str] = []
    params: Dict[str, Any] = {}
    AuthService._append_policy_outbox(
        stmts, params, action="users.create", resource_type="user", resource_id="user:1", actor_id="user:a"
    )
    AuthService._append_policy_outbox(
        stmts, params, action="roles.assign", resource_type="system", resource_id="system", actor_id="user:a"
    )
    assert len(stmts) == 2 and stmts[0] != stmts[1]
    assert len([k for k in params if k.startswith("outbox_rid_")]) == 2
    assert len([k for k in params if k.startswith("outbox_data_")]) == 2


def test_rg_p04_01_create_user_requires_roles_assign_and_is_atomic(tmp_path: Path, monkeypatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="cu.sup", full_name="CU Sup", password="FraseCriacaoSuperSegura2026!"
    )
    op = rt.auth.create_user(
        username="cu.op",
        full_name="CU Op",
        password="FraseCriacaoOperador2026!",
        actor_id=sup.id,
    )
    rt.pdp.add_role(
        Role(
            id="role:only_users_create",
            name="Criador sem atribuir",
            description="",
            permissions={PermissionCatalog.USERS_CREATE},
            applicable_scopes={ScopeType.SYSTEM},
        )
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op.id,
            role_id="role:only_users_create",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    op_client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(op_client, "cu.op", "FraseCriacaoOperador2026!")

    forbidden_name = "cu.semrole"
    denied = op_client.post(
        "/api/v1/admin/users",
        json={
            "username": forbidden_name,
            "full_name": "Sem Papel",
            "password": "FraseCriacaoUsuario2026!",
            "role_ids": ["role:reader"],
        },
        headers=headers,
    )
    assert denied.status_code == 403
    assert not any(u.username == forbidden_name for u in rt.auth.users.values())

    ok = op_client.post(
        "/api/v1/admin/users",
        json={
            "username": "cu.sempapeis",
            "full_name": "Sem Papeis",
            "password": "FraseCriacaoUsuario2026!",
            "role_ids": [],
        },
        headers=headers,
    )
    assert ok.status_code == 201, ok.text

    sup_client = TestClient(create_bucketows_app(runtime=rt))
    sup_headers = _login(sup_client, "cu.sup", "FraseCriacaoSuperSegura2026!")
    invalid = sup_client.post(
        "/api/v1/admin/users",
        json={
            "username": "cu.invalido",
            "full_name": "Papel Invalido",
            "password": "FraseCriacaoUsuario2026!",
            "role_ids": ["role:nao_existe"],
        },
        headers=sup_headers,
    )
    assert invalid.status_code in (400, 403, 409)
    assert not any(u.username == "cu.invalido" for u in rt.auth.users.values())


def test_rg_p04_08_reconciler_background_stop_cooperative_and_no_thread_cancel():
    events: List[str] = []

    class FakeAudit:
        _backend = object()  # simula backend presente

        def __init__(self) -> None:
            self._outbox_last_reconciliation_error = None

        def drain_outbox(self, limit: int = 200, *, owner: str = "", stop_requested=None) -> int:
            events.append("drain")
            assert callable(stop_requested)
            assert limit >= 1
            return 0

    async def scenario() -> None:
        rec = AuditOutboxReconciler(FakeAudit(), interval_seconds=5.0, owner="test")  # type: ignore[arg-type]
        rec.start()
        assert rec._task is not None and not rec._task.done()
        # primeiro ciclo roda em background (não drenou sincronamente no start)
        assert events == []
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and rec.last_run_at is None:
            await asyncio.sleep(0.02)
        assert rec.last_run_at is not None
        assert rec._stop_thread.is_set() is False
        await rec.stop(timeout=3.0)
        assert rec._task is None
        assert rec._stop_thread.is_set() is True
        await rec.stop()  # idempotente
        # backend ausente: start é no-op
        rec_mem = AuditOutboxReconciler(AuditLogger(backend=None))
        rec_mem.start()
        assert rec_mem._task is None

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# RG-P04-09..13 — Runtime, middleware, status, storage e contratos
# ---------------------------------------------------------------------------
def test_rg_p04_09_liveness_readiness_and_maintenance_middleware(tmp_path: Path, monkeypatch):
    rt = _runtime(tmp_path, monkeypatch)
    client = TestClient(create_bucketows_app(runtime=rt))
    live = client.get("/health/live")
    assert live.status_code == 200 and live.json()["liveness"] == "alive"
    ready = client.get("/health/ready")
    assert ready.status_code == 200 and ready.json()["ready"] is True
    assert client.get("/health").status_code == 200  # compatibilidade liveness

    # Runtime pronto com backend presente mas manutenção bloqueando mutações.
    rt.backend = object()  # type: ignore[assignment]
    monkeypatch.setattr(rt, "mutations_allowed", lambda: False)
    monkeypatch.setattr(rt, "is_backup_quiesce_active", lambda: False)

    class _FakeReady:
        pass

    monkeypatch.setattr(
        rt,
        "readiness_status",
        lambda: {
            "status": "not_ready",
            "ready": False,
            "liveness": "alive",
            "read_available": True,
            "mutations_allowed": False,
            "schema_compatible": True,
            "maintenance_state": "maintenance",
            "reason": "Manutenção",
        },
    )
    ready_blocked = client.get("/health/ready")
    assert ready_blocked.status_code == 503
    assert ready_blocked.json()["ready"] is False
    assert ready_blocked.json()["liveness"] == "alive"
    assert client.get("/health/live").status_code == 200

    blocked = client.post(
        "/api/v1/admin/groups",
        json={"name": "X", "description": "", "member_user_ids": []},
        headers={"Origin": "http://testserver"},
    )
    assert blocked.status_code == 503
    assert blocked.headers.get("Retry-After") == "5"
    assert blocked.json().get("code") == "MAINTENANCE_MODE"
    # Login continua permitido durante manutenção (rota segura).
    sup = rt.auth.bootstrap_superadmin(
        username="maint.sup", full_name="Maint Sup", password="FraseManutencaoSegura2026!"
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "maint.sup", "password": "FraseManutencaoSegura2026!"},
    )
    assert login.status_code == 200, login.text
    assert sup.id


def test_rg_p04_10_11_user_status_service_accounts_and_storage_areas(tmp_path: Path, monkeypatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="p04.sup", full_name="P04 Sup", password="FraseP04SuperAdmin2026!"
    )
    other = rt.auth.create_user(
        username="p04.user",
        full_name="P04 User",
        password="FraseP04UsuarioSegura2026!",
        actor_id=sup.id,
    )
    # Último superadmin não pode ser bloqueado; retorno do status é a linha atualizada.
    with pytest.raises(ValueError):
        rt.auth.set_user_status(
            sup.id,
            UserStatus.BLOCKED,
            actor_id=sup.id,
            required_permission=PermissionCatalog.USERS_DISABLE,
        )
    updated = rt.auth.set_user_status(
        other.id,
        UserStatus.BLOCKED,
        actor_id=sup.id,
        required_permission=PermissionCatalog.USERS_DISABLE,
    )
    assert updated.id == other.id and updated.status == UserStatus.BLOCKED
    assert rt.auth.users.get(other.id).status == UserStatus.BLOCKED

    svc, raw, tok = rt.auth.create_service_token(
        name="p04-svc",
        scopes={PermissionCatalog.AI_SEARCH},
        library_ids=set(),
        created_by=sup.id,
    )
    assert raw.startswith("bkt_") and tok.prefix == raw[:12]
    assert rt.auth.service_accounts.get(svc.id).active is True
    updated_svc = rt.auth.update_service_account(
        svc.id,
        actor_id=sup.id,
        active=False,
    )
    assert updated_svc.active is False
    assert rt.auth.revoke_service_account(svc.id, actor_id=sup.id) == 0

    # Storage API default: derivatives/extracted/transcripts/previews não exigem W_OK.
    assert rt.storage.writable_areas == ("originals", "quarantine", "tmp", "exports")
    custom = VaultStorage(
        root=str(tmp_path / "vault_custom"),
        writable_areas=("originals", "tmp"),
    )
    assert custom.writable_areas == ("originals", "tmp")
    with pytest.raises(ValueError):
        VaultStorage(root=str(tmp_path / "vault_bad"), writable_areas=("invalida",))
    monkeypatch.setenv("BUCKETOWS_STORAGE_WRITABLE_AREAS", "originals,tmp")
    env_storage = VaultStorage(root=str(tmp_path / "vault_env"))
    assert env_storage.writable_areas == ("originals", "tmp")
    report = custom.storage_report(include_logical=False)
    areas = {a["area"]: a for a in report["areas"]}
    assert areas["originals"]["writable"] is True
    assert areas["derivatives"]["writable"] is False
    assert areas["previews"]["writable"] is False


def test_rg_p04_12_outbox_dedup_claim_and_retry_sql_guards():
    # Construção de SQL/contrato: claim revalida backoff/lease e dedup preserva published_at.
    import inspect

    src = inspect.getsource(AuditLogger._publish_outbox_row)
    assert "next_attempt_at = NONE OR next_attempt_at <= time::now()" in src
    assert "locked_until = NONE OR locked_until <= time::now()" in src
    assert 'THROW "OUTBOX_NOT_CLAIMED"' in src
    assert "dedup_published_at" in src and "processed_at = time::now()" in src
    drain_src = inspect.getsource(AuditLogger.drain_outbox)
    assert "stop_requested()" in drain_src
    assert "self._outbox_last_reconciliation_error = None" in drain_src
    outbox_src = inspect.getsource(AuditLogger.outbox_status)
    assert 'status["available"] = False' in outbox_src
    assert "publication_state" in outbox_src
    # Reconciler.stop não cancela a task; aguarda com shield/timeout e sinaliza thread.
    stop_src = inspect.getsource(AuditOutboxReconciler.stop)
    assert "asyncio.shield(task)" in stop_src and "cancel()" not in stop_src
    assert "_stop_thread.set()" in stop_src


def test_rg_p04_14_runtime_binding_isolated_between_app_instances(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    rt_a = _runtime(tmp_path / "a", monkeypatch)
    rt_b = _runtime(tmp_path / "b", monkeypatch)
    rt_a.auth.bootstrap_superadmin(
        username="bind.a", full_name="Bind A", password="FraseBindAdminASegura2026!"
    )
    rt_b.auth.bootstrap_superadmin(
        username="bind.b", full_name="Bind B", password="FraseBindAdminBSegura2026!"
    )
    # A criação do segundo app chama set_runtime(rt_b) por compatibilidade; cada instância
    # deve continuar vinculada ao SEU runtime (middleware, dependências e CSRF).
    client_a = TestClient(create_bucketows_app(runtime=rt_a))
    client_b = TestClient(create_bucketows_app(runtime=rt_b))

    ok_a = client_a.post(
        "/api/v1/auth/login",
        json={"username": "bind.a", "password": "FraseBindAdminASegura2026!"},
    )
    assert ok_a.status_code == 200, ok_a.text
    cross_a = client_a.post(
        "/api/v1/auth/login",
        json={"username": "bind.b", "password": "FraseBindAdminBSegura2026!"},
    )
    assert cross_a.status_code != 200

    ok_b = client_b.post(
        "/api/v1/auth/login",
        json={"username": "bind.b", "password": "FraseBindAdminBSegura2026!"},
    )
    assert ok_b.status_code == 200, ok_b.text
    cross_b = client_b.post(
        "/api/v1/auth/login",
        json={"username": "bind.a", "password": "FraseBindAdminASegura2026!"},
    )
    assert cross_b.status_code != 200


def test_rg_p04_13_worker_storage_startup_and_health_probes_contract():
    # Workers declaram áreas graváveis por processo e bloqueio de manutenção no loop.
    import commands.bucketows_worker as bw
    import commands.transcriber_worker as tw

    src_w = Path(bw.__file__).read_text(encoding="utf-8")
    src_t = Path(tw.__file__).read_text(encoding="utf-8")
    assert "_mutations_blocked_by_maintenance" in src_w
    assert "_mutations_blocked_by_maintenance" in src_t
    assert "assert_schema_compatible_for_startup" in src_w
    assert "assert_schema_compatible_for_startup" in src_t
    # /system/health expõe outbox indisponível sem transformar pendência em zero.
    from open_notebook.admin_health import aggregate_status
    from open_notebook.security.audit import AuditLogger

    audit = AuditLogger(backend=None)
    status = audit.outbox_status()
    assert status["available"] is True and status["pending_count"] == 0
    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "unknown"}}) == "available"
