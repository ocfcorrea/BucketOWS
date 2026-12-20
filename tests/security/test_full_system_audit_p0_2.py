"""Regressões FULL-SYSTEM-AUDIT-01-P0.2 — apontamentos CodeRabbit do PR #23."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.admin_health import (
    aggregate_status,
    probe_backup,
    probe_ollama,
    probe_workers,
)
from open_notebook.auth.models import (
    PermissionCatalog,
    ResourcePermissionRule,
    Role,
    RoleAssignment,
    ScopeType,
    UserStatus,
)
from open_notebook.auth.rbac import PolicyDecisionPoint, build_default_roles
from open_notebook.security.audit import AuditLogger, parse_utc_datetime
from open_notebook.vault.library import Document, DocumentStatus, LibraryKind
from open_notebook.vault.quarantine import QuarantinePipeline, QuarantineStatus
from open_notebook.vault.storage import IntegrityMismatchError, StorageQuotaError


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    return rt


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


def _assign(rt: BucketOWSRuntime, user_id: str, role_id: str, scope_type=ScopeType.SYSTEM, scope_id="system") -> RoleAssignment:
    return rt.pdp.assign_role(
        RoleAssignment(subject_type="user", subject_id=user_id, role_id=role_id, scope_type=scope_type, scope_id=scope_id),
        actor_is_superadmin=True,
    )


def _custom_role(rt: BucketOWSRuntime, role_id: str, perms: set[str]) -> None:
    rt.pdp.add_role(
        Role(
            id=role_id,
            name=role_id,
            description="papel de teste",
            permissions=perms,
            applicable_scopes={ScopeType.SYSTEM, ScopeType.LIBRARY},
        )
    )


# --------------------------------------------------------------------------
# P0 — Hierarquia administrativa e grupos (inclui escalonamento de privilégios)
# --------------------------------------------------------------------------
def test_delegated_group_admin_cannot_escalate_or_tamper_privileged_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_grp2", full_name="Sup Grp2", password="FraseSuperGrupoSegura2026!")
    op = rt.auth.create_user(username="op_grp", full_name="Operador Grupo", password="FraseDeOperacaoSuperSegura2026!", actor_id=sup.id)
    _custom_role(rt, "role:custom_group_admin", {PermissionCatalog.USERS_READ, PermissionCatalog.USERS_UPDATE})
    _assign(rt, op.id, "role:custom_group_admin")
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "op_grp", "FraseDeOperacaoSuperSegura2026!")

    # Grupo privilegiado (role:superadmin@system) criado pelo superadmin (cliente próprio: CSRF ligado à sessão)
    sup_client = TestClient(create_bucketows_app(runtime=rt))
    sup_headers = _login(sup_client, "sup_grp2", "FraseSuperGrupoSegura2026!")
    privileged = sup_client.post(
        "/api/v1/admin/groups",
        json={"name": "Admins", "description": "", "member_user_ids": []},
        headers=sup_headers,
    ).json()
    assert "id" in privileged, privileged
    rt.pdp.assign_role(
        RoleAssignment(subject_type="group", subject_id=privileged["id"], role_id="role:superadmin", scope_type=ScopeType.SYSTEM, scope_id="system"),
        actor_is_superadmin=True,
    )

    # Operador tenta incluir a si mesmo no grupo privilegiado → 403, sem alteração
    escalate = client.patch(
        f"/api/v1/admin/groups/{privileged['id']}",
        json={"member_user_ids": [op.id]},
        headers=headers,
    )
    assert escalate.status_code == 403, escalate.text
    assert op.id not in rt.pdp.groups[privileged["id"]].member_user_ids
    assert not rt.pdp.is_superadmin(op.id)

    # Operador tenta excluir o grupo privilegiado → 403, grupo e atribuição preservados
    delete_priv = client.delete(f"/api/v1/admin/groups/{privileged['id']}", headers=headers)
    assert delete_priv.status_code == 403
    assert privileged["id"] in rt.pdp.groups
    assert any(a.subject_id == privileged["id"] for a in rt.pdp.assignments)

    # Grupo comum continua administrável pelo operador delegado
    created = client.post(
        "/api/v1/admin/groups",
        json={"name": "Equipe Comum", "description": "", "member_user_ids": []},
        headers=headers,
    )
    assert created.status_code == 201, created.text
    gid = created.json()["id"]
    normal_user = rt.auth.create_user(username="membro_comum", full_name="Membro Comum", password="FraseDeMembroSuperSegura2026!", actor_id=sup.id)
    upd = client.patch(
        f"/api/v1/admin/groups/{gid}",
        json={"name": "Equipe Atualizada", "description": "ok", "member_user_ids": [normal_user.id]},
        headers=headers,
    )
    assert upd.status_code == 200, upd.text
    assert upd.json()["version"] == 2
    assert normal_user.id in upd.json()["member_user_ids"]
    deleted = client.delete(f"/api/v1/admin/groups/{gid}", headers=headers)
    assert deleted.status_code == 200, deleted.text


def _login_super(rt: BucketOWSRuntime, username: str, password: str) -> dict[str, str]:
    c = TestClient(create_bucketows_app(runtime=rt))
    return _login(c, username, password)


def test_group_granting_permission_above_operator_is_blocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_grp3", full_name="Sup Grp3", password="FraseSuperGrupo3Segura2026!")
    op = rt.auth.create_user(username="op_grp3", full_name="Operador 3", password="FraseDeOperacao3SuperSegura2026!", actor_id=sup.id)
    _custom_role(rt, "role:custom_g3", {PermissionCatalog.USERS_READ, PermissionCatalog.USERS_UPDATE})
    _assign(rt, op.id, "role:custom_g3")
    _custom_role(rt, "role:reader_only", {PermissionCatalog.DOCUMENTS_READ, PermissionCatalog.LIBRARIES_READ})
    group = client_create_group(rt, "Grupo Leitores")
    rt.pdp.assign_role(
        RoleAssignment(subject_type="group", subject_id=group["id"], role_id="role:reader_only", scope_type=ScopeType.SYSTEM, scope_id="system"),
        actor_is_superadmin=True,
    )
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "op_grp3", "FraseDeOperacao3SuperSegura2026!")
    denied = c.patch(
        f"/api/v1/admin/groups/{group['id']}",
        json={"member_user_ids": [op.id]},
        headers=h,
    )
    # Operador não possui documents.read → não pode se incluir em grupo que concede essa permissão
    assert denied.status_code == 403, denied.text


def client_create_group(rt: BucketOWSRuntime, name: str) -> dict:
    # Cria via API como superadmin
    sup_client = TestClient(create_bucketows_app(runtime=rt))
    sup_user = next(u for u in rt.auth.users.values() if rt.pdp.is_superadmin(u.id))
    h = _login(sup_client, sup_user.username, "FraseSuperGrupo3Segura2026!")
    resp = sup_client.post("/api/v1/admin/groups", json={"name": name, "description": "", "member_user_ids": []}, headers=h)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_group_optimistic_concurrency_returns_409(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_grp4", full_name="Sup Grp4", password="FraseSuperGrupo4Segura2026!")
    u1 = rt.auth.create_user(username="conv_u1", full_name="Conv U1", password="FraseConvencaoSuperSegura2026!", actor_id=sup.id)
    u2 = rt.auth.create_user(username="conv_u2", full_name="Conv U2", password="FraseConvencao2SuperSegura2026!", actor_id=sup.id)
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "sup_grp4", "FraseSuperGrupo4Segura2026!")
    g = c.post("/api/v1/admin/groups", json={"name": "Time", "description": "", "member_user_ids": []}, headers=h).json()
    gid = g["id"]
    # Admin A atualiza (v1 → v2) adicionando u1
    a = c.patch(f"/api/v1/admin/groups/{gid}", json={"member_user_ids": [u1.id], "expected_version": 1}, headers=h)
    assert a.status_code == 200 and a.json()["version"] == 2
    # Admin B com formulário antigo (v1) tenta salvar membros antigos (inclui só u2) → 409
    b = c.patch(
        f"/api/v1/admin/groups/{gid}",
        json={"name": "Time B", "member_user_ids": [u2.id], "expected_version": 1},
        headers=h,
    )
    assert b.status_code == 409, b.text
    assert rt.pdp.groups[gid].member_user_ids == {u1.id}
    assert rt.pdp.groups[gid].name == "Time"
    # Mesmo sem expected_version, membros esperados divergentes → 409
    c2 = c.patch(
        f"/api/v1/admin/groups/{gid}",
        json={"name": "Time C", "expected_member_user_ids": []},
        headers=h,
    )
    assert c2.status_code == 409


# --------------------------------------------------------------------------
# P0 — Último superadmin ativo
# --------------------------------------------------------------------------
def test_last_active_superadmin_protected_when_other_is_deactivated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    a = rt.auth.bootstrap_superadmin(username="sup_active_a", full_name="Super A", password="FraseSuperAdminASegura2026!")
    b = rt.auth.bootstrap_superadmin(username="super_b", full_name="Super B", password="FraseSuperAdminBSegura2026!") if False else None
    # Cria B como superadmin via atribuição direta
    b = rt.auth.create_user(username="super_b", full_name="Super B", password="FraseSuperAdminBSegura2026!", actor_id=a.id)
    b_assn = _assign(rt, b.id, "role:superadmin")
    a_assn = next(x for x in rt.pdp.assignments if x.subject_id == a.id and x.role_id == "role:superadmin")
    # A desativa B (permitido, pois A está ativo)
    rt.auth.set_user_status(b.id, UserStatus.INACTIVE, actor_id=a.id)
    # A tenta revogar a própria atribuição superadmin: B está inativo → deve ser bloqueado
    with pytest.raises(PermissionError):
        rt.pdp.revoke_assignment(
            a_assn.id,
            actor_id=a.id,
            actor_is_superadmin=True,
        )
    assert rt.pdp.is_superadmin(a.id)
    # Reativar B permite revogar A
    rt.auth.set_user_status(b.id, UserStatus.ACTIVE, actor_id=a.id)
    rt.pdp.revoke_assignment(a_assn.id, actor_id=a.id, actor_is_superadmin=True)
    assert not rt.pdp.is_superadmin(a.id)
    assert rt.pdp.is_superadmin(b.id)
    del b_assn


def test_group_superadmin_last_member_and_group_deletion_protected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_grp5", full_name="Sup Grp5", password="FraseSuperGrupo5Segura2026!")
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "sup_grp5", "FraseSuperGrupo5Segura2026!")
    g = c.post("/api/v1/admin/groups", json={"name": "Só Admins", "description": "", "member_user_ids": [sup.id]}, headers=h).json()
    rt.pdp.assign_role(
        RoleAssignment(subject_type="group", subject_id=g["id"], role_id="role:superadmin", scope_type=ScopeType.SYSTEM, scope_id="system"),
        actor_is_superadmin=True,
    )
    # Remove a atribuição direta para que o superadmin dependa apenas do grupo
    for assn in list(rt.pdp.assignments):
        if assn.subject_type == "user" and assn.subject_id == sup.id and assn.role_id == "role:superadmin":
            rt.pdp.assignments.remove_by_id(assn.id)
    assert rt.pdp.is_superadmin(sup.id)
    # Remover o último membro ativo do grupo que sustenta o único superadmin ativo → 403
    rem = c.patch(f"/api/v1/admin/groups/{g['id']}", json={"member_user_ids": []}, headers=h)
    assert rem.status_code == 403, rem.text
    # Excluir o grupo que sustenta o único superadmin → 403
    dele = c.delete(f"/api/v1/admin/groups/{g['id']}", headers=h)
    assert dele.status_code == 403, dele.text
    assert g["id"] in rt.pdp.groups


# --------------------------------------------------------------------------
# P0 — Revogação de regras de negação (elevação indireta)
# --------------------------------------------------------------------------
def test_removing_deny_rule_requires_same_authority_as_grant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_rule", full_name="Sup Rule", password="FraseRegraSuperSegura2026!")
    lib = rt.library.create_library(actor_id=sup.id, name="Lib Regras", kind=LibraryKind.PRIVATE)
    op = rt.auth.create_user(username="op_rule", full_name="Operador Regra", password="FraseDeRegrasSuperSegura2026!", actor_id=sup.id)
    _custom_role(rt, "role:custom_rule_mgr", {PermissionCatalog.PERMISSIONS_MANAGE, PermissionCatalog.ROLES_READ})
    _custom_role(rt, "role:reader_sim", {PermissionCatalog.DOCUMENTS_READ, PermissionCatalog.LIBRARIES_READ})
    _assign(rt, op.id, "role:custom_rule_mgr")
    _assign(rt, op.id, "role:reader_sim", ScopeType.LIBRARY, lib.id)
    # Regra deny de documents.read para o operador neste recurso (criada pelo superadmin)
    rule = rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="user",
            subject_id=op.id,
            scope_type=ScopeType.LIBRARY,
            scope_id=lib.id,
            permission=PermissionCatalog.DOCUMENTS_READ,
            effect="deny",
            granted_by=sup.id,
        ),
        actor_id=sup.id,
        resource=rt.library.library_node(lib.id),
    )
    # Antes da remoção: negado
    assert not rt.pdp.evaluate(op.id, PermissionCatalog.DOCUMENTS_READ, rt.library.library_node(lib.id)).allowed
    # Operador tenta remover a própria negativa via API → 403 (restauraria permissão que não possui fora da regra)
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "op_rule", "FraseDeRegrasSuperSegura2026!")
    denied = c.delete(f"/api/v1/admin/permissions/rules/{rule.id}", headers=h)
    assert denied.status_code == 403, denied.text
    # Regra permanece e continua negando
    assert any(r.id == rule.id for r in rt.pdp.rules)
    assert not rt.pdp.evaluate(op.id, PermissionCatalog.DOCUMENTS_READ, rt.library.library_node(lib.id)).allowed
    # Superadmin pode remover (cliente/sessão próprios)
    sup_c = TestClient(create_bucketows_app(runtime=rt))
    hs = _login(sup_c, "sup_rule", "FraseRegraSuperSegura2026!")
    ok = sup_c.delete(f"/api/v1/admin/permissions/rules/{rule.id}", headers=hs)
    assert ok.status_code == 200, ok.text


# --------------------------------------------------------------------------
# P0 — Migração de permissões dos papéis nativos persistidos
# --------------------------------------------------------------------------
class _FakeRoleBackend:
    def __init__(self, roles: dict[str, dict]):
        self.data = dict(roles)
        self.upserts: list[str] = []
        self.transactions: list[tuple[str, dict]] = []

    def run_transaction(self, sql, params=None):
        params = params or {}
        self.transactions.append((sql, params))
        for key, value in list(params.items()):
            if not key.startswith("rid_"):
                continue
            suffix = key[4:]
            data_key = f"data_{suffix}"
            if data_key not in params:
                continue
            rid = str(value)
            row = dict(params[data_key])
            row.setdefault("id", rid)
            self.data[rid] = row
            self.upserts.append(rid)
        return [{"status": "ok"}]

    def get_by_id(self, record_id, *, table=None):
        key = str(record_id)
        return self.data.get(key) or self.data.get(key.replace("role:", ""))

    def upsert_model(self, table, record_id, model):
        self.upserts.append(str(record_id))
        self.data[str(record_id)] = model.model_dump(mode="python")

    def list_table(self, table, order_by=None):
        return list(self.data.values())

    def query(self, sql, params=None):
        return []

    def query_with_retry(self, sql, params=None, **kw):
        return []

    def find_one(self, table, field, value, target_table=None):
        return None


def test_native_role_migration_adds_new_permission_without_touching_custom_roles():
    old_super = build_default_roles()["role:superadmin"].model_dump(mode="python")
    old_super["permissions"] = set(old_super["permissions"]) - {PermissionCatalog.API_TOKENS_READ}
    old_super["version"] = 1
    old_auditor = build_default_roles()["role:auditor"].model_dump(mode="python")
    custom = {
        "id": "role:custom_x",
        "name": "Custom X",
        "description": "custom",
        "is_system_role": False,
        "is_protected": False,
        "permissions": {PermissionCatalog.LIBRARIES_READ},
        "applicable_scopes": {ScopeType.LIBRARY},
        "version": 1,
    }
    backend = _FakeRoleBackend({
        "role:superadmin": old_super,
        "role:auditor": old_auditor,
        "role:custom_x": custom,
    })
    pdp = PolicyDecisionPoint(backend=backend)  # type: ignore[arg-type]
    migrated_super = pdp.roles["role:superadmin"]
    assert PermissionCatalog.API_TOKENS_READ in migrated_super.permissions
    assert migrated_super.version == 2
    # Papéis nativos que não recebem a permissão no catálogo oficial permanecem inalterados
    assert PermissionCatalog.API_TOKENS_READ not in pdp.roles["role:auditor"].permissions
    # Papel personalizado não recebe permissão nova
    assert PermissionCatalog.API_TOKENS_READ not in pdp.roles["role:custom_x"].permissions
    assert pdp.roles["role:custom_x"].version == 1
    assert any("role:superadmin" in k for k in backend.upserts)
    # Sementeira/migração de papéis nativos é transacional com revisão de política + epoch.
    assert backend.transactions
    guard_sql, guard_params = backend.transactions[0]
    assert "system_state:policy" in guard_sql
    assert "system_setting:permission_epoch" in guard_sql
    assert "BEGIN TRANSACTION;" in guard_sql and "COMMIT TRANSACTION;" in guard_sql
    assert any("role:superadmin" in str(v) for v in guard_params.values())


# --------------------------------------------------------------------------
# P0 — Armazenamento: área ausente não é declarada disponível
# --------------------------------------------------------------------------
def test_storage_area_removed_after_layout_is_reported_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    q_dir = rt.storage.subdir("quarantine")
    assert q_dir.is_dir()
    q_dir.rmdir()
    status = rt.storage.check_area_disk_status("quarantine")
    assert status.available is False
    assert status.level == "critical"
    assert "ausente" in (status.error or "").lower()
    with pytest.raises(StorageQuotaError):
        rt.storage.assert_writable(area="quarantine")
    report = rt.storage.storage_report(include_logical=False)
    assert "quarantine" in report["unavailable_areas"]
    assert any(a["area"] == "quarantine" and not a["available"] for a in report["areas"])
    # filesystem_report não deve usar o filesystem do pai para a área ausente
    assert all("quarantine" not in fs.areas for fs in rt.storage.filesystem_report())


# --------------------------------------------------------------------------
# P1 — Saúde operacional
# --------------------------------------------------------------------------
def test_probe_workers_uses_running_only_and_reference_after_query():
    base = datetime(2028, 2, 29, 12, 0, 0, tzinfo=timezone.utc)

    class ControlledClock:
        def __init__(self, start: datetime) -> None:
            self.current = start

        def now(self) -> datetime:
            return self.current

    class FakeQueue:
        def __init__(self, *, clock: ControlledClock, lease_delta, advance):
            self.calls = []
            self.clock = clock
            self.lease_delta = lease_delta
            self.advance = advance

        def list_running_jobs(self):
            self.calls.append("list_running_jobs")
            # O relógio avança DENTRO da consulta: o probe deve usar o instante posterior.
            self.clock.current = self.clock.current + self.advance
            return [
                SimpleNamespace(
                    job_type="ingest_document",
                    status=SimpleNamespace(value="running"),
                    lease_until=base + self.lease_delta,
                    updated_at=base,
                )
            ]

        def list_jobs(self, **kwargs):
            raise AssertionError("probe não deve carregar todo o histórico da fila")

    # Controle: lease ainda vigente após o avanço do relógio -> available
    clock_ok = ControlledClock(base)
    q_ok = FakeQueue(clock=clock_ok, lease_delta=timedelta(hours=1), advance=timedelta(minutes=1))
    res_ok = probe_workers(SimpleNamespace(queue=q_ok), now_fn=clock_ok.now)
    assert q_ok.calls == ["list_running_jobs"]
    assert res_ok["worker"]["status"] == "available"
    assert res_ok["transcriber"]["status"] == "unknown"
    assert "checked_at" in res_ok["worker"] and "checked_at" in res_ok["transcriber"]

    # Expiração durante a consulta: lease vence após o avanço -> degraded
    clock_exp = ControlledClock(base)
    q_exp = FakeQueue(clock=clock_exp, lease_delta=timedelta(seconds=30), advance=timedelta(minutes=1))
    res_exp = probe_workers(SimpleNamespace(queue=q_exp), now_fn=clock_exp.now)
    assert res_exp["worker"]["status"] == "degraded"
    assert res_exp["worker"]["running_with_fresh_heartbeat"] == 0


def test_probe_backup_reports_repo_unavailable_even_with_recent_snapshot():
    class FakeBackup:
        def evaluate_backup_health(self, max_age_hours=36):
            return {
                "backup_enabled": True,
                "repository_available": False,
                "backup_stale": False,
                "latest_attempt_failed": False,
            }

    res = probe_backup(SimpleNamespace(backup=FakeBackup()))
    assert res["status"] == "unavailable"
    assert "restic" in res["detail"].lower() or "repositório" in res["detail"].lower()


def test_probe_ollama_invalid_json_is_degraded(monkeypatch: pytest.MonkeyPatch):
    class FakeResp:
        status_code = 200

        def json(self):
            raise ValueError("not json")

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url):
            return FakeResp()

    monkeypatch.setattr("httpx.AsyncClient", FakeClient)
    res = asyncio.run(probe_ollama(base_url="http://ollama.test"))
    assert res["status"] == "degraded"

    class ValidResp:
        status_code = 200

        def json(self):
            return {"models": []}

    class ValidClient(FakeClient):
        async def get(self, url):
            return ValidResp()

    monkeypatch.setattr("httpx.AsyncClient", ValidClient)
    ok = asyncio.run(probe_ollama(base_url="http://ollama.test"))
    assert ok["status"] == "available" and ok["models_count"] == 0

    class EmptyObjectResp:
        status_code = 200

        def json(self):
            return {}

    class EmptyObjectClient(FakeClient):
        async def get(self, url):
            return EmptyObjectResp()

    monkeypatch.setattr("httpx.AsyncClient", EmptyObjectClient)
    empty = asyncio.run(probe_ollama(base_url="http://ollama.test"))
    assert empty["status"] == "degraded"


def test_health_endpoint_returns_probes_even_when_counts_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    rt.auth.bootstrap_superadmin(username="sup_hc", full_name="Sup HC", password="FraseHealthCountSegura2026!")
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "sup_hc", "FraseHealthCountSegura2026!")

    def boom():
        raise RuntimeError("banco fora")

    monkeypatch.setattr(rt.queue, "count_jobs_by_status", boom)
    resp = c.get("/api/v1/admin/system/health", headers=h)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["jobs_pending"] is None
    assert data["jobs_counts_available"] is False
    assert data["jobs_counts_error"]
    assert "components" in data and "database" in data["components"]
    # não representa falha como zero
    assert data["jobs_pending"] != 0


def test_aggregate_reports_unknown_components_separately():
    assert aggregate_status({"a": {"status": "available"}, "b": {"status": "unknown"}}) == "available"
    assert aggregate_status({"a": {"status": "unavailable"}, "b": {"status": "available"}}) == "unavailable"


# --------------------------------------------------------------------------
# P1 — Streaming: cache de integridade invalida em alteração e evita rehash
# --------------------------------------------------------------------------
def test_integrity_verification_cache_detects_file_change(tmp_path: Path):
    from open_notebook.vault.storage import VaultStorage

    storage = VaultStorage(root=str(tmp_path / "vault"))
    key = "ab/arquivo_original"
    target = storage.resolve_safe_path("originals", key)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"conteudo-original")
    sha = storage.compute_sha256(target)
    before = storage.rehash_count
    assert storage.verify_original_integrity(key, sha) is True
    assert storage.verify_original_integrity(key, sha) is True  # cache: sem novo hash
    assert storage.rehash_count == before + 1
    # Alteração do arquivo (mesmo tamanho, conteúdo diferente) deve ser detectada.
    # Em filesystems com resolução grossa de mtime (Windows/NTFS), alteramos explicitamente
    # o mtime para que a assinatura de cache mude de forma determinística.
    target.write_bytes(b"conteudo-alterado"[: len(b"conteudo-original")].ljust(len(b"conteudo-original"), b"x"))
    import os

    stat_now = target.stat()
    os.utime(target, ns=(stat_now.st_atime_ns, stat_now.st_mtime_ns + 2_000_000_000))
    with pytest.raises(IntegrityMismatchError):
        storage.verify_original_integrity(key, sha)
    assert storage.rehash_count == before + 2


# --------------------------------------------------------------------------
# P1 — Auditoria: filtros temporais corretos (datetime/UTC) e verificação separada
# --------------------------------------------------------------------------
def test_audit_temporal_filter_handles_datetime_and_minute_precision():
    audit = AuditLogger(backend=None)
    audit.record(action="a.start", resource_type="document", outcome="success", actor_id="user:1", actor_username="alice")
    audit.record(action="a.end", resource_type="document", outcome="success", actor_id="user:1", actor_username="bob")
    events = audit.events
    events[0].timestamp_utc = "2026-06-01T10:00:00.000000+00:00"
    events[1].timestamp_utc = "2026-06-01T10:01:30.500000+00:00"

    # since e until com mesmo minuto: inclui o minuto inteiro (precisão de minuto)
    within = audit.query(since="2026-06-01T10:00", until="2026-06-01T10:00")
    assert [e.action for e in within] == ["a.start"]
    # until inclui segundos/microssegundos do minuto selecionado
    minute2 = audit.query(until="2026-06-01T10:01")
    assert {e.action for e in minute2} == {"a.start", "a.end"}
    # since exato igual ao instante do evento (Z vs +00:00 com micros) inclui o evento
    exact = audit.query(since="2026-06-01T10:01:30.5Z")
    assert [e.action for e in exact] == ["a.end"]
    # contagem usa a mesma comparação
    assert audit.count(since="2026-06-01T10:00", until="2026-06-01T10:00") == 1
    # actor_username casa com actor_id também
    assert audit.count(actor_username="user:1") == 2
    # busca textual em memória inclui actor_id (consistente com SurrealDB)
    assert len(audit.query(search="user:1")) == 2
    # limites extremos de data: conversão que transborda UTC vira inválido; instante 0001-01-01T00Z é aceito
    assert parse_utc_datetime("0001-01-01T00:00:00+01:00") is None
    assert parse_utc_datetime("0001-01-01T01:00:00+01:00") == datetime(1, 1, 1, 0, 0, tzinfo=timezone.utc)
    assert parse_utc_datetime("0001-01-01T10:00", end_of_minute=True).second == 59  # type: ignore[union-attr]
    assert parse_utc_datetime("nao-e-data") is None


def test_audit_persistent_uses_datetime_params_and_actor_id_or_name():
    calls: list[tuple[str, dict]] = []

    class FakeBackend:
        def query(self, sql, params=None):
            calls.append((sql, params or {}))
            if "count() AS total" in sql:
                return [{"total": 0}]
            return []

    audit = AuditLogger(backend=FakeBackend())  # type: ignore[arg-type]
    audit.query(since="2026-06-01T10:00", until="2026-06-01T10:05", actor_username="user:42")
    audit.count(since="2026-06-01T10:00", until="2026-06-01T10:05", actor_username="user:42")
    assert len(calls) == 2
    for sql, params in calls:
        assert isinstance(params["since"], datetime)
        assert isinstance(params["until"], datetime)
        assert params["until"].microsecond == 999999
        assert "actor_id" in sql and "actor_username" in sql


def test_audit_endpoint_validates_time_range_and_export_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    rt.auth.bootstrap_superadmin(username="sup_aud2", full_name="Sup Aud2", password="FraseAuditoria2SuperSegura2026!")
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "sup_aud2", "FraseAuditoria2SuperSegura2026!")
    assert c.get("/api/v1/admin/audit?since=invalido", headers=h).status_code == 400
    assert c.get("/api/v1/admin/audit?until=invalido", headers=h).status_code == 400
    overflow_limit = c.get(
        "/api/v1/admin/audit",
        params={"since": "0001-01-01T00:00:00+01:00"},
        headers=h,
    )
    assert overflow_limit.status_code == 400
    inverted = c.get("/api/v1/admin/audit?since=2026-06-02T00:00:00Z&until=2026-06-01T00:00:00Z", headers=h)
    assert inverted.status_code == 400
    # lista não declara chain_valid; retorna chain_verification (última verificação)
    listed = c.get("/api/v1/admin/audit", headers=h).json()
    assert "chain_verification" in listed and "chain_valid" not in listed
    # GET /chain-verify é consulta sem mutação (não executa verificação integral)
    get_before = c.get("/api/v1/admin/audit/chain-verify", headers=h)
    assert get_before.status_code == 200
    gb = get_before.json()
    assert gb["read_only"] is True
    assert gb["chain_verification"] is None
    assert gb["integrity_state"] == "verification_required"
    # POST /chain-verify executa e registra a evidência (mutação explícita com CSRF)
    ver = c.post("/api/v1/admin/audit/chain-verify", headers=h, json={})
    assert ver.status_code == 200
    vj = ver.json()
    assert vj["valid"] is True and "checked_at" in vj and vj["scope"] == "full_chain"
    assert vj["run_id"]
    # GET passa a consultar a evidência disponível sem reexecutar
    get_after = c.get("/api/v1/admin/audit/chain-verify", headers=h)
    assert get_after.status_code == 200
    ga = get_after.json()
    assert ga["read_only"] is True
    assert ga["chain_verification"]["valid"] is True
    assert ga["chain_verification"]["run_id"] == vj["run_id"]
    listed2 = c.get("/api/v1/admin/audit", headers=h).json()
    assert listed2["chain_verification"]["valid"] is True
    # AUDIT_EXPORT_MAX_EVENTS inválido/zero → erro explícito (não silencioso)
    monkeypatch.setenv("AUDIT_EXPORT_MAX_EVENTS", "0")
    bad = c.get("/api/v1/admin/audit/export", headers=h)
    assert bad.status_code == 500
    monkeypatch.setenv("AUDIT_EXPORT_MAX_EVENTS", "abc")
    bad2 = c.get("/api/v1/admin/audit/export", headers=h)
    assert bad2.status_code == 500
    monkeypatch.setenv("AUDIT_EXPORT_MAX_EVENTS", "5")
    ok = c.get("/api/v1/admin/audit/export", headers=h)
    assert ok.status_code == 200 and ok.json()["max_export"] == 5


# --------------------------------------------------------------------------
# P1 — Contas de serviço: escopos delegáveis, bibliotecas, isolamento
# --------------------------------------------------------------------------
def test_delegable_scopes_and_service_account_library_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from open_notebook.auth.models import (
        SERVICE_ACCOUNT_FORBIDDEN_SCOPES,
        SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES,
    )

    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_svc", full_name="Sup Svc", password="FraseServicoSuperSegura2026!")
    lib_a = rt.library.create_library(actor_id=sup.id, name="Lib A", kind=LibraryKind.PRIVATE)
    lib_b = rt.library.create_library(actor_id=sup.id, name="Lib B", kind=LibraryKind.PRIVATE)
    # Documentos reais nas duas bibliotecas para provar o isolamento da listagem global
    doc_a = Document(
        library_id=lib_a.id,
        title="Documento A",
        original_filename="a.txt",
        format="txt",
        owner_id=sup.id,
        status=DocumentStatus.READY,
        quarantine_status=QuarantineStatus.APPROVED,
    )
    doc_b = Document(
        library_id=lib_b.id,
        title="Documento B",
        original_filename="b.txt",
        format="txt",
        owner_id=sup.id,
        status=DocumentStatus.READY,
        quarantine_status=QuarantineStatus.APPROVED,
    )
    rt.library.documents[doc_a.id] = doc_a
    rt.library.documents[doc_b.id] = doc_b
    op = rt.auth.create_user(username="op_svc", full_name="Operador Svc", password="FraseDeServicoSuperSegura2026!", actor_id=sup.id)
    _custom_role(
        rt,
        "role:custom_token_op",
        {
            PermissionCatalog.API_TOKENS_READ,
            PermissionCatalog.API_TOKENS_CREATE,
            PermissionCatalog.LIBRARIES_READ,
            PermissionCatalog.DOCUMENTS_READ,
            PermissionCatalog.DOCUMENTS_READ_METADATA,
        },
    )
    _assign(rt, op.id, "role:custom_token_op")
    _assign(rt, op.id, "role:custom_token_op", ScopeType.LIBRARY, lib_a.id)
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "op_svc", "FraseDeServicoSuperSegura2026!")

    # Operador com api.tokens.read/create consegue acessar catálogo e escopos delegáveis
    assert c.get("/api/v1/admin/permissions/catalog", headers=h).status_code == 200
    scopes = c.get("/api/v1/admin/tokens/delegable-scopes", headers=h)
    assert scopes.status_code == 200, scopes.text
    sj = scopes.json()
    listed_perms = {s["permission"] for s in sj["system_scopes"] + sj["document_scopes"]}
    assert listed_perms
    assert not (listed_perms & SERVICE_ACCOUNT_FORBIDDEN_SCOPES)
    assert PermissionCatalog.DOCUMENTS_READ in listed_perms
    # Classificação efetiva: só SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES ficam em system_scopes
    assert {s["permission"] for s in sj["system_scopes"]} <= SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES
    assert all(
        s["permission"] not in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES for s in sj["document_scopes"]
    )
    assert all(s["permission"] != "jobs.retry" for s in sj["system_scopes"])

    # Escopo documental sem biblioteca: contrato RG05-002 preservado — conta criada mas
    # fail-closed (não acessa nenhuma biblioteca). A UI exige biblioteca para escopos documentais.
    no_lib = c.post(
        "/api/v1/admin/tokens",
        json={
            "name": "svc-sem-lib",
            "scopes": [PermissionCatalog.DOCUMENTS_READ, PermissionCatalog.DOCUMENTS_READ_METADATA],
            "library_ids": [],
            "expires_days": 7,
        },
        headers=h,
    )
    assert no_lib.status_code == 201, no_lib.text
    no_lib_anon = TestClient(create_bucketows_app(runtime=rt))
    no_lib_docs = no_lib_anon.get(
        "/api/v1/documents", headers={"Authorization": f"Bearer {no_lib.json()['token_once']}"}
    )
    assert no_lib_docs.status_code == 200 and no_lib_docs.json() == []

    # Escopo documental com biblioteca autorizada: sucesso
    created = c.post(
        "/api/v1/admin/tokens",
        json={
            "name": "svc-lib-a",
            "scopes": [PermissionCatalog.DOCUMENTS_READ, PermissionCatalog.DOCUMENTS_READ_METADATA],
            "library_ids": [lib_a.id],
            "expires_days": 7,
        },
        headers=h,
    )
    assert created.status_code == 201, created.text
    token = created.json()["token_once"]
    tok_h = {"Authorization": f"Bearer {token}"}
    # Cliente anônimo (sem cookies de sessão do operador) para exercitar o token Bearer real
    tok_client = TestClient(create_bucketows_app(runtime=rt))

    # Token isolado: listagem global devolve exatamente o documento da biblioteca A,
    # nunca o documento da biblioteca B
    docs = tok_client.get("/api/v1/documents", headers=tok_h)
    assert docs.status_code == 200, docs.text
    doc_list = docs.json()
    assert [d["id"] for d in doc_list] == [doc_a.id]
    assert doc_b.id not in {d["id"] for d in doc_list}
    # Token não pode criar/listar administração fora dos escopos
    assert tok_client.get("/api/v1/admin/users", headers=tok_h).status_code == 403
    # biblioteca B não é acessível pelo token (fora de library_ids)
    denied_b = tok_client.get(f"/api/v1/libraries/{lib_b.id}/documents", headers=tok_h)
    assert denied_b.status_code in (403, 404)
    del sup


def test_step_up_service_token_system_scope_only_works_and_cannot_exceed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_svc2", full_name="Sup Svc2", password="FraseServico2SuperSegura2026!")
    c = TestClient(create_bucketows_app(runtime=rt))
    h = _login(c, "sup_svc2", "FraseServico2SuperSegura2026!")
    created = c.post(
        "/api/v1/admin/tokens",
        json={"name": "svc-health", "scopes": [PermissionCatalog.SYSTEM_HEALTH_READ], "library_ids": [], "expires_days": 7},
        headers=h,
    )
    assert created.status_code == 201, created.text
    token = created.json()["token_once"]
    tok_h = {"Authorization": f"Bearer {token}"}
    tok_client = TestClient(create_bucketows_app(runtime=rt))
    # permitido pelo escopo
    assert tok_client.get("/api/v1/admin/system/health", headers=tok_h).status_code == 200
    # negado fora do escopo
    assert tok_client.get("/api/v1/admin/users", headers=tok_h).status_code == 403
    # Listagem de documentos é filtrada por autorização: token sem escopo documental recebe lista vazia
    docs_resp = tok_client.get("/api/v1/documents", headers=tok_h)
    assert docs_resp.status_code == 200 and docs_resp.json() == []
    # escopo proibido nunca delegável
    forbidden = c.post(
        "/api/v1/admin/tokens",
        json={"name": "svc-bad", "scopes": [PermissionCatalog.USERS_CREATE], "library_ids": [], "expires_days": 7},
        headers=h,
    )
    assert forbidden.status_code == 403
    del sup
