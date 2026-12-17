"""Testes de integração P0.4 — migrations atômicas, manutenção e downgrade guardado.

Executados em SurrealDB real (Memory/RocksDB) com conexões independentes.
Cobre P04-01 (revisão/manutenção/concorrência), P04-02 (recuperabilidade de migrations)
e P04-03/04 (máquina de estados e downgrade 38->37).
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

import pytest
import pytest_asyncio

from open_notebook.auth.rbac import MaintenanceModeError, PolicyRevisionConflictError
from open_notebook.database.async_migrate import (
    AsyncMigration,
    AsyncMigrationManager,
    AsyncMigrationRunner,
    MigrationRecoveryRequiredError,
)
from open_notebook.database.maintenance import (
    DowngradeBlockedError,
    SchemaIncompatibilityError,
    enter_full_maintenance,
    enter_maintenance,
    leave_maintenance,
    perform_guarded_schema_downgrade,
    read_system_state,
)
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import (
    SurrealBackend,
    to_record_id,
)

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_HTTP = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
INT_PASSWORD = "int_root_password_change"

_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


if _REQUIRE_INT and not _surreal_reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _surreal_reachable(),
    reason="SurrealDB de integração não está ativo.",
)


@pytest_asyncio.fixture(autouse=True)
async def _surreal_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-p04-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-p04-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", raising=False)


def _backend(database: str):
    from open_notebook.database.state_store import SurrealBackend

    return SurrealBackend(
        url=SURREAL_HTTP,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
    )


def _runtime(tmp_path: Path, database: str, *, tag: str):
    from api.v1.runtime import BucketOWSRuntime

    suffix = uuid.uuid4().hex[:8]
    return BucketOWSRuntime(
        storage_root=str(tmp_path / f"vault_{tag}_{suffix}"),
        backend=_backend(database),
        persist=True,
    )


def _create_user(rt: Any, prefix: str):
    suffix = uuid.uuid4().hex[:10]
    return rt.auth.create_user(
        username=f"{prefix}.{suffix}",
        full_name=f"Usuario {prefix} {suffix}",
        password="FraseSeguraDeIntegracao2026!",
        actor_id=None,
    )


def _assign_superadmin(rt: Any, user_id: str, *, actor_id: Optional[str] = None):
    from open_notebook.auth.models import RoleAssignment, ScopeType

    return rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=user_id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=actor_id or user_id,
        ),
        actor_is_superadmin=True,
    )


def _create_persistent_superadmin(rt: Any, prefix: str = "admin"):
    user = _create_user(rt, prefix)
    _assign_superadmin(rt, user.id)
    return user, user.username, "FraseSeguraDeIntegracao2026!"


def _login_client(rt: Any, username: str, password: str):
    from fastapi.testclient import TestClient

    from api.bucketows_app import create_bucketows_app

    client = TestClient(create_bucketows_app(runtime=rt))
    resp = client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert resp.status_code == 200, resp.text
    return client, {"X-CSRF-Token": resp.json()["csrf_token"]}


async def _run_migrations(
    database: str, monkeypatch: pytest.MonkeyPatch, *, up_to: Optional[int] = None
) -> AsyncMigrationManager:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    mgr = AsyncMigrationManager()
    if up_to is not None:
        await AsyncMigrationRunner(
            up_migrations=mgr.up_migrations[:up_to],
            down_migrations=mgr.down_migrations[:up_to],
        ).run_all()
    elif await mgr.needs_migration():
        await mgr.run_migration_up()
    return mgr


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


# ---------------------------------------------------------------------------
# P04-02 — Migrations atômicas, v37 original/parcial, falhas, recuperação e
# migradores concorrentes
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p04_migrations_partial_v37_atomic_failure_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_mig_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        mgr = await _run_migrations(db, monkeypatch, up_to=36)
        assert await mgr.get_current_version() == 36

        # Base v36 com dados reais e "v37 parcial": tabela user_group com linha legada
        # sem version/updated_at e DDL parcial de audit_outbox já presente.
        await repo_query(
            """
            CREATE user:mig_u SET username = 'mig_u', full_name = 'Mig User', status = 'active';
            CREATE user_group:mig_g SET name = 'Grupo Parcial', member_user_ids = [user:mig_u];
            CREATE audit_outbox:mig_legacy SET payload = '{"correlation_id":"leg-p04","action":"groups.create","resource_type":"group","resource_id":"user_group:mig_g","outcome":"success","actor_id":"user:mig_u"}', created_at = d'2026-06-01T09:00:00Z', processed_at = NONE;
            DEFINE FIELD IF NOT EXISTS processed_at ON TABLE audit_outbox TYPE option<datetime>;
            """
        )

        # Upgrade 36 -> 38: 37 (atômica) repara parcial + backfill, 38 atômica cria estado.
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 38
        g_rows = await repo_query("SELECT version, updated_at FROM user_group:mig_g;")
        assert g_rows[0]["version"] == 1 and g_rows[0]["updated_at"] is not None
        # Marca legada preservada (não perdida) na outbox.
        ob_rows = await repo_query("SELECT payload FROM audit_outbox:mig_legacy;")
        assert ob_rows and "leg-p04" in str(ob_rows[0]["payload"])
        states = {r["key"]: r for r in await repo_query("SELECT key, state, schema_version FROM system_state;")}
        assert states["maintenance"]["state"] == "normal"
        assert states["migration"]["state"] == "completed"
        assert states["migration"]["schema_version"] == 38

        # Idempotência: reexecutar não altera versão, revisão de política nem duplica linhas.
        before_versions = await repo_query("SELECT version FROM _sbl_migrations ORDER BY version;")
        before_rev = (await repo_query("SELECT version FROM system_state:policy;"))[0]["version"]
        await mgr.run_migration_up()
        await mgr.run_migration_up()
        after_versions = await repo_query("SELECT version FROM _sbl_migrations ORDER BY version;")
        after_rev = (await repo_query("SELECT version FROM system_state:policy;"))[0]["version"]
        assert len(before_versions) == len(after_versions) == 38
        assert after_rev == before_rev
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_p04_migration_injected_failure_rolls_back_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_migfail_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        mgr = await _run_migrations(db, monkeypatch, up_to=37)
        assert await mgr.get_current_version() == 37
        await repo_query(
            "CREATE user:keep_u SET username = 'keep_u', full_name = 'Keep', status = 'active';"
            "CREATE user_group:keep_g SET name = 'Keep Group', member_user_ids = [user:keep_u];"
        )
        audit_before = await repo_query("SELECT count() AS c FROM audit_event GROUP ALL;")
        outbox_before = await repo_query("SELECT count() AS c FROM audit_outbox GROUP ALL;")

        # Migration 38 com DDL + THROW no meio: transação inteira deve reverter (sem DDL parcial).
        injected = AsyncMigration(
            'DEFINE TABLE p04_sentinel SCHEMALESS; '
            "DEFINE FIELD marker ON TABLE p04_sentinel TYPE string; "
            'THROW "P04_INJECTED_MIGRATION_FAILURE";'
        )
        bad_runner = AsyncMigrationRunner(
            up_migrations=[*mgr.up_migrations[:37], injected],
            down_migrations=mgr.down_migrations,
        )
        with pytest.raises(MigrationRecoveryRequiredError):
            await bad_runner._apply_atomic_up(38)

        assert await mgr.get_current_version() == 37
        rows_38 = await repo_query("SELECT version FROM _sbl_migrations:38;")
        assert rows_38 == []
        info_db = str(await repo_query("INFO FOR DB;"))
        assert "p04_sentinel" not in info_db
        state = read_system_state(_backend(db))
        assert state["maintenance_state"] == "recovery_required"
        assert state["migration_state"] == "recovery_required"
        # Dados/outbox/auditoria intactos (nenhum efeito parcial).
        assert len(await repo_query("SELECT id FROM user_group:keep_g;")) == 1
        assert await repo_query("SELECT count() AS c FROM audit_event GROUP ALL;") == audit_before
        assert await repo_query("SELECT count() AS c FROM audit_outbox GROUP ALL;") == outbox_before

        # Roll-forward: recupera estado pendente e reaplica a migration 38 correta.
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 38
        state_ok = read_system_state(_backend(db))
        assert state_ok["maintenance_state"] == "normal"
        assert state_ok["migration_state"] == "completed"
        assert "p04_sentinel" not in str(await repo_query("INFO FOR DB;"))

        # Simula interrupção pós-verificação (versão 38 gravada, estado recovery_required).
        backend = _backend(db)
        backend.query(
            "UPSERT system_state:migration SET key='migration', state='recovery_required', "
            "schema_version=38, updated_at=time::now(); "
            "UPSERT system_state:maintenance SET key='maintenance', state='recovery_required', "
            "schema_version=38, updated_at=time::now();"
        )
        await mgr.run_migration_up()
        state_recovered = read_system_state(backend)
        assert state_recovered["schema_version"] == 38
        assert state_recovered["maintenance_state"] == "normal"
        assert state_recovered["migration_state"] == "completed"
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_p04_concurrent_migrators_converge_without_partial_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_migconc_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        mgr = await _run_migrations(db, monkeypatch, up_to=37)
        assert await mgr.get_current_version() == 37

        async def migrate_one() -> None:
            local = AsyncMigrationManager()
            await local.run_migration_up()

        results = await asyncio.gather(
            migrate_one(), migrate_one(), return_exceptions=True
        )
        # Pelo menos um migrador conclui; ambos devem convergir para schema 38 normal.
        assert not all(isinstance(r, BaseException) for r in results), results
        assert await mgr.get_current_version() == 38
        state = read_system_state(_backend(db))
        assert state["maintenance_state"] == "normal"
        assert state["migration_state"] == "completed"
        mig_rows = await repo_query("SELECT version FROM _sbl_migrations WHERE version = 38;")
        assert len(mig_rows) == 1
    finally:
        await _drop_database(db, monkeypatch)


@pytest.mark.asyncio
async def test_p04_published_37_down_marker_and_empty_queue_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_down37_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        mgr = await _run_migrations(db, monkeypatch, up_to=37)
        assert await mgr.get_current_version() == 37
        await repo_query(
            "CREATE audit_outbox:p04_37_pending SET correlation_id = 'p04-37-pending', "
            "action = 'groups.create', resource_type = 'group', outcome = 'success', "
            "attempts = 0, payload = '{json-invalido', created_at = time::now();"
        )
        # Migration 37 publicada permanece com seu marcador de bloqueio.
        with pytest.raises(Exception) as blocked:
            await mgr.runner.run_one_down()
        assert "ROLLBACK_37_BLOCKED_PENDING_AUDIT_OUTBOX" in str(blocked.value)
        assert await mgr.get_current_version() == 37
        # Controle com fila vazia: rollback 37->36 permitido e re-upgrade atômico 36->38.
        await repo_query("DELETE audit_outbox:p04_37_pending;")
        await mgr.runner.run_one_down()
        assert await mgr.get_current_version() == 36
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 38
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# P04-01 — Revisão de política transacional, concorrência legítima, manutenção e
# ausência de efeitos/auditoria parciais (grupos, papéis, usuários, serviço)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p04_policy_revision_conflicts_maintenance_and_service_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import (
        Group,
        PermissionCatalog,
        Role,
        UserStatus,
    )
    from open_notebook.auth.rbac import PolicyRevisionConflictError

    db = f"bucketows_p04_pol_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="pol")
        sup, sup_user, sup_pass = _create_persistent_superadmin(rt, "pol")
        rt2 = _runtime(tmp_path, db, tag="pol2")
        client, headers = _login_client(rt, sup_user, sup_pass)

        def counts() -> tuple[int, int, int, int]:
            return (
                len(rt.pdp.roles),
                len(rt.pdp.groups),
                len(rt.audit.events),
                int(
                    (
                        rt.backend.query(
                            "SELECT count() AS c FROM audit_outbox GROUP ALL;"
                        )
                        or [{"c": 0}]
                    )[0].get("c")
                    or 0
                ),
            )

        # Conflito de revisão: decisão obsoleta nunca é reaplicada; sem efeitos parciais.
        rev0 = rt.pdp.current_policy_revision()
        before = counts()
        Role0 = Role(
            id=f"role:stale_{uuid.uuid4().hex[:8]}",
            name="Stale Role",
            description="",
            permissions={PermissionCatalog.USERS_READ},
        )
        with pytest.raises(PolicyRevisionConflictError):
            rt.pdp.add_role(
                Role0,
                expected_policy_revision=rev0 - 1,
                audit_outbox=(
                    f"mut-stale-{uuid.uuid4().hex}",
                    {
                        "action": "roles.create",
                        "resource_type": "system",
                        "resource_id": Role0.id,
                        "outcome": "success",
                        "actor_id": sup.id,
                        "details": {},
                    },
                ),
            )
        assert rt.pdp.roles.get(Role0.id) is None
        assert counts() == before
        assert rt.pdp.current_policy_revision() == rev0

        # Concorrência legítima com a mesma revisão base: exatamente um vence; o outro
        # conflita e não deixa papel/outbox parciais.
        barrier = threading.Barrier(2)

        def create_concurrent(index: int) -> str:
            local = _runtime(tmp_path, db, tag=f"conc{index}")
            role = Role(
                id=f"role:conc_{uuid.uuid4().hex[:8]}",
                name=f"Conc Role {index}",
                description="",
                permissions={PermissionCatalog.USERS_READ},
            )
            barrier.wait(timeout=5)
            try:
                local.pdp.add_role(
                    role,
                    expected_policy_revision=rev0,
                    audit_outbox=(
                        f"mut-conc-{index}-{uuid.uuid4().hex}",
                        {
                            "action": "roles.create",
                            "resource_type": "system",
                            "resource_id": role.id,
                            "outcome": "success",
                            "actor_id": sup.id,
                            "details": {},
                        },
                    ),
                )
                return f"ok:{role.id}"
            except PolicyRevisionConflictError:
                return "conflict"
            finally:
                local.backend.reset_connection()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(create_concurrent, [0, 1]))
        assert sorted(o.split(":")[0] for o in outcomes) == ["conflict", "ok"]
        # A revisão avançou exatamente 1 e somente 1 papel/1 outbox foram criados.
        assert rt.pdp.current_policy_revision() == rev0 + 1
        created_roles = [o.split(":", 1)[1] for o in outcomes if o.startswith("ok:")]
        assert len(created_roles) == 1
        assert len(rt.pdp.roles) == before[0] + 1
        assert len(rt.audit.events) == before[2]
        outbox_rows = rt.backend.query(
            "SELECT count() AS c FROM audit_outbox GROUP ALL;"
        )
        assert int(outbox_rows[0]["c"]) == before[3] + 1
        rt.audit.drain_outbox()
        assert len(rt.audit.events) == before[2] + 1

        # Usuário/status transacional: retorna linha gravada; último superadmin bloqueado
        # sem bump de revisão nem efeito parcial.
        rev_before = rt.pdp.current_policy_revision()
        with pytest.raises(ValueError, match="superadministrador"):
            rt.auth.set_user_status(
                sup.id,
                UserStatus.BLOCKED,
                actor_id=sup.id,
                required_permission=PermissionCatalog.USERS_DISABLE,
            )
        assert rt.pdp.current_policy_revision() == rev_before
        assert rt.auth.users.get(sup.id).status == UserStatus.ACTIVE

        other = _create_user(rt, "status.target")
        rev_before = rt.pdp.current_policy_revision()
        updated = rt.auth.set_user_status(
            other.id,
            UserStatus.BLOCKED,
            actor_id=sup.id,
            required_permission=PermissionCatalog.USERS_DISABLE,
        )
        assert updated.id == other.id and updated.status == UserStatus.BLOCKED
        assert rt.auth.users.get(other.id).status == UserStatus.BLOCKED
        assert rt.pdp.current_policy_revision() == rev_before + 1

        # Contas de serviço transacionais: criação/atualização/revogação com revisão + outbox.
        rev_svc = rt.pdp.current_policy_revision()
        outbox_before = int(
            rt.backend.query("SELECT count() AS c FROM audit_outbox GROUP ALL;")[0]["c"]
        )
        with pytest.raises(PolicyRevisionConflictError):
            rt.auth.create_service_token(
                name="stale svc",
                scopes={PermissionCatalog.AI_SEARCH},
                library_ids=set(),
                created_by=sup.id,
                expected_policy_revision=rev_svc - 1,
            )
        assert rt.pdp.current_policy_revision() == rev_svc
        assert len(rt.auth.service_accounts) == 0
        assert len(rt.auth.api_tokens_by_hash) == 0
        assert (
            int(rt.backend.query("SELECT count() AS c FROM audit_outbox GROUP ALL;")[0]["c"])
            == outbox_before
        )

        svc, raw_tok, tok = rt.auth.create_service_token(
            name="svc p04",
            scopes={PermissionCatalog.AI_SEARCH},
            library_ids=set(),
            created_by=sup.id,
            expected_policy_revision=rev_svc,
        )
        assert rt.pdp.current_policy_revision() == rev_svc + 1
        assert rt.auth.service_accounts.get(svc.id) is not None
        rev_svc2 = rt.pdp.current_policy_revision()
        with pytest.raises(PolicyRevisionConflictError):
            rt.auth.update_service_account(
                svc.id,
                actor_id=sup.id,
                active=False,
                expected_policy_revision=rev_svc2 - 1,
            )
        assert rt.auth.service_accounts.get(svc.id).active is True
        updated_svc = rt.auth.update_service_account(
            svc.id,
            actor_id=sup.id,
            active=False,
            expected_policy_revision=rev_svc2,
        )
        assert updated_svc.active is False
        assert rt.pdp.current_policy_revision() == rev_svc2 + 1
        rev_svc3 = rt.pdp.current_policy_revision()
        revoked_tokens = rt.auth.revoke_service_account(
            svc.id, actor_id=sup.id, expected_policy_revision=rev_svc3
        )
        assert revoked_tokens == 0
        assert rt.pdp.current_policy_revision() == rev_svc3 + 1

        # Manutenção: bloqueia mutações SQL e HTTP (503 + Retry-After), mantém leitura e
        # readiness separado de liveness.
        backend = _backend(db)
        enter_full_maintenance(backend, reason="p04-test")
        try:
            state_maint = read_system_state(backend)
            assert state_maint["maintenance_state"] == "maintenance"
            assert rt.refresh_operational_state()["mutations_allowed"] is False
            rev_maint = rt.pdp.current_policy_revision()
            grp = Group(name=f"Maint {uuid.uuid4().hex[:6]}", member_user_ids=set())
            with pytest.raises(MaintenanceModeError):
                rt.pdp.persist_group_change(
                    grp, expected_policy_revision=rev_maint
                )
            assert rt.pdp.groups.get(grp.id) is None
            with pytest.raises(MaintenanceModeError):
                rt.auth.set_user_status(
                    other.id,
                    UserStatus.ACTIVE,
                    actor_id=sup.id,
                    required_permission=PermissionCatalog.USERS_DISABLE,
                )
            assert rt.auth.users.get(other.id).status == UserStatus.BLOCKED
            with pytest.raises(MaintenanceModeError):
                rt.auth.create_service_token(
                    name="svc maint",
                    scopes={PermissionCatalog.AI_SEARCH},
                    library_ids=set(),
                    created_by=sup.id,
                    expected_policy_revision=rev_maint,
                )
            assert len(rt.auth.service_accounts) == 1
            assert rt.pdp.current_policy_revision() == rev_maint

            blocked = client.post(
                "/api/v1/admin/groups",
                json={"name": "Bloqueado", "description": "", "member_user_ids": []},
                headers=headers,
            )
            assert blocked.status_code == 503
            assert blocked.headers.get("Retry-After") == "5"
            assert blocked.json().get("code") == "MAINTENANCE_MODE"
            listed = client.get("/api/v1/admin/audit", headers=headers)
            assert listed.status_code == 200, listed.text
            ready = client.get("/health/ready")
            assert ready.status_code == 503 and ready.json()["ready"] is False
            live = client.get("/health/live")
            assert live.status_code == 200 and live.json()["liveness"] == "alive"
        finally:
            leave_maintenance(backend)
        assert read_system_state(backend)["maintenance_state"] == "normal"
        assert rt.refresh_operational_state()["mutations_allowed"] is True
        # Mutações voltam a funcionar após sair da manutenção.
        created = client.post(
            "/api/v1/admin/groups",
            json={"name": f"Pos Maint {uuid.uuid4().hex[:6]}", "description": "", "member_user_ids": []},
            headers=headers,
        )
        assert created.status_code == 201, created.text
        backend.reset_connection()
        rt2.backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# P04-03/04 — Downgrade 38->37 guardado, marcador de outbox pendente, rollback
# simulado, roll-forward e mutação concorrente durante manutenção/downgrade
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p04_guarded_downgrade_state_machine_concurrency_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import PermissionCatalog, Role

    db = f"bucketows_p04_down_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        mgr = await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="down")
        sup, _, _ = _create_persistent_superadmin(rt, "down")
        backend = _backend(db)
        # Cadeia precisa estar válida para permitir downgrade.
        assert rt.audit.verify_chain_full(persist_manual=False)["valid"] is True
        down_sql = mgr.down_migrations[37].sql

        # Transições explícitas da máquina de estados.
        state = enter_maintenance(backend, reason="drain-test")
        assert state["maintenance_state"] == "draining"
        state = enter_full_maintenance(backend, reason="maint-test")
        assert state["maintenance_state"] == "maintenance"
        # Mutação concorrente com revisão fresca: bloqueada pela guarda de manutenção.
        rev_maint = rt.pdp.current_policy_revision()
        stale_role = Role(
            id=f"role:maint_{uuid.uuid4().hex[:8]}",
            name="Maint Role",
            description="",
            permissions={PermissionCatalog.USERS_READ},
        )
        with pytest.raises(MaintenanceModeError):
            rt.pdp.add_role(stale_role, expected_policy_revision=rev_maint)
        assert rt.pdp.roles.get(stale_role.id) is None
        # Revisão antiga (capturada antes da manutenção) também é rejeitada.
        with pytest.raises((MaintenanceModeError, PolicyRevisionConflictError)):
            rt.pdp.add_role(stale_role, expected_policy_revision=rev_maint - 1)
        leave_maintenance(backend)
        assert read_system_state(backend)["maintenance_state"] == "normal"

        # Downgrade COM pendência não publicável na outbox -> bloqueado por marcador,
        # estado recovery_required, versão permanece 38.

        corrupt_id = f"down-pending-{uuid.uuid4().hex[:8]}"
        backend.query(
            "CREATE $rid CONTENT $data;",
            {
                "rid": to_record_id(
                    "audit_outbox", corrupt_id
                ),
                "data": {
                    "correlation_id": corrupt_id,
                    "action": "",
                    "resource_type": "",
                    "outcome": "success",
                    "payload": "{json-invalido",
                    "attempts": 0,
                },
            },
        )
        with pytest.raises(DowngradeBlockedError) as blocked_exc:
            perform_guarded_schema_downgrade(
                backend, current_version=38, target_version=37, down_sql=down_sql
            )
        assert "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX" in str(blocked_exc.value)
        assert await mgr.get_current_version() == 38
        st_blocked = read_system_state(backend)
        assert st_blocked["maintenance_state"] == "recovery_required"
        # Roll-forward limpa recovery_required sem alterar schema/versão.
        backend.query(
            "DELETE audit_outbox WHERE correlation_id = $cid;", {"cid": corrupt_id}
        )
        await mgr.run_migration_up()
        assert read_system_state(backend)["maintenance_state"] == "normal"
        assert await mgr.get_current_version() == 38

        # Rollback simulado (falha injetada na transação de downgrade): nada é removido,
        # estado marca recovery_required e roll-forward restaura operação normal.
        with pytest.raises(DowngradeBlockedError) as injected_exc:
            perform_guarded_schema_downgrade(
                backend,
                current_version=38,
                target_version=37,
                down_sql='THROW "P04_INJECTED_DOWNGRADE_FAILURE";',
            )
        assert "P04_INJECTED_DOWNGRADE_FAILURE" in str(injected_exc.value)
        assert await mgr.get_current_version() == 38
        assert read_system_state(backend)["maintenance_state"] == "recovery_required"
        # Dados de usuário e trilha preservados após rollback da transação.
        assert rt.auth.users.get(sup.id) is not None
        await mgr.run_migration_up()
        assert read_system_state(backend)["maintenance_state"] == "normal"

        # Controle: com fila de outbox vazia, downgrade 38->37 sucede e preserva dados.
        result = perform_guarded_schema_downgrade(
            backend, current_version=38, target_version=37, down_sql=down_sql
        )
        assert result["downgraded"] is True and result["to_version"] == 37
        assert await mgr.get_current_version() == 37
        # system_state removido apenas no commit final; auditoria/usuários/grupos preservados.
        info_down = str(await repo_query("INFO FOR DB;"))
        assert "system_state" not in info_down
        assert rt.auth.users.get(sup.id) is not None
        events = rt.audit.events
        assert isinstance(events, list)
        # Runtime P0.4 recusa schema 37 (fail-closed) antes de qualquer escrita.
        with pytest.raises(SchemaIncompatibilityError):
            _runtime(tmp_path, db, tag="oldschema")
        # Roll-forward reaplica migration 38 e runtime volta a operar.
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 38
        assert read_system_state(backend)["maintenance_state"] == "normal"
        rt_back = _runtime(tmp_path, db, tag="rollfwd")
        assert rt_back.readiness_status()["ready"] is True

        # Downgrade via manager (run_one_down) usando a mesma conexão de ambiente.
        result2 = await mgr.runner.run_one_down()
        assert await mgr.get_current_version() == 37
        assert result2 is None
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 38

        # Mutação concorrente durante downgrade: bloqueada na fase de manutenção/drenagem
        # por outra conexão independente, sem papel/outbox parciais.
        backend2 = SurrealBackend(
            url=SURREAL_HTTP,
            namespace="bucketows_int",
            database=db,
            username="int_root",
            password=INT_PASSWORD,
        )
        rev_before = rt.pdp.current_policy_revision()
        enter_maintenance(backend, reason="concurrent-drain")
        try:
            rt_other = _runtime(tmp_path, db, tag="mutother")
            role_conc = Role(
                id=f"role:drain_{uuid.uuid4().hex[:8]}",
                name="Drain Role",
                description="",
                permissions={PermissionCatalog.USERS_READ},
            )
            with pytest.raises((MaintenanceModeError, PolicyRevisionConflictError)):
                rt_other.pdp.add_role(role_conc, expected_policy_revision=rev_before)
            assert rt.pdp.roles.get(role_conc.id) is None
            assert rt_other.backend.query(
                "SELECT id FROM role WHERE id = $rid;",
                {"rid": to_record_id("role", role_conc.id)},
            ) == []
            rt_other.backend.reset_connection()
        finally:
            leave_maintenance(backend)
            backend2.reset_connection()

        backend.reset_connection()
        rt.backend.reset_connection()
        rt_back.backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


