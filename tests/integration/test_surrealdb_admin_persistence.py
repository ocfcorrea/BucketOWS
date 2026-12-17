"""Testes de integração administrativa persistente em SurrealDB v2.7.0 real.

Executado em SurrealDB Memory e RocksDB (CI: job ``surrealdb-persistence``), com
schema/migrations reais, runtime persistente, APIs reais e múltiplas conexões
independentes. Cobre os 22 cenários da iniciativa FULL-SYSTEM-AUDIT-01-P0.3.
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
import pytest_asyncio

from open_notebook.database.async_migrate import (
    AsyncMigrationManager,
    AsyncMigrationRunner,
)
from open_notebook.database.repository import repo_query

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_HTTP = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
INT_PASSWORD = "int_root_password_change"


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"
if _REQUIRE_INT and not _surreal_reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _surreal_reachable(),
    reason="SurrealDB de integração (porta 18000) não está ativo no Docker Desktop.",
)


def _scenario(code: str, message: str) -> None:
    print(f"[CENARIO-{code}] {message}", flush=True)


@pytest_asyncio.fixture(autouse=True)
async def _surreal_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-de-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-de-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", raising=False)


def _backend(database: str = "bucketows_int"):
    from open_notebook.database.state_store import SurrealBackend

    return SurrealBackend(
        url=SURREAL_HTTP,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
    )


def _runtime(tmp_path: Path, database: str = "bucketows_int", *, tag: str = "rt"):
    from api.v1.runtime import BucketOWSRuntime

    suffix = uuid.uuid4().hex[:8]
    return BucketOWSRuntime(
        storage_root=str(tmp_path / f"vault_{tag}_{suffix}"),
        backend=_backend(database),
        persist=True,
    )


def _create_user(rt: Any, prefix: str) -> Any:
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
# Cenário 01 — Instalação limpa: migrations até v38, schema e funções reais
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_admin_persistence_clean_install_migrations_schema_and_bootstrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_clean_{uuid.uuid4().hex[:8]}"
    try:
        mgr = await _run_migrations(db, monkeypatch)
        version = await mgr.get_current_version()
        assert version == 38
        _scenario("01", f"instalação limpa aplicou migrations até v{version}")

        # Schema user_group: version/updated_at existem e são gravados por padrão.
        await repo_query(
            "CREATE user:clean_u SET username = 'clean_u', full_name = 'Clean User', status = 'active';"
            "CREATE user_group:clean_g SET name = 'Grupo Limpo', member_user_ids = [user:clean_u];"
        )
        rows = await repo_query("SELECT * FROM user_group:clean_g;")
        assert rows and rows[0]["version"] == 1
        assert rows[0]["updated_at"] is not None
        await repo_query("UPDATE user_group:clean_g SET description = 'ok';")

        # Funções SQL de invariante disponíveis no schema criado do zero.
        assert await repo_query("RETURN fn::bucketows_active_superadmin_ids(NONE, NONE);") == []
        assert (
            await repo_query(
                "RETURN fn::bucketows_active_superadmin_ids_after_group('user_group:none', [], true);"
            )
            == []
        )

        # Outbox schema existe com índice único de correlation_id e publicada_at em audit_event.
        info_outbox = await repo_query("INFO FOR TABLE audit_outbox;")
        assert info_outbox
        info_event = await repo_query("INFO FOR TABLE audit_event;")
        assert "published_at" in str(info_event)

        # Estado operacional persistente (migration 38) criado com chaves canônicas.
        states = await repo_query("SELECT key, state FROM system_state;")
        by_key = {row["key"]: row for row in states}
        assert {"policy", "maintenance", "migration"} <= set(by_key)
        assert by_key["maintenance"]["state"] == "normal"

        # Runtime real conecta, bootstrap cria o primeiro superadmin e persiste via schema novo.
        rt = _runtime(tmp_path, db, tag="clean")
        sup = rt.auth.bootstrap_superadmin(
            username=f"clean.sup.{uuid.uuid4().hex[:8]}",
            full_name="Super Limpo",
            password="FraseSeguraDeIntegracao2026!",
        )
        assert rt.pdp.is_superadmin(sup.id)
        grp = rt.pdp.groups.get("user_group:clean_g")
        assert grp is not None and grp.version == 1
        _scenario("01", "runtime persistente + bootstrap + leitura de grupo pelo schema v38 OK")
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# Cenário 02 — Upgrade v36 -> v37 preservando dados, segredos e outbox legada
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_admin_persistence_upgrade_v36_to_v37_preserves_data_and_drains_legacy_outbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_upg_{uuid.uuid4().hex[:8]}"
    try:
        mgr = await _run_migrations(db, monkeypatch, up_to=36)
        assert await mgr.get_current_version() == 36
        await repo_query(
            """
            CREATE user:leg_u SET username = 'leg_u', full_name = 'Legacy User', status = 'active';
            CREATE user_group:leg_g SET name = 'Grupo Legado 36', member_user_ids = [user:leg_u];
            CREATE service_account:leg_svc SET name = 'Servico Legado', scopes = ['ai.search'], library_ids = [], active = true, created_by = 'user:leg_u';
            CREATE api_token:leg_tok SET service_account_id = service_account:leg_svc, name = 'legado', token_hash = 'hash-segredo-legado-36', prefix = 'bkt_legado', scopes = ['ai.search'], revoked = false;
            CREATE system_setting:leg_setting SET key = 'leg_setting', bool_value = true, version = 3;
            CREATE audit_outbox:leg_ok SET payload = '{"correlation_id":"legacy-ok","action":"groups.create","resource_type":"group","resource_id":"user_group:leg_g","outcome":"success","actor_id":"user:leg_u","details":{"origem":"v36"}}', created_at = d'2026-06-01T10:00:00Z', processed_at = NONE;
            CREATE audit_outbox:leg_bad SET payload = '{json-invalido', created_at = d'2026-06-01T11:00:00Z', processed_at = NONE;
            """
        )
        await mgr.run_migration_up()
        assert await mgr.get_current_version() == 38
        _scenario("02", "upgrade legado v36 -> v38 aplicado atomicamente")

        # Dados e segredos preservados exatamente.
        token_rows = await repo_query("SELECT token_hash, prefix FROM api_token:leg_tok;")
        assert token_rows[0]["token_hash"] == "hash-segredo-legado-36"
        assert token_rows[0]["prefix"] == "bkt_legado"
        svc_rows = await repo_query("SELECT name FROM service_account:leg_svc;")
        assert svc_rows[0]["name"] == "Servico Legado"
        setting_rows = await repo_query("SELECT bool_value, version FROM system_setting:leg_setting;")
        assert setting_rows[0]["bool_value"] is True and setting_rows[0]["version"] == 3
        group_rows = await repo_query("SELECT version, updated_at FROM user_group:leg_g;")
        assert group_rows[0]["version"] == 1 and group_rows[0]["updated_at"] is not None
        # Backfill permitiu atualizar grupo legado em vez de rejeitar por campo ausente.
        await repo_query("UPDATE user_group:leg_g SET description = 'atualizado pos 37';")

        # Downgrade 38->37 bloqueado enquanto houver pendência não publicável na outbox.
        with pytest.raises(Exception) as down_exc:
            await mgr.runner.run_one_down()
        assert "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX" in str(down_exc.value)
        assert await mgr.get_current_version() == 38
        states_down = await repo_query("SELECT key, state FROM system_state;")
        down_by_key = {row["key"]: row for row in states_down}
        assert down_by_key["maintenance"]["state"] == "recovery_required"
        # Roll-forward: reexecutar a migração reparar/limpa o estado recovery_required.
        await mgr.run_migration_up()
        states_ready = await repo_query("SELECT key, state FROM system_state;")
        ready_by_key = {row["key"]: row for row in states_ready}
        assert ready_by_key["maintenance"]["state"] == "normal"

        # Novo runtime publica em background a linha legada válida preservando timestamp
        # original e mantém a linha inválida pendente com erro (nunca descarta evidência).
        rt = _runtime(tmp_path, db, tag="upg")
        await rt.start_audit_reconciliation()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if rt.audit.events:
                break
            await asyncio.sleep(0.1)
        await rt.stop_audit_reconciliation()
        events = rt.audit.events
        assert len(events) == 1
        ev = events[0]
        assert ev.action == "groups.create" and ev.correlation_id == "legacy-ok"
        assert ev.timestamp_utc == "2026-06-01T10:00:00.000000+00:00"
        assert ev.published_at is not None
        assert ev.details.get("origem") == "v36"
        assert rt.audit.verify_chain_full()["valid"] is True
        outbox = rt.audit.outbox_status()
        assert outbox["pending_count"] == 1
        assert outbox["failed_pending_count"] == 1
        assert outbox["publication_state"] == "degraded"
        assert "JSON inválido" in (outbox["last_failure"] or "")
        bad_rows = await repo_query("SELECT attempts, last_error FROM audit_outbox:leg_bad;")
        assert bad_rows[0]["attempts"] >= 1
        assert bad_rows[0]["last_error"]
        _scenario(
            "02",
            "dados/segredos preservados; outbox legada publicada com data original; inválida mantida pendente; rollback bloqueado",
        )
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# Cenários 03-08 — PATCH/leitura/PATCH por nova conexão, concorrência, epochs,
# exclusão com contagens reais, sem órfãos e identidade única da outbox
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_admin_persistence_group_version_connections_conflict_epochs_and_delete_orphans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import (
        PermissionCatalog,
        ResourcePermissionRule,
        RoleAssignment,
        ScopeType,
    )
    from open_notebook.auth.rbac import GroupConflictError, GroupVersionConflictError
    from open_notebook.vault.library import LibraryKind

    db = f"bucketows_p03_grp_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt1 = _runtime(tmp_path, db, tag="g1")
        rt2 = _runtime(tmp_path, db, tag="g2")
        sup, sup_user, sup_pass = _create_persistent_superadmin(rt1, "grp")
        u1 = _create_user(rt1, "grp.u1")
        u2 = _create_user(rt1, "grp.u2")
        u3 = _create_user(rt1, "grp.u3")
        c1, h1 = _login_client(rt1, sup_user, sup_pass)
        c2, h2 = _login_client(rt2, sup_user, sup_pass)

        # Criação via API (instância 1)
        created = c1.post(
            "/api/v1/admin/groups",
            json={"name": f"Grupo-{uuid.uuid4().hex[:8]}", "description": "", "member_user_ids": [u1.id]},
            headers=h1,
        )
        assert created.status_code == 201, created.text
        gid = created.json()["id"]
        assert created.json()["version"] == 1

        # Leitura por nova instância/conexão (instância 2) enxerga versão 1
        listed2 = c2.get("/api/v1/admin/groups").json()
        found = next(g for g in listed2 if g["id"] == gid)
        assert found["version"] == 1 and found["member_user_ids"] == [u1.id]
        _scenario("03", "grupo criado em uma instância visível com versão 1 em nova conexão")

        # PATCH pela instância 2 com versão retornada -> versão 2 persiste
        patch2 = c2.patch(
            f"/api/v1/admin/groups/{gid}",
            json={"name": f"GrupoEditado-{uuid.uuid4().hex[:6]}", "member_user_ids": [u2.id], "expected_version": 1},
            headers=h2,
        )
        assert patch2.status_code == 200, patch2.text
        assert patch2.json()["version"] == 2
        # Leitura pela instância 1 mostra versão 2 persistida (não volta a 1)
        listed1 = c1.get("/api/v1/admin/groups").json()
        found1 = next(g for g in listed1 if g["id"] == gid)
        assert found1["version"] == 2 and found1["member_user_ids"] == [u2.id]
        # PATCH pela instância 1 usando a versão retornada (2) -> versão 3
        patch1 = c1.patch(
            f"/api/v1/admin/groups/{gid}",
            json={"description": "ajuste 3", "expected_version": 2},
            headers=h1,
        )
        assert patch1.status_code == 200, patch1.text
        assert patch1.json()["version"] == 3
        # Formulário antigo (expected_version=1) -> 409 e nada é sobrescrito
        stale = c2.patch(
            f"/api/v1/admin/groups/{gid}",
            json={"name": "Sobrescrita Indevida", "member_user_ids": [u1.id], "expected_version": 1},
            headers=h2,
        )
        assert stale.status_code == 409, stale.text
        still = next(g for g in c1.get("/api/v1/admin/groups").json() if g["id"] == gid)
        assert still["version"] == 3 and still["member_user_ids"] == [u2.id]
        _scenario("03", "PATCH -> leitura -> PATCH com versão retornada persistiu; versão antiga retornou 409")

        # Concorrência real: duas instâncias/connections tentam gravar a mesma versão 3
        barrier = threading.Barrier(2)
        results: List[str] = []
        lock = threading.Lock()

        def concurrent_patch(label: str) -> None:
            worker_rt = _runtime(tmp_path, db, tag=f"conc{label}")
            try:
                current = worker_rt.pdp.groups.get(gid)
                assert current is not None
                updated = current.model_copy(deep=True)
                updated.name = f"Concorrente-{label}-{uuid.uuid4().hex[:6]}"
                updated.version = 4
                barrier.wait(timeout=20)
                try:
                    worker_rt.pdp.persist_group_change(
                        updated,
                        expected_version=3,
                        expected_member_user_ids={u2.id},
                        audit_outbox=(
                            uuid.uuid4().hex,
                            {
                                "action": "groups.update",
                                "resource_type": "group",
                                "resource_id": gid,
                                "outcome": "success",
                                "actor_id": sup.id,
                                "occurred_at": datetime.now(timezone.utc),
                                "details": {"label": label},
                            },
                        ),
                    )
                    with lock:
                        results.append("ok")
                except GroupVersionConflictError:
                    with lock:
                        results.append("conflict")
                except GroupConflictError:
                    with lock:
                        results.append("conflict")
            finally:
                worker_rt.backend.reset_connection()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(concurrent_patch, "A")
            f2 = pool.submit(concurrent_patch, "B")
            f1.result(timeout=60)
            f2.result(timeout=60)
        assert sorted(results) == ["conflict", "ok"], results
        final = rt1.pdp.groups.get(gid)
        assert final is not None and final.version == 4
        assert final.name.startswith("Concorrente-")
        # A transação perdedora não deixou outbox órfã pendente do lado dela
        rt1.audit.drain_outbox()
        _scenario("04", f"duas conexões concorrentes na versão 3: resultado={sorted(results)}; estado final consistente")

        # Epochs individuais na mesma transação (grupo passa a conceder permissão)
        lib = rt1.library.create_library(actor_id=sup.id, name=f"Lib-{uuid.uuid4().hex[:6]}", kind=LibraryKind.PRIVATE)
        rt1.pdp.assign_role(
            RoleAssignment(
                subject_type="group",
                subject_id=gid,
                role_id="role:reader",
                scope_type=ScopeType.LIBRARY,
                scope_id=lib.id,
                granted_by=sup.id,
            ),
            actor_is_superadmin=True,
        )
        ep_u2_before = rt1.auth.users[u2.id].permission_epoch
        ep_u3_before = rt1.auth.users[u3.id].permission_epoch
        # Conflito de versão (409) não pode alterar epochs
        conflict_patch = c1.patch(
            f"/api/v1/admin/groups/{gid}",
            json={"member_user_ids": [u3.id], "expected_version": 3},
            headers=h1,
        )
        assert conflict_patch.status_code == 409
        assert rt1.auth.users[u2.id].permission_epoch == ep_u2_before
        assert rt1.auth.users[u3.id].permission_epoch == ep_u3_before
        # PATCH válido troca u2 por u3 e incrementa ambos os epochs no mesmo commit
        epoch_patch = c1.patch(
            f"/api/v1/admin/groups/{gid}",
            json={"member_user_ids": [u3.id], "expected_version": 4},
            headers=h1,
        )
        assert epoch_patch.status_code == 200, epoch_patch.text
        assert epoch_patch.json()["version"] == 5
        assert rt1.auth.users[u2.id].permission_epoch == ep_u2_before + 1
        assert rt1.auth.users[u3.id].permission_epoch == ep_u3_before + 1
        _scenario("05", "epochs individuais de membros adicionados/removidos incrementados na mesma transação")

        # Regras explicitas vinculadas ao grupo (2 regras) + atribuição (1) serão removidas
        rt1.pdp.add_rule(
            ResourcePermissionRule(
                subject_type="group",
                subject_id=gid,
                scope_type=ScopeType.LIBRARY,
                scope_id=lib.id,
                permission=PermissionCatalog.DOCUMENTS_READ,
                effect="allow",
                granted_by=sup.id,
            ),
            actor_id=sup.id,
            resource=rt1.library.library_node(lib.id),
        )
        rt1.pdp.add_rule(
            ResourcePermissionRule(
                subject_type="group",
                subject_id=gid,
                scope_type=ScopeType.LIBRARY,
                scope_id=lib.id,
                permission=PermissionCatalog.DOCUMENTS_DOWNLOAD,
                effect="deny",
                granted_by=sup.id,
            ),
            actor_id=sup.id,
            resource=rt1.library.library_node(lib.id),
        )
        ep_u3_before_del = rt1.auth.users[u3.id].permission_epoch
        stale_delete = c2.delete(f"/api/v1/admin/groups/{gid}?expected_version=4", headers=h2)
        assert stale_delete.status_code == 409
        assert rt1.pdp.groups.get(gid) is not None
        assert rt1.auth.users[u3.id].permission_epoch == ep_u3_before_del

        deleted = c2.delete(f"/api/v1/admin/groups/{gid}?expected_version=5", headers=h2)
        assert deleted.status_code == 200, deleted.text
        body = deleted.json()
        assert body["deleted"] is True
        assert body["removed_assignments"] == 1
        assert body["removed_rules"] == 2
        # epoch do membro afetado incrementado na exclusão
        assert rt1.auth.users[u3.id].permission_epoch == ep_u3_before_del + 1
        # Sem órfãos em role_assignment/permission_rule/user_group
        orphans_a = await repo_query(
            "SELECT id FROM role_assignment WHERE subject_type = 'group' AND subject_id = $gid;",
            {"gid": gid},
        )
        orphans_r = await repo_query(
            "SELECT id FROM permission_rule WHERE subject_type = 'group' AND subject_id = $gid;",
            {"gid": gid},
        )
        assert orphans_a == [] and orphans_r == []
        assert rt1.pdp.groups.get(gid) is None
        again = c2.delete(f"/api/v1/admin/groups/{gid}", headers=h2)
        assert again.status_code == 404
        _scenario(
            "06/07/08",
            "exclusão retornou contagens reais (1 atribuição, 2 regras), incrementou epoch e não deixou órfãos",
        )

        # Identidade única por mutação: ações groups.* têm correlation_id distintos
        rt1.audit.drain_outbox()
        events = [e for e in rt1.audit.events if e.action.startswith("groups.")]
        corr_ids = [e.correlation_id for e in events]
        assert all(corr_ids) and len(corr_ids) == len(set(corr_ids))
        outbox = rt1.audit.outbox_status()
        assert outbox["pending_count"] == 0
        _scenario("08", f"identidade única por mutação confirmada em {len(corr_ids)} eventos de grupo")
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# Cenários 09-13 — Último superadmin: todos os caminhos, herança de grupo,
# substituição em PATCH, bloqueios, transação e concorrência real
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_admin_persistence_last_superadmin_all_guards_and_real_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import Group, RoleAssignment, ScopeType, UserStatus

    db = f"bucketows_p03_sa_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="sa")
        a = rt.auth.bootstrap_superadmin(
            username=f"sa.a.{uuid.uuid4().hex[:6]}",
            full_name="Super A",
            password="FraseSeguraDeIntegracao2026!",
        )
        b = _create_user(rt, "sa.b")
        b_assn = _assign_superadmin(rt, b.id)
        assert rt.pdp.active_superadmin_user_ids() == {a.id, b.id}
        _scenario("09", "dois superadmins ativos diretos criados em base real")

        # Revogação direta com outro superadmin ativo direto é permitida (IDs normalizados)
        rt.pdp.revoke_assignment(b_assn.id, actor_id=a.id, actor_is_superadmin=True)
        assert rt.pdp.is_superadmin(a.id) and not rt.pdp.is_superadmin(b.id)
        _scenario("10", "revogação de atribuição superadmin com sobrevivente ativo direto permitida")

        # Reconcede a B, desativa B; A (único ativo) não pode ser revogado nem desativado
        _assign_superadmin(rt, b.id)
        rt.auth.set_user_status(b.id, UserStatus.INACTIVE, actor_id=a.id)
        a_assn = next(
            x
            for x in rt.pdp.assignments
            if x.subject_type == "user" and x.subject_id == a.id and x.role_id == "role:superadmin"
        )
        with pytest.raises(PermissionError):
            rt.pdp.revoke_assignment(a_assn.id, actor_id=a.id, actor_is_superadmin=True)
        with pytest.raises(ValueError):
            rt.auth.set_user_status(a.id, UserStatus.INACTIVE, actor_id=a.id)
        assert rt.pdp.active_superadmin_user_ids() == {a.id}
        rt.auth.set_user_status(b.id, UserStatus.ACTIVE, actor_id=a.id)
        assert rt.pdp.active_superadmin_user_ids() == {a.id, b.id}
        _scenario("11", "último superadmin ativo protegido contra revogação e desativação/bloqueio")

        # Concorrência real: desativações simultâneas de A e B em conexões independentes
        status_results: Dict[str, str] = {}
        status_lock = threading.Lock()
        status_barrier = threading.Barrier(2)

        def concurrent_status(uid: str) -> None:
            worker_rt = _runtime(tmp_path, db, tag=f"sast{uid[-4:]}")
            try:
                status_barrier.wait(timeout=20)
                try:
                    worker_rt.auth.set_user_status(uid, UserStatus.INACTIVE, actor_id=uid)
                    with status_lock:
                        status_results[uid] = "ok"
                except ValueError:
                    with status_lock:
                        status_results[uid] = "blocked"
                except Exception as exc:  # pragma: no cover - trilha defensiva
                    with status_lock:
                        status_results[uid] = type(exc).__name__
            finally:
                worker_rt.backend.reset_connection()

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(concurrent_status, a.id)
            fb = pool.submit(concurrent_status, b.id)
            fa.result(timeout=90)
            fb.result(timeout=90)
        assert sorted(status_results.values()) == ["blocked", "ok"], status_results
        active_after_status = rt.pdp.active_superadmin_user_ids()
        assert len(active_after_status) == 1
        survivor = next(iter(active_after_status))
        inactive = b.id if survivor == a.id else a.id
        rt.auth.set_user_status(inactive, UserStatus.ACTIVE, actor_id=survivor)
        assert rt.pdp.active_superadmin_user_ids() == {a.id, b.id}
        _scenario("12", f"desativação concorrente de dois superadmins: um sucesso/um bloqueio ({status_results}); nenhum ficou sem superadmin")

        # Concorrência real: revogações simultâneas das duas atribuições superadmin
        current_assignments = [
            x
            for x in rt.pdp.assignments
            if x.subject_type == "user"
            and x.role_id == "role:superadmin"
            and x.subject_id in (a.id, b.id)
        ]
        assert len(current_assignments) == 2
        revoke_results: Dict[str, str] = {}
        revoke_lock = threading.Lock()
        revoke_barrier = threading.Barrier(2)

        def concurrent_revoke(subject_id: str, assignment_id: str) -> None:
            worker_rt = _runtime(tmp_path, db, tag=f"sarv{subject_id[-4:]}")
            try:
                revoke_barrier.wait(timeout=20)
                try:
                    worker_rt.pdp.revoke_assignment(
                        assignment_id, actor_id=survivor, actor_is_superadmin=True
                    )
                    with revoke_lock:
                        revoke_results[subject_id] = "ok"
                except PermissionError:
                    with revoke_lock:
                        revoke_results[subject_id] = "blocked"
                except Exception as exc:  # pragma: no cover
                    with revoke_lock:
                        revoke_results[subject_id] = type(exc).__name__
            finally:
                worker_rt.backend.reset_connection()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(concurrent_revoke, current_assignments[0].subject_id, current_assignments[0].id)
            f_b = pool.submit(concurrent_revoke, current_assignments[1].subject_id, current_assignments[1].id)
            f_a.result(timeout=90)
            f_b.result(timeout=90)
        assert sorted(revoke_results.values()) == ["blocked", "ok"], revoke_results
        active_after_revoke = rt.pdp.active_superadmin_user_ids()
        assert len(active_after_revoke) == 1
        remaining_super = next(iter(active_after_revoke))
        # Restaura atribuição superadmin do usuário cuja revogação foi bloqueada
        removed_subject = next(k for k, v in revoke_results.items() if v == "ok")
        _assign_superadmin(rt, removed_subject, actor_id=remaining_super)
        assert rt.pdp.active_superadmin_user_ids() == {a.id, b.id}
        _scenario("12", f"revogações concorrentes de superadmin: um sucesso/um bloqueio ({revoke_results}); sobrevivente permaneceu")

        # Herança de grupo como sobrevivente: C via grupo G; revogar diretos de A/B permitido
        c = _create_user(rt, "sa.c")
        d = _create_user(rt, "sa.d")
        grp = Group(name=f"Super Grupo {uuid.uuid4().hex[:8]}", member_user_ids={c.id})
        rt.pdp.persist_group_change(grp)
        rt.pdp.assign_role(
            RoleAssignment(
                subject_type="group",
                subject_id=grp.id,
                role_id="role:superadmin",
                scope_type=ScopeType.SYSTEM,
                scope_id="system",
                granted_by=remaining_super,
            ),
            actor_is_superadmin=True,
        )
        assert rt.pdp.is_superadmin(c.id)
        # Revoga os dois superadmins diretos: C (herdado do grupo) é sobrevivente ativo
        for assn in list(rt.pdp.assignments):
            if (
                assn.subject_type == "user"
                and assn.role_id == "role:superadmin"
                and assn.subject_id in (a.id, b.id)
            ):
                rt.pdp.revoke_assignment(assn.id, actor_id=c.id, actor_is_superadmin=True)
        assert rt.pdp.active_superadmin_user_ids() == {c.id}
        _scenario("11", "revogação com sobrevivente herdado de grupo permitida; C tornou-se o único superadmin ativo")

        # Bloqueios com único superadmin ativo herdado de grupo
        with pytest.raises(PermissionError):
            rt.pdp.authorize_group_change(
                c.id,
                group_id=grp.id,
                before_members={c.id},
                after_members=set(),
            )
        with pytest.raises(PermissionError):
            rt.pdp.persist_group_change(
                grp,
                remove_group=True,
                remove_group_id=grp.id,
                expected_version=1,
                expected_member_user_ids={c.id},
            )
        group_super_assn = next(
            x
            for x in rt.pdp.assignments
            if x.subject_type == "group"
            and x.subject_id == grp.id
            and x.role_id == "role:superadmin"
        )
        with pytest.raises(PermissionError):
            rt.pdp.revoke_assignment(group_super_assn.id, actor_id=c.id, actor_is_superadmin=True)
        with pytest.raises(ValueError):
            rt.auth.set_user_status(c.id, UserStatus.INACTIVE, actor_id=c.id)
        assert rt.pdp.active_superadmin_user_ids() == {c.id}
        _scenario("11", "grupo que sustenta o único superadmin ativo: remoção do membro, exclusão do grupo, revogação e desativação bloqueadas")

        # Substituição em PATCH: trocar o único superadmin ativo do grupo por outro ativo é permitido
        c_client, c_headers = _login_client(rt, c.username, "FraseSeguraDeIntegracao2026!")
        replacement = c_client.patch(
            f"/api/v1/admin/groups/{grp.id}",
            json={"member_user_ids": [d.id], "expected_version": 1},
            headers=c_headers,
        )
        assert replacement.status_code == 200, replacement.text
        assert replacement.json()["version"] == 2
        assert rt.pdp.is_superadmin(d.id) and not rt.pdp.is_superadmin(c.id)
        assert rt.pdp.active_superadmin_user_ids() == {d.id}
        # Remover o novo último membro sem substituto continua bloqueado
        d_client, d_headers = _login_client(rt, d.username, "FraseSeguraDeIntegracao2026!")
        remove_last = d_client.patch(
            f"/api/v1/admin/groups/{grp.id}",
            json={"member_user_ids": [], "expected_version": 2},
            headers=d_headers,
        )
        assert remove_last.status_code == 403, remove_last.text
        delete_last = d_client.delete(f"/api/v1/admin/groups/{grp.id}?expected_version=2", headers=d_headers)
        assert delete_last.status_code == 403, delete_last.text
        assert rt.pdp.groups.get(grp.id) is not None
        _scenario("13", "PATCH com conjunto after completo permitiu substituição de membro superadmin; remoção sem substituto e exclusão continuam 403")
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# Cenários 14-16 — Regras explícitas allow/deny do grupo e validação por recurso
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_admin_persistence_explicit_group_rules_authorization_by_resource(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import (
        Group,
        PermissionCatalog,
        ResourcePermissionRule,
        Role,
        RoleAssignment,
        ScopeType,
    )
    from open_notebook.vault.library import LibraryKind

    rt = _runtime(tmp_path, "bucketows_int", tag="rules")
    sup, sup_user, sup_pass = _create_persistent_superadmin(rt, "rules")
    lib_a = rt.library.create_library(
        actor_id=sup.id, name=f"Regras A {uuid.uuid4().hex[:6]}", kind=LibraryKind.PRIVATE
    )
    suffix = uuid.uuid4().hex[:8]
    rt.pdp.add_role(
        Role(
            id=f"role:stmt_rules_{suffix}",
            name=f"Operador Regras {suffix}",
            description="Operador com gestão de grupos e leitura local",
            permissions={
                PermissionCatalog.USERS_READ,
                PermissionCatalog.USERS_UPDATE,
                PermissionCatalog.DOCUMENTS_READ,
                PermissionCatalog.LIBRARIES_READ,
            },
            applicable_scopes={ScopeType.SYSTEM, ScopeType.LIBRARY, ScopeType.FOLDER, ScopeType.DOCUMENT},
        )
    )
    rt.pdp.add_role(
        Role(
            id=f"role:stmt_no_lib_{suffix}",
            name=f"Operador Sem Biblioteca {suffix}",
            description="Operador com gestão de grupos sem leitura local",
            permissions={PermissionCatalog.USERS_READ, PermissionCatalog.USERS_UPDATE},
            applicable_scopes={ScopeType.SYSTEM, ScopeType.LIBRARY},
        )
    )
    op_ok = _create_user(rt, "rules.ok")
    op_no = _create_user(rt, "rules.no")
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op_ok.id,
            role_id=f"role:stmt_rules_{suffix}",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op_ok.id,
            role_id=f"role:stmt_rules_{suffix}",
            scope_type=ScopeType.LIBRARY,
            scope_id=lib_a.id,
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op_no.id,
            role_id=f"role:stmt_no_lib_{suffix}",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )

    # Grupo sem nenhuma atribuição de papel, mas com regra explícita allow em library A
    grp = Group(name=f"Regra Explicita {suffix}", member_user_ids=set())
    rt.pdp.persist_group_change(grp)
    rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="group",
            subject_id=grp.id,
            scope_type=ScopeType.LIBRARY,
            scope_id=lib_a.id,
            permission=PermissionCatalog.DOCUMENTS_READ,
            effect="allow",
            granted_by=sup.id,
        ),
        actor_id=sup.id,
        resource=rt.library.library_node(lib_a.id),
    )
    assert rt.pdp.group_granted_permissions(grp.id) == {PermissionCatalog.DOCUMENTS_READ}
    ok_client, ok_headers = _login_client(rt, op_ok.username, "FraseSeguraDeIntegracao2026!")
    no_client, no_headers = _login_client(rt, op_no.username, "FraseSeguraDeIntegracao2026!")
    # Operador com documents.read apenas na biblioteca A (mesmo recurso da regra) pode gerenciar
    allowed = ok_client.patch(
        f"/api/v1/admin/groups/{grp.id}",
        json={"description": "permitido no recurso"},
        headers=ok_headers,
    )
    assert allowed.status_code == 200, allowed.text
    # Operador sem a permissão no recurso correspondente é bloqueado (antes evaluate(system) dava 403 indevido ao op_ok)
    denied = no_client.patch(
        f"/api/v1/admin/groups/{grp.id}",
        json={"description": "negado"},
        headers=no_headers,
    )
    assert denied.status_code == 403, denied.text
    assert rt.pdp.groups.get(grp.id).description == "permitido no recurso"
    _scenario("14", "regra explícita allow de grupo validada no recurso (biblioteca A): operador autorizado passou, não autorizado recebeu 403")

    # Grupo com regra explícita de permissão privilegiada é privilegiado: só Superadmin
    privileged_rule = rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="group",
            subject_id=grp.id,
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            permission=PermissionCatalog.USERS_DISABLE,
            effect="allow",
            granted_by=sup.id,
        ),
        actor_id=sup.id,
    )
    privileged_denied = ok_client.patch(
        f"/api/v1/admin/groups/{grp.id}",
        json={"description": "tentativa privilegiada"},
        headers=ok_headers,
    )
    assert privileged_denied.status_code == 403, privileged_denied.text
    rt.pdp.remove_rule(privileged_rule.id, actor_id=sup.id, actor_is_superadmin=True)
    _scenario("15", "grupo com regra explícita de permissão privilegiada bloqueado para operador delegado")

    # Remoção de membro de grupo com regra deny exige autoridade para restaurar a permissão no recurso
    member = _create_user(rt, "rules.member")
    grp_deny = Group(name=f"Regra Deny {suffix}", member_user_ids={member.id})
    rt.pdp.persist_group_change(grp_deny)
    rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="group",
            subject_id=grp_deny.id,
            scope_type=ScopeType.LIBRARY,
            scope_id=lib_a.id,
            permission=PermissionCatalog.DOCUMENTS_READ,
            effect="deny",
            granted_by=sup.id,
        ),
        actor_id=sup.id,
        resource=rt.library.library_node(lib_a.id),
    )
    deny_allowed = ok_client.patch(
        f"/api/v1/admin/groups/{grp_deny.id}",
        json={"member_user_ids": []},
        headers=ok_headers,
    )
    assert deny_allowed.status_code == 200, deny_allowed.text
    # Recoloca membro via superadmin e testa operador sem autoridade de restaurar no recurso
    grp_deny2 = rt.pdp.groups.get(grp_deny.id)
    assert grp_deny2 is not None
    grp_deny2.member_user_ids = {member.id}
    grp_deny2.version = int(grp_deny2.version) + 1
    rt.pdp.persist_group_change(grp_deny2, expected_version=grp_deny2.version - 1, expected_member_user_ids=set())
    deny_blocked = no_client.patch(
        f"/api/v1/admin/groups/{grp_deny.id}",
        json={"member_user_ids": []},
        headers=no_headers,
    )
    assert deny_blocked.status_code == 403, deny_blocked.text
    _scenario("16", "regra deny do grupo: remoção de membro exige autoridade do operador para conceder a permissão restaurada no recurso")


# ---------------------------------------------------------------------------
# Cenários 17-22 — Outbox: identidade única, pendência/indicadores, publicação
# atômica, retry/backoff, restart, reconciliação periódica, dedup, data original,
# intact_with_pending e violated
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_admin_persistence_outbox_recovery_dedup_original_date_indicators_and_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import Group

    db = f"bucketows_p03_obx_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="obx")
        sup, sup_user, sup_pass = _create_persistent_superadmin(rt, "obx")
        client, headers = _login_client(rt, sup_user, sup_pass)

        # Produtor grava duas mutações na outbox sem drenar ainda (identidades distintas)
        grp = Group(name=f"Outbox {uuid.uuid4().hex[:8]}", member_user_ids=set())
        corr1 = f"mut-{uuid.uuid4().hex}"
        corr2 = f"mut-{uuid.uuid4().hex}"
        occurred1 = datetime(2026, 6, 2, 10, 0, 0, tzinfo=timezone.utc)
        occurred2 = datetime(2026, 6, 2, 11, 30, 0, tzinfo=timezone.utc)
        rt.pdp.persist_group_change(
            grp,
            audit_outbox=(
                corr1,
                {
                    "action": "groups.create",
                    "resource_type": "group",
                    "resource_id": grp.id,
                    "outcome": "success",
                    "actor_id": sup.id,
                    "occurred_at": occurred1,
                    "details": {"nome": grp.name},
                },
            ),
        )
        grp2 = rt.pdp.groups.get(grp.id)
        assert grp2 is not None
        grp2.description = "segunda mutação"
        grp2.version = 2
        rt.pdp.persist_group_change(
            grp2,
            expected_version=1,
            expected_member_user_ids=set(),
            audit_outbox=(
                corr2,
                {
                    "action": "groups.update",
                    "resource_type": "group",
                    "resource_id": grp.id,
                    "outcome": "success",
                    "actor_id": sup.id,
                    "occurred_at": occurred2,
                    "details": {"campo": "description"},
                },
            ),
        )
        assert corr1 != corr2
        pending = rt.audit.outbox_status()
        assert pending["pending_count"] == 2
        assert pending["publication_state"] == "pending"
        assert pending["oldest_pending_occurred_at"] == "2026-06-02T10:00:00.000000+00:00"
        _scenario("17", "duas mutações distintas geraram duas linhas pendentes com correlation_id únicos e data original preservada")

        # Indicadores antes da publicação: evidência manual válida cobre a cauda atual (vazia)
        # + pendências => intact_with_pending
        verification = rt.audit.verify_chain_full()
        assert verification["valid"] is True
        assert (
            rt.audit.chain_integrity_status(
                verification, pending, current_tail=rt.audit.current_chain_tail()
            )
            == "intact_with_pending"
        )
        report_pending = rt.audit.integrity_report()
        assert report_pending["state"] == "intact_with_pending"
        assert report_pending["legacy_chain_status"] == "intact_with_pending"
        listed = client.get("/api/v1/admin/audit", headers=headers)
        assert listed.status_code == 200, listed.text
        listed_body = listed.json()
        assert listed_body["outbox"]["pending_count"] == 2
        assert listed_body["chain_status"] == "intact_with_pending"
        outbox_endpoint = client.get("/api/v1/admin/audit/outbox", headers=headers)
        assert outbox_endpoint.status_code == 200, outbox_endpoint.text
        outbox_body = outbox_endpoint.json()
        assert outbox_body["pending_count"] == 2
        assert outbox_body["chain_status"] == "intact_with_pending"
        assert "reconciler" in outbox_body
        _scenario("18", "indicadores em /admin/audit e /admin/audit/outbox mostraram 2 pendentes e chain_status=intact_with_pending")

        # "Restart": nova instância/conexão inicia reconciliação em background (sem bloquear
        # o startup) e publica as duas pendências no primeiro ciclo.
        rt_restarted = _runtime(tmp_path, db, tag="obx_restart")
        # O __init__ NÃO drenou sincronamente: as pendências continuam visíveis antes do start.
        assert rt_restarted.audit.outbox_status()["pending_count"] == 2
        started_at = time.monotonic()
        await rt_restarted.start_audit_reconciliation()
        assert (time.monotonic() - started_at) < 1.0
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if rt_restarted.audit.outbox_status()["pending_count"] == 0:
                break
            await asyncio.sleep(0.1)
        await rt_restarted.stop_audit_reconciliation()
        status_after = rt_restarted.audit.outbox_status()
        assert status_after["pending_count"] == 0, rt_restarted.audit_reconciler_status()
        assert status_after["publication_state"] == "idle"
        events = rt_restarted.audit.events
        outbox_events = [e for e in events if e.correlation_id in (corr1, corr2)]
        assert [e.action for e in outbox_events] == ["groups.create", "groups.update"]
        assert [e.correlation_id for e in outbox_events] == [corr1, corr2]
        # Data original da operação (timestamp_utc) ≠ data de publicação (published_at)
        assert outbox_events[0].timestamp_utc == "2026-06-02T10:00:00.000000+00:00"
        assert outbox_events[1].timestamp_utc == "2026-06-02T11:30:00.000000+00:00"
        assert (
            outbox_events[0].published_at is not None
            and outbox_events[0].published_at != outbox_events[0].timestamp_utc
        )
        # Consulta por intervalo do incidente inclui os eventos publicados depois
        assert len(rt_restarted.audit.query(since="2026-06-02T09:59", until="2026-06-02T10:00")) == 1
        assert len(rt_restarted.audit.query(since="2026-06-02T11:00", until="2026-06-02T12:00")) == 1
        # Drenar novamente é idempotente
        events_count_after_startup = len(events)
        assert rt_restarted.audit.drain_outbox() == 0
        assert len(rt_restarted.audit.events) == events_count_after_startup
        assert rt_restarted.audit.verify_chain_full()["valid"] is True
        intact_report = rt_restarted.audit.integrity_report()
        assert intact_report["state"] == "intact"
        assert intact_report["last_manual_verification"] is not None
        _scenario("19", "nova instância drenou a outbox em background preservando timestamp original e published_at; drenagem repetida idempotente")

        # Deduplicação: evento já gravado com mesmo correlation_id (falha entre inserir e marcar)
        dedup_corr = f"dedup-{uuid.uuid4().hex}"
        existing_event = rt_restarted.audit.record(
            action="groups.update",
            resource_type="group",
            resource_id=grp.id,
            outcome="success",
            actor_id=sup.id,
            correlation_id=dedup_corr,
            details={"dedup": True},
        )
        events_before_dedup = len(rt_restarted.audit.events)
        from open_notebook.database.state_store import to_record_id

        row = {
            "correlation_id": dedup_corr,
            "action": "groups.update",
            "resource_type": "group",
            "resource_id": grp.id,
            "outcome": "success",
            "actor_id": sup.id,
            "details": {"dedup": False},
            "occurred_at": datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc),
            "created_at": datetime.now(timezone.utc),
            "attempts": 0,
        }
        rt_restarted.backend.query(
            "CREATE $rid CONTENT $data;",
            {"rid": to_record_id("audit_outbox", dedup_corr), "data": row},
        )
        assert rt_restarted.audit.drain_outbox() == 1
        events_after_dedup = rt_restarted.audit.events
        assert len(events_after_dedup) == events_before_dedup
        assert any(e.id == existing_event.id for e in events_after_dedup)
        assert rt_restarted.audit.outbox_status()["pending_count"] == 0
        _scenario("20", "dedup por correlation_id reconheceu evento já gravado e marcou a outbox sem duplicar evidência")

        # Falha de publicação: linha inválida não é descartada, registra erro/backoff e degrada indicadores
        bad_corr = f"bad-{uuid.uuid4().hex}"
        rt_restarted.backend.query(
            "CREATE $rid CONTENT $data;",
            {
                "rid": to_record_id("audit_outbox", bad_corr),
                "data": {
                    "correlation_id": bad_corr,
                    "action": "",
                    "resource_type": "",
                    "outcome": "success",
                    "payload": "{json-invalido",
                    "occurred_at": datetime.now(timezone.utc),
                    "created_at": datetime.now(timezone.utc),
                    "attempts": 0,
                },
            },
        )
        assert rt_restarted.audit.drain_outbox() == 0
        bad_status = rt_restarted.audit.outbox_status()
        assert bad_status["pending_count"] == 1
        assert bad_status["failed_pending_count"] == 1
        assert bad_status["publication_state"] == "degraded"
        assert bad_status["last_failure"]
        assert (
            rt_restarted.audit.chain_integrity_status(
                rt_restarted.audit.verify_chain_full(),
                bad_status,
                current_tail=rt_restarted.audit.current_chain_tail(),
            )
            == "intact_with_pending"
        )
        # Backoff: tentativa imediata não incrementa de novo
        attempts_before = await repo_query(
            "SELECT attempts, next_attempt_at FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": bad_corr},
        )
        assert rt_restarted.audit.drain_outbox() == 0
        attempts_after = await repo_query(
            "SELECT attempts FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": bad_corr},
        )
        assert attempts_after[0]["attempts"] == attempts_before[0]["attempts"]
        _scenario("21", "falha de publicação manteve linha pendente com erro/backoff e indicador degraded")

        # Reconciliação periódica em background: publica nova pendência sem nova mutação
        monkeypatch.setenv("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", "1")
        rt_bg = _runtime(tmp_path, db, tag="obx_bg")
        # limpa pendência inválida para medir apenas a nova reconciliação (dado de teste isolado)
        rt_bg.backend.query(
            "DELETE FROM audit_outbox WHERE correlation_id = $cid;", {"cid": bad_corr}
        )
        await rt_bg.start_audit_reconciliation()
        try:
            # Espera o primeiro ciclo (fila vazia) antes de inserir a nova pendência,
            # garantindo que a publicação observada venha do ciclo periódico seguinte.
            first_cycle_deadline = time.monotonic() + 8.0
            while time.monotonic() < first_cycle_deadline:
                if rt_bg.audit_reconciler.last_run_at is not None:
                    break
                await asyncio.sleep(0.05)
            assert rt_bg.audit_reconciler.last_run_at is not None
            bg_corr = f"bg-{uuid.uuid4().hex}"
            rt_bg.backend.query(
                "CREATE $rid CONTENT $data;",
                {
                    "rid": to_record_id("audit_outbox", bg_corr),
                    "data": {
                        "correlation_id": bg_corr,
                        "action": "roles.assign",
                        "resource_type": "system",
                        "resource_id": "system",
                        "outcome": "success",
                        "actor_id": sup.id,
                        "occurred_at": datetime(2026, 6, 2, 13, 0, 0, tzinfo=timezone.utc),
                        "created_at": datetime.now(timezone.utc),
                        "attempts": 0,
                    },
                },
            )
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if rt_bg.audit.outbox_status()["pending_count"] == 0:
                    break
                await asyncio.sleep(0.2)
            assert rt_bg.audit.outbox_status()["pending_count"] == 0
            assert any(e.correlation_id == bg_corr for e in rt_bg.audit.events)
        finally:
            await rt_bg.stop_audit_reconciliation()
        _scenario("22", "reconciliação periódica em background publicou outbox pendente sem nova mutação")

        # Cadeia violada: adulteração de evento é detectada; estado violated tem precedência
        target_event = rt_bg.audit.events[0]
        original_hash = target_event.event_hash
        rt_bg.backend.query(
            "UPDATE $rid SET event_hash = $bad;",
            {
                "rid": to_record_id("audit_event", target_event.id),
                "bad": "0" * 64,
            },
        )
        tampered = rt_bg.audit.verify_chain_full()
        assert tampered["valid"] is False
        violated_outbox = rt_bg.audit.outbox_status()
        assert (
            rt_bg.audit.chain_integrity_status(
                tampered, violated_outbox, current_tail=rt_bg.audit.current_chain_tail()
            )
            == "compromised"
        )
        assert rt_bg.audit.legacy_chain_status("compromised") == "violated"
        # Restaura o hash original para não contaminar a cadeia do banco de integração
        rt_bg.backend.query(
            "UPDATE $rid SET event_hash = $orig;",
            {"rid": to_record_id("audit_event", target_event.id), "orig": original_hash},
        )
        assert rt_bg.audit.verify_chain_full()["valid"] is True
        _scenario("22", "adulteração detectada (valid=false, chain_status=compromised); hash restaurado ao final")
        rt.audit.drain_outbox()
        rt_restarted.backend.reset_connection()
        rt_bg.backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
