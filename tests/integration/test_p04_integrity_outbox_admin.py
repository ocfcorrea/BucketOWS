"""Testes de integração P0.4 — integridade auditável, exportação consistente,
superadmin canônico (IDs numéricos/grupos/PDP×SQL) e ciclo de vida do reconciliador.

Cobre P04-05, P04-06, P04-07 e P04-08 em SurrealDB real.
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
import pytest_asyncio

from open_notebook.database.async_migrate import (
    AsyncMigrationManager,
)
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.security.audit import AuditLogger, AuditOutboxReconciler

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
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_BASE_SECONDS", "2")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_MAX_SECONDS", "60")
    monkeypatch.delenv("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", raising=False)


def _backend(database: str) -> SurrealBackend:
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


async def _run_migrations(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncMigrationManager:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()
    return mgr


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


def _create_user(rt: Any, prefix: str):
    return rt.auth.create_user(
        username=f"{prefix}.{uuid.uuid4().hex[:10]}",
        full_name=f"Usuario {prefix}",
        password="FraseSeguraDeIntegracao2026!",
        actor_id=None,
    )


def _assign_superadmin(rt: Any, user_id: str):
    from open_notebook.auth.models import RoleAssignment, ScopeType

    return rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=user_id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=user_id,
        ),
        actor_is_superadmin=True,
    )


def _add_outbox(
    backend: SurrealBackend,
    *,
    action: str = "groups.create",
    resource_type: str = "group",
    actor_id: Optional[str] = "user:p04",
    occurred_at: Optional[datetime] = None,
    details: Optional[Dict[str, Any]] = None,
) -> str:
    corr = f"p04-{uuid.uuid4().hex}"
    sql, params = AuditLogger.build_outbox_upsert(
        outbox_id=corr,
        action=action,
        resource_type=resource_type,
        resource_id=f"{resource_type}:x",
        outcome="success",
        actor_id=actor_id,
        occurred_at=occurred_at or datetime.now(timezone.utc),
        details=details or {"origem": "teste"},
    )
    backend.query(sql, params)
    return corr


def _as_id_set(raw: Any) -> set[str]:
    value = raw
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], list):
        value = value[0]
    if isinstance(value, list):
        return {str(item) for item in value}
    return {str(value)}


class _QueryFailBackend:
    """Proxy que falha ao consultar audit_event/audit_outbox e em transações."""

    def __init__(self, inner: SurrealBackend, *, fail_all: bool = False) -> None:
        self._inner = inner
        self._fail_all = fail_all

    def query(self, sql: str, params: Optional[Dict[str, Any]] = None, **kwargs: Any):
        if self._fail_all or "audit_outbox" in sql or "audit_event" in sql:
            raise RuntimeError("Banco indisponível (falha injetada).")
        return self._inner.query(sql, params, **kwargs)

    def run_transaction(self, sql: str, params: Optional[Dict[str, Any]] = None):
        raise RuntimeError("Banco indisponível (transação injetada).")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _ToggleAuditBackend:
    """Proxy que pode falhar apenas leitura da outbox e alternar sucesso/falha."""

    def __init__(self, inner: SurrealBackend) -> None:
        self._inner = inner
        self.fail_outbox_select = True
        self.fail_tail_select = False

    def query(self, sql: str, params: Optional[Dict[str, Any]] = None, **kwargs: Any):
        if self.fail_outbox_select and "audit_outbox" in sql and sql.lstrip().upper().startswith("SELECT"):
            raise RuntimeError("Falha de leitura da outbox (injetada).")
        if self.fail_tail_select and "SELECT seq, event_hash FROM audit_event" in sql:
            raise RuntimeError("Falha de leitura da cauda (injetada).")
        return self._inner.query(sql, params, **kwargs)

    def run_transaction(self, sql: str, params: Optional[Dict[str, Any]] = None):
        return self._inner.run_transaction(sql, params)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


# ---------------------------------------------------------------------------
# P04-05 / P04-06 — Evidência manual persistida, estados canônicos, exportação
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p04_integrity_evidence_states_export_snapshot_and_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_int_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)
        audit = AuditLogger(backend=backend)

        # Cadeia vazia sem evidência manual: nunca declarar intact.
        rep0 = audit.integrity_report()
        assert rep0["state"] == rep0["chain_status"] == "verification_required"
        assert rep0["legacy_chain_status"] == "unknown"
        assert rep0["chain_status_version"] == "p0.4"
        assert rep0["last_manual_verification"] is None
        assert rep0["outbox"]["available"] is True and rep0["outbox"]["pending_count"] == 0
        assert rep0["current_tail"]["last_seq"] == 0

        v0 = audit.verify_chain_full(actor_id="user:verifier")
        assert v0["valid"] is True and v0["persisted"] is True
        assert v0["last_seq"] == 0 and v0["tail_hash"] == "GENESIS"
        assert v0["checked_at"].endswith("+00:00")
        rep1 = audit.integrity_report()
        assert rep1["state"] == "intact" and rep1["legacy_chain_status"] == "intact"
        assert rep1["last_manual_verification"]["checked_at"] == v0["checked_at"]
        persisted_row = backend.query("SELECT details FROM system_state:audit_verification;")
        assert persisted_row and persisted_row[0]["details"]["checked_at"] == v0["checked_at"]

        # Nova instância lê evidência manual persistida (histórico e horário preservados).
        audit_other = AuditLogger(backend=_backend(db))
        loaded = audit_other.get_chain_verification()
        assert loaded is not None and loaded["checked_at"] == v0["checked_at"]
        assert audit_other.integrity_report()["state"] == "intact"
        # Chamada automática (persist_manual=False) não sobrescreve a evidência manual,
        # mesmo que a cauda mude depois.
        auto = audit_other.verify_chain_full(persist_manual=False)
        assert auto["valid"] is True and "persisted" not in auto
        assert audit_other.get_chain_verification()["checked_at"] == v0["checked_at"]

        # Nova publicação altera a cauda: evidência antiga não cobre mais => verification_required.
        ev1 = audit_other.record(
            action="groups.create",
            resource_type="group",
            resource_id="group:g1",
            outcome="success",
            actor_id="user:u1",
            timestamp_utc="2026-06-01T10:00:00.000000+00:00",
            details={"origem": "direto"},
        )
        rep_stale = audit_other.integrity_report()
        assert rep_stale["state"] == "verification_required"
        assert rep_stale["legacy_chain_status"] == "unknown"
        assert rep_stale["last_manual_verification"]["checked_at"] == v0["checked_at"]

        # Outbox pendente no escopo + evidência manual atual => intact_with_pending.
        occ1 = datetime(2026, 6, 1, 11, 0, 0, tzinfo=timezone.utc)
        corr_a = _add_outbox(
            backend,
            action="groups.create",
            actor_id="user:u1",
            occurred_at=occ1,
            details={"origem": "outbox"},
        )
        occ2 = datetime(2026, 6, 2, 9, 30, 0, tzinfo=timezone.utc)
        _add_outbox(
            backend,
            action="documents.upload",
            resource_type="document",
            actor_id="user:u2",
            occurred_at=occ2,
            details={"origem": "outbox"},
        )
        v1 = audit_other.verify_chain_full()
        assert v1["valid"] is True and v1["last_seq"] == 1
        rep_pending = audit_other.integrity_report()
        assert rep_pending["state"] == "intact_with_pending"
        assert rep_pending["legacy_chain_status"] == "intact_with_pending"
        assert rep_pending["outbox"]["pending_count"] == 2

        # Exportação: snapshot transacional; pendência no escopo marca incompleto.
        snap_pending = audit_other.export_snapshot(action="groups.create")
        assert snap_pending["consistency"]["snapshot"] == "surreal_transaction"
        assert snap_pending["consistency"]["complete"] is False
        assert snap_pending["consistency"]["reason"] == "pending_outbox_in_scope"
        assert snap_pending["consistency"]["outbox_pending_in_scope"] == 1
        assert snap_pending["consistency"]["outbox_pending_total"] == 2
        assert snap_pending["boundary_seq"] == 1
        assert snap_pending["boundary_tail_hash"] == ev1.event_hash
        assert snap_pending["exported"] == 1 and snap_pending["total_matched"] == 1
        assert snap_pending["outbox_snapshot"]["pending_in_scope"] == 1
        # Filtro em escopo sem pendências: pendências fora do escopo não tornam o escopo incompleto.
        snap_scope = audit_other.export_snapshot(action="users.update")
        assert snap_scope["consistency"]["complete"] is True
        assert snap_scope["consistency"]["outbox_pending_in_scope"] == 0
        assert snap_scope["consistency"]["outbox_pending_total"] == 2
        assert snap_scope["exported"] == 0

        # Publicação: occurred_at (timestamp_utc) preservado e published_at distinto.
        published = audit_other.drain_outbox()
        assert published >= 2
        rep_after_pub = audit_other.integrity_report()
        assert rep_after_pub["state"] == "verification_required"  # cauda mudou sem nova verificação
        events_after = audit_other.events
        group_outbox = next(
            e for e in events_after if e.correlation_id == corr_a
        )
        assert group_outbox.timestamp_utc == "2026-06-01T11:00:00.000000+00:00"
        assert group_outbox.published_at is not None
        assert group_outbox.published_at != group_outbox.timestamp_utc
        assert group_outbox.details.get("origem") == "outbox"
        assert rep_after_pub["outbox"]["pending_count"] == 0
        v2 = audit_other.verify_chain_full()
        assert v2["valid"] is True and v2["last_seq"] == len(events_after)
        assert audit_other.integrity_report()["state"] == "intact"

        # Filtros temporais por ocorrência (timestamp_utc), ator, ação, resultado e ordenação.
        audit_other.record(
            action="users.update",
            resource_type="user",
            resource_id="user:u3",
            outcome="denied",
            actor_id="user:u3",
            timestamp_utc="2026-06-03T08:15:00.000000+00:00",
            details={},
        )
        snap_range = audit_other.export_snapshot(
            since="2026-06-01T10:30", until="2026-06-01T11:30"
        )
        assert snap_range["total_matched"] == 1
        assert snap_range["events"][0].action == "groups.create"
        assert snap_range["events"][0].correlation_id == corr_a
        snap_actor = audit_other.export_snapshot(actor_id="user:u3", outcome="denied", order="asc")
        assert snap_actor["total_matched"] == 1
        assert snap_actor["events"][0].action == "users.update"
        snap_trunc = audit_other.export_snapshot(limit=1, order="desc")
        assert snap_trunc["truncated"] is True
        assert snap_trunc["consistency"]["complete"] is False
        assert snap_trunc["consistency"]["reason"] == "truncated_by_limit"
        assert snap_trunc["exported"] == 1 and snap_trunc["total_matched"] == len(audit_other.events)

        # Falha do banco: estados unavailable e erro explícito na exportação (nunca parcial).
        audit_down = AuditLogger(backend=_QueryFailBackend(backend))
        rep_down = audit_down.integrity_report()
        assert rep_down["state"] == "unavailable"
        assert rep_down["outbox"]["available"] is False
        assert rep_down["outbox"]["pending_count"] is None
        with pytest.raises(RuntimeError):
            audit_down.export_snapshot()
        direct_outbox_down = audit_down.outbox_status()
        assert direct_outbox_down["available"] is False
        assert direct_outbox_down["pending_count"] is None
        assert direct_outbox_down["error"]

        # Adulteração de hash => compromised (legacy violated), precedência máxima.
        first = audit_other.events[0]
        original_hash = first.event_hash
        backend.query(
            "UPDATE $rid SET event_hash = $bad;",
            {"rid": to_record_id("audit_event", first.id), "bad": "0" * 64},
        )
        tampered = audit_other.verify_chain_full()
        assert tampered["valid"] is False
        assert tampered["failure_reason"] == "event_hash_mismatch"
        rep_comp = audit_other.integrity_report()
        assert rep_comp["state"] == "compromised"
        assert rep_comp["legacy_chain_status"] == "violated"
        backend.query(
            "UPDATE $rid SET event_hash = $orig;",
            {"rid": to_record_id("audit_event", first.id), "orig": original_hash},
        )
        assert audit_other.verify_chain_full()["valid"] is True

        # Exclusão de evento intermediário => lacuna de sequência detectada e comprometida.
        all_events = audit_other.events
        assert len(all_events) >= 3
        backend.query(
            "DELETE $rid;", {"rid": to_record_id("audit_event", all_events[1].id)}
        )
        gap = audit_other.verify_chain_full()
        assert gap["valid"] is False
        assert gap["failure_reason"] in (
            "sequence_gap_or_duplicate",
            "previous_hash_mismatch",
        )
        assert audit_other.integrity_report()["state"] == "compromised"

        # Cadeia danificada não pode ser exportada como íntegra; snapshot ainda é consistente.
        snap_comp = audit_other.export_snapshot()
        assert snap_comp["consistency"]["complete"] is True

        # Concorrência: publicação enquanto exporta mantém fronteira/coerência internas.
        db2 = f"bucketows_p04_exconc_{uuid.uuid4().hex[:8]}"
        monkeypatch.setenv("SURREAL_DATABASE", db2)
        try:
            await _run_migrations(db2, monkeypatch)
            b2 = _backend(db2)
            writer = AuditLogger(backend=_backend(db2))
            reader = AuditLogger(backend=_backend(db2))
            corrs = [
                _add_outbox(b2, action="roles.assign", actor_id="user:conc")
                for _ in range(12)
            ]

            def drain_worker() -> None:
                local = AuditLogger(backend=_backend(db2))
                for _ in range(12):
                    local.drain_outbox(limit=1)
                    time.sleep(0.005)

            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(drain_worker)
                snapshots: List[Dict[str, Any]] = []
                for _ in range(20):
                    snap = reader.export_snapshot()
                    snapshots.append(snap)
                    assert snap["consistency"]["snapshot"] == "surreal_transaction"
                    assert snap["exported"] == len(snap["events"])
                    assert all(int(e.seq) <= int(snap["boundary_seq"]) for e in snap["events"])
                    if snap["events"]:
                        assert int(snap["events"][0].seq) == int(snap["boundary_seq"])
                    if not snap["truncated"]:
                        assert snap["exported"] == snap["total_matched"]
                    if snap["boundary_seq"] > 0:
                        row = b2.query(
                            "SELECT seq, event_hash FROM audit_event WHERE seq = $seq LIMIT 1;",
                            {"seq": int(snap["boundary_seq"])},
                        )
                        assert row and row[0]["event_hash"] == snap["boundary_tail_hash"]
                    time.sleep(0.002)
                fut.result(timeout=30)
            # Após drenagem completa, todas as publicações estão na cadeia sem duplicatas.
            final_events = reader.events
            published_corrs = [e.correlation_id for e in final_events if e.correlation_id in set(corrs)]
            assert sorted(published_corrs) == sorted(corrs)
            assert len(published_corrs) == len(set(published_corrs))
            assert reader.integrity_report()["outbox"]["pending_count"] == 0
            b2.reset_connection()
            writer._backend.reset_connection()
            reader._backend.reset_connection()
        finally:
            await _drop_database(db2, monkeypatch)

        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# P04-07 — Superadmin canônico: IDs numéricos, grupo com sobrevivente direto,
# paridade PDP × SQL
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p04_superadmin_numeric_ids_group_delete_survivor_and_pdp_sql_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from open_notebook.auth.models import Group, RoleAssignment, ScopeType

    db = f"bucketows_p04_sup_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="sup")

        # IDs all-digit são escapados por type::string(id); funções normalizam via record::id.
        await repo_query(
            """
            CREATE user:123456 SET username = 'numeric.adm', full_name = 'Numeric Adm', status = 'active', permission_epoch = 1;
            CREATE user:654321 SET username = 'numeric.blocked', full_name = 'Numeric Blocked', status = 'blocked', permission_epoch = 1;
            CREATE user_group:num_group SET name = 'Grupo Numerico', member_user_ids = [user:123456, user:654321];
            """
        )
        rt.pdp.assign_role(
            RoleAssignment(
                subject_type="user",
                subject_id="user:123456",
                role_id="role:superadmin",
                scope_type=ScopeType.SYSTEM,
                scope_id="system",
                granted_by="user:123456",
            ),
            actor_is_superadmin=True,
        )
        # Atribuição de grupo (superadmin herdado) para o ID numérico.
        rt.pdp.assign_role(
            RoleAssignment(
                subject_type="group",
                subject_id="user_group:num_group",
                role_id="role:superadmin",
                scope_type=ScopeType.SYSTEM,
                scope_id="system",
                granted_by="user:123456",
            ),
            actor_is_superadmin=True,
        )
        sql_direct_group = _as_id_set(
            await repo_query(
                "RETURN fn::bucketows_active_superadmin_ids_after_group('user_group:num_group', [], true);"
            )
        )
        assert sql_direct_group == {"user:123456"}
        sql_active = _as_id_set(await repo_query("RETURN fn::bucketows_active_superadmin_ids(NONE, NONE);"))
        assert "user:123456" in sql_active
        assert "user:654321" not in sql_active
        pdp_active = rt.pdp.active_superadmin_user_ids()
        assert "user:123456" in pdp_active
        assert "user:654321" not in pdp_active
        assert pdp_active == sql_active
        assert rt.pdp.is_superadmin("user:123456") is True
        assert rt.pdp.is_superadmin("user:654321") is False
        # Exclusão do usuário numérico (ex.: desativação) reflete na função SQL.
        sql_excl = _as_id_set(
            await repo_query(
                "RETURN fn::bucketows_active_superadmin_ids(NONE, 'user:123456');"
            )
        )
        assert "user:123456" not in sql_excl

        # Novo runtime/superadmin direto: DELETE de grupo que atribuía superadmin com
        # sobrevivente direto ativo deve ser permitido (correção do bug after_set=set()).
        sup = _create_user(rt, "sup.direct")
        _assign_superadmin(rt, sup.id)
        rt2 = _runtime(tmp_path, db, tag="sup2")
        group = Group(
            name=f"Grupo Super {uuid.uuid4().hex[:6]}",
            description="",
            member_user_ids=set(),
        )
        rt2.pdp.persist_group_change(group)
        rt2.pdp.assign_role(
            RoleAssignment(
                subject_type="group",
                subject_id=group.id,
                role_id="role:superadmin",
                scope_type=ScopeType.SYSTEM,
                scope_id="system",
                granted_by=sup.id,
            ),
            actor_is_superadmin=True,
        )
        from fastapi.testclient import TestClient

        from api.bucketows_app import create_bucketows_app

        client = TestClient(create_bucketows_app(runtime=rt))
        login = client.post(
            "/api/v1/auth/login",
            json={"username": sup.username, "password": "FraseSeguraDeIntegracao2026!"},
        )
        assert login.status_code == 200, login.text
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}
        deleted = client.delete(f"/api/v1/admin/groups/{group.id}", headers=headers)
        assert deleted.status_code == 200, deleted.text
        assert deleted.json()["deleted"] is True
        assert rt.pdp.groups.get(group.id) is None
        assert rt.pdp.is_superadmin(sup.id) is True
        assert rt.pdp.is_superadmin("user:123456") is True

        rt.backend.reset_connection()
        rt2.backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# P04-08 — Ciclo de vida do reconciliador: startup em background, backlog,
# dedup/lease/backoff, concorrência, falha de banco e shutdown cooperativo
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_p04_reconciler_lifecycle_claims_backoff_concurrency_and_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_p04_rec_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", db)
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)

        # 1) Startup com fila vazia: start() não bloqueia e o primeiro ciclo roda em background.
        audit = AuditLogger(backend=_backend(db))
        rec = AuditOutboxReconciler(audit, interval_seconds=1.0, owner="rec-empty")
        t0 = time.monotonic()
        rec.start()
        assert (time.monotonic() - t0) < 0.3
        assert rec.last_run_at is None  # task agendada, ainda não executada sincronamente
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and rec.last_run_at is None:
            await asyncio.sleep(0.05)
        assert rec.last_run_at is not None and rec.last_error is None
        await rec.stop()
        assert rec._task is None
        assert audit.outbox_status()["pending_count"] == 0

        # 2) Backlog: primeiro ciclo em background publica todas as pendências.
        for idx in range(3):
            _add_outbox(
                backend,
                action="roles.assign",
                resource_type="system",
                actor_id=f"user:backlog{idx}",
                occurred_at=datetime(2026, 6, 4, 10, idx, 0, tzinfo=timezone.utc),
            )
        audit_bg = AuditLogger(backend=_backend(db))
        rec_bg = AuditOutboxReconciler(audit_bg, interval_seconds=1.0, owner="rec-bg")
        rec_bg.start()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if audit_bg.outbox_status()["pending_count"] == 0:
                break
            await asyncio.sleep(0.05)
        await rec_bg.stop()
        backlog_events = [e for e in audit_bg.events if e.actor_id and e.actor_id.startswith("user:backlog")]
        assert len(backlog_events) == 3
        assert backlog_events[0].timestamp_utc == "2026-06-04T10:00:00.000000+00:00"
        assert backlog_events[0].published_at is not None

        # 3) Dedup por correlation_id preserva published_at original e não cria evento novo.
        corr_dedup = f"dedup-{uuid.uuid4().hex}"
        existing_ev = audit_bg.record(
            action="groups.update",
            resource_type="group",
            resource_id="group:dedup",
            outcome="success",
            actor_id="user:dedup",
            correlation_id=corr_dedup,
            timestamp_utc="2026-05-01T00:00:00.000000+00:00",
            details={"origem": "existente"},
        )
        _add_outbox(backend, action="groups.update", resource_type="group", actor_id="user:dedup")
        backend.query(
            "UPDATE audit_outbox SET correlation_id = $cid, action = 'groups.update' "
            "WHERE processed_at = NONE;",
            {"cid": corr_dedup},
        )
        events_before_dedup = len(audit_bg.events)
        last_pub_before = audit_bg.outbox_status()["last_published_at"]
        assert audit_bg.drain_outbox() == 1
        assert len(audit_bg.events) == events_before_dedup
        dedup_row = backend.query(
            "SELECT processed_at, published_at, event_id FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": corr_dedup},
        )[0]
        assert dedup_row["processed_at"] is not None
        assert str(dedup_row["event_id"]) == existing_ev.id
        dedup_pub = str(dedup_row["published_at"])
        existing_pub = str(existing_ev.published_at)
        assert dedup_pub == existing_pub
        assert audit_bg.outbox_status()["last_published_at"] == last_pub_before or dedup_pub <= str(audit_bg.outbox_status()["last_published_at"])

        # 4) Lease/claim: locked_until futuro e next_attempt_at futuro não são reivindicados;
        #    após expirar/passar, são publicados; dedup não altera published_at do existente.
        future = datetime.now(timezone.utc) + timedelta(minutes=5)
        corr_lease = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:lease")
        corr_backoff = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:backoff")
        backend.query(
            "UPDATE audit_outbox SET lock_owner = 'outro', locked_until = $future WHERE correlation_id = $cid;",
            {"future": future, "cid": corr_lease},
        )
        backend.query(
            "UPDATE audit_outbox SET next_attempt_at = $future, last_error = 'erro anterior' WHERE correlation_id = $cid;",
            {"future": future, "cid": corr_backoff},
        )
        # Também bloqueia a leitura direta: drain não deve ver estas linhas ainda.
        assert audit_bg.drain_outbox() == 0
        pending_rows = {
            str(r["correlation_id"]): r
            for r in backend.query("SELECT correlation_id, processed_at FROM audit_outbox WHERE processed_at = NONE;")
        }
        assert corr_lease in pending_rows and corr_backoff in pending_rows
        past = datetime.now(timezone.utc) - timedelta(seconds=5)
        backend.query(
            "UPDATE audit_outbox SET locked_until = $past WHERE correlation_id = $cid;",
            {"past": past, "cid": corr_lease},
        )
        backend.query(
            "UPDATE audit_outbox SET next_attempt_at = $past WHERE correlation_id = $cid;",
            {"past": past, "cid": corr_backoff},
        )
        assert audit_bg.drain_outbox() == 2
        assert audit_bg.outbox_status()["pending_count"] == 0

        # 5) Concorrência: dois reconciliadores não duplicam eventos nem publicações;
        #    apenas o vencedor processa cada linha.
        corrs_conc = [
            _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:conc")
            for _ in range(6)
        ]
        audit_a = AuditLogger(backend=_backend(db))
        audit_b = AuditLogger(backend=_backend(db))
        rec_a = AuditOutboxReconciler(audit_a, interval_seconds=1.0, owner="rec-a")
        rec_b = AuditOutboxReconciler(audit_b, interval_seconds=1.0, owner="rec-b")
        p_a, p_b = await asyncio.gather(rec_a.run_once(), rec_b.run_once())
        assert p_a + p_b == 6
        events_conc = [e for e in audit_a.events if e.correlation_id in set(corrs_conc)]
        assert sorted(e.correlation_id for e in events_conc) == sorted(corrs_conc)
        assert len(events_conc) == len(set(e.correlation_id for e in events_conc)) == 6
        processed_conc = backend.query(
            "SELECT correlation_id FROM audit_outbox WHERE processed_at != NONE;"
        )
        grouped = [str(r["correlation_id"]) for r in processed_conc if str(r["correlation_id"]) in set(corrs_conc)]
        assert sorted(grouped) == sorted(corrs_conc)

        corr_single = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:single")
        r_a2 = AuditOutboxReconciler(AuditLogger(backend=_backend(db)), owner="single-a")
        r_b2 = AuditOutboxReconciler(AuditLogger(backend=_backend(db)), owner="single-b")
        s_a, s_b = await asyncio.gather(r_a2.run_once(), r_b2.run_once())
        assert sorted([s_a, s_b]) == [0, 1]
        single_events = [e for e in audit_a.events if e.correlation_id == corr_single]
        assert len(single_events) == 1
        # Apenas um vencedor deixou a linha processada; outbox marca event_id/processed_at.
        row_single = backend.query(
            "SELECT processed_at, event_id FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": corr_single},
        )[0]
        assert row_single["processed_at"] is not None and row_single["event_id"] is not None

        # 6) Falha de leitura da cauda: registrada na linha com backoff (sem descartar).
        toggle = _ToggleAuditBackend(_backend(db))
        audit_fail = AuditLogger(backend=toggle)
        corr_tail_fail = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:tailfail")
        toggle.fail_outbox_select = False
        toggle.fail_tail_select = True
        assert audit_fail.drain_outbox() == 0
        row_fail = backend.query(
            "SELECT attempts, last_error, next_attempt_at, processed_at FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": corr_tail_fail},
        )[0]
        assert row_fail["attempts"] >= 1
        assert row_fail["last_error"] and "Falha de leitura da cauda" in str(row_fail["last_error"])
        assert row_fail["next_attempt_at"] is not None and row_fail["processed_at"] is None
        # Backoff ativo: tentativa imediata não incrementa nem publica.
        attempts_before = int(row_fail["attempts"])
        toggle.fail_tail_select = False
        assert audit_fail.drain_outbox() == 0
        attempts_after = backend.query(
            "SELECT attempts FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": corr_tail_fail},
        )[0]["attempts"]
        assert int(attempts_after) == attempts_before
        # Controle com next_attempt_at no passado: publica e limpa.
        backend.query(
            "UPDATE audit_outbox SET next_attempt_at = $past WHERE correlation_id = $cid;",
            {"past": past, "cid": corr_tail_fail},
        )
        assert audit_fail.drain_outbox() == 1
        assert audit_fail.outbox_status()["pending_count"] == 0

        # 7) Falha de banco no ciclo: last_error preenchido; sucesso posterior sem publicação limpa erro.
        audit_clear = AuditLogger(backend=toggle)
        toggle.fail_outbox_select = True
        rec_clear = AuditOutboxReconciler(audit_clear, interval_seconds=1.0, owner="rec-clear")
        assert await rec_clear.run_once() == 0
        assert rec_clear.last_error and "leitura outbox" in rec_clear.last_error
        assert audit_clear._outbox_last_reconciliation_error
        toggle.fail_outbox_select = False
        assert await rec_clear.run_once() == 0
        assert rec_clear.last_error is None
        assert audit_clear._outbox_last_reconciliation_error is None

        # 8) Reconciliação periódica publica nova pendência sem nova mutação (primeiro ciclo
        #    é aguardado antes de inserir a linha; publicação vem do ciclo seguinte).
        monkeypatch.setenv("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", "1")
        audit_per = AuditLogger(backend=_backend(db))
        rec_per = AuditOutboxReconciler(audit_per, interval_seconds=1.0, owner="rec-periodic")
        rec_per.start()
        try:
            first_deadline = time.monotonic() + 5
            while time.monotonic() < first_deadline and rec_per.last_run_at is None:
                await asyncio.sleep(0.05)
            assert rec_per.last_run_at is not None
            corr_per = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:periodic")
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if any(e.correlation_id == corr_per for e in audit_per.events):
                    break
                await asyncio.sleep(0.1)
            assert any(e.correlation_id == corr_per for e in audit_per.events)
        finally:
            await rec_per.stop()

        # 9) Shutdown cooperativo: stop() aguarda o ciclo em andamento (sem cancelar thread),
        #    interrompe entre linhas e permite retomar após reinício.
        corr_slow_1 = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:slow")
        corr_slow_2 = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:slow")
        audit_slow = AuditLogger(backend=_backend(db))
        original_publish = audit_slow._publish_outbox_row
        started = threading.Event()
        finished = threading.Event()
        call_count = {"n": 0}

        def slow_publish(row: Dict[str, Any], owner: str) -> str:
            call_count["n"] += 1
            started.set()
            time.sleep(0.35)
            result = original_publish(row, owner)
            finished.set()
            return result

        audit_slow._publish_outbox_row = slow_publish  # type: ignore[method-assign]
        rec_slow = AuditOutboxReconciler(audit_slow, interval_seconds=5.0, owner="rec-slow")
        rec_slow.start()
        wait_deadline = time.monotonic() + 5
        while time.monotonic() < wait_deadline and not started.is_set():
            await asyncio.sleep(0.02)
        assert started.is_set(), "primeiro ciclo não iniciou"
        stop_started = time.monotonic()
        await rec_slow.stop(timeout=5.0)
        stop_elapsed = time.monotonic() - stop_started
        assert finished.is_set()
        assert stop_elapsed >= 0.1  # aguardou a thread em curso terminar
        assert call_count["n"] == 1
        pending_after_stop = audit_slow.outbox_status()["pending_count"]
        assert pending_after_stop == 1
        slow_done = [e for e in audit_slow.events if e.correlation_id in (corr_slow_1, corr_slow_2)]
        assert len(slow_done) == 1
        # Reinício drena a pendência restante.
        rec_restart = AuditOutboxReconciler(
            AuditLogger(backend=_backend(db)), interval_seconds=1.0, owner="rec-restart"
        )
        assert await rec_restart.run_once() == 1
        final_slow = [e for e in audit_slow.events if e.correlation_id in (corr_slow_1, corr_slow_2)]
        assert len(final_slow) == 2

        # Timeout de stop é explícito (não cancela silenciosamente a thread).
        corr_timeout = _add_outbox(backend, action="roles.assign", resource_type="system", actor_id="user:timeout")
        audit_to = AuditLogger(backend=_backend(db))
        orig_to = audit_to._publish_outbox_row
        to_started = threading.Event()
        to_finished = threading.Event()

        def very_slow(row: Dict[str, Any], owner: str) -> str:
            to_started.set()
            time.sleep(0.4)
            result = orig_to(row, owner)
            to_finished.set()
            return result

        audit_to._publish_outbox_row = very_slow  # type: ignore[method-assign]
        rec_to = AuditOutboxReconciler(audit_to, interval_seconds=5.0, owner="rec-timeout")
        rec_to.start()
        wait_deadline = time.monotonic() + 5
        while time.monotonic() < wait_deadline and not to_started.is_set():
            await asyncio.sleep(0.02)
        assert to_started.is_set()
        with pytest.raises(RuntimeError, match="Timeout aguardando drenagem"):
            await rec_to.stop(timeout=0.05)
        # Thread conclui o trabalho em andamento (não foi morta/cancelada).
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not to_finished.is_set():
            await asyncio.sleep(0.05)
        assert to_finished.is_set()
        await asyncio.sleep(0.1)
        assert any(e.correlation_id == corr_timeout for e in audit_to.events)

        # start_audit_reconciliation do runtime usa apenas background (sem drenagem dupla).
        rt = _runtime(tmp_path, db, tag="rec-rt")
        called = {"drain": False}

        def fail_recover(*args: Any, **kwargs: Any) -> int:
            called["drain"] = True
            raise AssertionError("start_audit_reconciliation não deve drenar sincronamente")

        rt.recover_audit_outbox_on_startup = fail_recover  # type: ignore[method-assign]
        await rt.start_audit_reconciliation()
        assert called["drain"] is False
        await rt.stop_audit_reconciliation()
        rt.backend.reset_connection()
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)
