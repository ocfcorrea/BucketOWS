"""Configuração compartilhada para testes de integração com SurrealDB."""

from __future__ import annotations

import os
import socket
import uuid
from pathlib import Path
from typing import Any, Optional

import pytest
import pytest_asyncio

from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import SurrealBackend

# Configurações padrão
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


@pytest_asyncio.fixture(autouse=True)
async def _surreal_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configura variáveis de ambiente para testes de integração com SurrealDB."""
    monkeypatch.setenv("SURREAL_URL", f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc")
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", "int_root_password_change")
    # Senhas para bootstrap (migrator, app, backup)
    monkeypatch.setenv("SURREAL_MIGRATION_PASSWORD", "int_migrator_password_change")
    monkeypatch.setenv("SURREAL_APP_PASSWORD", "int_app_password_change")
    monkeypatch.setenv("SURREAL_BACKUP_PASSWORD", "int_backup_password_change")
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-p04-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-p04-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_BASE_SECONDS", "2")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_MAX_SECONDS", "60")
    monkeypatch.delenv("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", raising=False)
    # Configurações adicionais para runtime
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("BUCKETOWS_STORAGE_WRITABLE_AREAS", "originals,quarantine,tmp,exports")


@pytest_asyncio.fixture
async def surreal_backend() -> SurrealBackend:
    """Backend SurrealDB para testes de integração."""
    backend = SurrealBackend(
        url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
        namespace="bucketows_int",
        database="bucketows_int",
        username="int_root",
        password="int_root_password_change",
    )
    yield backend
    backend.reset_connection()


@pytest_asyncio.fixture
async def integration_db(monkeypatch: pytest.MonkeyPatch) -> str:
    """Cria um banco de dados isolado para cada teste e executa bootstrap + migrations."""
    # Executa bootstrap para criar usuários do banco
    from open_notebook.cli.db import _bootstrap
    await _bootstrap(sync_passwords=True)
    # Executa migrations
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()
    yield "bucketows_int"
    # Cleanup: remove banco de teste se foi criado
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {SURREAL_HOST}_test;")
    except Exception:
        pass


@pytest_asyncio.fixture
async def isolated_db(monkeypatch: pytest.MonkeyPatch) -> str:
    """Cria um banco de dados completamente isolado com bootstrap + migrations."""
    db_name = f"bucketows_test_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    # Bootstrap + migrations no banco principal
    from open_notebook.cli.db import _bootstrap
    await _bootstrap(sync_passwords=True)
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()
    # Cria banco isolado
    monkeypatch.setenv("SURREAL_DATABASE", db_name)
    await _bootstrap(sync_passwords=True)
    mgr2 = AsyncMigrationManager()
    if await mgr2.needs_migration():
        await mgr2.run_migration_up()
    yield db_name
    # Cleanup
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {db_name};")
    except Exception:
        pass


def _backend(database: str) -> SurrealBackend:
    """Cria backend para banco específico."""
    return SurrealBackend(
        url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password="int_root_password_change",
    )


def _runtime(tmp_path: Path, database: str, *, tag: str):
    from api.v1.runtime import BucketOWSRuntime

    return BucketOWSRuntime(
        storage_root=str(tmp_path / f"vault_{tag}_{uuid.uuid4().hex[:8]}"),
        backend=_backend(database),
        persist=True,
    )


async def _run_migrations(database: str) -> "AsyncMigrationManager":
    """Executa migrations em um banco (assume bootstrap já executado)."""
    from open_notebook.database.async_migrate import AsyncMigrationManager
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()
    return mgr


async def _drop_database(database: str) -> None:
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


def _create_user(rt: Any, prefix: str):

    return rt.auth.create_user(
        username=f"{prefix}{uuid.uuid4().hex[:10]}",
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


def _grant_custom(rt, actor_id: str, suffix: str, permissions: set):
    from open_notebook.auth.models import Role, RoleAssignment, ScopeType

    role = Role(
        id=f"role:p05_{suffix}",
        name=f"P05 {suffix}",
        description="Fixture temporária",
        permissions=set(permissions),
        applicable_scopes={ScopeType.SYSTEM},
    )
    rt.pdp.roles[role.id] = role
    assignment = RoleAssignment(
        subject_type="user",
        subject_id=actor_id,
        role_id=role.id,
        scope_type=ScopeType.SYSTEM,
        scope_id="system",
        granted_by="p05a-setup",
    )
    rt.pdp.assignments.append(assignment)
    return assignment


def _add_outbox(backend: SurrealBackend, *, correlation_id: Optional[str] = None, **kwargs) -> str:
    backend.query(
        """
        CREATE audit_outbox SET
            correlation_id = $cid,
            action = $action,
            resource_type = $rtype,
            resource_id = $rid,
            outcome = $outcome,
            actor_id = $actor,
            occurred_at = time::now(),
            created_at = time::now(),
            processed_at = NONE,
            attempts = 0,
            details = {};
        """,
        {
            "cid": correlation_id or uuid.uuid4().hex,
            "action": kwargs.get("action", "test"),
            "rtype": kwargs.get("resource_type", "system"),
            "rid": kwargs.get("resource_id", "system"),
            "outcome": kwargs.get("outcome", "success"),
            "actor": kwargs.get("actor_id", "user:test"),
        },
    )
    return correlation_id or uuid.uuid4().hex


add_outbox = _add_outbox


# Exportar funções auxiliares para uso nos testes
__all__ = [
    "surreal_backend",
    "integration_db",
    "isolated_db",
    "_backend",
    "_run_migrations",
    "_drop_database",
    "_create_user",
    "_assign_superadmin",
    "_grant_custom",
    "_add_outbox",
    "add_outbox",
]
