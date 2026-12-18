"""
Async migration system for SurrealDB using the official Python client.
Based on patterns from sblpy migration system.

P0.4: migrations >= 37 executam em fronteira transacional explícita (DDL + backfills +
índices + funções + marcador de versão + estado operacional no mesmo COMMIT), com
pré-marca persistente de migração em andamento e estado `recovery_required` em falha.

P0.5: adiciona estado `validating`, suporte a migration 39, leitura fail-closed,
e metadados de operação (operation_id, operation_revision, fencing_token, lease).
"""

from __future__ import annotations

import asyncio
import os
import re
import uuid
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from loguru import logger

from .repository import db_connection, parse_record_ids, repo_query

# Migrations não reversíveis automaticamente sem risco de perda de dados ou quebra de funções de busca (FIX-07).
# A migration 35 introduziu fencing_token, gerações isoladas (extracted_chunk/transcript/document) e last_step_up_at
# acoplados às funções fn::bucketows_text_search e fn::bucketows_vector_search; retornar para v34 exige restauração
# de backup consistente anterior à v35 (alterações posteriores ao snapshot não são preservadas).
NON_REVERSIBLE_MIGRATIONS: FrozenSet[int] = frozenset({35})

# P0.4: versões suportadas pelo runtime atual e início da fronteira transacional.
ATOMIC_MIGRATION_MIN_VERSION = 37
MIN_SUPPORTED_SCHEMA_VERSION = 38
MAX_SUPPORTED_SCHEMA_VERSION = 39  # P0.5: migration 39 adicionada


class IrreversibleMigrationError(RuntimeError):
    """Levantada ao tentar reverter automaticamente uma migration declarada não reversível."""


class MigrationRecoveryRequiredError(RuntimeError):
    """Migração falhou e o estado persistente exige recuperação/reprocessamento explícito."""


class MigrationStateError(RuntimeError):
    """Estado de schema/versão inconsistente para a operação de migração solicitada."""


class SchemaIncompatibilityError(RuntimeError):
    """Runtime incompatível com a versão/estado do schema persistido no banco."""


_CONTROl_SCHEMA_SQL = """
DEFINE TABLE IF NOT EXISTS system_state SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS key ON TABLE system_state TYPE string;
DEFINE FIELD IF NOT EXISTS state ON TABLE system_state TYPE string DEFAULT 'normal';
DEFINE FIELD IF NOT EXISTS schema_version ON TABLE system_state TYPE option<int>;
DEFINE FIELD IF NOT EXISTS version ON TABLE system_state TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS value ON TABLE system_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS details ON TABLE system_state FLEXIBLE TYPE option<object>;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE system_state TYPE datetime DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS created_at ON TABLE system_state TYPE datetime DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_system_state_key ON TABLE system_state FIELDS key UNIQUE;
LET $p = array::len((SELECT id FROM system_state:policy));
IF $p == 0 { CREATE system_state:policy SET key = 'policy', state = 'normal', version = 0, updated_at = time::now(); };
LET $m = array::len((SELECT id FROM system_state:maintenance));
IF $m == 0 { CREATE system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = 0, version = 0, updated_at = time::now(); };
LET $g = array::len((SELECT id FROM system_state:migration));
IF $g == 0 { CREATE system_state:migration SET key = 'migration', state = 'idle', schema_version = 0, version = 0, updated_at = time::now(); };
"""

_VERIFY_37_TABLES: Dict[str, Tuple[str, ...]] = {
    "user_group": ("version", "updated_at"),
    "audit_outbox": (
        "correlation_id",
        "action",
        "resource_type",
        "outcome",
        "attempts",
        "occurred_at",
        "processed_at",
        "published_at",
        "event_id",
        "payload",
    ),
    "audit_event": ("published_at", "timestamp_utc", "event_hash", "previous_hash", "seq"),
}
_VERIFY_38_TABLES: Dict[str, Tuple[str, ...]] = {
    "system_state": (
        "key",
        "state",
        "schema_version",
        "version",
        "details",
        "updated_at",
    ),
}
# P0.5: campos adicionais para migration 39
_VERIFY_39_TABLES: Dict[str, Tuple[str, ...]] = {
    "system_state": (
        "key",
        "state",
        "schema_version",
        "version",
        "details",
        "updated_at",
        "created_at",
        "operation_id",
        "operation_type",
        "fencing_token",
        "lease_until",
        "heartbeat_at",
        "operation_revision",
        "restore_epoch",
        "target_version",
        "from_version",
        "owner",
        "started_at",
        "finished_at",
        "last_error",
    ),
    "processing_job": (
        "operation_revision",
        "restore_epoch",
        "pause_reason",
    ),
    "audit_outbox": (
        "operation_revision",
        "restore_epoch",
        "normalization_version",
        "normalization_error",
    ),
    "audit_event": (
        "hash_version",
    ),
}


async def _raw_values(connection: Any, sql: str, params: Optional[Dict[str, Any]] = None) -> List[Any]:
    """Executa SQL via query_raw e lança em qualquer entrada ERR, retornando os resultados."""
    raw = await connection.query_raw(sql, params or {})
    if isinstance(raw, str):
        raise RuntimeError(raw)
    if isinstance(raw, dict):
        if "error" in raw and "result" not in raw:
            err = raw.get("error")
            msg = err.get("message") if isinstance(err, dict) else str(err)
            raise RuntimeError(str(msg or err))
        entries = raw.get("result")
    elif isinstance(raw, list):
        entries = raw
    else:
        entries = []
    errors: List[str] = []
    values: List[Any] = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("status") or "").upper()
        if status and status != "OK":
            errors.append(str(entry.get("result")))
            continue
        values.append(parse_record_ids(entry.get("result")))
    if errors:
        raise RuntimeError("; ".join(errors))
    return values


async def _query_rows(
    connection: Any, sql: str, params: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    values = await _raw_values(connection, sql, params)
    if not values:
        return []
    last = values[-1]
    if isinstance(last, dict):
        return [last]
    if isinstance(last, list):
        return [row for row in last if isinstance(row, dict)]
    return []


async def _ensure_control_schema(connection: Any) -> None:
    await _raw_values(connection, _CONTROl_SCHEMA_SQL)
    # P0.5: garantir campos adicionais de metadados no bootstrap de controle
    await _raw_values(connection, """
DEFINE FIELD IF NOT EXISTS operation_id ON TABLE system_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS operation_type ON TABLE system_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS fencing_token ON TABLE system_state TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS lease_until ON TABLE system_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS heartbeat_at ON TABLE system_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS operation_revision ON TABLE system_state TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS restore_epoch ON TABLE system_state TYPE int DEFAULT 1;
DEFINE FIELD IF NOT EXISTS target_version ON TABLE system_state TYPE option<int>;
DEFINE FIELD IF NOT EXISTS from_version ON TABLE system_state TYPE option<int>;
DEFINE FIELD IF NOT EXISTS owner ON TABLE system_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS started_at ON TABLE system_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS finished_at ON TABLE system_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS last_error ON TABLE system_state TYPE option<string>;
""")


async def _get_version_conn(connection: Any) -> int:
    rows = await _query_rows(
        connection, "SELECT version FROM _sbl_migrations ORDER BY version DESC LIMIT 1;"
    )
    if not rows:
        return 0
    try:
        return int(rows[0].get("version") or 0)
    except (TypeError, ValueError):
        return 0


async def _get_state_rows(connection: Any) -> Dict[str, Dict[str, Any]]:
    rows = await _query_rows(connection, "SELECT * FROM system_state;")
    return {str(row.get("key") or str(row.get("id"))): row for row in rows}


async def _info_fields(connection: Any, table: str) -> Dict[str, Any]:
    values = await _raw_values(connection, f"INFO FOR TABLE {table};")
    if not values:
        return {}
    last = values[-1]
    if isinstance(last, dict):
        fields = last.get("fields")
        if isinstance(fields, dict):
            return fields
    return {}


async def _verify_schema(connection: Any, version: int) -> bool:
    """Confirma invariantes estruturais mínimas antes de considerar a versão aplicada."""
    try:
        if version == 37:
            for table, required in _VERIFY_37_TABLES.items():
                fields = await _info_fields(connection, table)
                if not fields or any(name not in fields for name in required):
                    return False
            await _query_rows(connection, "RETURN fn::bucketows_active_superadmin_ids(NONE, NONE);")
            await _query_rows(
                connection,
                "RETURN fn::bucketows_active_superadmin_ids_after_group('user_group:none', [], true);",
            )
            return True
        if version == 38:
            for table, required in _VERIFY_38_TABLES.items():
                fields = await _info_fields(connection, table)
                if not fields or any(name not in fields for name in required):
                    return False
            states = await _query_rows(connection, "SELECT * FROM system_state;")
            by_key = {str(row.get("key")): row for row in states}
            if not {"policy", "maintenance", "migration"} <= set(by_key):
                return False
            if str(by_key["maintenance"].get("state") or "") not in (
                "normal",
                "draining",
                "maintenance",
                "migrating",
                "recovery_required",
                "validating",
            ):
                return False
            await _query_rows(connection, "RETURN fn::bucketows_active_superadmin_ids(NONE, NONE);")
            await _query_rows(
                connection,
                "RETURN fn::bucketows_active_superadmin_ids_after_group('user_group:none', [], true);",
            )
            return True
        if version == 39:
            for table, required in _VERIFY_39_TABLES.items():
                fields = await _info_fields(connection, table)
                if not fields or any(name not in fields for name in required):
                    return False
            states = await _query_rows(connection, "SELECT * FROM system_state;")
            by_key = {str(row.get("key")): row for row in states}
            if not {"policy", "maintenance", "migration"} <= set(by_key):
                return False
            if str(by_key["maintenance"].get("state") or "") not in (
                "normal",
                "draining",
                "maintenance",
                "migrating",
                "recovery_required",
                "validating",
            ):
                return False
            await _query_rows(connection, "RETURN fn::bucketows_active_superadmin_ids(NONE, NONE);")
            await _query_rows(
                connection,
                "RETURN fn::bucketows_active_superadmin_ids_after_group('user_group:none', [], true);",
            )
            return True
        return True
    except Exception:
        return False


def _owner_tag() -> str:
    raw = f"migrator:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    return raw if re.fullmatch(r"[A-Za-z0-9:_.-]+", raw) else "migrator"


def _premark_sql(version: int, expected_current: int, owner: str) -> str:
    return f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {expected_current}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
UPSERT system_state:migration SET key = 'migration', state = 'migrating', target_version = {version}, from_version = {expected_current}, schema_version = {expected_current}, started_at = time::now(), updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'migrating', schema_version = {expected_current}, details = {{ reason: 'migration', target_version: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'prepared' }};
"""


def _atomic_up_sql(migration_sql: str, version: int, expected_current: int, owner: str) -> str:
    body = migration_sql.strip()
    if not body.endswith(";"):
        body += ";"
    # P0.5: migration termina em 'validating', não 'completed/normal'
    # A finalização para 'completed/normal' ocorre após _verify_schema passar, com CAS de fence.
    return f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {expected_current}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
{body}
UPSERT _sbl_migrations:{version} SET version = {version}, applied_at = time::now();
UPSERT system_state:migration SET key = 'migration', state = 'validating', target_version = {version}, from_version = {expected_current}, schema_version = {version}, updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'migrating', schema_version = {version}, details = {{ reason: 'migration', last_migration: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'applied', version: {version}, state: 'validating' }};
"""


def _repair_version_sql(migration_sql: str, version: int) -> str:
    body = migration_sql.strip()
    if not body.endswith(";"):
        body += ";"
    return f"""
BEGIN TRANSACTION;
{body}
UPSERT system_state:migration SET key = 'migration', state = 'completed', target_version = {version}, schema_version = {version}, finished_at = time::now(), updated_at = time::now(), last_error = NONE, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal', repaired: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'repaired', version: {version} }};
"""


def _clear_state_sql(version: int) -> str:
    return f"""
BEGIN TRANSACTION;
UPSERT system_state:migration SET key = 'migration', state = 'completed', schema_version = {version}, updated_at = time::now(), last_error = NONE, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal' }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'normal' }};
"""


def _mark_recovery_sql(expected_current: int, target_version: int, error: str) -> str:
    return f"""
BEGIN TRANSACTION;
UPSERT system_state:migration SET key = 'migration', state = 'recovery_required', target_version = {target_version}, from_version = {expected_current}, schema_version = {expected_current}, updated_at = time::now(), last_error = $error, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'recovery_required', schema_version = {expected_current}, details = {{ reason: 'migration_failed', target_version: {target_version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'recovery_required' }};
"""


async def _mark_recovery(connection: Any, expected_current: int, target_version: int, error: str) -> None:
    for attempt in range(4):
        try:
            await _raw_values(
                connection, _mark_recovery_sql(expected_current, target_version, error)
            )
            return
        except Exception:
            await asyncio.sleep(0.03 * (attempt + 1))
    logger.error("Não foi possível persistir estado recovery_required da migration.")


async def _repair_version(connection: Any, migration: "AsyncMigration", version: int) -> None:
    await _raw_values(connection, _repair_version_sql(migration.sql, version))
    if not await _verify_schema(connection, version):
        await _mark_recovery(connection, max(0, version - 1), version, "repair_post_verify_failed")
        raise MigrationRecoveryRequiredError(
            f"Reparo da migration {version} não satisfez as invariantes de schema."
        )


async def _recover_pending_state(
    connection: Any, up_migrations: List["AsyncMigration"]
) -> None:
    """Recupera estado persistido de migração interrompida/falha pós-verificação."""
    try:
        states = await _get_state_rows(connection)
    except Exception:
        return
    if not states:
        return
    maint_state = str((states.get("maintenance") or {}).get("state") or "normal")
    mig_state = str((states.get("migration") or {}).get("state") or "idle")
    if maint_state not in ("migrating", "recovery_required", "validating") and mig_state not in (
        "migrating",
        "recovery_required",
        "validating",
    ):
        return
    current = await _get_version_conn(connection)
    latest_available = len(up_migrations)
    logger.warning(
        f"Estado de migração pendente detectado (maintenance={maint_state}, migration={mig_state}, versão={current}); iniciando recuperação determinística."
    )
    # Caso a versão já tenha sido gravada (falha apenas pós-verificação): repara a versão atual.
    if current >= ATOMIC_MIGRATION_MIN_VERSION and current <= latest_available:
        if await _verify_schema(connection, current):
            await _raw_values(connection, _clear_state_sql(current))
            return
        await _repair_version(connection, up_migrations[current - 1], current)
        await _raw_values(connection, _clear_state_sql(current))
        return
    # Caso contrário (schema ainda na versão anterior): o loop de run_all reaplica a migration pendente.
    if current > latest_available:
        raise MigrationStateError(
            f"Banco em versão {current} acima da última migration conhecida ({latest_available})."
        )


class AsyncMigration:
    """
    Handles individual migration operations with async support.
    """

    def __init__(self, sql: str) -> None:
        """Initialize migration with SQL content."""
        self.sql = sql

    @classmethod
    def from_file(cls, file_path: str) -> "AsyncMigration":
        """Create migration from SQL file."""
        with open(file_path, "r", encoding="utf-8") as file:
            raw_content = file.read()
            lines = []
            for line in raw_content.split("\n"):
                line = line.strip()
                if line and not line.startswith("--"):
                    lines.append(line)
            sql = " ".join(lines)
            return cls(sql)

    async def run(self, bump: bool = True, *, strict: bool = False) -> None:
        """Run the migration (compatibilidade para migrations históricas < 37)."""
        try:
            async with db_connection() as connection:
                if strict and hasattr(connection, "query_raw"):
                    raw = await connection.query_raw(self.sql)
                    if isinstance(raw, dict) and isinstance(raw.get("result"), list):
                        entries = raw["result"]
                    elif isinstance(raw, list):
                        entries = raw
                    else:
                        entries = []
                    if isinstance(raw, str):
                        raise RuntimeError(raw)
                    errors = [
                        str(entry.get("result"))
                        for entry in entries
                        if isinstance(entry, dict)
                        and str(entry.get("status") or "").upper() != "OK"
                    ]
                    if errors:
                        raise RuntimeError(
                            "Erro na execução da migration SQL: " + "; ".join(errors)
                        )
                else:
                    res = await connection.query(self.sql)
                    if strict and isinstance(res, str):
                        raise RuntimeError(res)

            if bump:
                await bump_version()
            else:
                await lower_version()

        except Exception as e:
            logger.error(f"Migration failed: {str(e)}")
            raise


class AsyncMigrationRunner:
    """
    Handles running multiple migrations in sequence.
    """

    def __init__(
        self,
        up_migrations: List[AsyncMigration],
        down_migrations: List[AsyncMigration],
    ) -> None:
        self.up_migrations = up_migrations
        self.down_migrations = down_migrations

    async def _apply_atomic_up(self, version: int) -> None:
        migration = self.up_migrations[version - 1]
        async with db_connection() as connection:
            await _ensure_control_schema(connection)
            for attempt in range(6):
                current = await _get_version_conn(connection)
                if current >= version:
                    return
                if current != version - 1:
                    raise MigrationStateError(
                        f"Versão atual {current} incompatível para aplicar migration {version}."
                    )
                if version - 1 >= ATOMIC_MIGRATION_MIN_VERSION:
                    if not await _verify_schema(connection, version - 1):
                        await _repair_version(connection, self.up_migrations[version - 2], version - 1)
                owner = _owner_tag()
                try:
                    await _raw_values(connection, _premark_sql(version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha ao preparar migration {version}: {exc}"
                    ) from exc
                try:
                    await _raw_values(connection, _atomic_up_sql(migration.sql, version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha na execução atômica da migration {version}: {exc}"
                    ) from exc
                # P0.5: migration termina em 'validating'; finalização ocorre após _verify_schema
                if not await _verify_schema(connection, version):
                    await _mark_recovery(connection, current, version, "post_verify_failed")
                    raise MigrationRecoveryRequiredError(
                        f"Migration {version} confirmada, mas invariantes de schema não foram satisfeitas."
                    )
                # Finalização: transição para 'completed' e 'normal' com CAS de fence
                await _finalize_migration(connection, version, owner)
                logger.info(f"Migration {version} aplicada atomicamente com invariantes verificadas.")
                return
            raise MigrationRecoveryRequiredError(
                f"Conflito concorrente persistente ao aplicar migration {version}."
            )

    async def run_all(self) -> None:
        """Run all pending up migrations."""
        current_version = await get_latest_version()
        if current_version >= ATOMIC_MIGRATION_MIN_VERSION:
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            current_version = await get_latest_version()

        for i in range(current_version, len(self.up_migrations)):
            version_num = i + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[i].run(bump=True, strict=(version_num >= 30))

    async def run_one_up(self) -> None:
        """Run one up migration."""
        current_version = await get_latest_version()

        if current_version < len(self.up_migrations):
            version_num = current_version + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[current_version].run(
                    bump=True, strict=(version_num >= 30)
                )

    async def run_one_down(self) -> None:
        """Run one down migration, refusing automatic rollback for irreversible schema versions."""
        current_version = await get_latest_version()

        if current_version in NON_REVERSIBLE_MIGRATIONS:
            raise IrreversibleMigrationError(
                "Rollback automático da migration 35 é bloqueado por segurança: "
                "reverter campos de fencing/geração pode causar perda de dados ou inconsistência "
                "nas funções de busca. Para retornar à versão anterior, restaure um backup "
                "consistente pré-migração via `scripts/restore` (ciente de que alterações "
                "posteriores ao snapshot não serão preservadas)."
            )

        if current_version >= 39:
            from open_notebook.database.maintenance import (
                perform_guarded_schema_downgrade,
            )
            from open_notebook.database.state_store import SurrealBackend

            backend = SurrealBackend()
            try:
                await asyncio.to_thread(
                    perform_guarded_schema_downgrade,
                    backend,
                    current_version=current_version,
                    target_version=current_version - 1,
                    down_sql=self.down_migrations[current_version - 1].sql,
                )
            finally:
                backend.reset_connection()
            return

        # P0.5: validar versão antes de acessar lista de down migrations
        if current_version > MAX_SUPPORTED_SCHEMA_VERSION:
            raise MigrationStateError(
                f"Versão {current_version} acima do máximo suportado ({MAX_SUPPORTED_SCHEMA_VERSION}). "
                "Downgrade não suportado para versões futuras não reconhecidas."
            )

        if current_version > 0:
            logger.info(f"Rolling back migration {current_version}")
            await self.down_migrations[current_version - 1].run(bump=False, strict=(current_version >= 30))


class AsyncMigrationManager:
    """
    Main migration manager with async support.
    """

    def __init__(self):
        """Initialize migration manager."""
        self.up_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}.surrealql")
            for n in range(1, 40)  # P0.5: agora até 39
        ]
        self.down_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}_down.surrealql")
            for n in range(1, 40)
        ]
        self.runner = AsyncMigrationRunner(
            up_migrations=self.up_migrations,
            down_migrations=self.down_migrations,
        )

    async def get_current_version(self) -> int:
        """Get current database version."""
        return await get_latest_version()

    async def ping(self) -> None:
        """Check whether SurrealDB is reachable for migration startup."""
        async with db_connection() as connection:
            await connection.query("RETURN true;")
        await self.get_current_version()

    async def needs_migration(self) -> bool:
        """Check if migration is needed."""
        current_version = await self.get_current_version()
        return current_version < len(self.up_migrations)

    async def run_migration_up(self) -> None:
        """Run all pending migrations."""
        current_version = await self.get_current_version()
        logger.info(f"Current version before migration: {current_version}")

        if await self.needs_migration():
            try:
                await self.runner.run_all()
                new_version = await self.get_current_version()
                logger.info(f"Migration successful. New version: {new_version}")
            except Exception as e:
                logger.error(f"Migration failed: {str(e)}")
                raise
        else:
            # Ainda executa verificação/recuperação de estado operacional pendente.
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            logger.info("Database is already at the latest version")


# Database version management functions
async def get_latest_version() -> int:
    """Get the latest version from the migrations table (fail-closed on read error)."""
    try:
        versions = await get_all_versions()
        if not versions:
            return 0
        return max(int(version["version"]) for version in versions)
    except Exception as exc:
        # Fail-closed: propaga erro de leitura em vez de retornar 0
        logger.error(f"Falha ao ler versão do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versão do schema: {exc}") from exc


async def get_all_versions() -> List[dict]:
    """Get all versions from the migrations table (fail-closed on read error)."""
    try:
        result = await repo_query("SELECT * FROM _sbl_migrations ORDER BY version;")
        return result
    except Exception as exc:
        logger.error(f"Falha ao ler versões do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versões do schema: {exc}") from exc


async def bump_version() -> None:
    """Bump the version by adding a new entry to migrations table."""
    current_version = await get_latest_version()
    new_version = current_version + 1

    await repo_query(
        "CREATE type::thing('_sbl_migrations', $version) SET version = $version, applied_at = time::now();",
        {"version": new_version},
    )


async def lower_version() -> None:
    """Lower the version by removing the latest entry from migrations table."""
    current_version = await get_latest_version()
    if current_version > 0:
        await repo_query(
            "DELETE type::thing('_sbl_migrations', $version);",
            {"version": current_version},
        )


async def _finalize_migration(connection: Any, version: int, owner: str) -> None:
    """Finaliza migration após verificação: 'validating' -> 'completed' + 'normal' com CAS de fence."""
    sql = f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {version}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
UPSERT system_state:migration SET key = 'migration', state = 'completed', target_version = {version}, from_version = {version - 1}, schema_version = {version}, finished_at = time::now(), updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal', last_migration: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'finalized', version: {version} }};
"""
    await _raw_values(connection, sql, {"owner": owner})


def _is_conflict_message(message: str) -> bool:
    low = message.lower()
    return any(
        token in low
        for token in (
            "read or write conflict",
            "can be retried",
            "transaction conflict",
            "conflict",
            "already contains",
            "index",
        )
    )


def _sql_string(value: str) -> str:
    """Escapa string para uso como literal SQL (mantido para compatibilidade, prefira parâmetros).

    Em SQL padrão (e SurrealDB), aspas simples são escapadas duplicando-as: `''` em vez de `\'`.
    """
    escaped = str(value).replace("'", "''")[:500]
    return f"'{escaped}'"


async def _mark_recovery(connection: Any, expected_current: int, target_version: int, error: str) -> None:
    for attempt in range(4):
        try:
            await _raw_values(
                connection, _mark_recovery_sql(expected_current, target_version, error)
            )
            return
        except Exception:
            await asyncio.sleep(0.03 * (attempt + 1))
    logger.error("Não foi possível persistir estado recovery_required da migration.")


async def _repair_version(connection: Any, migration: "AsyncMigration", version: int) -> None:
    await _raw_values(connection, _repair_version_sql(migration.sql, version))
    if not await _verify_schema(connection, version):
        await _mark_recovery(connection, max(0, version - 1), version, "repair_post_verify_failed")
        raise MigrationRecoveryRequiredError(
            f"Reparo da migration {version} não satisfez as invariantes de schema."
        )


async def _recover_pending_state(
    connection: Any, up_migrations: List["AsyncMigration"]
) -> None:
    """Recupera estado persistido de migração interrompida/falha pós-verificação."""
    try:
        states = await _get_state_rows(connection)
    except Exception:
        return
    if not states:
        return
    maint_state = str((states.get("maintenance") or {}).get("state") or "normal")
    mig_state = str((states.get("migration") or {}).get("state") or "idle")
    if maint_state not in ("migrating", "recovery_required", "validating") and mig_state not in (
        "migrating",
        "recovery_required",
        "validating",
    ):
        return
    current = await _get_version_conn(connection)
    latest_available = len(up_migrations)
    logger.warning(
        f"Estado de migração pendente detectado (maintenance={maint_state}, migration={mig_state}, versão={current}); iniciando recuperação determinística."
    )
    # Caso a versão já tenha sido gravada (falha apenas pós-verificação): repara a versão atual.
    if current >= ATOMIC_MIGRATION_MIN_VERSION and current <= latest_available:
        if await _verify_schema(connection, current):
            await _raw_values(connection, _clear_state_sql(current))
            return
        await _repair_version(connection, up_migrations[current - 1], current)
        await _raw_values(connection, _clear_state_sql(current))
        return
    # Caso contrário (schema ainda na versão anterior): o loop de run_all reaplica a migration pendente.
    if current > latest_available:
        raise MigrationStateError(
            f"Banco em versão {current} acima da última migration conhecida ({latest_available})."
        )


class AsyncMigration:
    """
    Handles individual migration operations with async support.
    """

    def __init__(self, sql: str) -> None:
        """Initialize migration with SQL content."""
        self.sql = sql

    @classmethod
    def from_file(cls, file_path: str) -> "AsyncMigration":
        """Create migration from SQL file."""
        with open(file_path, "r", encoding="utf-8") as file:
            raw_content = file.read()
            lines = []
            for line in raw_content.split("\n"):
                line = line.strip()
                if line and not line.startswith("--"):
                    lines.append(line)
            sql = " ".join(lines)
            return cls(sql)

    async def run(self, bump: bool = True, *, strict: bool = False) -> None:
        """Run the migration (compatibilidade para migrations históricas < 37)."""
        try:
            async with db_connection() as connection:
                if strict and hasattr(connection, "query_raw"):
                    raw = await connection.query_raw(self.sql)
                    if isinstance(raw, dict) and isinstance(raw.get("result"), list):
                        entries = raw["result"]
                    elif isinstance(raw, list):
                        entries = raw
                    else:
                        entries = []
                    if isinstance(raw, str):
                        raise RuntimeError(raw)
                    errors = [
                        str(entry.get("result"))
                        for entry in entries
                        if isinstance(entry, dict)
                        and str(entry.get("status") or "").upper() != "OK"
                    ]
                    if errors:
                        raise RuntimeError(
                            "Erro na execução da migration SQL: " + "; ".join(errors)
                        )
                else:
                    res = await connection.query(self.sql)
                    if strict and isinstance(res, str):
                        raise RuntimeError(res)

            if bump:
                await bump_version()
            else:
                await lower_version()

        except Exception as e:
            logger.error(f"Migration failed: {str(e)}")
            raise


class AsyncMigrationRunner:
    """
    Handles running multiple migrations in sequence.
    """

    def __init__(
        self,
        up_migrations: List[AsyncMigration],
        down_migrations: List[AsyncMigration],
    ) -> None:
        self.up_migrations = up_migrations
        self.down_migrations = down_migrations

    async def _apply_atomic_up(self, version: int) -> None:
        migration = self.up_migrations[version - 1]
        async with db_connection() as connection:
            await _ensure_control_schema(connection)
            for attempt in range(6):
                current = await _get_version_conn(connection)
                if current >= version:
                    return
                if current != version - 1:
                    raise MigrationStateError(
                        f"Versão atual {current} incompatível para aplicar migration {version}."
                    )
                if version - 1 >= ATOMIC_MIGRATION_MIN_VERSION:
                    if not await _verify_schema(connection, version - 1):
                        await _repair_version(connection, self.up_migrations[version - 2], version - 1)
                owner = _owner_tag()
                try:
                    await _raw_values(connection, _premark_sql(version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha ao preparar migration {version}: {exc}"
                    ) from exc
                try:
                    await _raw_values(connection, _atomic_up_sql(migration.sql, version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha na execução atômica da migration {version}: {exc}"
                    ) from exc
                if not await _verify_schema(connection, version):
                    await _mark_recovery(connection, current, version, "post_verify_failed")
                    raise MigrationRecoveryRequiredError(
                        f"Migration {version} confirmada, mas invariantes de schema não foram satisfeitas."
                    )
                await _finalize_migration(connection, version, owner)
                logger.info(f"Migration {version} aplicada atomicamente com invariantes verificadas.")
                return
            raise MigrationRecoveryRequiredError(
                f"Conflito concorrente persistente ao aplicar migration {version}."
            )

    async def run_all(self) -> None:
        """Run all pending up migrations."""
        current_version = await get_latest_version()
        if current_version >= ATOMIC_MIGRATION_MIN_VERSION:
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            current_version = await get_latest_version()

        for i in range(current_version, len(self.up_migrations)):
            version_num = i + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[i].run(bump=True, strict=(version_num >= 30))

    async def run_one_up(self) -> None:
        """Run one up migration."""
        current_version = await get_latest_version()

        if current_version < len(self.up_migrations):
            version_num = current_version + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[current_version].run(
                    bump=True, strict=(version_num >= 30)
                )

    async def run_one_down(self) -> None:
        """Run one down migration, refusing automatic rollback for irreversible schema versions."""
        current_version = await get_latest_version()

        if current_version in NON_REVERSIBLE_MIGRATIONS:
            raise IrreversibleMigrationError(
                "Rollback automático da migration 35 é bloqueado por segurança: "
                "reverter campos de fencing/geração pode causar perda de dados ou inconsistência "
                "nas funções de busca. Para retornar à versão anterior, restaure um backup "
                "consistente pré-migração via `scripts/restore` (ciente de que alterações "
                "posteriores ao snapshot não serão preservadas)."
            )

        if current_version >= 39:
            from open_notebook.database.maintenance import (
                perform_guarded_schema_downgrade,
            )
            from open_notebook.database.state_store import SurrealBackend

            backend = SurrealBackend()
            try:
                await asyncio.to_thread(
                    perform_guarded_schema_downgrade,
                    backend,
                    current_version=current_version,
                    target_version=current_version - 1,
                    down_sql=self.down_migrations[current_version - 1].sql,
                )
            finally:
                backend.reset_connection()
            return

        # P0.5: validar versão antes de acessar lista de down migrations
        if current_version > MAX_SUPPORTED_SCHEMA_VERSION:
            raise MigrationStateError(
                f"Versão {current_version} acima do máximo suportado ({MAX_SUPPORTED_SCHEMA_VERSION}). "
                "Downgrade não suportado para versões futuras não reconhecidas."
            )

        if current_version > 0:
            logger.info(f"Rolling back migration {current_version}")
            await self.down_migrations[current_version - 1].run(bump=False, strict=(current_version >= 30))


class AsyncMigrationManager:
    """
    Main migration manager with async support.
    """

    def __init__(self):
        """Initialize migration manager."""
        self.up_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}.surrealql")
            for n in range(1, 40)
        ]
        self.down_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}_down.surrealql")
            for n in range(1, 40)
        ]
        self.runner = AsyncMigrationRunner(
            up_migrations=self.up_migrations,
            down_migrations=self.down_migrations,
        )

    async def get_current_version(self) -> int:
        """Get current database version."""
        return await get_latest_version()

    async def ping(self) -> None:
        """Check whether SurrealDB is reachable for migration startup."""
        async with db_connection() as connection:
            await connection.query("RETURN true;")
        await self.get_current_version()

    async def needs_migration(self) -> bool:
        """Check if migration is needed."""
        current_version = await self.get_current_version()
        return current_version < len(self.up_migrations)

    async def run_migration_up(self) -> None:
        """Run all pending migrations."""
        current_version = await self.get_current_version()
        logger.info(f"Current version before migration: {current_version}")

        if await self.needs_migration():
            try:
                await self.runner.run_all()
                new_version = await self.get_current_version()
                logger.info(f"Migration successful. New version: {new_version}")
            except Exception as e:
                logger.error(f"Migration failed: {str(e)}")
                raise
        else:
            # Ainda executa verificação/recuperação de estado operacional pendente.
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            logger.info("Database is already at the latest version")


# Database version management functions
async def get_latest_version() -> int:
    """Get the latest version from the migrations table (fail-closed on read error)."""
    try:
        versions = await get_all_versions()
        if not versions:
            return 0
        return max(int(version["version"]) for version in versions)
    except Exception as exc:
        # Fail-closed: propaga erro de leitura em vez de retornar 0
        logger.error(f"Falha ao ler versão do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versão do schema: {exc}") from exc


async def get_all_versions() -> List[dict]:
    """Get all versions from the migrations table (fail-closed on read error)."""
    try:
        result = await repo_query("SELECT * FROM _sbl_migrations ORDER BY version;")
        return result
    except Exception as exc:
        logger.error(f"Falha ao ler versões do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versões do schema: {exc}") from exc


async def bump_version() -> None:
    """Bump the version by adding a new entry to migrations table."""
    current_version = await get_latest_version()
    new_version = current_version + 1

    await repo_query(
        "CREATE type::thing('_sbl_migrations', $version) SET version = $version, applied_at = time::now();",
        {"version": new_version},
    )


async def lower_version() -> None:
    """Lower the version by removing the latest entry from migrations table."""
    current_version = await get_latest_version()
    if current_version > 0:
        await repo_query(
            "DELETE type::thing('_sbl_migrations', $version);",
            {"version": current_version},
        )


async def _finalize_migration(connection: Any, version: int, owner: str) -> None:
    """Finaliza migration após verificação: 'validating' -> 'completed' + 'normal' com CAS de fence."""
    sql = f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {version}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
UPSERT system_state:migration SET key = 'migration', state = 'completed', target_version = {version}, from_version = {version - 1}, schema_version = {version}, finished_at = time::now(), updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal', last_migration: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'finalized', version: {version} }};
"""
    await _raw_values(connection, sql, {"owner": owner})


def _is_conflict_message(message: str) -> bool:
    low = message.lower()
    return any(
        token in low
        for token in (
            "read or write conflict",
            "can be retried",
            "transaction conflict",
            "conflict",
            "already contains",
            "index",
        )
    )


def _sql_string(value: str) -> str:
    """Escapa string para uso como literal SQL (mantido para compatibilidade, prefira parâmetros).

    Em SQL padrão (e SurrealDB), aspas simples são escapadas duplicando-as: `''` em vez de `\'`.
    """
    escaped = str(value).replace("'", "''")[:500]
    return f"'{escaped}'"


async def _mark_recovery(connection: Any, expected_current: int, target_version: int, error: str) -> None:
    for attempt in range(4):
        try:
            await _raw_values(
                connection, _mark_recovery_sql(expected_current, target_version, error)
            )
            return
        except Exception:
            await asyncio.sleep(0.03 * (attempt + 1))
    logger.error("Não foi possível persistir estado recovery_required da migration.")


async def _repair_version(connection: Any, migration: "AsyncMigration", version: int) -> None:
    await _raw_values(connection, _repair_version_sql(migration.sql, version))
    if not await _verify_schema(connection, version):
        await _mark_recovery(connection, max(0, version - 1), version, "repair_post_verify_failed")
        raise MigrationRecoveryRequiredError(
            f"Reparo da migration {version} não satisfez as invariantes de schema."
        )


async def _recover_pending_state(
    connection: Any, up_migrations: List["AsyncMigration"]
) -> None:
    """Recupera estado persistido de migração interrompida/falha pós-verificação."""
    try:
        states = await _get_state_rows(connection)
    except Exception:
        return
    if not states:
        return
    maint_state = str((states.get("maintenance") or {}).get("state") or "normal")
    mig_state = str((states.get("migration") or {}).get("state") or "idle")
    if maint_state not in ("migrating", "recovery_required", "validating") and mig_state not in (
        "migrating",
        "recovery_required",
        "validating",
    ):
        return
    current = await _get_version_conn(connection)
    latest_available = len(up_migrations)
    logger.warning(
        f"Estado de migração pendente detectado (maintenance={maint_state}, migration={mig_state}, versão={current}); iniciando recuperação determinística."
    )
    # Caso a versão já tenha sido gravada (falha apenas pós-verificação): repara a versão atual.
    if current >= ATOMIC_MIGRATION_MIN_VERSION and current <= latest_available:
        if await _verify_schema(connection, current):
            await _raw_values(connection, _clear_state_sql(current))
            return
        await _repair_version(connection, up_migrations[current - 1], current)
        await _raw_values(connection, _clear_state_sql(current))
        return
    # Caso contrário (schema ainda na versão anterior): o loop de run_all reaplica a migration pendente.
    if current > latest_available:
        raise MigrationStateError(
            f"Banco em versão {current} acima da última migration conhecida ({latest_available})."
        )


class AsyncMigration:
    """
    Handles individual migration operations with async support.
    """

    def __init__(self, sql: str) -> None:
        """Initialize migration with SQL content."""
        self.sql = sql

    @classmethod
    def from_file(cls, file_path: str) -> "AsyncMigration":
        """Create migration from SQL file."""
        with open(file_path, "r", encoding="utf-8") as file:
            raw_content = file.read()
            lines = []
            for line in raw_content.split("\n"):
                line = line.strip()
                if line and not line.startswith("--"):
                    lines.append(line)
            sql = " ".join(lines)
            return cls(sql)

    async def run(self, bump: bool = True, *, strict: bool = False) -> None:
        """Run the migration (compatibilidade para migrations históricas < 37)."""
        try:
            async with db_connection() as connection:
                if strict and hasattr(connection, "query_raw"):
                    raw = await connection.query_raw(self.sql)
                    if isinstance(raw, dict) and isinstance(raw.get("result"), list):
                        entries = raw["result"]
                    elif isinstance(raw, list):
                        entries = raw
                    else:
                        entries = []
                    if isinstance(raw, str):
                        raise RuntimeError(raw)
                    errors = [
                        str(entry.get("result"))
                        for entry in entries
                        if isinstance(entry, dict)
                        and str(entry.get("status") or "").upper() != "OK"
                    ]
                    if errors:
                        raise RuntimeError(
                            "Erro na execução da migration SQL: " + "; ".join(errors)
                        )
                else:
                    res = await connection.query(self.sql)
                    if strict and isinstance(res, str):
                        raise RuntimeError(res)

            if bump:
                await bump_version()
            else:
                await lower_version()

        except Exception as e:
            logger.error(f"Migration failed: {str(e)}")
            raise


class AsyncMigrationRunner:
    """
    Handles running multiple migrations in sequence.
    """

    def __init__(
        self,
        up_migrations: List[AsyncMigration],
        down_migrations: List[AsyncMigration],
    ) -> None:
        self.up_migrations = up_migrations
        self.down_migrations = down_migrations

    async def _apply_atomic_up(self, version: int) -> None:
        migration = self.up_migrations[version - 1]
        async with db_connection() as connection:
            await _ensure_control_schema(connection)
            for attempt in range(6):
                current = await _get_version_conn(connection)
                if current >= version:
                    return
                if current != version - 1:
                    raise MigrationStateError(
                        f"Versão atual {current} incompatível para aplicar migration {version}."
                    )
                if version - 1 >= ATOMIC_MIGRATION_MIN_VERSION:
                    if not await _verify_schema(connection, version - 1):
                        await _repair_version(connection, self.up_migrations[version - 2], version - 1)
                owner = _owner_tag()
                try:
                    await _raw_values(connection, _premark_sql(version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha ao preparar migration {version}: {exc}"
                    ) from exc
                try:
                    await _raw_values(connection, _atomic_up_sql(migration.sql, version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha na execução atômica da migration {version}: {exc}"
                    ) from exc
                if not await _verify_schema(connection, version):
                    await _mark_recovery(connection, current, version, "post_verify_failed")
                    raise MigrationRecoveryRequiredError(
                        f"Migration {version} confirmada, mas invariantes de schema não foram satisfeitas."
                    )
                await _finalize_migration(connection, version, owner)
                logger.info(f"Migration {version} aplicada atomicamente com invariantes verificadas.")
                return
            raise MigrationRecoveryRequiredError(
                f"Conflito concorrente persistente ao aplicar migration {version}."
            )

    async def run_all(self) -> None:
        """Run all pending up migrations."""
        current_version = await get_latest_version()
        if current_version >= ATOMIC_MIGRATION_MIN_VERSION:
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            current_version = await get_latest_version()

        for i in range(current_version, len(self.up_migrations)):
            version_num = i + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[i].run(bump=True, strict=(version_num >= 30))

    async def run_one_up(self) -> None:
        """Run one up migration."""
        current_version = await get_latest_version()

        if current_version < len(self.up_migrations):
            version_num = current_version + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[current_version].run(
                    bump=True, strict=(version_num >= 30)
                )

    async def run_one_down(self) -> None:
        """Run one down migration, refusing automatic rollback for irreversible schema versions."""
        current_version = await get_latest_version()

        if current_version in NON_REVERSIBLE_MIGRATIONS:
            raise IrreversibleMigrationError(
                "Rollback automático da migration 35 é bloqueado por segurança: "
                "reverter campos de fencing/geração pode causar perda de dados ou inconsistência "
                "nas funções de busca. Para retornar à versão anterior, restaure um backup "
                "consistente pré-migração via `scripts/restore` (ciente de que alterações "
                "posteriores ao snapshot não serão preservadas)."
            )

        if current_version >= 39:
            from open_notebook.database.maintenance import (
                perform_guarded_schema_downgrade,
            )
            from open_notebook.database.state_store import SurrealBackend

            backend = SurrealBackend()
            try:
                await asyncio.to_thread(
                    perform_guarded_schema_downgrade,
                    backend,
                    current_version=current_version,
                    target_version=current_version - 1,
                    down_sql=self.down_migrations[current_version - 1].sql,
                )
            finally:
                backend.reset_connection()
            return

        # P0.5: validar versão antes de acessar lista de down migrations
        if current_version > MAX_SUPPORTED_SCHEMA_VERSION:
            raise MigrationStateError(
                f"Versão {current_version} acima do máximo suportado ({MAX_SUPPORTED_SCHEMA_VERSION}). "
                "Downgrade não suportado para versões futuras não reconhecidas."
            )

        if current_version > 0:
            logger.info(f"Rolling back migration {current_version}")
            await self.down_migrations[current_version - 1].run(bump=False, strict=(current_version >= 30))


class AsyncMigrationManager:
    """
    Main migration manager with async support.
    """

    def __init__(self):
        """Initialize migration manager."""
        self.up_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}.surrealql")
            for n in range(1, 40)
        ]
        self.down_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}_down.surrealql")
            for n in range(1, 40)
        ]
        self.runner = AsyncMigrationRunner(
            up_migrations=self.up_migrations,
            down_migrations=self.down_migrations,
        )

    async def get_current_version(self) -> int:
        """Get current database version."""
        return await get_latest_version()

    async def ping(self) -> None:
        """Check whether SurrealDB is reachable for migration startup."""
        async with db_connection() as connection:
            await connection.query("RETURN true;")
        await self.get_current_version()

    async def needs_migration(self) -> bool:
        """Check if migration is needed."""
        current_version = await self.get_current_version()
        return current_version < len(self.up_migrations)

    async def run_migration_up(self) -> None:
        """Run all pending migrations."""
        current_version = await self.get_current_version()
        logger.info(f"Current version before migration: {current_version}")

        if await self.needs_migration():
            try:
                await self.runner.run_all()
                new_version = await self.get_current_version()
                logger.info(f"Migration successful. New version: {new_version}")
            except Exception as e:
                logger.error(f"Migration failed: {str(e)}")
                raise
        else:
            # Ainda executa verificação/recuperação de estado operacional pendente.
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            logger.info("Database is already at the latest version")


# Database version management functions
async def get_latest_version() -> int:
    """Get the latest version from the migrations table (fail-closed on read error)."""
    try:
        versions = await get_all_versions()
        if not versions:
            return 0
        return max(int(version["version"]) for version in versions)
    except Exception as exc:
        # Fail-closed: propaga erro de leitura em vez de retornar 0
        logger.error(f"Falha ao ler versão do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versão do schema: {exc}") from exc


async def get_all_versions() -> List[dict]:
    """Get all versions from the migrations table (fail-closed on read error)."""
    try:
        result = await repo_query("SELECT * FROM _sbl_migrations ORDER BY version;")
        return result
    except Exception as exc:
        logger.error(f"Falha ao ler versões do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versões do schema: {exc}") from exc


async def bump_version() -> None:
    """Bump the version by adding a new entry to migrations table."""
    current_version = await get_latest_version()
    new_version = current_version + 1

    await repo_query(
        "CREATE type::thing('_sbl_migrations', $version) SET version = $version, applied_at = time::now();",
        {"version": new_version},
    )


async def lower_version() -> None:
    """Lower the version by removing the latest entry from migrations table."""
    current_version = await get_latest_version()
    if current_version > 0:
        await repo_query(
            "DELETE type::thing('_sbl_migrations', $version);",
            {"version": current_version},
        )


async def _finalize_migration(connection: Any, version: int, owner: str) -> None:
    """Finaliza migration após verificação: 'validating' -> 'completed' + 'normal' com CAS de fence."""
    sql = f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {version}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
UPSERT system_state:migration SET key = 'migration', state = 'completed', target_version = {version}, from_version = {version - 1}, schema_version = {version}, finished_at = time::now(), updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal', last_migration: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'finalized', version: {version} }};
"""
    await _raw_values(connection, sql, {"owner": owner})


def _is_conflict_message(message: str) -> bool:
    low = message.lower()
    return any(
        token in low
        for token in (
            "read or write conflict",
            "can be retried",
            "transaction conflict",
            "conflict",
            "already contains",
            "index",
        )
    )


def _sql_string(value: str) -> str:
    """Escapa string para uso como literal SQL (mantido para compatibilidade, prefira parâmetros).

    Em SQL padrão (e SurrealDB), aspas simples são escapadas duplicando-as: `''` em vez de `\'`.
    """
    escaped = str(value).replace("'", "''")[:500]
    return f"'{escaped}'"


async def _mark_recovery(connection: Any, expected_current: int, target_version: int, error: str) -> None:
    for attempt in range(4):
        try:
            await _raw_values(
                connection, _mark_recovery_sql(expected_current, target_version, error)
            )
            return
        except Exception:
            await asyncio.sleep(0.03 * (attempt + 1))
    logger.error("Não foi possível persistir estado recovery_required da migration.")


async def _repair_version(connection: Any, migration: "AsyncMigration", version: int) -> None:
    await _raw_values(connection, _repair_version_sql(migration.sql, version))
    if not await _verify_schema(connection, version):
        await _mark_recovery(connection, max(0, version - 1), version, "repair_post_verify_failed")
        raise MigrationRecoveryRequiredError(
            f"Reparo da migration {version} não satisfez as invariantes de schema."
        )


async def _recover_pending_state(
    connection: Any, up_migrations: List["AsyncMigration"]
) -> None:
    """Recupera estado persistido de migração interrompida/falha pós-verificação."""
    try:
        states = await _get_state_rows(connection)
    except Exception:
        return
    if not states:
        return
    maint_state = str((states.get("maintenance") or {}).get("state") or "normal")
    mig_state = str((states.get("migration") or {}).get("state") or "idle")
    if maint_state not in ("migrating", "recovery_required", "validating") and mig_state not in (
        "migrating",
        "recovery_required",
        "validating",
    ):
        return
    current = await _get_version_conn(connection)
    latest_available = len(up_migrations)
    logger.warning(
        f"Estado de migração pendente detectado (maintenance={maint_state}, migration={mig_state}, versão={current}); iniciando recuperação determinística."
    )
    # Caso a versão já tenha sido gravada (falha apenas pós-verificação): repara a versão atual.
    if current >= ATOMIC_MIGRATION_MIN_VERSION and current <= latest_available:
        if await _verify_schema(connection, current):
            await _raw_values(connection, _clear_state_sql(current))
            return
        await _repair_version(connection, up_migrations[current - 1], current)
        await _raw_values(connection, _clear_state_sql(current))
        return
    # Caso contrário (schema ainda na versão anterior): o loop de run_all reaplica a migration pendente.
    if current > latest_available:
        raise MigrationStateError(
            f"Banco em versão {current} acima da última migration conhecida ({latest_available})."
        )


class AsyncMigration:
    """
    Handles individual migration operations with async support.
    """

    def __init__(self, sql: str) -> None:
        """Initialize migration with SQL content."""
        self.sql = sql

    @classmethod
    def from_file(cls, file_path: str) -> "AsyncMigration":
        """Create migration from SQL file."""
        with open(file_path, "r", encoding="utf-8") as file:
            raw_content = file.read()
            lines = []
            for line in raw_content.split("\n"):
                line = line.strip()
                if line and not line.startswith("--"):
                    lines.append(line)
            sql = " ".join(lines)
            return cls(sql)

    async def run(self, bump: bool = True, *, strict: bool = False) -> None:
        """Run the migration (compatibilidade para migrations históricas < 37)."""
        try:
            async with db_connection() as connection:
                if strict and hasattr(connection, "query_raw"):
                    raw = await connection.query_raw(self.sql)
                    if isinstance(raw, dict) and isinstance(raw.get("result"), list):
                        entries = raw["result"]
                    elif isinstance(raw, list):
                        entries = raw
                    else:
                        entries = []
                    if isinstance(raw, str):
                        raise RuntimeError(raw)
                    errors = [
                        str(entry.get("result"))
                        for entry in entries
                        if isinstance(entry, dict)
                        and str(entry.get("status") or "").upper() != "OK"
                    ]
                    if errors:
                        raise RuntimeError(
                            "Erro na execução da migration SQL: " + "; ".join(errors)
                        )
                else:
                    res = await connection.query(self.sql)
                    if strict and isinstance(res, str):
                        raise RuntimeError(res)

            if bump:
                await bump_version()
            else:
                await lower_version()

        except Exception as e:
            logger.error(f"Migration failed: {str(e)}")
            raise


class AsyncMigrationRunner:
    """
    Handles running multiple migrations in sequence.
    """

    def __init__(
        self,
        up_migrations: List[AsyncMigration],
        down_migrations: List[AsyncMigration],
    ) -> None:
        self.up_migrations = up_migrations
        self.down_migrations = down_migrations

    async def _apply_atomic_up(self, version: int) -> None:
        migration = self.up_migrations[version - 1]
        async with db_connection() as connection:
            await _ensure_control_schema(connection)
            for attempt in range(6):
                current = await _get_version_conn(connection)
                if current >= version:
                    return
                if current != version - 1:
                    raise MigrationStateError(
                        f"Versão atual {current} incompatível para aplicar migration {version}."
                    )
                if version - 1 >= ATOMIC_MIGRATION_MIN_VERSION:
                    if not await _verify_schema(connection, version - 1):
                        await _repair_version(connection, self.up_migrations[version - 2], version - 1)
                owner = _owner_tag()
                try:
                    await _raw_values(connection, _premark_sql(version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha ao preparar migration {version}: {exc}"
                    ) from exc
                try:
                    await _raw_values(connection, _atomic_up_sql(migration.sql, version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha na execução atômica da migration {version}: {exc}"
                    ) from exc
                if not await _verify_schema(connection, version):
                    await _mark_recovery(connection, current, version, "post_verify_failed")
                    raise MigrationRecoveryRequiredError(
                        f"Migration {version} confirmada, mas invariantes de schema não foram satisfeitas."
                    )
                await _finalize_migration(connection, version, owner)
                logger.info(f"Migration {version} aplicada atomicamente com invariantes verificadas.")
                return
            raise MigrationRecoveryRequiredError(
                f"Conflito concorrente persistente ao aplicar migration {version}."
            )

    async def run_all(self) -> None:
        """Run all pending up migrations."""
        current_version = await get_latest_version()
        if current_version >= ATOMIC_MIGRATION_MIN_VERSION:
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            current_version = await get_latest_version()

        for i in range(current_version, len(self.up_migrations)):
            version_num = i + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[i].run(bump=True, strict=(version_num >= 30))

    async def run_one_up(self) -> None:
        """Run one up migration."""
        current_version = await get_latest_version()

        if current_version < len(self.up_migrations):
            version_num = current_version + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[current_version].run(
                    bump=True, strict=(version_num >= 30)
                )

    async def run_one_down(self) -> None:
        """Run one down migration, refusing automatic rollback for irreversible schema versions."""
        current_version = await get_latest_version()

        if current_version in NON_REVERSIBLE_MIGRATIONS:
            raise IrreversibleMigrationError(
                "Rollback automático da migration 35 é bloqueado por segurança: "
                "reverter campos de fencing/geração pode causar perda de dados ou inconsistência "
                "nas funções de busca. Para retornar à versão anterior, restaure um backup "
                "consistente pré-migração via `scripts/restore` (ciente de que alterações "
                "posteriores ao snapshot não serão preservadas)."
            )

        if current_version >= 39:
            from open_notebook.database.maintenance import (
                perform_guarded_schema_downgrade,
            )
            from open_notebook.database.state_store import SurrealBackend

            backend = SurrealBackend()
            try:
                await asyncio.to_thread(
                    perform_guarded_schema_downgrade,
                    backend,
                    current_version=current_version,
                    target_version=current_version - 1,
                    down_sql=self.down_migrations[current_version - 1].sql,
                )
            finally:
                backend.reset_connection()
            return

        # P0.5: validar versão antes de acessar lista de down migrations
        if current_version > MAX_SUPPORTED_SCHEMA_VERSION:
            raise MigrationStateError(
                f"Versão {current_version} acima do máximo suportado ({MAX_SUPPORTED_SCHEMA_VERSION}). "
                "Downgrade não suportado para versões futuras não reconhecidas."
            )

        if current_version > 0:
            logger.info(f"Rolling back migration {current_version}")
            await self.down_migrations[current_version - 1].run(bump=False, strict=(current_version >= 30))


class AsyncMigrationManager:
    """
    Main migration manager with async support.
    """

    def __init__(self):
        """Initialize migration manager."""
        self.up_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}.surrealql")
            for n in range(1, 40)
        ]
        self.down_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}_down.surrealql")
            for n in range(1, 40)
        ]
        self.runner = AsyncMigrationRunner(
            up_migrations=self.up_migrations,
            down_migrations=self.down_migrations,
        )

    async def get_current_version(self) -> int:
        """Get current database version."""
        return await get_latest_version()

    async def ping(self) -> None:
        """Check whether SurrealDB is reachable for migration startup."""
        async with db_connection() as connection:
            await connection.query("RETURN true;")
        await self.get_current_version()

    async def needs_migration(self) -> bool:
        """Check if migration is needed."""
        current_version = await self.get_current_version()
        return current_version < len(self.up_migrations)

    async def run_migration_up(self) -> None:
        """Run all pending migrations."""
        current_version = await self.get_current_version()
        logger.info(f"Current version before migration: {current_version}")

        if await self.needs_migration():
            try:
                await self.runner.run_all()
                new_version = await self.get_current_version()
                logger.info(f"Migration successful. New version: {new_version}")
            except Exception as e:
                logger.error(f"Migration failed: {str(e)}")
                raise
        else:
            # Ainda executa verificação/recuperação de estado operacional pendente.
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            logger.info("Database is already at the latest version")


# Database version management functions
async def get_latest_version() -> int:
    """Get the latest version from the migrations table (fail-closed on read error)."""
    try:
        versions = await get_all_versions()
        if not versions:
            return 0
        return max(int(version["version"]) for version in versions)
    except Exception as exc:
        # Fail-closed: propaga erro de leitura em vez de retornar 0
        logger.error(f"Falha ao ler versão do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versão do schema: {exc}") from exc


async def get_all_versions() -> List[dict]:
    """Get all versions from the migrations table (fail-closed on read error)."""
    try:
        result = await repo_query("SELECT * FROM _sbl_migrations ORDER BY version;")
        return result
    except Exception as exc:
        logger.error(f"Falha ao ler versões do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versões do schema: {exc}") from exc


async def bump_version() -> None:
    """Bump the version by adding a new entry to migrations table."""
    current_version = await get_latest_version()
    new_version = current_version + 1

    await repo_query(
        "CREATE type::thing('_sbl_migrations', $version) SET version = $version, applied_at = time::now();",
        {"version": new_version},
    )


async def lower_version() -> None:
    """Lower the version by removing the latest entry from migrations table."""
    current_version = await get_latest_version()
    if current_version > 0:
        await repo_query(
            "DELETE type::thing('_sbl_migrations', $version);",
            {"version": current_version},
        )


async def _finalize_migration(connection: Any, version: int, owner: str) -> None:
    """Finaliza migration após verificação: 'validating' -> 'completed' + 'normal' com CAS de fence."""
    sql = f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {version}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
UPSERT system_state:migration SET key = 'migration', state = 'completed', target_version = {version}, from_version = {version - 1}, schema_version = {version}, finished_at = time::now(), updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal', last_migration: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'finalized', version: {version} }};
"""
    await _raw_values(connection, sql, {"owner": owner})


def _is_conflict_message(message: str) -> bool:
    low = message.lower()
    return any(
        token in low
        for token in (
            "read or write conflict",
            "can be retried",
            "transaction conflict",
            "conflict",
            "already contains",
            "index",
        )
    )


def _sql_string(value: str) -> str:
    """Escapa string para uso como literal SQL (mantido para compatibilidade, prefira parâmetros).

    Em SQL padrão (e SurrealDB), aspas simples são escapadas duplicando-as: `''` em vez de `\'`.
    """
    escaped = str(value).replace("'", "''")[:500]
    return f"'{escaped}'"


async def _mark_recovery(connection: Any, expected_current: int, target_version: int, error: str) -> None:
    for attempt in range(4):
        try:
            await _raw_values(
                connection, _mark_recovery_sql(expected_current, target_version, error)
            )
            return
        except Exception:
            await asyncio.sleep(0.03 * (attempt + 1))
    logger.error("Não foi possível persistir estado recovery_required da migration.")


async def _repair_version(connection: Any, migration: "AsyncMigration", version: int) -> None:
    await _raw_values(connection, _repair_version_sql(migration.sql, version))
    if not await _verify_schema(connection, version):
        await _mark_recovery(connection, max(0, version - 1), version, "repair_post_verify_failed")
        raise MigrationRecoveryRequiredError(
            f"Reparo da migration {version} não satisfez as invariantes de schema."
        )


async def _recover_pending_state(
    connection: Any, up_migrations: List["AsyncMigration"]
) -> None:
    """Recupera estado persistido de migração interrompida/falha pós-verificação."""
    try:
        states = await _get_state_rows(connection)
    except Exception:
        return
    if not states:
        return
    maint_state = str((states.get("maintenance") or {}).get("state") or "normal")
    mig_state = str((states.get("migration") or {}).get("state") or "idle")
    if maint_state not in ("migrating", "recovery_required", "validating") and mig_state not in (
        "migrating",
        "recovery_required",
        "validating",
    ):
        return
    current = await _get_version_conn(connection)
    latest_available = len(up_migrations)
    logger.warning(
        f"Estado de migração pendente detectado (maintenance={maint_state}, migration={mig_state}, versão={current}); iniciando recuperação determinística."
    )
    # Caso a versão já tenha sido gravada (falha apenas pós-verificação): repara a versão atual.
    if current >= ATOMIC_MIGRATION_MIN_VERSION and current <= latest_available:
        if await _verify_schema(connection, current):
            await _raw_values(connection, _clear_state_sql(current))
            return
        await _repair_version(connection, up_migrations[current - 1], current)
        await _raw_values(connection, _clear_state_sql(current))
        return
    # Caso contrário (schema ainda na versão anterior): o loop de run_all reaplica a migration pendente.
    if current > latest_available:
        raise MigrationStateError(
            f"Banco em versão {current} acima da última migration conhecida ({latest_available})."
        )


class AsyncMigration:
    """
    Handles individual migration operations with async support.
    """

    def __init__(self, sql: str) -> None:
        """Initialize migration with SQL content."""
        self.sql = sql

    @classmethod
    def from_file(cls, file_path: str) -> "AsyncMigration":
        """Create migration from SQL file."""
        with open(file_path, "r", encoding="utf-8") as file:
            raw_content = file.read()
            lines = []
            for line in raw_content.split("\n"):
                line = line.strip()
                if line and not line.startswith("--"):
                    lines.append(line)
            sql = " ".join(lines)
            return cls(sql)

    async def run(self, bump: bool = True, *, strict: bool = False) -> None:
        """Run the migration (compatibilidade para migrations históricas < 37)."""
        try:
            async with db_connection() as connection:
                if strict and hasattr(connection, "query_raw"):
                    raw = await connection.query_raw(self.sql)
                    if isinstance(raw, dict) and isinstance(raw.get("result"), list):
                        entries = raw["result"]
                    elif isinstance(raw, list):
                        entries = raw
                    else:
                        entries = []
                    if isinstance(raw, str):
                        raise RuntimeError(raw)
                    errors = [
                        str(entry.get("result"))
                        for entry in entries
                        if isinstance(entry, dict)
                        and str(entry.get("status") or "").upper() != "OK"
                    ]
                    if errors:
                        raise RuntimeError(
                            "Erro na execução da migration SQL: " + "; ".join(errors)
                        )
                else:
                    res = await connection.query(self.sql)
                    if strict and isinstance(res, str):
                        raise RuntimeError(res)

            if bump:
                await bump_version()
            else:
                await lower_version()

        except Exception as e:
            logger.error(f"Migration failed: {str(e)}")
            raise


class AsyncMigrationRunner:
    """
    Handles running multiple migrations in sequence.
    """

    def __init__(
        self,
        up_migrations: List[AsyncMigration],
        down_migrations: List[AsyncMigration],
    ) -> None:
        self.up_migrations = up_migrations
        self.down_migrations = down_migrations

    async def _apply_atomic_up(self, version: int) -> None:
        migration = self.up_migrations[version - 1]
        async with db_connection() as connection:
            await _ensure_control_schema(connection)
            for attempt in range(6):
                current = await _get_version_conn(connection)
                if current >= version:
                    return
                if current != version - 1:
                    raise MigrationStateError(
                        f"Versão atual {current} incompatível para aplicar migration {version}."
                    )
                if version - 1 >= ATOMIC_MIGRATION_MIN_VERSION:
                    if not await _verify_schema(connection, version - 1):
                        await _repair_version(connection, self.up_migrations[version - 2], version - 1)
                owner = _owner_tag()
                try:
                    await _raw_values(connection, _premark_sql(version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha ao preparar migration {version}: {exc}"
                    ) from exc
                try:
                    await _raw_values(connection, _atomic_up_sql(migration.sql, version, current, owner))
                except Exception as exc:
                    latest = await _get_version_conn(connection)
                    if latest >= version:
                        return
                    if _is_conflict_message(str(exc)) and attempt < 5:
                        await asyncio.sleep(0.05 * (attempt + 1))
                        continue
                    await _mark_recovery(connection, current, version, str(exc))
                    raise MigrationRecoveryRequiredError(
                        f"Falha na execução atômica da migration {version}: {exc}"
                    ) from exc
                if not await _verify_schema(connection, version):
                    await _mark_recovery(connection, current, version, "post_verify_failed")
                    raise MigrationRecoveryRequiredError(
                        f"Migration {version} confirmada, mas invariantes de schema não foram satisfeitas."
                    )
                await _finalize_migration(connection, version, owner)
                logger.info(f"Migration {version} aplicada atomicamente com invariantes verificadas.")
                return
            raise MigrationRecoveryRequiredError(
                f"Conflito concorrente persistente ao aplicar migration {version}."
            )

    async def run_all(self) -> None:
        """Run all pending up migrations."""
        current_version = await get_latest_version()
        if current_version >= ATOMIC_MIGRATION_MIN_VERSION:
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            current_version = await get_latest_version()

        for i in range(current_version, len(self.up_migrations)):
            version_num = i + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[i].run(bump=True, strict=(version_num >= 30))

    async def run_one_up(self) -> None:
        """Run one up migration."""
        current_version = await get_latest_version()

        if current_version < len(self.up_migrations):
            version_num = current_version + 1
            logger.info(f"Running migration {version_num}")
            if version_num >= ATOMIC_MIGRATION_MIN_VERSION:
                await self._apply_atomic_up(version_num)
            else:
                await self.up_migrations[current_version].run(
                    bump=True, strict=(version_num >= 30)
                )

    async def run_one_down(self) -> None:
        """Run one down migration, refusing automatic rollback for irreversible schema versions."""
        current_version = await get_latest_version()

        if current_version in NON_REVERSIBLE_MIGRATIONS:
            raise IrreversibleMigrationError(
                "Rollback automático da migration 35 é bloqueado por segurança: "
                "reverter campos de fencing/geração pode causar perda de dados ou inconsistência "
                "nas funções de busca. Para retornar à versão anterior, restaure um backup "
                "consistente pré-migração via `scripts/restore` (ciente de que alterações "
                "posteriores ao snapshot não serão preservadas)."
            )

        if current_version >= 39:
            from open_notebook.database.maintenance import (
                perform_guarded_schema_downgrade,
            )
            from open_notebook.database.state_store import SurrealBackend

            backend = SurrealBackend()
            try:
                await asyncio.to_thread(
                    perform_guarded_schema_downgrade,
                    backend,
                    current_version=current_version,
                    target_version=current_version - 1,
                    down_sql=self.down_migrations[current_version - 1].sql,
                )
            finally:
                backend.reset_connection()
            return

        # P0.5: validar versão antes de acessar lista de down migrations
        if current_version > MAX_SUPPORTED_SCHEMA_VERSION:
            raise MigrationStateError(
                f"Versão {current_version} acima do máximo suportado ({MAX_SUPPORTED_SCHEMA_VERSION}). "
                "Downgrade não suportado para versões futuras não reconhecidas."
            )

        if current_version > 0:
            logger.info(f"Rolling back migration {current_version}")
            await self.down_migrations[current_version - 1].run(bump=False, strict=(current_version >= 30))


class AsyncMigrationManager:
    """
    Main migration manager with async support.
    """

    def __init__(self):
        """Initialize migration manager."""
        self.up_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}.surrealql")
            for n in range(1, 40)
        ]
        self.down_migrations = [
            AsyncMigration.from_file(f"open_notebook/database/migrations/{n}_down.surrealql")
            for n in range(1, 40)
        ]
        self.runner = AsyncMigrationRunner(
            up_migrations=self.up_migrations,
            down_migrations=self.down_migrations,
        )

    async def get_current_version(self) -> int:
        """Get current database version."""
        return await get_latest_version()

    async def ping(self) -> None:
        """Check whether SurrealDB is reachable for migration startup."""
        async with db_connection() as connection:
            await connection.query("RETURN true;")
        await self.get_current_version()

    async def needs_migration(self) -> bool:
        """Check if migration is needed."""
        current_version = await self.get_current_version()
        return current_version < len(self.up_migrations)

    async def run_migration_up(self) -> None:
        """Run all pending migrations."""
        current_version = await self.get_current_version()
        logger.info(f"Current version before migration: {current_version}")

        if await self.needs_migration():
            try:
                await self.runner.run_all()
                new_version = await self.get_current_version()
                logger.info(f"Migration successful. New version: {new_version}")
            except Exception as e:
                logger.error(f"Migration failed: {str(e)}")
                raise
        else:
            # Ainda executa verificação/recuperação de estado operacional pendente.
            async with db_connection() as connection:
                await _ensure_control_schema(connection)
                await _recover_pending_state(connection, self.up_migrations)
            logger.info("Database is already at the latest version")


# Database version management functions
async def get_latest_version() -> int:
    """Get the latest version from the migrations table (fail-closed on read error)."""
    try:
        versions = await get_all_versions()
        if not versions:
            return 0
        return max(int(version["version"]) for version in versions)
    except Exception as exc:
        # Fail-closed: propaga erro de leitura em vez de retornar 0
        logger.error(f"Falha ao ler versão do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versão do schema: {exc}") from exc


async def get_all_versions() -> List[dict]:
    """Get all versions from the migrations table (fail-closed on read error)."""
    try:
        result = await repo_query("SELECT * FROM _sbl_migrations ORDER BY version;")
        return result
    except Exception as exc:
        logger.error(f"Falha ao ler versões do schema: {exc}")
        raise RuntimeError(f"Falha ao ler versões do schema: {exc}") from exc


async def bump_version() -> None:
    """Bump the version by adding a new entry to migrations table."""
    current_version = await get_latest_version()
    new_version = current_version + 1

    await repo_query(
        "CREATE type::thing('_sbl_migrations', $version) SET version = $version, applied_at = time::now();",
        {"version": new_version},
    )


async def lower_version() -> None:
    """Lower the version by removing the latest entry from migrations table."""
    current_version = await get_latest_version()
    if current_version > 0:
        await repo_query(
            "DELETE type::thing('_sbl_migrations', $version);",
            {"version": current_version},
        )


async def _finalize_migration(connection: Any, version: int, owner: str) -> None:
    """Finaliza migration após verificação: 'validating' -> 'completed' + 'normal' com CAS de fence."""
    sql = f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {version}) {{ THROW "MIGRATION_VERSION_CONFLICT"; }};
UPSERT system_state:migration SET key = 'migration', state = 'completed', target_version = {version}, from_version = {version - 1}, schema_version = {version}, finished_at = time::now(), updated_at = time::now(), last_error = NONE, owner = $owner, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', schema_version = {version}, details = {{ reason: 'normal', last_migration: {version} }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'finalized', version: {version} }};
"""
    await _raw_values(connection, sql, {"owner": owner})


def _is_conflict_message(message: str) -> bool:
    low = message.lower()
    return any(
        token in low
        for token in (
            "read or write conflict",
            "can be retried",
            "transaction conflict",
            "conflict",
            "already contains",
            "index",
        )
    )


def _sql_string(value: str) -> str:
    """Escapa string para uso como literal SQL (mantido para compatibilidade, prefira parâmetros).

    Em SQL padrão (e SurrealDB), aspas simples são escapadas duplicando-as: `''` em vez de `\'`.
    """
    escaped = str(value).replace("'", "''")[:500]
    return f"'{escaped}'"


async def _mark_recovery(connection: Any, expected_current: int, target_version: int, error: str) -> None:
    for attempt in range(4):
        try:
            await _raw_values(
                connection, _mark_recovery_sql(expected_current, target_version, error)
            )
            return
        except Exception:
            await asyncio.sleep(0.03 * (attempt + 1))
    logger.error("Não foi possível persistir estado recovery_required da migration.")


async def _repair_version(connection: Any, migration: "AsyncMigration", version: int) -> None:
    await _raw_values(connection, _repair_version_sql(migration.sql, version))
    if not await _verify_schema(connection, version):
        await _mark_recovery(connection, max(0, version - 1), version, "repair_post_verify_failed")
        raise MigrationRecoveryRequiredError(
            f"Reparo da migration {version} não satisfez as invariantes de schema."
        )


async def _recover_pending_state(
    connection: Any, up_migrations: List["AsyncMigration"]
) -> None:
    """Recupera estado persistido de migração interrompida/falha pós-verificação."""
    try:
        states = await _get_state_rows(connection)
    except Exception:
        return
    if not states:
        return
    maint_state = str((states.get("maintenance") or {}).get("state") or "normal")
    mig_state = str((states.get("migration") or {}).get("state") or "idle")
    if maint_state not in ("migrating", "recovery_required", "validating") and mig_state not in (
        "migrating",
        "recovery_required",
        "validating",
    ):
        return
    current = await _get_version_conn(connection)
    latest_available = len(up_migrations)
    logger.warning(
        f"Estado de migração pendente detectado (maintenance={maint_state}, migration={mig_state}, versão={current}); iniciando recuperação determinística."
    )
    # Caso a versão já tenha sido gravada (falha apenas pós-verificação): repara a versão atual.
    if current >= ATOMIC_MIGRATION_MIN_VERSION and current <= latest_available:
        if await _verify_schema(connection, current):
            await _raw_values(connection, _clear_state_sql(current))
            return
        await _repair_version(connection, up_migrations[current - 1], current)
        await _raw_values(connection, _clear_state_sql(current))
        return
    # Caso contrário (schema ainda na versão anterior): o loop de run_all reaplica a migration pendente.
    if current > latest_available:
        raise MigrationStateError(
            f"Banco em versão {current} acima da última migration conhecida ({latest_available})."
        )

