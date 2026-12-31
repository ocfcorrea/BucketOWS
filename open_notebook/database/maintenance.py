"""Coordenação persistente de manutenção, compatibilidade de schema e downgrade seguro (P0.4/P0.5).

Todas as transições críticas usam linhas compartilhadas em ``system_state`` (política,
manutenção e migração) para que mutações administrativas concorrentes sejam serializadas
pelo próprio SurrealDB. Mutações administrativas verificam ``state == 'normal'`` e a
revisão de política dentro da mesma transação; a transição de manutenção incrementa a
mesma revisão, impedindo commits após o bloqueio.
"""

from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

from open_notebook.database.async_migrate import (
    MAX_SUPPORTED_SCHEMA_VERSION,
    MIN_SUPPORTED_SCHEMA_VERSION,
)
from open_notebook.database.state_store import (
    SurrealBackend,
    SurrealTransactionError,
    to_record_id,
)


class MaintenanceError(RuntimeError):
    """Falha ou estado inválido em operações de manutenção/transição."""


class MaintenanceStateConflict(MaintenanceError):
    """Transição de manutenção conflita com o estado operacional atual."""


class DowngradeBlockedError(MaintenanceError):
    """Downgrade recusado por pendências de outbox, cadeia ou estado inválido."""

    def __init__(
        self,
        message: str,
        *,
        outcome: str = "rejected",
        observed_version: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.outcome = outcome
        self.observed_version = observed_version


class SchemaIncompatibilityError(RuntimeError):
    """Schema persistido incompatível com o runtime atual."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def _sql_str(value: Optional[str]) -> str:
    return "'" + str(value or "").replace("\\", "\\\\").replace("'", "\\'")[:500] + "'"


def _is_conflict(exc: Exception) -> bool:
    low = str(exc).lower()
    return any(
        token in low
        for token in ("read or write conflict", "can be retried", "transaction conflict")
    )


def _run_tx_with_conflict_retry(
    backend: SurrealBackend,
    sql: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    max_attempts: int = 5,
) -> Any:
    last_exc: Optional[Exception] = None
    for attempt in range(max(1, max_attempts)):
        try:
            return backend.run_transaction(sql, params or {})
        except SurrealTransactionError as exc:
            last_exc = exc
            if _is_conflict(exc) and attempt + 1 < max_attempts:
                time.sleep(0.03 * (attempt + 1))
                continue
            raise
        except Exception as exc:
            last_exc = exc
            if _is_conflict(exc) and attempt + 1 < max_attempts:
                time.sleep(0.03 * (attempt + 1))
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _latest_version(backend: SurrealBackend) -> int:
    rows = backend.query("SELECT version FROM _sbl_migrations ORDER BY version DESC LIMIT 1;")
    if not rows or not isinstance(rows[0], dict):
        return 0
    try:
        return int(rows[0].get("version") or 0)
    except (TypeError, ValueError):
        return 0


def _operation_id() -> str:
    return f"op:{os.getpid()}:{uuid.uuid4().hex[:12]}"


def read_system_state(backend: SurrealBackend) -> Dict[str, Any]:
    """Lê versão de schema e estado operacional persistido (fail-closed em erro).

    Retorna estado sintetizado; em schema suportado exige presença real das linhas de controle.
    """
    schema_version = _latest_version(backend)
    state_rows = backend.query("SELECT * FROM system_state;")
    by_key: Dict[str, Dict[str, Any]] = {}
    for row in state_rows or []:
        if isinstance(row, dict):
            key = str(row.get("key") or str(row.get("id") or "").split(":", 1)[-1])
            by_key[key] = row

    # Fail-closed: em schema suportado, exige linhas reais de controle.
    if schema_version >= MIN_SUPPORTED_SCHEMA_VERSION:
        maintenance = by_key.get("maintenance")
        migration = by_key.get("migration")
        policy = by_key.get("policy")
        runtime = by_key.get("runtime")

        if not maintenance or not migration or not policy:
            raise SchemaIncompatibilityError(
                "Estado operacional persistido ausente ou incompleto em system_state."
            )
        if schema_version >= 39 and not runtime:
            raise SchemaIncompatibilityError(
                "Estado de autoridade operacional (system_state:runtime) ausente no schema 39."
            )
        if runtime is None:
            runtime = {"key": "runtime", "operation_revision": 0, "restore_epoch": 1}

        maint_state = str(maintenance.get("state") or "unknown")
        mig_state = str(migration.get("state") or "unknown")
        policy_rev = int(policy.get("version") or 0)

        # Estados desconhecidos/corrompidos são fail-closed
        valid_maint_states = {"normal", "draining", "maintenance", "migrating", "recovery_required", "validating"}
        valid_mig_states = {"idle", "migrating", "validating", "completed", "recovery_required"}

        if maint_state not in valid_maint_states:
            raise SchemaIncompatibilityError(
                f"Estado de manutenção inválido: {maint_state}"
            )
        if mig_state not in valid_mig_states:
            raise SchemaIncompatibilityError(
                f"Estado de migração inválido: {mig_state}"
            )
        try:
            operation_revision = int(runtime.get("operation_revision") or 0)
            restore_epoch = int(runtime.get("restore_epoch") or 1)
        except (TypeError, ValueError) as exc:
            raise SchemaIncompatibilityError(
                "Estado de autoridade operacional inválido em system_state:runtime."
            ) from exc
    else:
        # Schema não suportado ou novo banco
        maintenance = by_key.get("maintenance") or {
            "key": "maintenance",
            "state": "normal" if schema_version < MIN_SUPPORTED_SCHEMA_VERSION else "unknown",
            "schema_version": schema_version,
        }
        migration = by_key.get("migration") or {
            "key": "migration",
            "state": "idle",
            "schema_version": schema_version,
        }
        policy = by_key.get("policy") or {"key": "policy", "version": 0}
        runtime = by_key.get("runtime") or {
            "key": "runtime",
            "operation_revision": 0,
            "restore_epoch": 1,
        }
        maint_state = str(maintenance.get("state") or "unknown")
        mig_state = str(migration.get("state") or "idle")
        policy_rev = int(policy.get("version") or 0)
        operation_revision = int(runtime.get("operation_revision") or 0)
        restore_epoch = int(runtime.get("restore_epoch") or 1)

    details = maintenance.get("details") if isinstance(maintenance, dict) else None
    details_dict = details if isinstance(details, dict) else {}
    return {
        "schema_version": schema_version,
        "min_supported_schema": MIN_SUPPORTED_SCHEMA_VERSION,
        "max_supported_schema": MAX_SUPPORTED_SCHEMA_VERSION,
        "maintenance": maintenance if 'maintenance' in locals() else by_key.get("maintenance"),
        "migration": migration if 'migration' in locals() else by_key.get("migration"),
        "runtime": runtime,
        "policy_revision": policy_rev,
        "maintenance_state": maint_state,
        "migration_state": mig_state,
        "operation_revision": operation_revision,
        "restore_epoch": restore_epoch,
        "operation_id": details_dict.get("operation_id"),
        "operation_type": details_dict.get("operation_type"),
        "drain_deadline_at": details_dict.get("drain_deadline_at"),
        "previous_maintenance_state": details_dict.get("previous_maintenance_state"),
        "fencing_token": maintenance.get("version") if 'maintenance' in locals() and maintenance else None,
    }


def evaluate_compatibility(
    state: Dict[str, Any],
    *,
    min_supported: int = MIN_SUPPORTED_SCHEMA_VERSION,
    max_supported: int = MAX_SUPPORTED_SCHEMA_VERSION,
) -> Dict[str, Any]:
    schema_version = int(state.get("schema_version") or 0)
    maint_state = str(state.get("maintenance_state") or "unknown")
    mig_state = str(state.get("migration_state") or "idle")
    if schema_version < min_supported:
        compatible = False
        reason = (
            f"Schema {schema_version} abaixo do mínimo suportado ({min_supported}). "
            "Aplique as migrations com a imagem compatível antes de iniciar o runtime."
        )
    elif schema_version > max_supported:
        compatible = False
        reason = (
            f"Schema {schema_version} acima do máximo suportado ({max_supported}). "
            "Use a imagem compatível ou execute o procedimento de downgrade seguro."
        )
    else:
        compatible = True
        reason = None
    mutations_allowed = (
        compatible
        and maint_state == "normal"
        and mig_state not in ("migrating", "recovery_required", "validating")
    )
    read_available = compatible and maint_state != "recovery_required"
    if not compatible:
        readiness_reason = reason
    elif maint_state == "recovery_required" or mig_state == "recovery_required":
        readiness_reason = "Recuperação de migration/manutenção necessária (recovery_required)."
    elif maint_state == "draining":
        readiness_reason = "Drenagem de operações em andamento (draining)."
    elif maint_state in ("maintenance", "migrating", "validating") or mig_state in ("migrating", "validating"):
        readiness_reason = "Sistema em manutenção/migração/validando; mutações bloqueadas."
    else:
        readiness_reason = None
    return {
        "schema_version": schema_version,
        "min_supported_schema": min_supported,
        "max_supported_schema": max_supported,
        "schema_compatible": compatible,
        "maintenance_state": maint_state,
        "migration_state": mig_state,
        "mutations_allowed": mutations_allowed,
        "read_available": read_available,
        "ready": compatible and mutations_allowed,
        "readiness_reason": readiness_reason,
    }


def assert_schema_compatible_for_startup(
    backend: SurrealBackend, *, environment: Optional[str] = None
) -> Dict[str, Any]:
    """Valida compatibilidade schema/runtime no startup (fail-closed)."""
    state = read_system_state(backend)
    compat = evaluate_compatibility(state)
    if not compat["schema_compatible"]:
        raise SchemaIncompatibilityError(compat["readiness_reason"] or "Schema incompatível.")
    return {"state": state, "compatibility": compat}


def _enter_transition_with_fence(
    backend: SurrealBackend,
    target_state: str,
    reason: str,
    expected_state: str,
    expected_fence: int,
    operation_id: str,
    operation_type: str,
    *,
    drain_deadline_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Transição de estado com CAS por estado/fence esperados e identidade da operação.

    Incrementa ``system_state:runtime.operation_revision`` na MESMA transação para que
    claims/publicações/transições concorrentes disputem a mesma autoridade persistente.
    """
    deadline_field = (
        f", drain_deadline_at: '{drain_deadline_at}'" if drain_deadline_at else ""
    )
    sql = f"""
BEGIN TRANSACTION;
LET $m = (SELECT state, version FROM system_state:maintenance);
LET $current_state = ($m[0].state ?? 'unknown');
LET $current_fence = ($m[0].version ?? 0);
IF $current_state != '{expected_state}' {{ THROW "MAINTENANCE_STATE_CONFLICT"; }};
IF $current_fence != {expected_fence} {{ THROW "FENCE_CONFLICT"; }};
LET $op_id = '{operation_id}';
LET $op_type = '{operation_type}';
UPSERT system_state:maintenance SET
    key = 'maintenance',
    state = '{target_state}',
    details = {{ reason: $reason, operation_id: $op_id, operation_type: $op_type, previous_maintenance_state: $current_state{deadline_field} }},
    updated_at = time::now(),
    version = $current_fence + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
UPSERT system_state:runtime SET key = 'runtime', state = 'normal',
    operation_revision = (operation_revision ?? 0) + 1,
    restore_epoch = (restore_epoch ?? 1),
    version = (version ?? 0) + 1,
    updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ state: $target_state, fence: $current_fence + 1 }};
"""
    try:
        _run_tx_with_conflict_retry(
            backend,
            sql,
            {"target_state": target_state, "reason": reason},
        )
    except SurrealTransactionError as exc:
        if exc.has_marker("MAINTENANCE_STATE_CONFLICT"):
            raise MaintenanceStateConflict(
                f"Estado de manutenção incompatível: esperado '{expected_state}', encontrado conflito."
            ) from exc
        if exc.has_marker("FENCE_CONFLICT"):
            raise MaintenanceStateConflict(
                f"Fence obsoleto: esperado {expected_fence}, operação concorrente modificou o estado."
            ) from exc
        raise
    return read_system_state(backend)


def _backup_quiesce_active(backend: SurrealBackend) -> bool:
    try:
        row = backend.get_by_id("backup_lock:singleton", table="backup_lock")
    except Exception:
        return True
    if not row:
        return False
    state = str(row.get("lock_state") or "released")
    if state not in ("active", "pending"):
        return False
    raw_until = row.get("expires_at")
    if not raw_until:
        return False
    try:
        until = (
            datetime.fromisoformat(str(raw_until).replace("Z", "+00:00"))
            if not isinstance(raw_until, datetime)
            else raw_until
        )
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        return until > datetime.now(timezone.utc)
    except Exception:
        return True


def _drain_deadline_iso(timeout_seconds: float) -> str:
    return (
        datetime.now(timezone.utc) + timedelta(seconds=max(0.0, float(timeout_seconds)))
    ).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def _mark_recovery(backend: SurrealBackend, reason: str) -> None:
    sql = f"""
BEGIN TRANSACTION;
UPSERT system_state:migration SET key = 'migration', state = 'recovery_required', schema_version = $schema_version, details = {{ reason: $reason }}, updated_at = time::now(), last_error = $reason, version = (version ?? 0) + 1;
UPSERT system_state:maintenance SET key = 'maintenance', state = 'recovery_required', schema_version = $schema_version, details = {{ reason: $reason }}, updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', version = (version ?? 0) + 1, updated_at = time::now();
UPSERT system_state:runtime SET key = 'runtime', operation_revision = (operation_revision ?? 0) + 1, restore_epoch = (restore_epoch ?? 1), version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{ status: 'recovery_required' }};
"""
    try:
        version = _latest_version(backend)
        _run_tx_with_conflict_retry(
            backend, sql, {"schema_version": version, "reason": reason[:500]}
        )
    except Exception:
        pass


def enter_maintenance(
    backend: SurrealBackend,
    *,
    reason: str = "maintenance",
    timeout_seconds: float = 60.0,
) -> Dict[str, Any]:
    """Bloqueia novas mutações (draining) incrementando a revisão de política atomicamente."""
    state = read_system_state(backend)
    compat = evaluate_compatibility(state)
    if not compat["schema_compatible"]:
        raise SchemaIncompatibilityError(compat["readiness_reason"] or "Schema incompatível.")
    if state["maintenance_state"] in ("draining", "maintenance"):
        return state
    if state["maintenance_state"] in ("migrating", "recovery_required", "validating"):
        raise MaintenanceStateConflict(
            f"Estado operacional atual não permite entrar em manutenção: {state['maintenance_state']}."
        )
    if _backup_quiesce_active(backend):
        raise MaintenanceStateConflict(
            "Backup/quiesce ativo: operação de manutenção concorrente bloqueada."
        )
    expected_fence = int(state.get("fencing_token") or 0)
    operation_id = _operation_id()
    deadline_iso = _drain_deadline_iso(timeout_seconds)
    return _enter_transition_with_fence(
        backend,
        "draining",
        reason,
        "normal",
        expected_fence,
        operation_id,
        "maintenance_enter",
        drain_deadline_at=deadline_iso,
    )


def _running_jobs_count(backend: SurrealBackend) -> int:
    rows = backend.query(
        "SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL;"
    )
    if rows and isinstance(rows[0], dict):
        return int(rows[0].get("total") or 0)
    return 0


def _interrupt_jobs_past_drain_deadline(
    backend: SurrealBackend,
    *,
    expected_operation_id: str,
    expected_fence: int,
    expected_operation_revision: int,
) -> int:
    """Interrompe jobs que ultrapassaram o deadline de draining sem publicar resultados.

    A interrupção só é confirmada se a MESMA drenagem ainda detiver estado ``draining``,
    fence, operation_id e revisão runtime observados; um ``leave``/nova transição
    concorrente invalida a drenagem antiga e nenhum job é alterado.

    Jobs ainda dentro de max_attempts voltam a ``pending`` com ``pause_reason`` explícito
    (não são reivindicáveis durante manutenção); os que esgotaram tentativas vão a ``error``.
    Claims/worker/lease são limpos para que o worker antigo não confirme publicação.
    """
    now = datetime.now(timezone.utc)
    sql = """
BEGIN TRANSACTION;
LET $schema_v = ((SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1)[0] ?? 0);
LET $mt = (SELECT state, version, details FROM system_state:maintenance LIMIT 1);
LET $rt_rows = (SELECT restore_epoch, operation_revision FROM system_state:runtime LIMIT 1);
IF array::len($mt) != 1 { THROW "DRAIN_AUTHORITY_UNAVAILABLE"; };
LET $rt_has_rev = (array::len($rt_rows) == 1 AND ($rt_rows[0].operation_revision ?? NONE) != NONE);
IF $schema_v >= 39 AND $rt_has_rev != true {
    THROW "DRAIN_AUTHORITY_UNAVAILABLE";
};
LET $observed_op_rev = IF $rt_has_rev THEN ($rt_rows[0].operation_revision ?? 0) ELSE 0 END;
IF ($mt[0].state ?? 'unknown') != 'draining'
   OR (($mt[0].version ?? -1) != $expected_fence)
   OR (($mt[0].details.operation_id ?? '') != $expected_op_id)
   OR $observed_op_rev != $expected_op_rev
{ THROW "DRAIN_AUTHORITY_LOST"; };
LET $updated = (UPDATE processing_job SET
    status = IF attempts < max_attempts THEN 'pending' ELSE 'error' END,
    error_message = 'drain_deadline_exceeded',
    pause_reason = 'drain_deadline_exceeded',
    worker_id = NONE,
    claim_token = NONE,
    lease_until = NONE,
    updated_at = $now
  WHERE status = 'running'
  RETURN AFTER);
IF array::len($rt_rows) == 1 {
    UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
};
COMMIT TRANSACTION;
RETURN {interrupted: array::len($updated)};
"""
    try:
        result = _run_tx_with_conflict_retry(
            backend,
            sql,
            {
                "now": now,
                "expected_op_id": str(expected_operation_id or ""),
                "expected_fence": int(expected_fence),
                "expected_op_rev": int(expected_operation_revision),
            },
        )
    except SurrealTransactionError as exc:
        if exc.has_marker("DRAIN_AUTHORITY_LOST"):
            raise MaintenanceStateConflict(
                "Drenagem obsoleta: estado/fence/revisão mudou antes da interrupção; "
                "nenhum job foi alterado."
            ) from exc
        if exc.has_marker("DRAIN_AUTHORITY_UNAVAILABLE"):
            raise MaintenanceStateConflict(
                "Autoridade operacional indisponível para interromper a drenagem."
            ) from exc
        raise
    payload = result[0] if result and isinstance(result[0], dict) else {}
    try:
        return int(payload.get("interrupted") or 0)
    except (TypeError, ValueError):
        return 0


def _complete_drain_to_maintenance(
    backend: SurrealBackend,
    *,
    reason: str,
    expected_operation_id: str,
    expected_fence: int,
    expected_operation_revision: int,
) -> Dict[str, Any]:
    """Conclui drenagem -> manutenção validando identidade original e zero jobs running na mesma transação."""
    sql = """
BEGIN TRANSACTION;
LET $schema_v = ((SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1)[0] ?? 0);
LET $m = (SELECT state, version, details FROM system_state:maintenance LIMIT 1);
LET $rt_rows = (SELECT operation_revision, restore_epoch FROM system_state:runtime LIMIT 1);
IF array::len($m) != 1 { THROW "DRAIN_AUTHORITY_UNAVAILABLE"; };
LET $rt_has_rev = (array::len($rt_rows) == 1 AND ($rt_rows[0].operation_revision ?? NONE) != NONE);
IF $schema_v >= 39 AND $rt_has_rev != true {
    THROW "DRAIN_AUTHORITY_UNAVAILABLE";
};
LET $observed_op_rev = IF $rt_has_rev THEN ($rt_rows[0].operation_revision ?? 0) ELSE 0 END;
LET $current_state = ($m[0].state ?? 'unknown');
LET $current_fence = ($m[0].version ?? -1);
LET $current_op_id = ($m[0].details.operation_id ?? '');
IF $current_state != 'draining'
   OR $current_fence != $expected_fence
   OR ($expected_op_id == '' AND $schema_v >= 39)
   OR $current_op_id != $expected_op_id
   OR $observed_op_rev != $expected_op_rev {
    THROW "DRAIN_IDENTITY_CONFLICT";
};
LET $running_now = ((SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL)[0].total ?? 0);
IF $running_now != 0 {
    THROW "DRAIN_RUNNING_JOBS_PRESENT";
};
UPSERT system_state:maintenance SET
    key = 'maintenance',
    state = 'maintenance',
    details = {
        reason: $reason,
        operation_id: $expected_op_id,
        operation_type: 'maintenance_enter_full',
        previous_maintenance_state: $current_state
    },
    updated_at = time::now(),
    version = $current_fence + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal', version = (version ?? 0) + 1, updated_at = time::now();
UPSERT system_state:runtime SET key = 'runtime', state = 'normal',
    operation_revision = $observed_op_rev + 1,
    restore_epoch = (restore_epoch ?? 1),
    version = (version ?? 0) + 1,
    updated_at = time::now();
COMMIT TRANSACTION;
RETURN { state: 'maintenance', fence: $current_fence + 1, operation_id: $expected_op_id };
"""
    try:
        _run_tx_with_conflict_retry(
            backend,
            sql,
            {
                "reason": reason,
                "expected_op_id": str(expected_operation_id or ""),
                "expected_fence": int(expected_fence),
                "expected_op_rev": int(expected_operation_revision),
            },
        )
    except SurrealTransactionError as exc:
        if exc.has_marker("DRAIN_AUTHORITY_UNAVAILABLE"):
            raise MaintenanceStateConflict(
                "Autoridade operacional indisponível para concluir a drenagem."
            ) from exc
        if exc.has_marker("DRAIN_IDENTITY_CONFLICT"):
            raise MaintenanceStateConflict(
                "Drenagem obsoleta: identidade, estado, fence ou revisão mudou antes da "
                "transição final para manutenção."
            ) from exc
        if exc.has_marker("DRAIN_RUNNING_JOBS_PRESENT"):
            raise MaintenanceStateConflict(
                "Transição para manutenção recusada: há jobs em execução nesta revisão."
            ) from exc
        raise
    return read_system_state(backend)


def enter_full_maintenance(
    backend: SurrealBackend,
    *,
    reason: str = "maintenance",
    timeout_seconds: float = 60.0,
) -> Dict[str, Any]:
    """Transita normal -> draining -> maintenance com finish-current limitado por deadline.

    Jobs já admitidos podem concluir dentro do deadline; após expirá-lo são interrompidos
    de forma segura (claim limpo, status pending/error, sem publicação) e a outbox é drenada
    de forma verificável antes da barreira final de manutenção. Preserva a identidade
    original da drenagem (operation_id, fence e operation_revision) até a transição final.
    """
    started = time.monotonic()
    deadline_monotonic = started + max(0.0, float(timeout_seconds))
    drain_state = enter_maintenance(backend, reason=reason, timeout_seconds=timeout_seconds)
    drain_operation_id = str(drain_state.get("operation_id") or "")
    drain_fence = int(drain_state.get("fencing_token") or 0)
    drain_operation_revision = int(drain_state.get("operation_revision") or 0)
    while True:
        running = _running_jobs_count(backend)
        if running == 0:
            break
        if time.monotonic() >= deadline_monotonic:
            _interrupt_jobs_past_drain_deadline(
                backend,
                expected_operation_id=drain_operation_id,
                expected_fence=drain_fence,
                expected_operation_revision=drain_operation_revision,
            )
            if _running_jobs_count(backend) != 0:
                raise DowngradeBlockedError(
                    "Draining não comprovado: jobs em execução persistem após o deadline."
                )
            break
        time.sleep(0.05)
    remaining_timeout = max(1.0, deadline_monotonic - time.monotonic())
    drain_outbox_for_maintenance(backend, timeout_seconds=remaining_timeout)
    return _complete_drain_to_maintenance(
        backend,
        reason=reason,
        expected_operation_id=drain_operation_id,
        expected_fence=drain_fence,
        expected_operation_revision=drain_operation_revision,
    )


def leave_maintenance(backend: SurrealBackend, *, reason: str = "normal") -> Dict[str, Any]:
    """Retorna de draining/maintenance para normal; nunca ignora recovery_required."""
    state = read_system_state(backend)
    if state["maintenance_state"] == "recovery_required" or state["migration_state"] == "recovery_required":
        raise MaintenanceStateConflict(
            "Estado recovery_required exige roll-forward/recovery antes de sair da manutenção."
        )
    if state["maintenance_state"] in ("migrating", "validating"):
        raise MaintenanceStateConflict(
            "Sistema em migração/validando; conclua a migração/roll-forward antes de sair da manutenção."
        )
    compat = evaluate_compatibility(state)
    if not compat["schema_compatible"]:
        raise SchemaIncompatibilityError(compat["readiness_reason"] or "Schema incompatível.")
    if state["maintenance_state"] == "normal":
        return state
    expected_fence = int(state.get("fencing_token") or 0)
    operation_id = _operation_id()
    return _enter_transition_with_fence(
        backend, "normal", reason, state["maintenance_state"], expected_fence, operation_id, "maintenance_leave"
    )


def list_restored_intent_candidates(backend: SurrealBackend) -> Dict[str, Any]:
    """Lista jobs/outbox de epoch anterior que podem ser reconciliados explicitamente.

    Não altera nenhuma linha. Requer schema 39+ com autoridade runtime.
    """
    state = read_system_state(backend)
    if int(state["schema_version"]) < 39:
        raise MaintenanceStateConflict(
            "Reconciliação de intenções restauradas exige schema 39 ou superior."
        )
    epoch = int(state.get("restore_epoch") or 1)
    jobs = backend.query(
        """
        SELECT id, status, attempts, max_attempts, restore_epoch, operation_revision,
               pause_reason, document_id, job_type, created_at
        FROM processing_job
        WHERE (restore_epoch ?? 1) < $epoch
          AND (status = 'pending' OR (status = 'error' AND attempts < max_attempts))
        ORDER BY created_at ASC LIMIT 500;
        """,
        {"epoch": epoch},
    )
    outbox = backend.query(
        """
        SELECT id, correlation_id, action, resource_type, outcome, attempts,
               restore_epoch, operation_revision, last_error, created_at
        FROM audit_outbox
        WHERE processed_at = NONE AND (restore_epoch ?? 1) < $epoch
        ORDER BY created_at ASC LIMIT 500;
        """,
        {"epoch": epoch},
    )
    return {
        "dry_run": True,
        "current_restore_epoch": epoch,
        "operation_revision": int(state.get("operation_revision") or 0),
        "maintenance_state": state["maintenance_state"],
        "eligible_job_count": len(jobs or []),
        "eligible_outbox_count": len(outbox or []),
        "jobs": jobs or [],
        "outbox": outbox or [],
    }


def reconcile_restored_intents(
    backend: SurrealBackend,
    *,
    job_ids: Sequence[str] = (),
    outbox_ids: Sequence[str] = (),
    reason: str = "reconcile_restored_intents",
    actor_id: str = "system:maintenance",
    expected_restore_epoch: Optional[int] = None,
    expected_operation_revision: Optional[int] = None,
) -> Dict[str, Any]:
    """Reconciliação explícita e controlada de intenções de epoch histórico.

    Após restore, jobs/outbox antigos ficam preservados e bloqueados por epoch. Esta
    operação (requerida apenas após validação humana e estado ``normal``) re-fenceia
    **somente os IDs informados** para o ``restore_epoch`` atual e uma nova
    ``operation_revision`` runtime, registra auditoria na outbox e nunca é automática.
    Jobs ``pending`` ou ``error`` com tentativas restantes retornam a ``pending``;
    linhas de outbox pendentes voltam a ser elegíveis à publicação normal.
    """
    from open_notebook.security.audit import AuditLogger

    state = read_system_state(backend)
    if int(state["schema_version"]) < 39:
        raise MaintenanceStateConflict(
            "Reconciliação de intenções restauradas exige schema 39 ou superior."
        )
    normalized_jobs = list(dict.fromkeys(str(j) for j in job_ids if str(j).strip()))
    normalized_outbox = list(dict.fromkeys(str(o) for o in outbox_ids if str(o).strip()))
    if not normalized_jobs and not normalized_outbox:
        return list_restored_intent_candidates(backend)
    clean_reason = str(reason or "reconcile_restored_intents")[:300]
    if state["maintenance_state"] != "normal":
        raise MaintenanceStateConflict(
            "Reconciliação explícita exige maintenance_state=normal após validação/leave; "
            f"estado atual: {state['maintenance_state']}."
        )
    if _backup_quiesce_active(backend):
        raise MaintenanceStateConflict(
            "Backup/quiesce ativo: reconciliação explícita bloqueada durante janela de backup."
        )
    epoch = int(state.get("restore_epoch") or 1)
    current_revision = int(state.get("operation_revision") or 0)
    if expected_restore_epoch is not None and int(expected_restore_epoch) != epoch:
        raise MaintenanceStateConflict(
            "Restauração/epoch mudou desde a inspeção; reavalie os candidatos antes de reconciliar."
        )
    if expected_operation_revision is not None and int(expected_operation_revision) != current_revision:
        raise MaintenanceStateConflict(
            "Revisão operacional mudou desde a inspeção; reavalie os candidatos antes de reconciliar."
        )
    new_revision = current_revision + 1

    job_rids = [to_record_id("processing_job", jid) for jid in normalized_jobs]
    outbox_rids = [to_record_id("audit_outbox", oid) for oid in normalized_outbox]
    now = datetime.now(timezone.utc)
    audit_outbox_id = f"reconcile-restored-{uuid.uuid4().hex}"
    audit_sql, audit_params = AuditLogger.build_outbox_upsert(
        outbox_id=audit_outbox_id,
        action="restore.intents.reconcile",
        resource_type="system",
        resource_id="system",
        outcome="success",
        actor_id=actor_id,
        reason=clean_reason,
        details={
            "job_count": len(job_rids),
            "outbox_count": len(outbox_rids),
            "job_ids": normalized_jobs,
            "outbox_ids": normalized_outbox,
            "restore_epoch": epoch,
            "operation_revision": new_revision,
        },
        occurred_at=now,
    )

    lines: List[str] = [
        "BEGIN TRANSACTION;",
        "LET $rt = (SELECT operation_revision, restore_epoch FROM system_state:runtime LIMIT 1);",
        "LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);",
        "LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);",
        'IF array::len($rt) != 1 OR array::len($mt) != 1 { THROW "RECONCILE_AUTHORITY_UNAVAILABLE"; };',
        "IF ($mt[0].state ?? 'unknown') != 'normal' { THROW \"RECONCILE_REQUIRES_NORMAL\"; };",
        "IF array::len($bl) == 1 AND (($bl[0].lock_state ?? 'released') IN ['active', 'pending']) "
        "AND ($bl[0].expires_at ?? NONE) != NONE AND $bl[0].expires_at > time::now() "
        '{ THROW "RECONCILE_BACKUP_ACTIVE"; };',
        "LET $epoch = ($rt[0].restore_epoch ?? 1);",
        "IF $epoch != $expected_epoch { THROW \"RECONCILE_EPOCH_CHANGED\"; };",
        "IF (($rt[0].operation_revision ?? 0) != $expected_revision) "
        '{ THROW "RECONCILE_REVISION_CHANGED"; };',
        "LET $new_rev = (($rt[0].operation_revision ?? 0) + 1);",
        "UPSERT system_state:runtime SET key = 'runtime', state = 'normal', "
        "operation_revision = $new_rev, restore_epoch = $epoch, "
        "version = (version ?? 0) + 1, updated_at = time::now();",
        # Preserva explicitamente a autoridade somente dos claims que ainda tinham a
        # revisão vigente na inspeção; claims já invalidados permanecem sem autoridade.
        "UPDATE processing_job SET operation_revision = $new_rev, updated_at = $now "
        "WHERE status = 'running' AND (restore_epoch ?? 1) = $epoch "
        "AND (operation_revision ?? 0) = $expected_revision "
        "AND (operation_revision ?? 0) != $new_rev;",
    ]
    params: Dict[str, Any] = {
        "expected_epoch": epoch,
        "expected_revision": current_revision,
        "now": now,
        **audit_params,
    }
    if job_rids:
        lines.extend(
            [
                "LET $eligible_jobs = (SELECT id FROM processing_job WHERE id IN $job_rids "
                "AND (restore_epoch ?? 1) < $epoch "
                "AND (status = 'pending' OR (status = 'error' AND attempts < max_attempts)));",
                'IF array::len($eligible_jobs) != array::len($job_rids) { THROW "RECONCILE_JOB_NOT_ELIGIBLE"; };',
                "LET $jobs_updated = (UPDATE processing_job SET "
                "status = 'pending', restore_epoch = $epoch, operation_revision = $new_rev, "
                "pause_reason = NONE, worker_id = NONE, claim_token = NONE, lease_until = NONE, "
                "error_message = NONE, updated_at = $now "
                "WHERE id IN $job_rids AND (restore_epoch ?? 1) < $epoch "
                "AND (status = 'pending' OR (status = 'error' AND attempts < max_attempts)) "
                "RETURN AFTER);",
            ]
        )
        params["job_rids"] = job_rids
    else:
        lines.append("LET $jobs_updated = [];")
    if outbox_rids:
        lines.extend(
            [
                "LET $eligible_outbox = (SELECT id FROM audit_outbox WHERE id IN $outbox_rids "
                "AND processed_at = NONE AND (restore_epoch ?? 1) < $epoch);",
                'IF array::len($eligible_outbox) != array::len($outbox_rids) { THROW "RECONCILE_OUTBOX_NOT_ELIGIBLE"; };',
                "LET $outbox_updated = (UPDATE audit_outbox SET "
                "restore_epoch = $epoch, operation_revision = $new_rev, attempts = 0, "
                "last_error = NONE, next_attempt_at = NONE, lock_owner = NONE, locked_until = NONE "
                "WHERE id IN $outbox_rids AND processed_at = NONE "
                "AND (restore_epoch ?? 1) < $epoch RETURN AFTER);",
            ]
        )
        params["outbox_rids"] = outbox_rids
    else:
        lines.append("LET $outbox_updated = [];")
    lines.extend(
        [
            audit_sql,
            "COMMIT TRANSACTION;",
            "RETURN {jobs: array::len($jobs_updated), outbox: array::len($outbox_updated), "
            "restore_epoch: $epoch, operation_revision: $new_rev};",
        ]
    )
    sql = "\n".join(lines)
    try:
        result = _run_tx_with_conflict_retry(backend, sql, params)
    except SurrealTransactionError as exc:
        if exc.has_marker("RECONCILE_AUTHORITY_UNAVAILABLE"):
            raise MaintenanceStateConflict(
                "Autoridade operacional indisponível para reconciliação."
            ) from exc
        if exc.has_marker("RECONCILE_REQUIRES_NORMAL"):
            raise MaintenanceStateConflict(
                "Reconciliação explícita exige maintenance_state=normal."
            ) from exc
        if exc.has_marker("RECONCILE_EPOCH_CHANGED"):
            raise MaintenanceStateConflict(
                "restore_epoch alterado concorrentemente; reavalie candidatos e tente novamente."
            ) from exc
        if exc.has_marker("RECONCILE_REVISION_CHANGED"):
            raise MaintenanceStateConflict(
                "operation_revision alterada concorrentemente; reavalie a seleção e tente novamente."
            ) from exc
        if exc.has_marker("RECONCILE_BACKUP_ACTIVE"):
            raise MaintenanceStateConflict(
                "Backup/quiesce ativo: reconciliação explícita bloqueada durante a janela de snapshot."
            ) from exc
        if exc.has_marker("RECONCILE_JOB_NOT_ELIGIBLE"):
            raise MaintenanceStateConflict(
                "Um ou mais jobs informados não são elegíveis (ausentes, epoch atual, status "
                "não pendente/erro ou max_attempts esgotado); nenhuma alteração aplicada."
            ) from exc
        if exc.has_marker("RECONCILE_OUTBOX_NOT_ELIGIBLE"):
            raise MaintenanceStateConflict(
                "Uma ou mais linhas de outbox informadas não são elegíveis (ausentes, já "
                "processadas ou epoch atual); nenhuma alteração aplicada."
            ) from exc
        raise
    payload = result[0] if result and isinstance(result[0], dict) else {}
    return {
        "dry_run": False,
        "jobs_reconciled": int(payload.get("jobs") or 0),
        "outbox_reconciled": int(payload.get("outbox") or 0),
        "restore_epoch": int(payload.get("restore_epoch") or epoch),
        "operation_revision": int(payload.get("operation_revision") or new_revision),
        "previous_operation_revision": current_revision,
        "job_ids": normalized_jobs,
        "outbox_ids": normalized_outbox,
        "audit_outbox_correlation_id": audit_outbox_id,
        "reason": clean_reason,
    }


def drain_outbox_for_maintenance(
    backend: SurrealBackend,
    *,
    batch_limit: int = 200,
    timeout_seconds: float = 60.0,
    owner: Optional[str] = None,
) -> Dict[str, Any]:
    """Drena a outbox de forma síncrona durante manutenção; lança se restar pendência."""
    from open_notebook.security.audit import AuditLogger

    audit = AuditLogger(backend=backend)
    owner = owner or f"maintenance:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    deadline = time.monotonic() + max(1.0, float(timeout_seconds))
    while True:
        status = audit.outbox_status()
        if not status.get("available"):
            raise DowngradeBlockedError(
                f"Outbox indisponível durante manutenção: {status.get('error') or 'erro desconhecido'}"
            )
        pending = int(status.get("pending_count") or 0)
        if pending == 0:
            return status
        if time.monotonic() > deadline:
            raise DowngradeBlockedError(
                f"ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX: timeout drenando {pending} pendência(s)."
            )
        processed = audit.drain_outbox(limit=batch_limit, owner=owner)
        if processed == 0:
            remaining = audit.outbox_status()
            raise DowngradeBlockedError(
                "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX: "
                f"{remaining.get('pending_count', pending)} pendência(s) não publicável(is) "
                f"(falhas={remaining.get('failed_pending_count')})."
            )


def verify_chain_for_maintenance(backend: SurrealBackend) -> Dict[str, Any]:
    from open_notebook.security.audit import AuditLogger

    audit = AuditLogger(backend=backend)
    result = audit.verify_chain_full(persist_manual=False)
    if not result.get("valid"):
        raise DowngradeBlockedError(
            "Downgrade bloqueado: cadeia de auditoria violada/inconsistente durante verificação."
        )
    status = audit.outbox_status()
    if not status.get("available") or int(status.get("pending_count") or 0) != 0:
        raise DowngradeBlockedError(
            "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX: surgiram pendências durante a verificação."
        )
    return result


def _atomic_downgrade(
    backend: SurrealBackend,
    *,
    current_version: int,
    target_version: int,
    down_sql: str,
) -> None:
    body = down_sql.strip()
    if not body.endswith(";"):
        body += ";"
    sql = f"""
BEGIN TRANSACTION;
LET $current_version = (SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1);
IF (($current_version[0] ?? 0) != {current_version}) {{ THROW "DOWNGRADE_VERSION_CONFLICT"; }};
{body}
DELETE _sbl_migrations:{current_version};
COMMIT TRANSACTION;
RETURN {{ status: 'downgraded', target_version: {target_version} }};
"""
    try:
        _run_tx_with_conflict_retry(backend, sql)
    except SurrealTransactionError as exc:
        if exc.has_marker("ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX"):
            raise DowngradeBlockedError(
                "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX: pendências surgiram na transação de downgrade."
            ) from exc
        if exc.has_marker("DOWNGRADE_VERSION_CONFLICT"):
            raise DowngradeBlockedError(
                "Versão de schema alterada concorrentemente durante downgrade."
            ) from exc
        raise DowngradeBlockedError(f"Falha na transação de downgrade: {exc}") from exc


def _classify_downgrade_version(
    backend: SurrealBackend, current_version: int, target_version: int
) -> tuple[str, Optional[int]]:
    """Relê a versão real para distinguir commit, rollback e resultado indeterminado."""
    try:
        actual_version = _latest_version(backend)
    except Exception:
        return "indeterminate", None
    if actual_version == target_version:
        return "committed", actual_version
    if actual_version == current_version:
        return "aborted", actual_version
    return "indeterminate", actual_version


def perform_guarded_schema_downgrade(
    backend: SurrealBackend,
    *,
    current_version: int,
    target_version: int,
    down_sql: str,
    timeout_seconds: float = 60.0,
) -> Dict[str, Any]:
    """Realiza downgrade de schema suportado (38 -> 37) sob manutenção/outbox/chain guards."""
    if current_version != 38 or target_version != 37:
        raise DowngradeBlockedError(
            "Downgrade suportado apenas 38 -> 37. Para versões anteriores use roll-forward ou "
            "restauração explícita de backup compatível.",
            outcome="rejected",
        )
    actual_version = _latest_version(backend)
    if actual_version != current_version:
        if actual_version == target_version:
            raise DowngradeBlockedError(
                "Downgrade já confirmado como COMMITADO (versão real igual ao alvo); "
                "não repetir a operação.",
                outcome="committed",
                observed_version=actual_version,
            )
        outcome = "aborted" if actual_version == current_version else "indeterminate"
        raise DowngradeBlockedError(
            f"Versão real {actual_version} diverge da esperada {current_version}.",
            outcome=outcome,
            observed_version=actual_version,
        )
    state = read_system_state(backend)
    compat = evaluate_compatibility(state)
    if not compat["schema_compatible"]:
        raise SchemaIncompatibilityError(compat["readiness_reason"] or "Schema incompatível.")
    if state["maintenance_state"] not in ("normal", "draining", "maintenance"):
        raise MaintenanceStateConflict(
            f"Downgrade exige manutenção controlada; estado atual: {state['maintenance_state']}."
        )
    try:
        enter_maintenance(
            backend, reason=f"downgrade_{current_version}_to_{target_version}"
        )
        drain_outbox_for_maintenance(backend, timeout_seconds=timeout_seconds)
        verify_chain_for_maintenance(backend)
        state = read_system_state(backend)
        expected_fence = int(state.get("fencing_token") or 0)
        operation_id = _operation_id()
        _enter_transition_with_fence(
            backend, "migrating", f"downgrade_{current_version}_to_{target_version}",
            state["maintenance_state"], expected_fence, operation_id, "downgrade"
        )
        _atomic_downgrade(
            backend,
            current_version=current_version,
            target_version=target_version,
            down_sql=down_sql,
        )
    except DowngradeBlockedError as exc:
        outcome, observed = _classify_downgrade_version(
            backend, current_version, target_version
        )
        if outcome != "committed":
            _mark_recovery(backend, str(exc))
        raise DowngradeBlockedError(
            str(exc), outcome=outcome, observed_version=observed
        ) from exc
    except MaintenanceStateConflict:
        raise
    except Exception as exc:
        outcome, observed = _classify_downgrade_version(
            backend, current_version, target_version
        )
        if outcome == "committed":
            raise DowngradeBlockedError(
                "Downgrade confirmado como COMMITADO apesar da falha de resposta; "
                f"NÃO repetir nem reverter cegamente: {exc}",
                outcome="committed",
                observed_version=observed,
            ) from exc
        if outcome == "aborted":
            _mark_recovery(backend, f"downgrade_failed: {exc}")
            raise DowngradeBlockedError(
                f"Falha durante downgrade (transação abortada): {exc}",
                outcome="aborted",
                observed_version=observed,
            ) from exc
        _mark_recovery(backend, f"downgrade_indeterminate: {exc}")
        raise DowngradeBlockedError(
            f"Resultado de downgrade indeterminado; reavalie a versão real antes de qualquer "
            f"retentativa: {exc}",
            outcome="indeterminate",
            observed_version=observed,
        ) from exc

    downgraded_version = _latest_version(backend)
    if downgraded_version != target_version:
        outcome = "aborted" if downgraded_version == current_version else "indeterminate"
        raise DowngradeBlockedError(
            f"Downgrade confirmou versão inesperada {downgraded_version} (esperado {target_version}).",
            outcome=outcome,
            observed_version=downgraded_version,
        )
    # Verificação pós-commit (v37): campos essenciais devem continuar existindo.
    post_error: Optional[str] = None
    try:
        user_group_fields = backend.query("INFO FOR TABLE user_group;")
        audit_fields = backend.query("INFO FOR TABLE audit_outbox;")
        if not user_group_fields or not audit_fields:
            post_error = "Invariantes pós-downgrade ausentes."
    except Exception as exc:
        post_error = f"Falha na verificação pós-downgrade: {exc}"
    if post_error is not None:
        outcome, observed = _classify_downgrade_version(
            backend, current_version, target_version
        )
        if outcome == "committed":
            raise DowngradeBlockedError(
                f"{post_error} (downgrade COMMITADO; NÃO repetir)",
                outcome="committed",
                observed_version=observed,
            )
        raise DowngradeBlockedError(
            f"{post_error} (resultado {outcome}; reavalie a versão real)",
            outcome=outcome,
            observed_version=observed,
        )
    return {
        "downgraded": True,
        "from_version": current_version,
        "to_version": target_version,
        "completed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00"),
        "outbox_drained": True,
    }

