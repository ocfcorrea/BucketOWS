"""Auditoria append-only encadeada por hash SHA-256 e proteção de privacidade em logs."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from open_notebook.database.state_store import SurrealBackend

SeverityLevel = Literal["info", "low", "medium", "high", "critical"]

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "new_password",
        "api_key",
        "secret",
        "session_secret",
        "app_secret",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "totp_secret",
        "recovery_code",
        "full_text",
        "prompt",
        "raw_content",
    }
)

_TOKEN_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{12,})",
    re.IGNORECASE,
)


def redact_sensitive(data: Any) -> Any:
    """Remove ou mascara segredos, headers de autorização e textos extensos antes de logar."""
    if isinstance(data, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if key_lower in _SENSITIVE_KEYS or any(
                s in key_lower for s in ("password", "secret", "api_key", "token", "cookie")
            ):
                sanitized[str(k)] = "***REDACTED***"
            else:
                sanitized[str(k)] = redact_sensitive(v)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive(item) for item in data]
    if isinstance(data, str):
        masked = _TOKEN_RE.sub("***REDACTED_TOKEN***", data)
        if len(masked) > 512:
            return masked[:512] + "...[truncated]"
        return masked
    return data


class AuditEvent(BaseModel):
    """Registro de auditoria estruturado com encadeamento criptográfico SHA-256."""

    id: str = Field(default_factory=lambda: f"audit_event:{uuid4().hex}")
    seq: int = 0
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    )
    # Horário efetivo da publicação na trilha (distingue ocorrência de reconciliação).
    published_at: Optional[str] = None
    actor_id: Optional[str] = None
    actor_username: Optional[str] = None
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    outcome: Literal["success", "denied", "failure"]
    source_ip: Optional[str] = None
    correlation_id: Optional[str] = None
    reason: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    previous_hash: str = "GENESIS"
    event_hash: str = ""

    def compute_hash(self) -> str:
        try:
            dt = datetime.fromisoformat(str(self.timestamp_utc).replace("Z", "+00:00"))
            ts_canon = (
                dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            ).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        except Exception:
            ts_canon = str(self.timestamp_utc)
        payload = {
            "id": self.id,
            "timestamp_utc": ts_canon,
            "actor_id": self.actor_id,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "outcome": self.outcome,
            "source_ip": self.source_ip,
            "correlation_id": self.correlation_id,
            "reason": self.reason,
            "details": self.details,
            "previous_hash": self.previous_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SecurityEvent(BaseModel):
    """Evento classificado exibido na Central de Segurança."""

    id: str = Field(default_factory=lambda: f"security_event:{uuid4().hex}")
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    severity: SeverityLevel
    category: str
    message: str
    actor_id: Optional[str] = None
    source_ip: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


def parse_utc_datetime(value: Any, *, end_of_minute: bool = False) -> Optional[datetime]:
    """Converte string/datetime de filtro para ``datetime`` UTC (precisão de minuto inclusiva).

    - ``YYYY-MM-DDTHH:MM`` (sem segundos, como enviado por ``datetime-local``) é interpretado
      como o início do minuto; com ``end_of_minute=True`` (limite superior ``until``) vale
      59.999999s para incluir todo o minuto selecionado.
    - Aceita ``Z``, offset explícito ou horário naive (assumido UTC).
    - Retorna ``None`` quando vazio/inválido (o chamador valida e rejeita inválidos na API).
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        if not raw:
            return None
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    try:
        has_explicit_tz = dt.tzinfo is not None
        if not has_explicit_tz:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        if end_of_minute and isinstance(value, str):
            raw = value.strip()
            # Minuto sem segundos (YYYY-MM-DDTHH:MM) → inclui o minuto inteiro
            if len(raw) == 16 and raw[10] == "T":
                dt = dt.replace(second=59, microsecond=999999)
    except (OverflowError, OSError, ValueError):
        # Ex.: 0001-01-01T00:00:00+01:00 não cabe em UTC → tratado como inválido
        return None
    return dt


def _event_timestamp(event: AuditEvent) -> Optional[datetime]:
    try:
        return parse_utc_datetime(event.timestamp_utc)
    except Exception:
        return None


class AuditLogger:
    """Coletor append-only de auditoria e eventos de segurança com persistência opcional em SurrealDB."""

    def __init__(self, backend: Optional["SurrealBackend"] = None) -> None:
        self._backend = backend
        self._lock = threading.RLock()
        self._events: List[AuditEvent] = []
        self._security_events: List[SecurityEvent] = []
        self._chain_verification: Optional[Dict[str, Any]] = None
        self._outbox_last_reconciliation_at: Optional[str] = None
        self._outbox_last_reconciliation_error: Optional[str] = None
        self._outbox_last_published_at: Optional[str] = None

    def get_chain_verification(self, *, max_age_seconds: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Resultado efetivo da última verificação integral da cadeia (com horário)."""
        if self._chain_verification is None:
            return None
        checked = self._chain_verification.get("checked_monotonic")
        if max_age_seconds is not None and checked is not None:
            if (time.monotonic() - float(checked)) > float(max_age_seconds):
                return None
        return {k: v for k, v in self._chain_verification.items() if k != "checked_monotonic"}

    def verify_chain_full(self, *, events_override: Optional[List[AuditEvent]] = None) -> Dict[str, Any]:
        """Executa a verificação integral da cadeia, registra horário/resultado e retorna evidência."""
        started = time.perf_counter()
        events = events_override if events_override is not None else self.events
        expected_prev = "GENESIS"
        valid = True
        checked_count = 0
        for event in events:
            checked_count += 1
            if event.previous_hash != expected_prev or event.event_hash != event.compute_hash():
                valid = False
                break
            expected_prev = event.event_hash
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result: Dict[str, Any] = {
            "valid": valid,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00"),
            "events_checked": checked_count,
            "events_total": len(events),
            "duration_ms": duration_ms,
            "scope": "full_chain",
        }
        with self._lock:
            self._chain_verification = {**result, "checked_monotonic": time.monotonic()}
        return result

    @property
    def is_persistent(self) -> bool:
        return self._backend is not None

    @property
    def events(self) -> List[AuditEvent]:
        if self._backend is not None:
            rows = self._backend.list_table("audit_event", order_by="seq ASC")
            return [AuditEvent.model_validate(r) for r in rows]
        return list(self._events)

    @property
    def security_events(self) -> List[SecurityEvent]:
        if self._backend is not None:
            rows = self._backend.list_table("security_event", order_by="timestamp_utc ASC")
            return [SecurityEvent.model_validate(r) for r in rows]
        return list(self._security_events)

    def record(
        self,
        *,
        action: str,
        resource_type: str,
        outcome: Literal["success", "denied", "failure"],
        actor_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        resource_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        correlation_id: Optional[str] = None,
        reason: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        timestamp_utc: Optional[str] = None,
        published_at: Optional[str] = None,
        occurred_at: Optional[Any] = None,
    ) -> AuditEvent:
        safe_details = redact_sensitive(details or {})
        clean_details = safe_details if isinstance(safe_details, dict) else {"value": safe_details}
        corr_id = correlation_id or uuid4().hex
        ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        if timestamp_utc:
            occurred_ts = timestamp_utc
        elif occurred_at is not None:
            parsed_occ = parse_utc_datetime(occurred_at)
            occurred_ts = (
                parsed_occ.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
                if parsed_occ is not None
                else ts_now
            )
        else:
            occurred_ts = ts_now
        published_ts = published_at or ts_now

        if self._backend is not None:
            from surrealdb import RecordID  # type: ignore

            from open_notebook.database.state_store import _prepare_payload

            last_exc: Optional[Exception] = None
            for attempt in range(16):
                tail = self._backend.query_with_retry(
                    "SELECT seq, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1;"
                )
                prev_hash = str(tail[0]["event_hash"]) if tail else "GENESIS"
                next_seq = int(tail[0]["seq"]) + 1 if tail else 1
                event = AuditEvent(
                    seq=next_seq,
                    timestamp_utc=occurred_ts,
                    published_at=published_ts,
                    actor_id=actor_id,
                    actor_username=actor_username,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    source_ip=source_ip,
                    correlation_id=corr_id,
                    reason=reason,
                    details=clean_details,
                    previous_hash=prev_hash,
                )
                event.event_hash = event.compute_hash()
                rid = RecordID.parse(event.id)
                data = _prepare_payload("audit_event", event.model_dump(mode="python"))
                try:
                    self._backend.query("CREATE $rid CONTENT $data;", {"rid": rid, "data": data})
                    return event
                except Exception as exc:
                    last_exc = exc
                    msg = str(exc).lower()
                    if (
                        "idx_audit_seq" in msg
                        or "already contains" in msg
                        or "conflict" in msg
                        or "can be retried" in msg
                    ):
                        import random
                        import time

                        time.sleep(min(0.03, 0.002 * (attempt + 1)) + random.uniform(0.0, 0.006))
                        continue
                    raise
            raise RuntimeError(f"Falha ao gravar auditoria após múltiplas colisões de sequência: {last_exc}")

        with self._lock:
            prev_hash = self._events[-1].event_hash if self._events else "GENESIS"
            next_seq = len(self._events) + 1
            event = AuditEvent(
                seq=next_seq,
                timestamp_utc=occurred_ts,
                published_at=published_ts,
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome=outcome,
                source_ip=source_ip,
                correlation_id=corr_id,
                reason=reason,
                details=clean_details,
                previous_hash=prev_hash,
            )
            event.event_hash = event.compute_hash()
            self._events.append(event)
            return event

    @staticmethod
    def build_outbox_upsert(
        *,
        outbox_id: str,
        action: str,
        resource_type: str,
        outcome: Literal["success", "denied", "failure"],
        actor_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        resource_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        reason: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        occurred_at: Optional[Any] = None,
    ) -> tuple[str, Dict[str, Any]]:
        """Statement SQL + params para gravar evento tipado numa outbox durável (mesma transação).

        Usa ``RecordID`` tipado para o alvo (``audit_outbox:<mutation_id>``) e campos explícitos
        do schema 37; ``occurred_at`` preserva o momento original da operação (FIX-003/005/010).
        """
        from open_notebook.database.state_store import _coerce_datetime, to_record_id

        safe_details = redact_sensitive(details or {})
        clean_details = safe_details if isinstance(safe_details, dict) else {"value": safe_details}
        occurred = _coerce_datetime(occurred_at) if occurred_at is not None else datetime.now(timezone.utc)
        if not isinstance(occurred, datetime):
            occurred = datetime.now(timezone.utc)
        row = {
            "correlation_id": outbox_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "actor_id": actor_id,
            "actor_username": actor_username,
            "source_ip": source_ip,
            "reason": reason,
            "details": clean_details,
            "occurred_at": occurred,
            "created_at": datetime.now(timezone.utc),
            "attempts": 0,
            "last_error": None,
            "next_attempt_at": None,
            "lock_owner": None,
            "locked_until": None,
            "processed_at": None,
            "published_at": None,
            "event_id": None,
            "payload": None,
        }
        return (
            "UPSERT $outbox_rid CONTENT $outbox_data;",
            {"outbox_rid": to_record_id("audit_outbox", outbox_id), "outbox_data": row},
        )

    @staticmethod
    def _outbox_row_to_event_fields(row: Dict[str, Any]) -> Dict[str, Any]:
        """Normaliza os campos tipados da linha da outbox (com fallback ao legado ``payload``)."""
        legacy: Dict[str, Any] = {}
        raw_payload = row.get("payload")
        if isinstance(raw_payload, str) and raw_payload.strip():
            try:
                parsed = json.loads(raw_payload)
                if isinstance(parsed, dict):
                    legacy = parsed
            except Exception:
                raise ValueError("Payload legado da outbox é JSON inválido.")
        elif isinstance(raw_payload, dict):
            legacy = raw_payload
        corr_id = row.get("correlation_id") or legacy.get("correlation_id") or str(row.get("id") or "").split(":", 1)[-1]
        action = row.get("action") or legacy.get("action")
        resource_type = row.get("resource_type") or legacy.get("resource_type")
        raw_outcome = row.get("outcome") or legacy.get("outcome") or "success"
        if raw_outcome not in ("success", "denied", "failure"):
            raw_outcome = "success"
        if not corr_id or not action or not resource_type:
            raise ValueError("Evento de outbox inválido: campos obrigatórios ausentes (correlation_id/action/resource_type).")
        occurred_dt = (
            parse_utc_datetime(row.get("occurred_at"))
            or parse_utc_datetime(row.get("created_at"))
            or datetime.now(timezone.utc)
        )
        if occurred_dt.tzinfo is None:
            occurred_dt = occurred_dt.replace(tzinfo=timezone.utc)
        details_val = row.get("details")
        if not isinstance(details_val, dict):
            details_val = legacy.get("details") if isinstance(legacy.get("details"), dict) else {}
        return {
            "correlation_id": str(corr_id),
            "timestamp_utc": occurred_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00"),
            "action": str(action),
            "resource_type": str(resource_type),
            "resource_id": row.get("resource_id") if row.get("resource_id") is not None else legacy.get("resource_id"),
            "outcome": raw_outcome,
            "actor_id": row.get("actor_id") if row.get("actor_id") is not None else legacy.get("actor_id"),
            "actor_username": row.get("actor_username") if row.get("actor_username") is not None else legacy.get("actor_username"),
            "source_ip": row.get("source_ip") if row.get("source_ip") is not None else legacy.get("source_ip"),
            "reason": row.get("reason") if row.get("reason") is not None else legacy.get("reason"),
            "details": details_val,
        }

    def _mark_outbox_failure(self, outbox_rid: Any, row: Dict[str, Any], error: str) -> None:
        if self._backend is None:
            return
        attempts = int(row.get("attempts") or 0) + 1
        try:
            base = float(os.environ.get("AUDIT_OUTBOX_RETRY_BASE_SECONDS", "2") or "2")
            cap = float(os.environ.get("AUDIT_OUTBOX_RETRY_MAX_SECONDS", "300") or "300")
        except ValueError:
            base, cap = 2.0, 300.0
        delay = min(cap, base * (2 ** min(attempts - 1, 10)))
        next_at = datetime.now(timezone.utc) + timedelta(seconds=delay)
        try:
            self._backend.query(
                "UPDATE $obrid SET lock_owner = NONE, locked_until = NONE, attempts = $attempts, "
                "last_error = $err, next_attempt_at = $next WHERE processed_at = NONE;",
                {"obrid": outbox_rid, "attempts": attempts, "err": str(error)[:500], "next": next_at},
            )
            self._outbox_last_reconciliation_error = str(error)[:400]
        except Exception:
            pass

    def _publish_outbox_row(self, row: Dict[str, Any], owner: str) -> bool:
        """Publica UMA linha da outbox em transação atômica (claim + dedup + cauda + evento + marcação)."""
        from surrealdb import RecordID  # type: ignore

        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _coerce_datetime,
            _prepare_payload,
            to_record_id,
        )

        if self._backend is None:
            return False
        oid = str(row.get("id") or "")
        if not oid:
            return False
        outbox_rid = RecordID.parse(oid) if ":" in oid else to_record_id("audit_outbox", oid)
        try:
            fields = self._outbox_row_to_event_fields(row)
        except ValueError as exc:
            self._mark_outbox_failure(outbox_rid, row, str(exc))
            return False
        corr_id = fields["correlation_id"]
        for _attempt in range(4):
            tail = self._backend.query(
                "SELECT seq, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1;"
            )
            expected_seq = int(tail[0]["seq"]) if tail else 0
            expected_prev = str(tail[0]["event_hash"]) if tail else "GENESIS"
            now = datetime.now(timezone.utc)
            published_at = now.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
            event = AuditEvent(
                seq=expected_seq + 1,
                timestamp_utc=fields["timestamp_utc"],
                published_at=published_at,
                actor_id=fields["actor_id"],
                actor_username=fields["actor_username"],
                action=fields["action"],
                resource_type=fields["resource_type"],
                resource_id=fields["resource_id"],
                outcome=fields["outcome"],
                source_ip=fields["source_ip"],
                correlation_id=corr_id,
                reason=fields["reason"],
                details=fields["details"],
                previous_hash=expected_prev,
            )
            event.event_hash = event.compute_hash()
            event_data = _prepare_payload("audit_event", event.model_dump(mode="python"))
            event_rid = to_record_id("audit_event", event.id)
            lease_until = now + timedelta(seconds=60)
            sql = """
BEGIN TRANSACTION;
LET $claim = (UPDATE $obrid SET lock_owner = $owner, locked_until = $until WHERE processed_at = NONE AND (locked_until = NONE OR locked_until <= time::now()) RETURN AFTER);
LET $claim_len = array::len($claim);
IF $claim_len != 1 { THROW "OUTBOX_NOT_CLAIMED"; };
LET $existing = (SELECT id FROM audit_event WHERE correlation_id = $cid LIMIT 1);
LET $dedup = array::len($existing) > 0;
LET $tail = (SELECT seq, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1);
LET $chain_ok = (($tail[0].seq ?? 0) == $expected_seq) AND (($tail[0].event_hash ?? 'GENESIS') == $expected_prev);
IF $dedup == false AND $chain_ok == false { THROW "OUTBOX_CHAIN_CONFLICT"; };
IF $dedup == true {
    UPDATE $obrid SET correlation_id = $cid, processed_at = time::now(), published_at = time::now(), event_id = $existing[0].id, lock_owner = NONE, locked_until = NONE, last_error = NONE, next_attempt_at = NONE;
} ELSE {
    CREATE $event_rid CONTENT $event_data;
    UPDATE $obrid SET correlation_id = $cid, processed_at = time::now(), published_at = $published_at, event_id = $event_rid, lock_owner = NONE, locked_until = NONE, last_error = NONE, next_attempt_at = NONE;
};
COMMIT TRANSACTION;
RETURN {status: "published"};
"""
            try:
                self._backend.run_transaction(
                    sql,
                    {
                        "obrid": outbox_rid,
                        "owner": owner,
                        "until": lease_until,
                        "cid": corr_id,
                        "expected_seq": expected_seq,
                        "expected_prev": expected_prev,
                        "event_rid": event_rid,
                        "event_data": event_data,
                        "published_at": _coerce_datetime(published_at),
                    },
                )
                return True
            except SurrealTransactionError as exc:
                if exc.has_marker("OUTBOX_NOT_CLAIMED"):
                    return False
                if exc.has_marker("OUTBOX_CHAIN_CONFLICT"):
                    continue
                self._mark_outbox_failure(outbox_rid, row, str(exc))
                return False
            except Exception as exc:
                self._mark_outbox_failure(outbox_rid, row, f"{type(exc).__name__}: {exc}")
                return False
        self._mark_outbox_failure(
            outbox_rid, row, "OUTBOX_CHAIN_CONFLICT: limite de tentativas de cadeia excedido"
        )
        return False

    def drain_outbox(self, limit: int = 200, *, owner: Optional[str] = None) -> int:
        """Reconcilia eventos pendentes da outbox para ``audit_event`` de forma atômica e idempotente.

        Claim por lease, deduplicação por ``correlation_id``, verificação da cauda da cadeia e
        criação do evento + marcação da outbox ocorrem na MESMA transação; conflitos de cadeia
        são recalculados em nova tentativa sem duplicar evidência.
        """
        if self._backend is None:
            return 0
        owner = owner or f"{os.getpid()}:{uuid4().hex[:8]}"
        self._outbox_last_reconciliation_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        try:
            rows = self._backend.query(
                "SELECT * FROM audit_outbox WHERE processed_at = NONE "
                "AND (next_attempt_at = NONE OR next_attempt_at <= time::now()) "
                "AND (locked_until = NONE OR locked_until <= time::now()) "
                "ORDER BY created_at ASC LIMIT $lim;",
                {"lim": max(1, int(limit))},
            )
        except Exception as exc:
            self._outbox_last_reconciliation_error = f"leitura outbox: {type(exc).__name__}: {exc}"[:400]
            return 0
        published = 0
        failed = False
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            try:
                if self._publish_outbox_row(row, owner):
                    published += 1
                else:
                    failed = True
            except Exception as exc:
                failed = True
                self._outbox_last_reconciliation_error = f"{type(exc).__name__}: {exc}"[:400]
        if published:
            self._outbox_last_published_at = self._outbox_last_reconciliation_at
        if not failed and self._outbox_last_reconciliation_error and published:
            self._outbox_last_reconciliation_error = None
        return published

    def outbox_status(self) -> Dict[str, Any]:
        """Indicadores de publicação da outbox (pendentes, falhas, última reconciliação)."""
        status: Dict[str, Any] = {
            "persistent": self._backend is not None,
            "available": True,
            "pending_count": 0,
            "oldest_pending_at": None,
            "oldest_pending_occurred_at": None,
            "failed_pending_count": 0,
            "last_failure": None,
            "last_failure_at": None,
            "last_published_at": self._outbox_last_published_at,
            "last_reconciliation_at": self._outbox_last_reconciliation_at,
            "last_reconciliation_error": self._outbox_last_reconciliation_error,
            "publication_state": "idle",
        }
        if self._backend is None:
            return status
        try:
            pending_rows = self._backend.query(
                "SELECT count() AS c FROM audit_outbox WHERE processed_at = NONE GROUP ALL;"
            )
            pending = int(pending_rows[0].get("c") or 0) if pending_rows and isinstance(pending_rows[0], dict) else 0
            failed_rows = self._backend.query(
                "SELECT count() AS c FROM audit_outbox WHERE processed_at = NONE AND last_error != NONE GROUP ALL;"
            )
            failed_count = int(failed_rows[0].get("c") or 0) if failed_rows and isinstance(failed_rows[0], dict) else 0
            oldest = self._backend.query(
                "SELECT created_at, occurred_at, action FROM audit_outbox WHERE processed_at = NONE ORDER BY created_at ASC LIMIT 1;"
            )
            last_fail = self._backend.query(
                "SELECT created_at, occurred_at, last_error, attempts, next_attempt_at, action FROM audit_outbox "
                "WHERE processed_at = NONE AND last_error != NONE ORDER BY created_at DESC LIMIT 1;"
            )
            last_pub = self._backend.query(
                "SELECT processed_at FROM audit_outbox WHERE processed_at != NONE ORDER BY processed_at DESC LIMIT 1;"
            )
            status["pending_count"] = pending
            status["failed_pending_count"] = failed_count
            if oldest and isinstance(oldest[0], dict):
                status["oldest_pending_at"] = oldest[0].get("created_at")
                status["oldest_pending_occurred_at"] = oldest[0].get("occurred_at")
            if last_fail and isinstance(last_fail[0], dict):
                status["last_failure"] = last_fail[0].get("last_error")
                status["last_failure_at"] = last_fail[0].get("occurred_at") or last_fail[0].get("created_at")
            if last_pub and isinstance(last_pub[0], dict):
                status["last_published_at"] = last_pub[0].get("processed_at") or status["last_published_at"]
            status["publication_state"] = (
                "idle" if pending == 0 else ("degraded" if failed_count > 0 else "pending")
            )
        except Exception as exc:
            status["available"] = False
            status["publication_state"] = "unknown"
            status["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return status

    @staticmethod
    def chain_integrity_status(
        verification: Optional[Dict[str, Any]], outbox: Optional[Dict[str, Any]]
    ) -> str:
        """Estado combinado: intact | intact_with_pending | violated | unknown."""
        if not isinstance(verification, dict) or "valid" not in verification:
            return "unknown"
        if verification.get("valid") is False:
            return "violated"
        if not isinstance(outbox, dict) or not outbox.get("available"):
            return "unknown"
        try:
            pending = int(outbox.get("pending_count") or 0)
        except (TypeError, ValueError):
            return "unknown"
        if pending > 0:
            return "intact_with_pending"
        return "intact"

    def record_security(
        self,
        *,
        severity: SeverityLevel,
        category: str,
        message: str,
        actor_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SecurityEvent:
        safe_meta = redact_sensitive(metadata or {})
        sec_event = SecurityEvent(
            severity=severity,
            category=category,
            message=message,
            actor_id=actor_id,
            source_ip=source_ip,
            metadata=safe_meta if isinstance(safe_meta, dict) else {"value": safe_meta},
        )
        if self._backend is not None:
            self._backend.upsert_model("security_event", sec_event.id, sec_event)
            return sec_event
        with self._lock:
            self._security_events.append(sec_event)
        return sec_event

    def verify_chain(self) -> bool:
        """Verifica se nenhum evento foi adulterado ou removido na cadeia de hashes."""
        expected_prev = "GENESIS"
        for event in self.events:
            if event.previous_hash != expected_prev:
                return False
            if event.event_hash != event.compute_hash():
                return False
            expected_prev = event.event_hash
        return True

    @staticmethod
    def _filter_events(
        items: List[AuditEvent],
        *,
        actor_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        action: Optional[str] = None,
        outcome: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        search: Optional[str] = None,
        order: str = "desc",
    ) -> List[AuditEvent]:
        filtered = items
        if actor_id:
            filtered = [e for e in filtered if e.actor_id == actor_id]
        if actor_username:
            q = actor_username.strip().lower()
            filtered = [
                e
                for e in filtered
                if (e.actor_username or "").lower().find(q) >= 0 or (e.actor_id or "").lower().find(q) >= 0
            ]
        if action:
            filtered = [e for e in filtered if e.action == action]
        if outcome:
            filtered = [e for e in filtered if e.outcome == outcome]
        if resource_type:
            filtered = [e for e in filtered if e.resource_type == resource_type]
        if resource_id:
            filtered = [e for e in filtered if e.resource_id == resource_id]
        since_dt = parse_utc_datetime(since)
        until_dt = parse_utc_datetime(until, end_of_minute=True)
        if since_dt is not None or until_dt is not None:
            temporally_filtered: List[AuditEvent] = []
            for e in filtered:
                ts = _event_timestamp(e)
                if ts is None:
                    continue
                if since_dt is not None and ts < since_dt:
                    continue
                if until_dt is not None and ts > until_dt:
                    continue
                temporally_filtered.append(e)
            filtered = temporally_filtered
        if search:
            q = search.strip().lower()
            filtered = [
                e
                for e in filtered
                if q in e.action.lower()
                or q in (e.resource_type or "").lower()
                or q in (e.resource_id or "").lower()
                or q in (e.actor_username or "").lower()
                or q in (e.actor_id or "").lower()
            ]
        if order == "asc":
            return list(filtered)
        return list(reversed(filtered))

    def query(
        self,
        *,
        actor_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        action: Optional[str] = None,
        outcome: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        search: Optional[str] = None,
        order: str = "desc",
        limit: Optional[int] = 100,
        offset: int = 0,
    ) -> List[AuditEvent]:
        if self._backend is not None:
            where_sql, params = self._persistent_where(
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                since=since,
                until=until,
                search=search,
            )
            order_sql = "ASC" if order == "asc" else "DESC"
            if limit is None:
                rows = self._backend.query(
                    f"SELECT * FROM audit_event{where_sql} ORDER BY seq {order_sql};", params
                )
            else:
                params["limit"] = max(1, int(limit))
                params["offset"] = max(0, int(offset))
                rows = self._backend.query(
                    f"SELECT * FROM audit_event{where_sql} ORDER BY seq {order_sql} LIMIT $limit START $offset;",
                    params,
                )
            return [AuditEvent.model_validate(r) for r in rows]

        # Em memória: aplica os mesmos filtros (o armazenamento interno é em ordem de inserção)
        filtered = self._filter_events(
            list(self._events),
            actor_id=actor_id,
            actor_username=actor_username,
            action=action,
            outcome=outcome,
            resource_type=resource_type,
            resource_id=resource_id,
            since=since,
            until=until,
            search=search,
            order=order,
        )
        if limit is None:
            return filtered[max(0, int(offset)) :]
        start = max(0, int(offset))
        return filtered[start : start + max(1, int(limit))]

    @staticmethod
    def _persistent_where(
        *,
        actor_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        action: Optional[str] = None,
        outcome: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        search: Optional[str] = None,
    ) -> tuple[str, Dict[str, Any]]:
        """Cláusulas WHERE + params consistentes para query e count no SurrealDB.

        ``since``/``until`` são convertidos para ``datetime`` UTC (não strings) para comparar
        corretamente com ``timestamp_utc`` tipado; ``actor_username`` casa nome OU ``actor_id``.
        """
        clauses: List[str] = []
        params: Dict[str, Any] = {}
        if actor_id:
            clauses.append("actor_id = $actor_id")
            params["actor_id"] = actor_id
        if actor_username:
            q = actor_username.strip().lower()
            clauses.append(
                "(string::contains(string::lowercase(actor_username ?? ''), $actor_username) OR "
                "string::contains(string::lowercase(actor_id ?? ''), $actor_username))"
            )
            params["actor_username"] = q
        if action:
            clauses.append("action = $action")
            params["action"] = action
        if outcome:
            clauses.append("outcome = $outcome")
            params["outcome"] = outcome
        if resource_type:
            clauses.append("resource_type = $resource_type")
            params["resource_type"] = resource_type
        if resource_id:
            clauses.append("resource_id = $resource_id")
            params["resource_id"] = resource_id
        since_dt = parse_utc_datetime(since)
        until_dt = parse_utc_datetime(until, end_of_minute=True)
        if since_dt is not None:
            clauses.append("timestamp_utc >= $since")
            params["since"] = since_dt
        if until_dt is not None:
            clauses.append("timestamp_utc <= $until")
            params["until"] = until_dt
        if search:
            clauses.append(
                "(string::contains(string::lowercase(action), $search) OR "
                "string::contains(string::lowercase(resource_type ?? ''), $search) OR "
                "string::contains(string::lowercase(resource_id ?? ''), $search) OR "
                "string::contains(string::lowercase(actor_username ?? ''), $search) OR "
                "string::contains(string::lowercase(actor_id ?? ''), $search))"
            )
            params["search"] = search.strip().lower()
        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def count(
        self,
        *,
        actor_id: Optional[str] = None,
        actor_username: Optional[str] = None,
        action: Optional[str] = None,
        outcome: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        search: Optional[str] = None,
    ) -> int:
        if self._backend is not None:
            where_sql, params = self._persistent_where(
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                since=since,
                until=until,
                search=search,
            )
            rows = self._backend.query(
                f"SELECT count() AS total FROM audit_event{where_sql} GROUP ALL;", params
            )
            if rows and isinstance(rows[0], dict):
                return int(rows[0].get("total") or 0)
            return 0
        return len(
            self._filter_events(
                list(self._events),
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                since=since,
                until=until,
                search=search,
            )
        )

class AuditOutboxReconciler:
    """Reconciliação periódica da outbox de auditoria, independente de novas mutações (FIX-004)."""

    def __init__(
        self,
        audit: AuditLogger,
        *,
        interval_seconds: Optional[float] = None,
        owner: Optional[str] = None,
        batch_limit: int = 200,
    ) -> None:
        if interval_seconds is None:
            try:
                interval_seconds = float(
                    os.environ.get("AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS", "30") or "30"
                )
            except ValueError:
                interval_seconds = 30.0
        self.audit = audit
        self.interval_seconds = max(1.0, float(interval_seconds))
        self.owner = owner or f"api:{os.getpid()}:{uuid4().hex[:8]}"
        self.batch_limit = max(1, int(batch_limit))
        self._task: Optional["asyncio.Task[Any]"] = None
        self._stop_event: Optional[asyncio.Event] = None
        self.last_run_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.last_published_count: int = 0

    async def run_once(self) -> int:
        try:
            published = await asyncio.to_thread(
                self.audit.drain_outbox, self.batch_limit, owner=self.owner
            )
            self.last_run_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
            self.last_published_count = published
            self.last_error = self.audit._outbox_last_reconciliation_error
            return published
        except Exception as exc:  # pragma: no cover - falha defensiva
            self.last_error = f"{type(exc).__name__}: {exc}"[:400]
            return 0

    def start(self) -> None:
        if self.audit._backend is None:
            return
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.get_running_loop().create_task(self._run_forever())

    async def _run_forever(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            await self.run_once()
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                continue

    async def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        task = self._task
        self._task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
