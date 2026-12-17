"""Auditoria append-only encadeada por hash SHA-256 e proteção de privacidade em logs."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from datetime import datetime, timezone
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
    ) -> AuditEvent:
        safe_details = redact_sensitive(details or {})
        clean_details = safe_details if isinstance(safe_details, dict) else {"value": safe_details}
        corr_id = correlation_id or uuid4().hex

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
    ) -> tuple[str, Dict[str, Any]]:
        """Statement SQL + params para gravar evento de auditoria numa outbox durável (mesma transação)."""
        import json as _json

        safe_details = redact_sensitive(details or {})
        clean_details = safe_details if isinstance(safe_details, dict) else {"value": safe_details}
        payload = {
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
        }
        return (
            "UPSERT $outbox_rid SET payload = $payload, created_at = time::now(), processed_at = NONE;",
            {
                "outbox_rid": f"audit_outbox:{outbox_id}",
                "payload": _json.dumps(payload, ensure_ascii=False),
            },
        )

    def drain_outbox(self, limit: int = 200) -> int:
        """Reconcilia eventos pendentes da outbox para ``audit_event`` de forma idempotente.

        Idempotência garantida por ``correlation_id``: se o evento já foi registrado apesar de a
        outbox não ter sido marcada como processada, não há duplicação.
        """
        import json as _json

        if self._backend is None:
            return 0
        try:
            rows = self._backend.query(
                "SELECT * FROM audit_outbox WHERE processed_at = NONE ORDER BY created_at ASC LIMIT $lim;",
                {"lim": max(1, int(limit))},
            )
        except Exception:
            return 0
        drained = 0
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            rid = str(row.get("id") or "")
            if not rid:
                continue
            raw_payload = row.get("payload")
            if isinstance(raw_payload, str):
                try:
                    payload = _json.loads(raw_payload)
                except Exception:
                    payload = None
            elif isinstance(raw_payload, dict):
                payload = raw_payload
            else:
                payload = None
            if not isinstance(payload, dict):
                continue
            corr_id = str(payload.get("correlation_id") or rid.split(":", 1)[-1])
            try:
                existing = self._backend.query(
                    "SELECT id FROM audit_event WHERE correlation_id = $cid LIMIT 1;",
                    {"cid": corr_id},
                )
                if not existing:
                    raw_outcome = payload.get("outcome")
                    outcome_val: Literal["success", "denied", "failure"] = (
                        raw_outcome if raw_outcome in ("success", "denied", "failure") else "success"
                    )
                    self.record(
                        action=str(payload.get("action") or "audit.outbox"),
                        resource_type=str(payload.get("resource_type") or "system"),
                        outcome=outcome_val,
                        actor_id=payload.get("actor_id"),
                        actor_username=payload.get("actor_username"),
                        resource_id=payload.get("resource_id"),
                        source_ip=payload.get("source_ip"),
                        correlation_id=corr_id,
                        reason=payload.get("reason"),
                        details=payload.get("details") if isinstance(payload.get("details"), dict) else {},
                    )
                from open_notebook.database.state_store import to_record_id

                self._backend.query(
                    "UPDATE $rid SET processed_at = time::now();",
                    {"rid": to_record_id("audit_outbox", rid)},
                )
                drained += 1
            except Exception:
                # Permanece na outbox para nova tentativa
                continue
        return drained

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
