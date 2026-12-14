"""Auditoria append-only encadeada por hash SHA-256 e proteção de privacidade em logs."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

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

    id: str = Field(default_factory=lambda: f"audit:{uuid4().hex}")
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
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
        payload = {
            "id": self.id,
            "timestamp_utc": self.timestamp_utc,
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

    id: str = Field(default_factory=lambda: f"sec:{uuid4().hex}")
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    severity: SeverityLevel
    category: str
    message: str
    actor_id: Optional[str] = None
    source_ip: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AuditLogger:
    """Coletor append-only de auditoria e eventos de segurança."""

    def __init__(self) -> None:
        self._events: List[AuditEvent] = []
        self._security_events: List[SecurityEvent] = []

    @property
    def events(self) -> List[AuditEvent]:
        return list(self._events)

    @property
    def security_events(self) -> List[SecurityEvent]:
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
        prev_hash = self._events[-1].event_hash if self._events else "GENESIS"
        safe_details = redact_sensitive(details or {})
        event = AuditEvent(
            actor_id=actor_id,
            actor_username=actor_username,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            source_ip=source_ip,
            correlation_id=correlation_id or uuid4().hex,
            reason=reason,
            details=safe_details if isinstance(safe_details, dict) else {"value": safe_details},
            previous_hash=prev_hash,
        )
        event.event_hash = event.compute_hash()
        self._events.append(event)
        return event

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
        self._security_events.append(sec_event)
        return sec_event

    def verify_chain(self) -> bool:
        """Verifica se nenhum evento foi adulterado ou removido na cadeia de hashes."""
        expected_prev = "GENESIS"
        for event in self._events:
            if event.previous_hash != expected_prev:
                return False
            if event.event_hash != event.compute_hash():
                return False
            expected_prev = event.event_hash
        return True

    def query(
        self,
        *,
        actor_id: Optional[str] = None,
        action: Optional[str] = None,
        outcome: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        items = self._events
        if actor_id:
            items = [e for e in items if e.actor_id == actor_id]
        if action:
            items = [e for e in items if e.action == action]
        if outcome:
            items = [e for e in items if e.outcome == outcome]
        return list(reversed(items))[:limit]
