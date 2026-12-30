"""Auditoria append-only encadeada por hash SHA-256 e proteção de privacidade em logs."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Literal, Optional, Tuple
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


def _canonicalize_details(data: Any) -> Any:
    """Remove chaves com valor None em objetos para garantir round-trip e hash estável.

    O cliente SurrealDB serializa valores Python ``None`` de objetos como ``NONE`` e o
    SCHEMAFULL retorna o objeto sem essas chaves; listas preservam ``null``.  A remoção
    recursiva de chaves nulas em dicionários mantém o mesmo formato antes de calcular o
    hash e depois de recarregar o evento do banco.
    """
    if isinstance(data, dict):
        return {
            str(k): _canonicalize_details(v)
            for k, v in data.items()
            if v is not None
        }
    if isinstance(data, list):
        return [_canonicalize_details(item) for item in data]
    return data


class VerificationInProgressError(RuntimeError):
    """Outra verificação integral da cadeia já está em andamento (singleflight)."""


class AuditEvent(BaseModel):
    """Registro de auditoria estruturado com encadeamento criptográfico SHA-256.

    Suporta hash v1 (formato original) e hash v2 (formato estendido com actor_username,
    published_at e hash_version para integridade aprimorada).
    """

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
    # Versão do algoritmo de hash: 1 = v1 (formato original), 2 = v2 (formato estendido)
    hash_version: int = 1

    def compute_hash(self) -> str:
        """Calcula o hash do evento conforme a versão configurada.

        v1: formato original (compatibilidade com eventos históricos)
        v2: formato estendido incluindo actor_username, published_at, hash_version
        """
        if self.hash_version == 2:
            return self._compute_hash_v2()
        return self._compute_hash_v1()

    def _compute_hash_v1(self) -> str:
        """Hash v1 - formato original para compatibilidade com eventos históricos."""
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

    def _compute_hash_v2(self) -> str:
        """Hash v2 - formato estendido com campos adicionais de integridade.

        Inclui: actor_username, published_at, hash_version, além dos campos v1.
        """
        try:
            dt = datetime.fromisoformat(str(self.timestamp_utc).replace("Z", "+00:00"))
            ts_canon = (
                dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            ).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        except Exception:
            ts_canon = str(self.timestamp_utc)

        pub_canon = "NULL"
        if self.published_at:
            try:
                dt_pub = datetime.fromisoformat(str(self.published_at).replace("Z", "+00:00"))
                pub_canon = (
                    dt_pub.astimezone(timezone.utc) if dt_pub.tzinfo else dt_pub.replace(tzinfo=timezone.utc)
                ).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
            except Exception:
                pub_canon = str(self.published_at)

        payload = {
            "id": self.id,
            "timestamp_utc": ts_canon,
            "published_at": pub_canon,
            "actor_id": self.actor_id,
            "actor_username": self.actor_username,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "outcome": self.outcome,
            "source_ip": self.source_ip,
            "correlation_id": self.correlation_id,
            "reason": self.reason,
            "details": self.details,
            "previous_hash": self.previous_hash,
            "hash_version": self.hash_version,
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
        self._op_backend_local = threading.local()
        self._backup_write_guard_local = threading.local()
        self._lock = threading.RLock()
        self._events: List[AuditEvent] = []
        self._security_events: List[SecurityEvent] = []
        self._chain_verification: Optional[Dict[str, Any]] = None
        self._manual_verification_loaded = False
        self._outbox_last_reconciliation_at: Optional[str] = None
        self._outbox_last_reconciliation_error: Optional[str] = None
        self._outbox_last_published_at: Optional[str] = None

    def _effective_backend(self) -> Optional["SurrealBackend"]:
        scoped = getattr(self._op_backend_local, "backend", None)
        return scoped if scoped is not None else self._backend

    @contextmanager
    def _scoped_backend(self, backend: Any) -> Iterator[None]:
        """Sobrescreve temporariamente o backend utilizado pela thread atual em operações isoladas."""
        prev = getattr(self._op_backend_local, "backend", None)
        self._op_backend_local.backend = backend
        try:
            yield
        finally:
            self._op_backend_local.backend = prev

    @contextmanager
    def _backup_write_guard(
        self, guard_key: str, state: Optional[Dict[str, Any]] = None
    ) -> Iterator[None]:
        """Ativa cerca transacional em `system_state` para impedir gravação expirada de auditoria."""
        prev = getattr(self._backup_write_guard_local, "guard", None)
        self._backup_write_guard_local.guard = (guard_key, state)
        try:
            yield
        finally:
            self._backup_write_guard_local.guard = prev

    def read_persisted_manual_verification(self) -> Optional[Dict[str, Any]]:
        """Lê diretamente ``system_state:audit_verification`` (fonte durável, sem cache local).

        Retorna a evidência persistida com metadados autoritativos do registro
        (``run_id``/``generation``/``state``) ou ``None`` se ausente/ilegível. É
        deliberadamente fail-closed: não usa ``_chain_verification`` em memória.
        """
        if self._backend is None:
            return None
        try:
            rows = self._backend.query(
                "SELECT state, details, run_id, generation, fence, updated_at, version "
                "FROM system_state:audit_verification LIMIT 1;"
            )
        except Exception:
            return None
        if not rows or not isinstance(rows[0], dict):
            return None
        row = rows[0]
        details = row.get("details")
        if not isinstance(details, dict) or "valid" not in details:
            return None
        loaded = dict(details)
        record_run_id = row.get("run_id")
        if record_run_id:
            loaded["run_id"] = record_run_id
        generation = row.get("generation")
        if isinstance(generation, int):
            loaded["generation"] = generation
        loaded["persisted"] = True
        loaded["persisted_record"] = {
            "run_id": record_run_id,
            "generation": generation,
            "state": row.get("state"),
            "fence": row.get("fence"),
            "version": row.get("version"),
            "updated_at": row.get("updated_at"),
        }
        return loaded

    def _load_persisted_manual_verification(self) -> Optional[Dict[str, Any]]:
        return self.read_persisted_manual_verification()

    def _supports_hash_v2(self) -> bool:
        """Verifica se o schema atual suporta hash v2 (migration 39+).

        Fail-closed (FINAL-01 / V08): depois de uma instalação estar em schema 39+,
        uma falha de leitura NUNCA pode rebaixar silenciosamente novos eventos para o
        formato v1 (enfraquecendo a cobertura de ``actor_username``/``published_at``).
        """
        be = self._effective_backend()
        if be is None:
            return False
        try:
            rows = be.query(
                "SELECT schema_version FROM system_state:maintenance LIMIT 1;"
            )
            if rows and isinstance(rows[0], dict):
                schema_version = rows[0].get("schema_version")
                if isinstance(schema_version, int):
                    return schema_version >= 39
        except Exception as exc:
            raise RuntimeError(
                "Não foi possível confirmar a versão de schema para o hash de auditoria "
                "(fail-closed)."
            ) from exc
        # Linha de manutenção ausente: consulta a última migration aplicada.
        try:
            rows = be.query(
                "SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1;"
            )
        except Exception as exc:
            raise RuntimeError(
                "Não foi possível confirmar a versão de schema para o hash de auditoria "
                "(fail-closed)."
            ) from exc
        if rows:
            raw = rows[0]
            if isinstance(raw, dict):
                raw = raw.get("version")
            if isinstance(raw, int):
                return raw >= 39
        raise RuntimeError(
            "Estado de schema inexistente/indeterminado para emissão de hash de auditoria "
            "(fail-closed)."
        )

    def _persist_manual_verification(
        self,
        result: Dict[str, Any],
        run_id: str,
        fence: int,
    ) -> Tuple[bool, Optional[int]]:
        """Persiste evidência de verificação com CAS por fencing (singleflight).

        A escrita só é confirmada se o lock persistido ainda pertencer a este ``run_id``
        com o mesmo ``fence`` (obtido na aquisição). Um dono obsoleto não sobrescreve
        evidência mais recente, mesmo que continue executando após perder o lease.

        Returns:
            (persisted, generation) — generation é a geração persistente atribuída
            atomicamente na transação quando persistiu; ``None`` caso contrário.
        """
        if self._backend is None:
            return False, None
        from open_notebook.database.state_store import SurrealTransactionError

        tx_sql = """
BEGIN TRANSACTION;
LET $lock = (SELECT owner_run_id, fence FROM system_state:verification_lock LIMIT 1);
IF array::len($lock) == 0
   OR $lock[0].owner_run_id != $run_id
   OR ($lock[0].fence ?? -1) != $fence
{ THROW "VERIFICATION_FENCE_LOST"; };
LET $prev = (SELECT VALUE generation FROM system_state:audit_verification LIMIT 1);
LET $gen = (($prev[0] ?? 0) + 1);
UPSERT system_state:audit_verification SET key = 'audit_verification',
    state = $state,
    details = $details,
    updated_at = time::now(),
    version = (version ?? 0) + 1,
    run_id = $run_id,
    generation = $gen,
    fence = $fence;
COMMIT TRANSACTION;
RETURN {persisted: true, generation: $gen};
"""
        try:
            tx_result = self._backend.run_transaction(
                tx_sql,
                {
                    "state": "valid" if result.get("valid") else "compromised",
                    "details": result,
                    "run_id": run_id,
                    "fence": int(fence),
                },
            )
        except SurrealTransactionError as exc:
            if exc.has_marker("VERIFICATION_FENCE_LOST"):
                return False, None
            return False, None
        except Exception:
            return False, None
        payload = tx_result[0] if tx_result and isinstance(tx_result[0], dict) else {}
        generation = payload.get("generation")
        return True, (int(generation) if isinstance(generation, int) else None)

    def get_chain_verification(self, *, max_age_seconds: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Resultado histórico da última verificação MANUAL da cadeia (com horário).

        Com backend persistente a fonte autoritativa é sempre o registro durável
        ``system_state:audit_verification`` lido diretamente (nunca um cache local
        que possa divergir após reinício/falha de persistência).
        """
        if self._backend is not None:
            persisted = self.read_persisted_manual_verification()
            with self._lock:
                self._manual_verification_loaded = True
                self._chain_verification = (
                    {**persisted, "checked_monotonic": time.monotonic()}
                    if persisted is not None
                    else None
                )
            if persisted is None:
                return None
            return persisted
        with self._lock:
            cached = self._chain_verification
        if cached is None:
            return None
        checked = cached.get("checked_monotonic")
        if max_age_seconds is not None and checked is not None:
            if (time.monotonic() - float(checked)) > float(max_age_seconds):
                return None
        return {k: v for k, v in cached.items() if k != "checked_monotonic"}

    #: TTL do lease de verificação singleflight (renovável por execução longa não é necessário
    #: porque a verificação é local e limitada pelo tamanho da cadeia; expirado permite takeover
    #: com fencing monotônico que impede efeitos do dono anterior).
    VERIFICATION_LOCK_TTL_SECONDS = 120

    def _acquire_verification_lock(
        self, run_id: str, *, ttl_seconds: Optional[int] = None
    ) -> Optional[int]:
        """Adquire o lease de verificação singleflight com fencing monotônico persistente.

        O ``fence`` é incrementado atomicamente a cada nova aquisição (inclusive em takeover
        após expiração) e é a autoridade de fencing que protege a persistência da evidência.
        Um dono anterior que continue executando após expirar perde o direito de persistir
        e de liberar o lock do novo dono.

        Returns:
            fence (int >= 1) quando adquirido; ``None`` se outro dono ativo detém o lease
            ou em falha de leitura/escrita (fail-closed: não executa verificação mutante).
        """
        if self._backend is None:
            return None
        ttl = int(ttl_seconds or self.VERIFICATION_LOCK_TTL_SECONDS)
        ttl_sql = f"{ttl}s"
        tx_sql = f"""
BEGIN TRANSACTION;
LET $cur = (SELECT owner_run_id, fence, expires_at FROM system_state:verification_lock LIMIT 1);
LET $stale = (array::len($cur) == 0 OR $cur[0].expires_at == NONE OR $cur[0].expires_at <= time::now());
LET $next_fence = (IF $stale THEN (($cur[0].fence ?? 0) + 1) ELSE ($cur[0].fence ?? 0) END);
IF $stale {{
    UPSERT system_state:verification_lock SET key = 'verification_lock',
        owner_run_id = $run_id,
        fence = $next_fence,
        expires_at = time::now() + {ttl_sql},
        acquired_at = time::now();
}};
COMMIT TRANSACTION;
RETURN {{acquired: $stale, fence: $next_fence}};
"""
        try:
            result = self._backend.run_transaction(tx_sql, {"run_id": run_id})
        except Exception:
            return None
        payload = result[0] if result and isinstance(result[0], dict) else {}
        if payload.get("acquired"):
            fence = payload.get("fence")
            if isinstance(fence, int) and fence > 0:
                return fence
        return None

    def _release_verification_lock(self, run_id: str, fence: int) -> bool:
        """Libera o lease somente se ainda pertencer a (run_id, fence).

        Um dono obsoleto (fence/owner divergente) nunca libera o lock de um novo dono.
        """
        if self._backend is None:
            return False
        # Preserva a linha e o fencing monotônico: a liberação apenas zera o proprietário
        # e a expiração. Assim um novo dono sempre recebe fence maior e um dono antigo
        # nunca coincide com (owner_run_id, fence) de uma aquisição futura.
        tx_sql = """
BEGIN TRANSACTION;
LET $cur = (SELECT owner_run_id, fence FROM system_state:verification_lock LIMIT 1);
LET $mine = (array::len($cur) == 1 AND $cur[0].owner_run_id == $run_id AND ($cur[0].fence ?? -1) == $fence);
IF $mine {
    UPDATE system_state:verification_lock SET owner_run_id = NONE, expires_at = NONE,
        acquired_at = NONE, updated_at = time::now();
};
COMMIT TRANSACTION;
RETURN {released: $mine};
"""
        try:
            result = self._backend.run_transaction(
                tx_sql, {"run_id": run_id, "fence": int(fence)}
            )
        except Exception:
            return False
        payload = result[0] if result and isinstance(result[0], dict) else {}
        return bool(payload.get("released"))

    def verify_chain_full(
        self,
        *,
        events_override: Optional[List[AuditEvent]] = None,
        persist_manual: bool = True,
        actor_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verifica integralmente hash/encadeamento/sequência e registra evidência auditável.

        ``persist_manual=True`` preserva o resultado como última verificação manual (memória +
        ``system_state:audit_verification`` persistente); chamadas automáticas/operacionais usam
        ``persist_manual=False`` e nunca substituem a evidência manual histórica.

        Com backend persistente, ``persist_manual=True`` exige adquirir o lease singleflight
        (levantando ``VerificationInProgressError`` se outra execução está ativa) e só persiste
        a evidência se o fencing do lease ainda pertencer a esta execução. Se a persistência
        falhar, ``valid`` reflete apenas a verificação criptográfica local e ``persisted=False``
        — a integridade atual NÃO é declarada comprovada.
        """
        from uuid import uuid4

        run_id = f"run_{uuid4().hex}"
        fence: Optional[int] = None
        if persist_manual and events_override is None and self._backend is not None:
            fence = self._acquire_verification_lock(run_id)
            if fence is None:
                raise VerificationInProgressError(
                    "Outra verificação integral da cadeia de auditoria está em andamento."
                )

        try:
            started = time.perf_counter()
            events = events_override if events_override is not None else self.events
            expected_prev = "GENESIS"
            valid = True
            checked_count = 0
            last_seq = 0
            last_event_id: Optional[str] = None
            tail_hash = "GENESIS"
            failure_reason: Optional[str] = None
            failure_seq: Optional[int] = None
            failure_event_id: Optional[str] = None
            for index, event in enumerate(events, start=1):
                checked_count += 1
                if int(event.seq) != index:
                    valid = False
                    failure_reason = "sequence_gap_or_duplicate"
                    failure_seq = int(event.seq)
                    failure_event_id = event.id
                    break
                if event.previous_hash != expected_prev:
                    valid = False
                    failure_reason = "previous_hash_mismatch"
                    failure_seq = int(event.seq)
                    failure_event_id = event.id
                    break
                if event.event_hash != event.compute_hash():
                    valid = False
                    failure_reason = "event_hash_mismatch"
                    failure_seq = int(event.seq)
                    failure_event_id = event.id
                    break
                expected_prev = event.event_hash
                last_seq = int(event.seq)
                last_event_id = event.id
                tail_hash = event.event_hash
            checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            result: Dict[str, Any] = {
                "valid": valid,
                "run_id": run_id,
                "checked_at": checked_at,
                "events_checked": checked_count,
                "events_total": len(events),
                "duration_ms": duration_ms,
                "scope": "full_chain",
                "last_seq": last_seq,
                "last_event_id": last_event_id,
                "tail_hash": tail_hash,
                "failure_reason": failure_reason,
                "failure_seq": failure_seq,
                "failure_event_id": failure_event_id,
                "actor_id": actor_id,
            }
            if persist_manual and events_override is None:
                if self._backend is not None:
                    assert fence is not None
                    persisted, generation = self._persist_manual_verification(
                        result, run_id, fence
                    )
                    result["persisted"] = persisted
                    result["generation"] = generation
                    if persisted:
                        with self._lock:
                            self._manual_verification_loaded = True
                            self._chain_verification = {
                                **result,
                                "checked_monotonic": time.monotonic(),
                            }
                        # Confirma a execução atual diretamente no registro durável (não no
                        # cache local): run_id/generation/estado precisam coincidir.
                        persisted_read = self.read_persisted_manual_verification()
                        meta = (
                            persisted_read.get("persisted_record")
                            if isinstance(persisted_read, dict)
                            else None
                        )
                        result["persisted_record"] = meta
                        result["persisted_record_verified"] = bool(
                            isinstance(meta, dict)
                            and meta.get("run_id") == run_id
                            and meta.get("generation") == generation
                            and persisted_read is not None
                            and persisted_read.get("valid") == result.get("valid")
                        )
                    else:
                        # Evidência NÃO persistida (fence perdido ou falha de banco): não pode
                        # substituir a evidência autoritativa em memória nem declarar integridade.
                        result["evidence_state"] = "not_persisted"
                        result["persisted_record"] = None
                        result["persisted_record_verified"] = False
                else:
                    # Backend em memória: a própria instância é o armazenamento de evidência.
                    with self._lock:
                        self._manual_verification_loaded = True
                        self._chain_verification = {
                            **result,
                            "checked_monotonic": time.monotonic(),
                        }
            return result
        finally:
            if fence is not None:
                self._release_verification_lock(run_id, fence)

    def current_chain_tail(self) -> Dict[str, Any]:
        """Lê a cauda atual da cadeia pública sem rehash completo."""
        if self._backend is None:
            with self._lock:
                if not self._events:
                    return {
                        "last_seq": 0,
                        "last_event_id": None,
                        "tail_hash": "GENESIS",
                        "events_total": 0,
                    }
                last = self._events[-1]
                return {
                    "last_seq": int(last.seq),
                    "last_event_id": last.id,
                    "tail_hash": last.event_hash,
                    "events_total": len(self._events),
                }
        rows = self._backend.query(
            "SELECT seq, id, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1;"
        )
        if not rows or not isinstance(rows[0], dict):
            return {
                "last_seq": 0,
                "last_event_id": None,
                "tail_hash": "GENESIS",
                "events_total": 0,
            }
        row = rows[0]
        return {
            "last_seq": int(row.get("seq") or 0),
            "last_event_id": row.get("id"),
            "tail_hash": str(row.get("event_hash") or "GENESIS"),
        }

    @staticmethod
    def legacy_chain_status(state: str) -> str:
        if state == "compromised":
            return "violated"
        if state in ("verification_required", "unavailable"):
            return "unknown"
        return state

    def integrity_report(self) -> Dict[str, Any]:
        """Relatório de integridade sustentado por evidência manual + cauda + outbox atuais."""
        verification = self.get_chain_verification()
        try:
            outbox = self.outbox_status()
        except Exception as exc:
            outbox = {
                "persistent": self._backend is not None,
                "available": False,
                "pending_count": None,
                "failed_pending_count": None,
                "publication_state": "unknown",
                "error": f"{type(exc).__name__}: {exc}"[:300],
            }
        current_tail: Optional[Dict[str, Any]] = None
        tail_error: Optional[str] = None
        try:
            current_tail = self.current_chain_tail()
        except Exception as exc:
            tail_error = f"{type(exc).__name__}: {exc}"[:300]
        state = self.chain_integrity_status(
            verification,
            outbox,
            current_tail=current_tail,
            tail_error=tail_error,
        )
        return {
            "state": state,
            "integrity_state": state,
            "chain_status": state,
            "legacy_chain_status": self.legacy_chain_status(state),
            "chain_status_version": "p0.4",
            "chain_verification": verification,
            "last_manual_verification": verification,
            "persisted_verification_record": (
                verification.get("persisted_record")
                if isinstance(verification, dict)
                else None
            ),
            "current_tail": current_tail,
            "tail_error": tail_error,
            "outbox": outbox,
            "pending_count": outbox.get("pending_count") if outbox.get("available") else None,
            "evidence_basis": (
                "last_manual_full_verification_and_tail_match"
                if state in ("intact", "intact_with_pending")
                else None
            ),
            "limitations": (
                "A comparação de cauda detecta novas publicações/remoção da cauda, mas não "
                "substitui a verificação criptográfica integral dos eventos históricos."
            ),
        }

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
        clean_details = _canonicalize_details(
            safe_details if isinstance(safe_details, dict) else {"value": safe_details}
        )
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

        be = self._effective_backend()
        if be is not None:
            from surrealdb import RecordID  # type: ignore

            from open_notebook.database.state_store import (
                SurrealTransactionError,
                _prepare_payload,
            )

            guard_info = getattr(self._backup_write_guard_local, "guard", None)
            last_exc: Optional[Exception] = None
            for attempt in range(16):
                tail = be.query_with_retry(
                    "SELECT seq, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1;"
                )
                prev_hash = str(tail[0]["event_hash"]) if tail else "GENESIS"
                next_seq = int(tail[0]["seq"]) + 1 if tail else 1
                hash_version = 2 if self._supports_hash_v2() else 1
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
                    hash_version=hash_version,
                )
                event.event_hash = event.compute_hash()
                rid = RecordID.parse(event.id)
                data = _prepare_payload("audit_event", event.model_dump(mode="python"))
                try:
                    if guard_info is not None and callable(getattr(be, "run_transaction", None)):
                        guard_key, guard_state = guard_info
                        guard_rid = RecordID.parse(f"system_state:{guard_key}")
                        tx_sql = """
BEGIN TRANSACTION;
LET $g = (UPSERT $guard_rid SET
    key = $gk,
    state = (IF state == 'aborted' THEN 'aborted' ELSE 'committed' END),
    updated_at = $now
    RETURN AFTER);
IF array::len($g) == 0 OR $g[0].state != 'committed' {
    THROW 'BACKUP_AUDIT_ABORTED';
};
CREATE $rid CONTENT $data;
COMMIT TRANSACTION;
"""
                        if isinstance(guard_state, dict):
                            guard_state["sent"] = True
                        be.run_transaction(
                            tx_sql,
                            {
                                "rid": rid,
                                "data": data,
                                "guard_rid": guard_rid,
                                "gk": guard_key,
                                "now": datetime.now(timezone.utc),
                            },
                        )
                    else:
                        be.query("CREATE $rid CONTENT $data;", {"rid": rid, "data": data})
                    return event
                except Exception as exc:
                    if isinstance(exc, SurrealTransactionError) and exc.has_marker(
                        "BACKUP_AUDIT_ABORTED"
                    ):
                        raise RuntimeError(
                            "Gravação de auditoria cancelada por expiração de timeout de coordenação."
                        ) from exc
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
            hash_version = 2 if self._supports_hash_v2() else 1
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
                hash_version=hash_version,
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
        clean_details = _canonicalize_details(
            safe_details if isinstance(safe_details, dict) else {"value": safe_details}
        )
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
            "UPSERT $outbox_rid CONTENT $outbox_data; "
            "UPDATE $outbox_rid SET "
            "restore_epoch = ((SELECT VALUE restore_epoch FROM system_state:runtime LIMIT 1)[0] ?? 1), "
            "operation_revision = ((SELECT VALUE operation_revision FROM system_state:runtime LIMIT 1)[0] ?? 0);",
            {"outbox_rid": to_record_id("audit_outbox", outbox_id), "outbox_data": row},
        )

    @staticmethod
    def _outbox_row_to_event_fields(row: Dict[str, Any]) -> Dict[str, Any]:
        """Normaliza os campos tipados da linha da outbox (com fallback ao legado ``payload``)."""
        legacy: Dict[str, Any] = {}
        has_legacy_payload = False
        raw_payload = row.get("payload")
        if isinstance(raw_payload, str) and raw_payload.strip():
            try:
                parsed = json.loads(raw_payload)
                if isinstance(parsed, dict):
                    legacy = parsed
                    has_legacy_payload = True
            except Exception:
                raise ValueError("Payload legado da outbox é JSON inválido.")
        elif isinstance(raw_payload, dict):
            legacy = raw_payload
            has_legacy_payload = True
        corr_id = row.get("correlation_id") or legacy.get("correlation_id") or str(row.get("id") or "").split(":", 1)[-1]
        action = row.get("action") or legacy.get("action")
        resource_type = row.get("resource_type") or legacy.get("resource_type")
        # Fail-closed (FINAL-01 / V10): outcome ausente ou inválido nunca é normalizado para
        # "success". O registro fica pendente com erro explícito e recuperável (backoff/retry).
        # Em linhas legadas (payload JSON), o payload é a autoridade do significado original:
        # a migration 37 preencheu placeholders tipados ('success') que não podem sobrescrever
        # um outcome legado denied/failure nem presumir sucesso quando ausente.
        if has_legacy_payload:
            raw_outcome = legacy.get("outcome")
        else:
            raw_outcome = row.get("outcome")
        if raw_outcome not in ("success", "denied", "failure"):
            raise ValueError(
                "Evento de outbox inválido: outcome ausente ou fora de success/denied/failure."
            )
        if not corr_id or not action or not resource_type:
            raise ValueError("Evento de outbox inválido: campos obrigatórios ausentes (correlation_id/action/resource_type).")
        occurred_dt = (
            parse_utc_datetime(row.get("occurred_at"))
            or parse_utc_datetime(row.get("created_at"))
            or datetime.now(timezone.utc)
        )
        if occurred_dt.tzinfo is None:
            occurred_dt = occurred_dt.replace(tzinfo=timezone.utc)
        details_val = _canonicalize_details(
            row.get("details")
            if isinstance(row.get("details"), dict)
            else (
                legacy.get("details")
                if isinstance(legacy.get("details"), dict)
                else {}
            )
        )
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

    def _backup_quiesce_blocks_publication(self) -> bool:
        """Durante quiesce de backup a publicação automática da outbox é pausada."""
        if self._backend is None or not hasattr(self._backend, "get_by_id"):
            return False
        try:
            row = self._backend.get_by_id("backup_lock:singleton", table="backup_lock")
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
            until: Optional[datetime]
            if isinstance(raw_until, datetime):
                until = raw_until
            else:
                until = parse_utc_datetime(raw_until)
            if until is None:
                return True
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
        except Exception:
            return True
        return until > datetime.now(timezone.utc)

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

    def _publish_outbox_row(self, row: Dict[str, Any], owner: str) -> str:
        """Publica UMA linha da outbox; retorna published|dedup|not_claimed|failed."""
        from surrealdb import RecordID  # type: ignore

        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _coerce_datetime,
            _prepare_payload,
            to_record_id,
        )

        if self._backend is None:
            return "failed"
        oid = str(row.get("id") or "")
        if not oid:
            return "failed"
        outbox_rid = RecordID.parse(oid) if ":" in oid else to_record_id("audit_outbox", oid)
        try:
            fields = self._outbox_row_to_event_fields(row)
        except ValueError as exc:
            self._mark_outbox_failure(outbox_rid, row, str(exc))
            return "failed"
        corr_id = fields["correlation_id"]
        for _attempt in range(4):
            try:
                tail = self._backend.query(
                    "SELECT seq, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1;"
                )
                expected_seq = int(tail[0]["seq"]) if tail else 0
                expected_prev = str(tail[0]["event_hash"]) if tail else "GENESIS"
                now = datetime.now(timezone.utc)
                published_at = now.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
                hash_version = 2 if self._supports_hash_v2() else 1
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
                    hash_version=hash_version,
                )
                event.event_hash = event.compute_hash()
                event_data = _prepare_payload("audit_event", event.model_dump(mode="python"))
                event_rid = to_record_id("audit_event", event.id)
                lease_until = now + timedelta(seconds=60)
                sql = """
BEGIN TRANSACTION;
LET $rt = (SELECT operation_revision, restore_epoch FROM system_state:runtime LIMIT 1);
LET $ob = (SELECT operation_revision, restore_epoch FROM $obrid LIMIT 1);
LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
IF array::len($rt) != 1 OR array::len($ob) != 1 { THROW "OUTBOX_AUTHORITY_UNAVAILABLE"; };
IF (($ob[0].restore_epoch ?? 1) != ($rt[0].restore_epoch ?? 1)) { THROW "OUTBOX_RESTORE_EPOCH_MISMATCH"; };
IF array::len($bl) == 1
   AND (($bl[0].lock_state ?? 'released') IN ['active', 'pending'])
   AND ($bl[0].expires_at ?? NONE) != NONE
   AND $bl[0].expires_at > time::now()
{ THROW "OUTBOX_BACKUP_QUIESCE"; };
LET $maint_state = ($mt[0].state ?? 'unknown');
LET $op_ok = ($maint_state IN ['normal', 'draining'])
  AND (($ob[0].operation_revision ?? 0) <= ($rt[0].operation_revision ?? 0));
IF $op_ok != true { THROW "OUTBOX_OPERATION_AUTHORITY_LOST"; };
LET $claim = (UPDATE $obrid SET lock_owner = $owner, locked_until = $until WHERE processed_at = NONE AND (next_attempt_at = NONE OR next_attempt_at <= time::now()) AND (locked_until = NONE OR locked_until <= time::now()) RETURN AFTER);
LET $claim_len = array::len($claim);
IF $claim_len == 0 { THROW "OUTBOX_NOT_CLAIMED"; };
LET $existing = (SELECT id, published_at, timestamp_utc FROM audit_event WHERE correlation_id = $cid LIMIT 1);
LET $dedup = array::len($existing) > 0;
LET $tail = (SELECT seq, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1);
LET $chain_ok = (($tail[0].seq ?? 0) == $expected_seq) AND (($tail[0].event_hash ?? 'GENESIS') == $expected_prev);
IF $dedup == false AND $chain_ok == false { THROW "OUTBOX_CHAIN_CONFLICT"; };
LET $dedup_published_at = ($existing[0].published_at ?? $existing[0].timestamp_utc ?? time::now());
IF $dedup == true {
    UPDATE $obrid SET correlation_id = $cid, processed_at = time::now(), published_at = $dedup_published_at, event_id = $existing[0].id, lock_owner = NONE, locked_until = NONE, last_error = NONE, next_attempt_at = NONE;
} ELSE {
    CREATE $event_rid CONTENT $event_data;
    UPDATE $obrid SET correlation_id = $cid, processed_at = time::now(), published_at = $published_at, event_id = $event_rid, lock_owner = NONE, locked_until = NONE, last_error = NONE, next_attempt_at = NONE;
};
UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
LET $result_status = IF $dedup == true THEN "dedup" ELSE "published" END;
COMMIT TRANSACTION;
RETURN {status: $result_status};
"""
                result = self._backend.run_transaction(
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
                status_obj = result[0] if result and isinstance(result[0], dict) else {}
                status = str(status_obj.get("status") or "published")
                return "dedup" if status == "dedup" else "published"
            except SurrealTransactionError as exc:
                if exc.has_marker("OUTBOX_NOT_CLAIMED"):
                    return "not_claimed"
                lower_msg = str(exc).lower()
                retryable_conflict = (
                    exc.has_marker("OUTBOX_CHAIN_CONFLICT")
                    or "read or write conflict" in lower_msg
                    or "can be retried" in lower_msg
                )
                if retryable_conflict:
                    if _attempt < 3:
                        # Conflito otimista/colisão de cauda: relê a cauda e tenta novamente
                        # com jitter curto antes de classificar falha definitiva.
                        time.sleep(0.004 * (_attempt + 1) + (uuid4().int % 4000) / 1_000_000)
                        continue
                    self._mark_outbox_failure(outbox_rid, row, str(exc))
                    return "failed"
                self._mark_outbox_failure(outbox_rid, row, str(exc))
                return "failed"
            except Exception as exc:
                self._mark_outbox_failure(outbox_rid, row, f"{type(exc).__name__}: {exc}")
                return "failed"
        self._mark_outbox_failure(
            outbox_rid, row, "OUTBOX_CHAIN_CONFLICT: limite de tentativas de cadeia excedido"
        )
        return "failed"

    def drain_outbox(
        self,
        limit: int = 200,
        *,
        owner: Optional[str] = None,
        stop_requested: Optional[Any] = None,
    ) -> int:
        """Reconcilia eventos pendentes da outbox para ``audit_event`` de forma atômica e idempotente.

        Claim por lease (com validação de backoff), deduplicação por ``correlation_id``,
        verificação da cauda da cadeia e criação/marcação ocorrem na MESMA transação.
        ``stop_requested`` é consultado entre linhas para shutdown cooperativo.
        """
        if self._backend is None:
            return 0
        if self._backup_quiesce_blocks_publication():
            return 0
        owner = owner or f"{os.getpid()}:{uuid4().hex[:8]}"
        # Serializa a publicação da outbox entre processos/reconciliadores. SurrealDB
        # não garante aborto confiável de transações sobrepostas em todos os engines
        # (ex.: memory); sem a trava dois reconciladores poderiam contar a mesma linha
        # como publicada ou disputar a cauda da cadeia. A trava reutiliza a tabela de
        # leases com fencing monotônico; conflito significa que outro reconciliador já
        # está drenando e este ciclo apenas coopera (retorna 0).
        from open_notebook.database.state_store import (
            DistributedLeaseLock,
            DistributedLockConflictError,
        )

        lock_holder = f"audit-outbox:{owner}"
        lease_lock = DistributedLeaseLock(
            backend=self._backend,
            table="backup_lock",
            record_key="outbox_drain",
            holder_field="holder",
            storage_engine=getattr(self._backend, "storage_engine", None),
        )
        try:
            lease = lease_lock.acquire(holder=lock_holder, ttl_seconds=120)
        except DistributedLockConflictError:
            return 0
        except Exception as exc:
            self._outbox_last_reconciliation_error = (
                f"lock outbox: {type(exc).__name__}: {exc}"[:400]
            )
            return 0
        try:
            self._outbox_last_reconciliation_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
            self._outbox_last_reconciliation_error = None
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
            processed = 0
            failed = False
            for row in rows or []:
                if stop_requested is not None and stop_requested():
                    break
                if not isinstance(row, dict):
                    continue
                try:
                    status = self._publish_outbox_row(row, owner)
                    if status in ("published", "dedup"):
                        processed += 1
                    elif status == "not_claimed":
                        # Outra instância reivindicou/excluiu a linha: não é falha de publicação.
                        continue
                    else:
                        failed = True
                except Exception as exc:
                    failed = True
                    self._outbox_last_reconciliation_error = f"{type(exc).__name__}: {exc}"[:400]
            if processed:
                self._outbox_last_published_at = self._outbox_last_reconciliation_at
            if not failed:
                self._outbox_last_reconciliation_error = None
            return processed
        finally:
            try:
                lease_lock.release(
                    holder=lock_holder,
                    owner_token=lease.owner_token,
                    fencing_token=lease.fencing_token,
                )
            except Exception:
                pass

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
                "SELECT published_at FROM audit_outbox WHERE published_at != NONE ORDER BY published_at DESC LIMIT 1;"
            )
            status["pending_count"] = pending
            status["failed_pending_count"] = failed_count
            if oldest and isinstance(oldest[0], dict):
                status["oldest_pending_at"] = oldest[0].get("created_at")
                status["oldest_pending_occurred_at"] = oldest[0].get("occurred_at")
            if last_fail and isinstance(last_fail[0], dict):
                status["last_failure"] = last_fail[0].get("last_error")
                status["last_failure_at"] = last_fail[0].get("occurred_at") or last_fail[0].get("created_at")
            if last_pub and isinstance(last_pub[0], dict) and last_pub[0].get("published_at"):
                status["last_published_at"] = last_pub[0].get("published_at")
            status["publication_state"] = (
                "idle" if pending == 0 else ("degraded" if failed_count > 0 else "pending")
            )
        except Exception as exc:
            status["available"] = False
            status["pending_count"] = None
            status["failed_pending_count"] = None
            status["oldest_pending_at"] = None
            status["oldest_pending_occurred_at"] = None
            status["publication_state"] = "unknown"
            status["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return status

    @staticmethod
    def chain_integrity_status(
        verification: Optional[Dict[str, Any]],
        outbox: Optional[Dict[str, Any]],
        *,
        current_tail: Optional[Dict[str, Any]] = None,
        tail_error: Optional[str] = None,
    ) -> str:
        """Estado canônico P0.4: intact | intact_with_pending | verification_required | compromised | unavailable.

        - ``compromised``: evidência de verificação integral com falha criptográfica/estrutural.
        - ``verification_required``: sem evidência manual ou cauda atual não coberta por ela
          (novos eventos publicados, lacuna, hash de cauda divergente ou evidência legada sem
          ``last_seq``/``tail_hash``).
        - ``intact_with_pending``: evidência válida cobre a cauda atual e há outbox pendente.
        - ``intact``: evidência válida cobre a cauda atual e não há pendências.
        - ``unavailable``: não foi possível consultar outbox/cauda/banco.
        """
        if isinstance(verification, dict) and verification.get("valid") is False:
            return "compromised"
        if tail_error:
            return "unavailable"
        if not isinstance(outbox, dict) or not outbox.get("available"):
            return "unavailable"
        if not isinstance(verification, dict) or "valid" not in verification:
            return "verification_required"
        if current_tail is None:
            return "verification_required"
        if verification.get("last_seq") is None or verification.get("tail_hash") is None:
            return "verification_required"
        try:
            verified_seq = int(verification.get("last_seq") or 0)
            current_seq = int(current_tail.get("last_seq") or 0)
        except (TypeError, ValueError):
            return "verification_required"
        if verified_seq != current_seq:
            return "verification_required"
        if str(verification.get("tail_hash") or "") != str(
            current_tail.get("tail_hash") or ""
        ):
            return "verification_required"
        if verified_seq > 0 and str(verification.get("last_event_id") or "") != str(
            current_tail.get("last_event_id") or ""
        ):
            return "verification_required"
        try:
            pending = int(outbox.get("pending_count") or 0)
        except (TypeError, ValueError):
            return "unavailable"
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
        timestamp_field: str = "timestamp_utc",
    ) -> tuple[str, Dict[str, Any]]:
        """Cláusulas WHERE + params consistentes para query/count/export no SurrealDB.

        ``since``/``until`` são convertidos para ``datetime`` UTC (não strings); ``actor_username``
        casa nome OU ``actor_id``. ``timestamp_field`` restrito a colunas conhecidas.
        """
        ts_field = "occurred_at" if timestamp_field == "occurred_at" else "timestamp_utc"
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
            clauses.append(f"{ts_field} >= $since")
            params["since"] = since_dt
        if until_dt is not None:
            clauses.append(f"{ts_field} <= $until")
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

    def export_snapshot(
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
        limit: int = 50000,
    ) -> Dict[str, Any]:
        """Exportação consistente com fronteira/watermark e pendências no mesmo snapshot.

        No SurrealDB, eventos, total, cauda e pendências da outbox são lidos na MESMA transação;
        a publicação concorrente ocorre antes (incluída) ou depois (fora do boundary declarado).
        """
        reference_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        filters = {
            k: v
            for k, v in {
                "actor_id": actor_id,
                "actor_username": actor_username,
                "action": action,
                "outcome": outcome,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "since": since,
                "until": until,
                "search": search,
            }.items()
            if v
        }
        max_events = max(1, int(limit))
        events: List[AuditEvent] = []
        total = 0
        truncated = False
        pending_in_scope = 0
        pending_total = 0
        boundary_seq = 0
        boundary_event_id: Optional[str] = None
        boundary_tail_hash = "GENESIS"
        if self._backend is None:
            with self._lock:
                snapshot = list(self._events)
            all_filtered = self._filter_events(
                snapshot,
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                since=since,
                until=until,
                search=search,
                order="asc",
            )
            total = len(all_filtered)
            ordered = list(all_filtered if order == "asc" else reversed(all_filtered))
            events = ordered[:max_events]
            truncated = total > len(events)
            if snapshot:
                boundary_seq = int(snapshot[-1].seq)
                boundary_event_id = snapshot[-1].id
                boundary_tail_hash = snapshot[-1].event_hash
            snapshot_kind = "memory_lock"
        else:
            where_events, params = self._persistent_where(
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                since=since,
                until=until,
                search=search,
                timestamp_field="timestamp_utc",
            )
            where_outbox, outbox_params = self._persistent_where(
                actor_id=actor_id,
                actor_username=actor_username,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                since=since,
                until=until,
                search=search,
                timestamp_field="occurred_at",
            )
            params.update(outbox_params)
            outbox_extra = where_outbox.replace(" WHERE ", "", 1) if where_outbox else ""
            if outbox_extra:
                # Classificação conservadora (AUD-30): linhas legadas (payload JSON) podem ter
                # placeholders tipados da migration 37 (''/'success') e pertencer ao escopo
                # filtrado por campos que só existem no payload; contam como pendência relevante.
                legacy_suspect = (
                    "(action = NONE OR action = '' OR resource_type = NONE "
                    "OR resource_type = '' OR outcome = NONE OR outcome = '' "
                    "OR payload != NONE)"
                )
                outbox_where = (
                    f" WHERE processed_at = NONE AND (({outbox_extra}) OR {legacy_suspect})"
                )
            else:
                outbox_where = " WHERE processed_at = NONE"
            order_sql = "ASC" if order == "asc" else "DESC"
            params["lim"] = max_events
            sql = f"""
BEGIN TRANSACTION;
LET $events = (SELECT * FROM audit_event{where_events} ORDER BY seq {order_sql} LIMIT $lim START 0);
LET $total_rows = (SELECT count() AS total FROM audit_event{where_events} GROUP ALL);
LET $tail_rows = (SELECT seq, id, event_hash FROM audit_event ORDER BY seq DESC LIMIT 1);
LET $pending_rows = (SELECT count() AS c FROM audit_outbox{outbox_where} GROUP ALL);
LET $pending_total_rows = (SELECT count() AS c FROM audit_outbox WHERE processed_at = NONE GROUP ALL);
COMMIT TRANSACTION;
RETURN {{events: $events, total_rows: $total_rows, tail_rows: $tail_rows, pending_rows: $pending_rows, pending_total_rows: $pending_total_rows}};
"""
            result = self._backend.run_transaction(sql, params)
            payload = result[0] if result and isinstance(result[0], dict) else {}
            raw_events = payload.get("events") or []
            for row in raw_events:
                if not isinstance(row, dict):
                    continue
                try:
                    events.append(AuditEvent.model_validate(row))
                except Exception as exc:
                    raise ValueError(f"Evento inválido no snapshot de exportação: {exc}") from exc

            def _first_int(rows: Any) -> int:
                if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                    return int(rows[0].get("total") or rows[0].get("c") or 0)
                if isinstance(rows, dict):
                    return int(rows.get("total") or rows.get("c") or 0)
                return 0

            total = _first_int(payload.get("total_rows"))
            pending_in_scope = _first_int(payload.get("pending_rows"))
            pending_total = _first_int(payload.get("pending_total_rows"))
            tail_rows = payload.get("tail_rows") or []
            tail = (
                tail_rows[0]
                if isinstance(tail_rows, list) and tail_rows and isinstance(tail_rows[0], dict)
                else {}
            )
            boundary_seq = int(tail.get("seq") or 0)
            boundary_event_id = tail.get("id")
            boundary_tail_hash = str(tail.get("event_hash") or "GENESIS")
            truncated = total > len(events)
            snapshot_kind = "surreal_transaction"
        complete = (not truncated) and pending_in_scope == 0
        reason = "complete"
        if truncated:
            reason = "truncated_by_limit"
        elif pending_in_scope > 0:
            reason = "pending_outbox_in_scope"
        hash_versions = sorted({int(getattr(e, "hash_version", 1) or 1) for e in events})
        return {
            "events": events,
            "total_matched": total,
            "exported": len(events),
            "truncated": truncated,
            "filters": filters,
            "reference_time": reference_time,
            "consistency": {
                "snapshot": snapshot_kind,
                "complete": complete,
                "reason": reason,
                "truncated": truncated,
                "boundary_seq": boundary_seq,
                "boundary_event_id": boundary_event_id,
                "boundary_tail_hash": boundary_tail_hash,
                "hash_versions": hash_versions,
                "outbox_pending_in_scope": pending_in_scope,
                "outbox_pending_total": pending_total,
            },
            "boundary_seq": boundary_seq,
            "boundary_event_id": boundary_event_id,
            "boundary_tail_hash": boundary_tail_hash,
            "outbox_snapshot": {
                "available": True,
                "pending_count": pending_total,
                "pending_in_scope": pending_in_scope,
                "snapshot": snapshot_kind,
            },
        }


class AuditOutboxReconciler:
    """Reconciliação periódica da outbox, com shutdown cooperativo sem cancelar threads."""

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
        self._stop_thread = threading.Event()
        self.last_run_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.last_published_count: int = 0

    async def run_once(self) -> int:
        try:
            processed = await asyncio.to_thread(
                self.audit.drain_outbox,
                self.batch_limit,
                owner=self.owner,
                stop_requested=self._stop_thread.is_set,
            )
            self.last_run_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
            self.last_published_count = processed
            self.last_error = self.audit._outbox_last_reconciliation_error
            return processed
        except Exception as exc:  # pragma: no cover - falha defensiva
            self.last_error = f"{type(exc).__name__}: {exc}"[:400]
            return 0

    def start(self) -> None:
        if self.audit._backend is None:
            return
        if self._task is not None and not self._task.done():
            return
        self._stop_thread.clear()
        self._stop_event = asyncio.Event()
        self._task = asyncio.get_running_loop().create_task(self._run_forever())

    async def _run_forever(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            await self.run_once()
            if self._stop_event.is_set():
                break
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                continue

    async def stop(self, *, timeout: float = 15.0) -> None:
        """Sinaliza parada e aguarda o ciclo em andamento terminar (sem matar thread de DB)."""
        if self._stop_event is not None:
            self._stop_event.set()
        self._stop_thread.set()
        task = self._task
        if task is None:
            return
        if not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=max(0.1, float(timeout)))
            except asyncio.TimeoutError as exc:
                self.last_error = (
                    "Timeout aguardando drenagem em andamento no shutdown; thread pode concluir "
                    "a operação de banco corrente antes de encerrar."
                )
                raise RuntimeError(self.last_error) from exc
        self._task = None
