"""Camada unificada de persistência em SurrealDB v2 para o BucketOWS.

Quando conectado ao SurrealDB (produção, desenvolvimento, integração e E2E),
todas as mutações escrevem diretamente no banco e todas as consultas leem do banco,
garantindo consistência entre API, worker, transcriber e reinicializações.
"""

from __future__ import annotations

import math
import os
import random
import re
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Generic,
    Iterator,
    List,
    MutableMapping,
    Optional,
    Tuple,
    Type,
    TypeVar,
)
from uuid import uuid4

import websockets
import websockets.sync.client as ws_sync
from loguru import logger
from pydantic import BaseModel
from surrealdb import RecordID, Surreal  # type: ignore
from surrealdb.data.cbor import decode as _cbor_decode  # type: ignore
from surrealdb.data.types.datetime import Datetime as SurrealDatetime  # type: ignore

from open_notebook.database.session_tokens import (
    credential_cache_key,
    get_cached_token,
    invalidate_token,
    store_token,
)

M = TypeVar("M", bound=BaseModel)


def _get_database_url() -> str:
    surreal_url = os.getenv("SURREAL_URL")
    if surreal_url:
        return surreal_url
    address = os.getenv("SURREAL_ADDRESS", "localhost")
    if ":" not in address.rsplit("]", 1)[-1]:
        address = f"{address}:{os.getenv('SURREAL_PORT', '8000')}"
    return f"ws://{address}/rpc"


def _get_database_namespace() -> str:
    return os.getenv("SURREAL_NAMESPACE") or "open_notebook"


def _get_database_name() -> str:
    return os.getenv("SURREAL_DATABASE") or "open_notebook"


def _get_database_password() -> str:
    from open_notebook.security.secrets import load_secret_env

    val = load_secret_env("SURREAL_PASSWORD") or load_secret_env("SURREAL_PASS")
    if val:
        return val
    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    if app_env in ("production", "prod", "staging") and not os.environ.get("PYTEST_CURRENT_TEST"):
        raise RuntimeError("SURREAL_PASSWORD obrigatório em produção/staging.")
    return "root"


def _record_id_to_text(record_id: Any) -> str:
    """Representação textual canônica ``tabela:id`` sem escape ``⟨...⟩`` do SurrealDB.

    O ``str(RecordID)`` do SDK escapa IDs com hífens (``tabela:⟨a-b⟩``), o que quebra o
    round-trip por ``RecordID.parse``/``to_record_id``. O atributo ``id`` preserva o valor bruto.
    """
    table = getattr(record_id, "table_name", None)
    ident = getattr(record_id, "id", None)
    if table is not None and ident is not None:
        return f"{table}:{ident}"
    return str(record_id)


def _parse_record_ids(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _parse_record_ids(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_parse_record_ids(item) for item in obj]
    if isinstance(obj, RecordID):
        return _record_id_to_text(obj)
    return obj

# Campos tipados como record<tabela> em 30.surrealql / 31.surrealql -> tabela destino
RECORD_FIELDS_BY_TABLE: Dict[str, Dict[str, str]] = {
    "user_identity": {"user_id": "user"},
    "user_credential": {"user_id": "user"},
    "user_session": {"user_id": "user"},
    "recovery_token": {"user_id": "user"},
    "api_token": {"service_account_id": "service_account"},
    "library": {"owner_id": "user"},
    "folder": {"library_id": "library", "parent_id": "folder", "owner_id": "user"},
    "document": {"library_id": "library", "folder_id": "folder", "owner_id": "user"},
    "document_version": {
        "document_id": "document",
        "file_object_id": "file_object",
        "created_by": "user",
    },
    "extracted_chunk": {"document_id": "document", "library_id": "library"},
    "transcript": {"document_id": "document"},
    "transcript_segment": {"transcript_id": "transcript", "document_id": "document"},
    "bucket_chat_session": {"owner_id": "user"},
    "bucket_chat_message": {"session_id": "bucket_chat_session"},
}

RECORD_LIST_FIELDS_BY_TABLE: Dict[str, Dict[str, str]] = {
    "user_group": {"member_user_ids": "user"},
}

DATETIME_FIELDS: FrozenSet[str] = frozenset(
    {
        "timestamp_utc",
        "created_at",
        "updated_at",
        "deleted_at",
        "purge_after",
        "expires_at",
        "locked_until",
        "completed_at",
        "last_login_at",
        "password_changed_at",
        "last_activity_at",
        "last_step_up_at",
        "used_at",
        "revoked_at",
        "granted_at",
        "av_scanned_at",
        "lease_until",
        "acquired_at",
        "executed_at",
        "backup_quiesce_until",
        "delete_claim_expires_at",
        "occurred_at",
        "published_at",
        "next_attempt_at",
        "locked_until",
        "processed_at",
    }
)

TABLE_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "user": {
        "email_verified": False,
        "status": "active",
        "is_emergency_admin": False,
        "mfa_enabled": False,
        "recovery_code_hashes": [],
        "permission_epoch": 1,
    },
    "user_credential": {"algorithm": "argon2id"},
    "role": {
        "is_system_role": False,
        "is_protected": False,
        "active": True,
        "permissions": [],
        "applicable_scopes": [],
        "version": 1,
    },
    "library": {"description": "", "kind": "private", "classification": "internal"},
    "file_object": {"quarantine_status": "approved", "ref_count": 1},
    "document": {
        "size_bytes": 0,
        "quarantine_status": "approved",
        "is_favorite": False,
        "inherit_permissions": True,
        "tags": [],
        "version_ids": [],
        "collections": [],
        "is_favorite_by": [],
        "versions": [],
        "version": 1,
        "last_fencing_token": 0,
    },
    "document_version": {
        "size_bytes": 0,
        "mime_type": "application/octet-stream",
        "quarantine_status": "approved",
    },
    "extracted_chunk": {"document_title": "", "classification": "internal", "fencing_token": 0},
    "transcript": {
        "model_name": "Systran/faster-whisper-small",
        "version": 1,
        "fencing_token": 0,
        "note_audio_only": "Transcrição gerada exclusivamente a partir da faixa de áudio.",
        "segments": [],
    },
    "bucket_chat_session": {
        "scope_library_ids": [],
        "scope_folder_ids": [],
        "scope_document_ids": [],
        "mode": "library_only",
        "shared_with_user_ids": [],
    },
    "bucket_chat_message": {"citations": [], "source_document_ids": []},
    "processing_job": {
        "priority": 5,
        "status": "pending",
        "progress_pct": 0.0,
        "attempts": 0,
        "max_attempts": 3,
    },
    "ai_provider_credential": {"is_local": False, "enabled": False, "models": []},
    "backup_record": {
        "backup_id": "",
        "snapshot_id": "",
        "status": "completed",
        "timestamp_utc": "",
        "app_version": "1.0.0",
        "schema_version": 40,
        "key_id": "k1",
        "database_dump_sha256": "",
        "document_count": 0,
        "user_count": 0,
        "encrypted": True,
        "consistent": False,
        "quiesce_coordinated": False,
        "restore_epoch": 1,
    },
    "restore_execution": {
        "sessions_invalidated": 0,
        "tombstones_reapplied": 0,
        "integrity_ok": False,
    },
}

TABLE_NOW_FIELDS: Dict[str, Tuple[str, ...]] = {
    "user": ("created_at",),
    "user_identity": ("created_at",),
    "user_credential": ("created_at", "updated_at"),
    "user_session": ("created_at", "last_activity_at"),
    "role": ("created_at", "updated_at"),
    "library": ("created_at", "updated_at"),
    "folder": ("created_at", "updated_at"),
    "file_object": ("created_at",),
    "document": ("created_at", "updated_at"),
    "document_version": ("created_at",),
    "extracted_chunk": ("created_at",),
    "transcript": ("created_at", "updated_at"),
    "bucket_chat_session": ("created_at", "updated_at"),
    "bucket_chat_message": ("created_at",),
    "backup_record": ("created_at",),
}


def to_record_id(table: str, value: str) -> RecordID:
    """Converte string `<prefix>:<id>` ou `<id>` em `RecordID(table, id)`.

    Rejeita prefixos arbitrários que não correspondam à tabela esperada.
    """
    if ":" in value:
        prefix, _, suffix = value.partition(":")
        expected_prefix = table.rstrip("s")  # user, group, etc.
        if prefix != expected_prefix:
            raise ValueError(f"prefixo '{prefix}' inválido para tabela '{table}'; esperado '{expected_prefix}'")
        return RecordID(table, suffix)
    return RecordID(table, value)


def _canonical_user_id(value: str) -> str:
    """Normaliza ID de usuário para formato canônico `user:<id>`.

    Rejeita prefixos arbitrários que não sejam 'user'.
    """
    if ":" in value:
        prefix, _, suffix = value.partition(":")
        if prefix != "user":
            raise ValueError(f"prefixo '{prefix}' inválido para usuário; esperado 'user'")
        return f"user:{suffix}"
    return f"user:{value}"


def _to_surreal_value(value: Any, *, target_table: Optional[str] = None) -> Any:
    if value is None:
        return None
    if target_table and isinstance(value, str):
        return to_record_id(target_table, value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, set):
        return [_to_surreal_value(v) for v in sorted(value, key=str)]
    if isinstance(value, list):
        return [_to_surreal_value(v) for v in value]
    if isinstance(value, tuple):
        return [_to_surreal_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _to_surreal_value(v) for k, v in value.items()}
    return value


def _coerce_datetime(value: Any) -> Any:
    if value is None or isinstance(value, datetime):
        if isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    if isinstance(value, str) and value.strip():
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return value


def _normalize_from_surreal(obj: Any) -> Any:
    if isinstance(obj, RecordID):
        return _record_id_to_text(obj)
    if isinstance(obj, SurrealDatetime):
        dt = getattr(obj, "dt", None)
        if isinstance(dt, datetime):
            utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        return str(obj)
    if isinstance(obj, datetime):
        utc_dt = obj.astimezone(timezone.utc) if obj.tzinfo else obj.replace(tzinfo=timezone.utc)
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    if isinstance(obj, dict):
        return {k: _normalize_from_surreal(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_from_surreal(i) for i in obj]
    return obj


def _prepare_payload(table: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    rec_fields = RECORD_FIELDS_BY_TABLE.get(table, {})
    rec_list_fields = RECORD_LIST_FIELDS_BY_TABLE.get(table, {})
    clean: Dict[str, Any] = {}
    for k, v in raw.items():
        if k == "id":
            continue
        if k in rec_fields:
            clean[k] = _to_surreal_value(v, target_table=rec_fields[k])
        elif k in rec_list_fields and isinstance(v, (list, set, tuple)):
            clean[k] = [_to_surreal_value(item, target_table=rec_list_fields[k]) for item in v]
        elif k in DATETIME_FIELDS and not (table == "backup_record" and k == "timestamp_utc"):
            clean[k] = _coerce_datetime(v)
        else:
            clean[k] = _to_surreal_value(v)
    for def_k, def_v in TABLE_DEFAULTS.get(table, {}).items():
        if def_k not in clean or clean[def_k] is None:
            clean[def_k] = list(def_v) if isinstance(def_v, list) else def_v
    now_utc = datetime.now(timezone.utc)
    for dt_k in TABLE_NOW_FIELDS.get(table, ()):
        if dt_k not in clean or clean[dt_k] is None:
            clean[dt_k] = now_utc
    return clean


def _is_retryable_db_conflict(exc: Exception, *, retry_already_exists: bool = False) -> bool:
    msg = str(exc).lower()
    if any(app_err in msg for app_err in ("job_ownership_lost", "ref_count_invalid")):
        return False
    tokens = [
        "conflict",
        "can be retried",
        "read or write",
        "transaction",
        "deadlock",
        "serialization",
    ]
    if retry_already_exists:
        tokens.append("already exists")
    return any(tok in msg for tok in tokens)


_SURREAL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SURREAL_ORDER_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\s+(ASC|DESC))?(,\s*[A-Za-z_][A-Za-z0-9_]*(\s+(ASC|DESC))?)*$",
    re.IGNORECASE,
)


def _validate_surreal_ident(value: str, label: str = "identificador") -> str:
    clean = value.strip()
    if not _SURREAL_IDENT_RE.fullmatch(clean):
        raise ValueError(f"{label} SurrealDB inválido: '{value}'.")
    return clean


def _validate_surreal_order_by(clause: str) -> str:
    clean = " ".join(clause.strip().split())
    if not _SURREAL_ORDER_RE.fullmatch(clean):
        raise ValueError(f"Cláusula ORDER BY inválida: '{clause}'.")
    return clean


class SurrealTransactionError(RuntimeError):
    """Erro de transação SurrealDB preservando os marcadores ``THROW`` retornados pelo banco."""

    def __init__(self, messages: List[str]) -> None:
        self.messages = [str(m) for m in (messages or []) if str(m).strip()]
        super().__init__("; ".join(self.messages) or "Falha na transação SurrealDB.")

    def has_marker(self, marker: str) -> bool:
        upper = marker.upper()
        return any(upper in m.upper() for m in self.messages) or upper in str(self).upper()


class DistributedLockConflictError(RuntimeError):
    """Indica conflito, expiração ou perda de exclusividade em trava distribuída."""


class SurrealTransportTimeoutError(TimeoutError):
    """Timeout explícito de conexão ou RPC WebSocket contra o SurrealDB."""

    def __init__(
        self,
        message: str,
        *,
        operation: str = "",
        indeterminate: bool = False,
    ) -> None:
        super().__init__(message)
        self.operation = operation
        self.indeterminate = indeterminate


class SurrealMutationIndeterminateError(SurrealTransportTimeoutError):
    """Timeout após transmissão de mutação/transação ao SurrealDB (resultado no servidor indeterminado)."""

    def __init__(self, message: str, *, operation: str = "query") -> None:
        super().__init__(message, operation=operation, indeterminate=True)


class SurrealTransportAbortedError(ConnectionError):
    """Conexão WebSocket SurrealDB abortada explicitamente sem aguardar fila travada."""


DEFAULT_SURREAL_CONNECT_TIMEOUT_SECONDS = 10.0
DEFAULT_SURREAL_RPC_TIMEOUT_SECONDS = 30.0
DEFAULT_SURREAL_HEARTBEAT_TIMEOUT_SECONDS = 5.0
DEFAULT_SURREAL_BACKUP_COORD_TIMEOUT_SECONDS = 5.0

_SURREAL_RPC_TIMEOUT_OVERRIDE: ContextVar[Optional[float]] = ContextVar(
    "bucketows_surreal_rpc_timeout", default=None
)
_SURREAL_OP_TOKEN: ContextVar[Optional[str]] = ContextVar(
    "bucketows_surreal_op_token", default=None
)


def _validate_positive_timeout(value: float, name: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0:
        raise ValueError(f"{name} deve ser um número positivo e finito; recebido={value!r}.")
    return parsed


def _parse_timeout_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return _validate_positive_timeout(float(raw.strip()), name)


def get_surreal_connect_timeout() -> float:
    return _parse_timeout_env(
        "SURREAL_CONNECT_TIMEOUT_SECONDS", DEFAULT_SURREAL_CONNECT_TIMEOUT_SECONDS
    )


def get_surreal_rpc_timeout() -> float:
    return _parse_timeout_env(
        "SURREAL_RPC_TIMEOUT_SECONDS", DEFAULT_SURREAL_RPC_TIMEOUT_SECONDS
    )


def get_surreal_heartbeat_timeout() -> float:
    rpc_default = min(DEFAULT_SURREAL_HEARTBEAT_TIMEOUT_SECONDS, get_surreal_rpc_timeout())
    return _parse_timeout_env("SURREAL_HEARTBEAT_TIMEOUT_SECONDS", rpc_default)


def get_surreal_backup_coord_timeout() -> float:
    rpc_default = min(
        DEFAULT_SURREAL_BACKUP_COORD_TIMEOUT_SECONDS, get_surreal_rpc_timeout()
    )
    return _parse_timeout_env("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", rpc_default)


class RagClaimAuthorityLostError(RuntimeError):
    """Autoridade do claim `rag_index_cleaning` perdida ou expirada durante remoção paginada."""


class DistributedLockOwnershipError(PermissionError):
    """Indica tentativa de operação de trava por proprietário ou fence inválido."""


@dataclass(frozen=True)
class DistributedLockResult:
    holder: str
    owner_token: str
    fencing_token: int
    version: int
    expires_at: datetime


def validate_single_record(
    rows: Any,
    *,
    expected_id: Optional[str] = None,
    required_fields: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Valida estritamente retorno de consulta singleton (nunca aceita lista vazia, múltipla ou nula)."""
    if not isinstance(rows, list) or len(rows) != 1:
        return None
    row = rows[0]
    if not isinstance(row, dict):
        return None
    if expected_id is not None and str(row.get("id", "")) != expected_id:
        return None
    if required_fields:
        for k, v in required_fields.items():
            if row.get(k) != v:
                return None
    return row


def _parse_utc_dt(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    dt = (
        datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if not isinstance(raw, datetime)
        else raw
    )
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class SurrealBackend:
    """Cliente síncrono seguro para SurrealDB v2 com coerção SCHEMAFULL e operações atômicas."""

    def __init__(
        self,
        *,
        url: Optional[str] = None,
        namespace: Optional[str] = None,
        database: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        auth_scope: Optional[str] = None,
        storage_engine: Optional[str] = None,
        connect_timeout: Optional[float] = None,
        rpc_timeout: Optional[float] = None,
    ) -> None:
        self.url = url or _get_database_url()
        self.namespace = namespace or _get_database_namespace()
        self.database = database or _get_database_name()
        self.username = username or os.environ.get("SURREAL_USER", "bucketows_app")
        self.password = password or _get_database_password()
        self.auth_scope = (auth_scope or os.environ.get("SURREAL_AUTH_SCOPE", "auto")).strip().lower()
        self.connect_timeout = (
            _validate_positive_timeout(connect_timeout, "connect_timeout")
            if connect_timeout is not None
            else get_surreal_connect_timeout()
        )
        self.rpc_timeout = (
            _validate_positive_timeout(rpc_timeout, "rpc_timeout")
            if rpc_timeout is not None
            else get_surreal_rpc_timeout()
        )
        raw_engine = (
            storage_engine
            if storage_engine is not None
            else os.environ.get("SURREAL_STORAGE_ENGINE", "")
        ).strip().lower()
        if raw_engine in ("mem", "memory") or self.url.lower().startswith(("mem://", "memory")):
            self.storage_engine = "memory"
        elif raw_engine:
            self.storage_engine = raw_engine
        else:
            self.storage_engine = "rocksdb"
        self._lock = threading.RLock()
        self._socket_ref_lock = threading.Lock()
        self._conn_usage_local = threading.local()
        self._aborted = threading.Event()
        self._conn_generation = 0
        self._conn: Any = None
        self._connecting_conns: Dict[int, Tuple[Any, Optional[str]]] = {}
        self._active_op_token: Optional[str] = None
        self._live_op_tokens: Dict[str, int] = {}
        self._aborted_op_tokens: set[str] = set()

    def _is_op_or_backend_aborted(self, op_token: Optional[str] = None) -> bool:
        tok = _SURREAL_OP_TOKEN.get() if op_token is None else op_token
        with self._socket_ref_lock:
            return self._aborted.is_set() or (
                tok is not None and tok in self._aborted_op_tokens
            )

    @property
    def is_memory_engine(self) -> bool:
        return self.storage_engine == "memory"

    def is_aborted(self) -> bool:
        return self._aborted.is_set()

    def effective_rpc_timeout(self) -> float:
        override = _SURREAL_RPC_TIMEOUT_OVERRIDE.get()
        if override is not None:
            return override
        return self.rpc_timeout

    @contextmanager
    def timeout_scope(self, seconds: float) -> Iterator[None]:
        """Sobrescreve o timeout RPC por thread/coroutine sem vazar entre chamadores."""
        validated = _validate_positive_timeout(seconds, "timeout")
        token = _SURREAL_RPC_TIMEOUT_OVERRIDE.set(validated)
        try:
            yield
        finally:
            _SURREAL_RPC_TIMEOUT_OVERRIDE.reset(token)

    def open_independent_backend(
        self,
        *,
        rpc_timeout: Optional[float] = None,
        connect_timeout: Optional[float] = None,
    ) -> "SurrealBackend":
        """Cria instância independente de SurrealBackend com `_lock` e conexão WebSocket próprios.

        Reutiliza o cache de JWT em `session_tokens` (sem novo SIGNIN Argon2) e deve ser
        encerrada explicitamente via `abort_connection(permanent=True)` ao final do uso.
        """
        return SurrealBackend(
            url=self.url,
            namespace=self.namespace,
            database=self.database,
            username=self.username,
            password=self.password,
            auth_scope=self.auth_scope,
            storage_engine=self.storage_engine,
            connect_timeout=(
                connect_timeout if connect_timeout is not None else self.connect_timeout
            ),
            rpc_timeout=rpc_timeout if rpc_timeout is not None else self.rpc_timeout,
        )

    @staticmethod
    def _close_ws_transport_obj(sock: Any) -> None:
        """Fecha objeto WebSocket subjacente fora de seção crítica sem handshake bloqueante."""
        if sock is None:
            return
        close_sock_fn = getattr(sock, "close_socket", None)
        if callable(close_sock_fn):
            try:
                close_sock_fn()
                return
            except Exception:
                pass
        raw_sock = getattr(sock, "socket", None)
        if raw_sock is not None:
            try:
                import socket as _stdlib_socket

                raw_sock.shutdown(_stdlib_socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                raw_sock.close()
            except Exception:
                pass
        else:
            try:
                sock.close()
            except Exception:
                pass

    @classmethod
    def _hard_close_ws_socket(cls, conn: Any, *, expected_sock: Any = None) -> None:
        """Fecha o socket subjacente imediatamente sem aguardar handshake close nem adquirir locks de I/O."""
        if conn is None:
            return
        sock = getattr(conn, "socket", None)
        if sock is None:
            if expected_sock is None:
                try:
                    conn.close()
                except Exception:
                    pass
            return
        if expected_sock is not None and sock is not expected_sock:
            return
        try:
            conn.socket = None
        except Exception:
            pass
        cls._close_ws_transport_obj(sock)

    def _discard_conn_on_error(self, *, expected_conn: Any = None) -> None:
        with self._socket_ref_lock:
            cur = self._conn
            if cur is None:
                return
            if expected_conn is not None and cur is not expected_conn:
                return
            self._conn = None
            self._conn_generation += 1
        self._hard_close_ws_socket(cur)

    def abort_connection(
        self,
        *,
        permanent: bool = False,
        expected_conn: Any = None,
        expected_op_token: Optional[str] = None,
    ) -> bool:
        """Aborta a conexão ativa (e conexões em estabelecimento) sem bloquear em `self._lock`.

        Quando ``expected_conn`` e/ou ``expected_op_token`` são informados, só encerra
        conexões que ainda pertençam exatamente à instância/operação esperada, evitando
        interromper requisições concorrentes que reutilizaram o backend compartilhado.
        """
        connecting_to_abort: List[Any] = []
        op_marked_aborted = False
        with self._socket_ref_lock:
            if permanent:
                self._aborted.set()
                connecting_to_abort.extend(
                    entry_db for entry_db, _tok in self._connecting_conns.values()
                )
                self._connecting_conns.clear()
            elif expected_op_token is not None:
                connecting_hit = False
                for cid, (entry_db, entry_tok) in list(self._connecting_conns.items()):
                    if entry_tok == expected_op_token:
                        connecting_to_abort.append(entry_db)
                        self._connecting_conns.pop(cid, None)
                        connecting_hit = True
                active_hit = self._active_op_token == expected_op_token
                live_hit = expected_op_token in self._live_op_tokens
                if connecting_hit or active_hit or live_hit:
                    if len(self._aborted_op_tokens) >= 256:
                        self._aborted_op_tokens.clear()
                    self._aborted_op_tokens.add(expected_op_token)
                    op_marked_aborted = True

            conn = self._conn
            matches = True
            if expected_conn is not None and conn is not expected_conn:
                matches = False
            if expected_op_token is not None and self._active_op_token != expected_op_token:
                matches = False
            if matches:
                self._conn = None
                self._conn_generation += 1
            else:
                conn = None

        for c_db in connecting_to_abort:
            self._hard_close_ws_socket(c_db)
        if conn is not None:
            self._hard_close_ws_socket(conn)
        return (
            conn is not None
            or bool(connecting_to_abort)
            or op_marked_aborted
            or (expected_conn is None and expected_op_token is None)
        )

    @contextmanager
    def operation_scope(self, op_token: Optional[str] = None) -> Iterator[str]:
        """Associa token único de operação à thread/corrotina atual para fencing de abort."""
        tok = op_token or f"op:{uuid4().hex}"
        with self._socket_ref_lock:
            self._live_op_tokens[tok] = self._live_op_tokens.get(tok, 0) + 1
        ctx_tok = _SURREAL_OP_TOKEN.set(tok)
        try:
            yield tok
        finally:
            _SURREAL_OP_TOKEN.reset(ctx_tok)
            with self._socket_ref_lock:
                remaining = self._live_op_tokens.get(tok, 1) - 1
                if remaining <= 0:
                    self._live_op_tokens.pop(tok, None)
                    self._aborted_op_tokens.discard(tok)
                else:
                    self._live_op_tokens[tok] = remaining

    @contextmanager
    def track_connection_usage(self, bucket: List[Any]) -> Iterator[None]:
        """Registra na thread atual as conexões internas usadas dentro do bloco."""
        previous = getattr(self._conn_usage_local, "bucket", None)
        self._conn_usage_local.bucket = bucket
        try:
            yield
        finally:
            self._conn_usage_local.bucket = previous

    def _install_bounded_transport(self, db: Any) -> Any:
        """Instala limites finitos de conexão/envio/recepção no cliente WS 1.0.8 sem alterar semântica RPC."""
        if not (
            hasattr(db, "raw_url")
            and hasattr(db, "_lock")
            and hasattr(db, "check_response_for_error")
            and hasattr(db, "_send")
        ):
            return db

        backend_ref = self

        def _bounded_send(
            message: Any, process: str, bypass: bool = False
        ) -> Dict[str, Any]:
            if backend_ref._is_op_or_backend_aborted():
                raise SurrealTransportAbortedError(
                    f"Operação SurrealDB '{process}' recusada: conexão ou operação abortada."
                )
            rpc_budget = backend_ref.effective_rpc_timeout()
            conn_budget = backend_ref.connect_timeout
            deadline = time.monotonic() + rpc_budget
            with db._lock:
                usage_bucket = getattr(backend_ref._conn_usage_local, "bucket", None)
                if usage_bucket is not None and not any(
                    existing is db for existing in usage_bucket
                ):
                    usage_bucket.append(db)
                if backend_ref._is_op_or_backend_aborted():
                    backend_ref._hard_close_ws_socket(db)
                    raise SurrealTransportAbortedError(
                        f"Operação SurrealDB '{process}' abortada antes do envio."
                    )
                if db.socket is None:
                    open_rem = min(conn_budget, max(0.05, deadline - time.monotonic()))
                    try:
                        ws_conn = ws_sync.connect(
                            db.raw_url,
                            max_size=None,
                            subprotocols=[websockets.Subprotocol("cbor")],
                            open_timeout=open_rem,
                            close_timeout=min(1.0, open_rem),
                        )
                    except TimeoutError as exc:
                        backend_ref._hard_close_ws_socket(db)
                        raise SurrealTransportTimeoutError(
                            f"Timeout ao conectar WebSocket SurrealDB ({process}) após {open_rem:.2f}s.",
                            operation=process,
                            indeterminate=False,
                        ) from exc
                    except (websockets.exceptions.WebSocketException, OSError) as exc:
                        backend_ref._hard_close_ws_socket(db)
                        if backend_ref._is_op_or_backend_aborted():
                            raise SurrealTransportAbortedError(
                                f"Conexão SurrealDB abortada durante '{process}'."
                            ) from exc
                        raise
                    op_token = _SURREAL_OP_TOKEN.get()
                    with backend_ref._socket_ref_lock:
                        op_aborted = backend_ref._aborted.is_set() or (
                            op_token is not None and op_token in backend_ref._aborted_op_tokens
                        )
                        if not op_aborted:
                            db.socket = ws_conn
                    if op_aborted:
                        backend_ref._close_ws_transport_obj(ws_conn)
                        raise SurrealTransportAbortedError(
                            f"Conexão SurrealDB abortada imediatamente após handshake ('{process}')."
                        )

                sock = db.socket
                if sock is None:
                    raise SurrealTransportAbortedError(
                        f"Socket WebSocket SurrealDB indisponível durante '{process}'."
                    )
                rem_before_send = deadline - time.monotonic()
                if rem_before_send <= 0:
                    backend_ref._hard_close_ws_socket(db, expected_sock=sock)
                    backend_ref._discard_conn_on_error(expected_conn=db)
                    raise SurrealTransportTimeoutError(
                        f"Tempo limite RPC SurrealDB esgotado antes de transmitir '{process}' ({rpc_budget:.2f}s).",
                        operation=process,
                        indeterminate=False,
                    )
                sent_to_wire = False
                send_attempted = False
                send_timeout = threading.Event()
                send_state_lock = threading.Lock()
                send_finished = False

                def _expire_send() -> None:
                    nonlocal send_finished
                    with send_state_lock:
                        if send_finished:
                            return
                        send_timeout.set()
                    backend_ref._hard_close_ws_socket(db, expected_sock=sock)

                send_timer = threading.Timer(
                    max(0.001, rem_before_send), _expire_send
                )
                send_timer.daemon = True
                send_timer.start()
                try:
                    try:
                        send_attempted = True
                        sock.send(message.WS_CBOR_DESCRIPTOR)
                        sent_to_wire = True
                    finally:
                        with send_state_lock:
                            send_finished = True
                        send_timer.cancel()
                    if send_timeout.is_set():
                        raise TimeoutError("Deadline RPC excedido durante a transmissão.")
                    rem_after_send = deadline - time.monotonic()
                    if send_timeout.is_set() or rem_after_send <= 0:
                        raise TimeoutError("Deadline RPC excedido durante/após transmissão.")
                    try:
                        data = sock.recv(timeout=rem_after_send)
                    except TypeError:
                        data = sock.recv()
                except TimeoutError as exc:
                    backend_ref._hard_close_ws_socket(db, expected_sock=sock)
                    backend_ref._discard_conn_on_error(expected_conn=db)
                    possibly_sent = bool(sent_to_wire or send_attempted or send_timeout.is_set())
                    if possibly_sent and process == "query":
                        raise SurrealMutationIndeterminateError(
                            f"Timeout SurrealDB após envio da operação '{process}' ({rpc_budget:.2f}s); estado no servidor é indeterminado.",
                            operation=process,
                        ) from exc
                    raise SurrealTransportTimeoutError(
                        f"Timeout SurrealDB durante '{process}' ({rpc_budget:.2f}s).",
                        operation=process,
                        indeterminate=possibly_sent,
                    ) from exc
                except (websockets.exceptions.WebSocketException, OSError) as exc:
                    backend_ref._hard_close_ws_socket(db, expected_sock=sock)
                    backend_ref._discard_conn_on_error(expected_conn=db)
                    if send_timeout.is_set():
                        if process == "query":
                            raise SurrealMutationIndeterminateError(
                                f"Timeout SurrealDB durante envio da operação '{process}' ({rpc_budget:.2f}s); estado no servidor é indeterminado.",
                                operation=process,
                            ) from exc
                        raise SurrealTransportTimeoutError(
                            f"Timeout SurrealDB durante envio de '{process}' ({rpc_budget:.2f}s).",
                            operation=process,
                            indeterminate=True,
                        ) from exc
                    if backend_ref._is_op_or_backend_aborted():
                        raise SurrealTransportAbortedError(
                            f"Conexão SurrealDB abortada durante '{process}'."
                        ) from exc
                    raise

                response = _cbor_decode(
                    data if isinstance(data, bytes) else data.encode()
                )
                response_id = response.get("id")
                if response_id is not None and response_id != message.id:
                    backend_ref._hard_close_ws_socket(db, expected_sock=sock)
                    backend_ref._discard_conn_on_error(expected_conn=db)
                    raise RuntimeError(
                        f"Response ID mismatch: expected {message.id}, got {response_id}."
                    )
                if bypass is False:
                    db.check_response_for_error(response, process)
                return response

        db._send = _bounded_send
        return db

    def _connect(self) -> Any:
        op_token = _SURREAL_OP_TOKEN.get()
        db = self._install_bounded_transport(Surreal(self.url))
        conn_key = id(db)
        with self._socket_ref_lock:
            if self._aborted.is_set() or (
                op_token is not None and op_token in self._aborted_op_tokens
            ):
                raise SurrealTransportAbortedError(
                    "Instância ou operação SurrealBackend já foi abortada e não aceita novas conexões."
                )
            self._connecting_conns[conn_key] = (db, op_token)

        def _cache_key(scope: str):
            return credential_cache_key(
                url=self.url,
                username=self.username,
                password=self.password,
                scope=scope,
            )

        def _authenticate_cached(key) -> bool:
            token = get_cached_token(key)
            if not token:
                return False
            try:
                db.authenticate(token)
            except Exception:
                invalidate_token(key, token)
                raise
            return True

        try:
            if self.auth_scope == "root":
                root_key = _cache_key("root")
                if not _authenticate_cached(root_key):
                    token = db.signin({"username": self.username, "password": self.password})
                    if token:
                        store_token(root_key, token)
            elif self.auth_scope == "database":
                db_key = _cache_key(f"db:{self.namespace}:{self.database}")
                if not _authenticate_cached(db_key):
                    token = db.signin(
                        {
                            "username": self.username,
                            "password": self.password,
                            "namespace": self.namespace,
                            "database": self.database,
                        }
                    )
                    if token:
                        store_token(db_key, token)
            else:
                db_key = _cache_key(f"db:{self.namespace}:{self.database}")
                root_key = _cache_key("root")
                # Modo auto: nunca aceita JWT root em cache antes de tentar o escopo de banco.
                cached_token = get_cached_token(db_key)
                if cached_token is not None:
                    try:
                        db.authenticate(cached_token)
                    except Exception:
                        invalidate_token(db_key, cached_token)
                        raise
                else:
                    try:
                        token = db.signin(
                            {
                                "username": self.username,
                                "password": self.password,
                                "namespace": self.namespace,
                                "database": self.database,
                            }
                        )
                        if token:
                            store_token(db_key, token)
                    except Exception as exc:
                        msg = str(exc).lower()
                        if "authentication" in msg or "namespace" in msg:
                            cached_root = get_cached_token(root_key)
                            if cached_root is not None:
                                try:
                                    db.authenticate(cached_root)
                                except Exception:
                                    invalidate_token(root_key, cached_root)
                                    raise
                            else:
                                token = db.signin(
                                    {"username": self.username, "password": self.password}
                                )
                                if token:
                                    store_token(root_key, token)
                        else:
                            raise
            db.use(self.namespace, self.database)
            with self._socket_ref_lock:
                op_aborted = self._aborted.is_set() or (
                    op_token is not None and op_token in self._aborted_op_tokens
                )
            if op_aborted:
                raise SurrealTransportAbortedError(
                    "Conexão SurrealDB abortada durante estabelecimento da sessão."
                )
            return db
        except BaseException:
            self._hard_close_ws_socket(db)
            raise
        finally:
            with self._socket_ref_lock:
                self._connecting_conns.pop(conn_key, None)

    def _get_conn(self) -> Any:
        cur_op_tok = _SURREAL_OP_TOKEN.get()
        with self._socket_ref_lock:
            if self._aborted.is_set() or (
                cur_op_tok is not None and cur_op_tok in self._aborted_op_tokens
            ):
                raise SurrealTransportAbortedError(
                    "Conexão SurrealDB abortada durante estabelecimento da sessão."
                )
            existing = self._conn
        if existing is not None:
            return existing
        new_conn = self._connect()
        with self._socket_ref_lock:
            op_aborted = self._aborted.is_set() or (
                cur_op_tok is not None and cur_op_tok in self._aborted_op_tokens
            )
            if not op_aborted and self._conn is None:
                self._conn = new_conn
                return new_conn
            chosen = None if op_aborted else self._conn
        self._hard_close_ws_socket(new_conn)
        if chosen is None:
            raise SurrealTransportAbortedError(
                "Conexão SurrealDB abortada durante estabelecimento da sessão."
            )
        return chosen

    def reset_connection(self) -> None:
        with self._lock:
            with self._socket_ref_lock:
                conn = self._conn
                self._conn = None
                self._conn_generation += 1
            if conn is not None:
                self._hard_close_ws_socket(conn)

    def query(
        self,
        sql: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        idempotent: bool = False,
        timeout: Optional[float] = None,
    ) -> List[Any]:
        if timeout is not None:
            with self.timeout_scope(timeout):
                return self.query(sql, params, idempotent=idempotent)
        is_read_only = sql.lstrip().upper().startswith(("SELECT", "RETURN", "INFO"))
        with self._lock:
            for attempt in range(2):
                cur_op_tok = _SURREAL_OP_TOKEN.get()
                with self._socket_ref_lock:
                    if self._aborted.is_set() or (
                        cur_op_tok is not None and cur_op_tok in self._aborted_op_tokens
                    ):
                        raise SurrealTransportAbortedError(
                            "Instância ou operação SurrealBackend abortada; consulta recusada."
                        )
                    self._active_op_token = cur_op_tok
                conn: Any = None
                try:
                    conn = self._get_conn()
                    res = conn.query(sql, params or {})
                    if res is None:
                        return []
                    if isinstance(res, str):
                        raise RuntimeError(res)
                    normalized = _normalize_from_surreal(_parse_record_ids(res))
                    if isinstance(normalized, dict):
                        if normalized.get("status") == "ERR":
                            raise RuntimeError(str(normalized.get("result") or normalized))
                        return [normalized]
                    if isinstance(normalized, list):
                        clean_rows: List[Any] = []
                        for item in normalized:
                            if item is None:
                                continue
                            if isinstance(item, dict) and item.get("status") == "ERR":
                                raise RuntimeError(str(item.get("result") or item))
                            clean_rows.append(item)
                        return clean_rows
                    return [normalized]
                except SurrealTransportAbortedError:
                    self._discard_conn_on_error(expected_conn=conn)
                    raise
                except Exception as exc:
                    msg_lower = str(exc).lower()
                    is_conn_err = isinstance(
                        exc,
                        (TimeoutError, ConnectionError, websockets.exceptions.WebSocketException, OSError),
                    ) or any(
                        tok in msg_lower
                        for tok in ("closed", "broken pipe", "connection", "eof", "timeout", "timed out")
                    )
                    if is_conn_err:
                        self._discard_conn_on_error(expected_conn=conn)
                        with self._socket_ref_lock:
                            op_aborted = self._aborted.is_set() or (
                                cur_op_tok is not None
                                and cur_op_tok in self._aborted_op_tokens
                            )
                        if op_aborted:
                            raise SurrealTransportAbortedError(
                                "Operação ou conexão SurrealBackend abortada durante consulta."
                            ) from exc
                        if isinstance(exc, SurrealMutationIndeterminateError) and not (
                            is_read_only or idempotent
                        ):
                            raise
                        if (
                            attempt == 0
                            and (is_read_only or idempotent)
                            and not op_aborted
                        ):
                            logger.warning("Reconectando ao SurrealDB após erro transitório: {}", exc)
                            continue
                    raise
                finally:
                    with self._socket_ref_lock:
                        if self._active_op_token == cur_op_tok:
                            self._active_op_token = None
            return []

    def run_transaction(
        self,
        sql: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> List[Any]:
        """Executa um script transacional SEM retentativas automáticas.

        Usa ``query_raw`` para inspecionar todas as entradas de resposta e preservar os
        marcadores ``THROW`` (ex.: ``GROUP_VERSION_CONFLICT``). Transações condicionais
        nunca são repetidas com autorização/versão obsoletas (FIX-002).
        """
        if timeout is not None:
            with self.timeout_scope(timeout):
                return self.run_transaction(sql, params)
        with self._lock:
            cur_op_tok = _SURREAL_OP_TOKEN.get()
            with self._socket_ref_lock:
                if self._aborted.is_set() or (
                    cur_op_tok is not None and cur_op_tok in self._aborted_op_tokens
                ):
                    raise SurrealTransportAbortedError(
                        "Instância ou operação SurrealBackend abortada; transação recusada."
                    )
                self._active_op_token = cur_op_tok
            conn: Any = None
            try:
                conn = self._get_conn()
                raw = conn.query_raw(sql, params or {})
            except Exception as exc:
                msg = str(exc).lower()
                if isinstance(
                    exc,
                    (TimeoutError, ConnectionError, websockets.exceptions.WebSocketException, OSError),
                ) or any(
                    tok in msg
                    for tok in ("closed", "broken pipe", "connection", "eof", "timeout", "timed out", "abort")
                ):
                    self._discard_conn_on_error(expected_conn=conn)
                raise
            finally:
                with self._socket_ref_lock:
                    if self._active_op_token == cur_op_tok:
                        self._active_op_token = None
            if isinstance(raw, str):
                raise SurrealTransactionError([raw])
            if isinstance(raw, dict):
                if "error" in raw and "result" not in raw:
                    err_obj = raw.get("error")
                    err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
                    raise SurrealTransactionError([str(err_msg or err_obj)])
                entries = raw.get("result")
            elif isinstance(raw, list):
                entries = raw
            else:
                entries = None
            if not isinstance(entries, list):
                raise SurrealTransactionError(
                    [f"Resposta inesperada do SurrealDB: {type(raw).__name__}"]
                )
            errors = [
                str(e.get("result"))
                for e in entries
                if isinstance(e, dict) and str(e.get("status") or "").upper() != "OK"
            ]
            if errors:
                raise SurrealTransactionError(errors)
            result_values = [
                e.get("result") for e in entries if isinstance(e, dict)
            ]
            if not result_values:
                return []
            value = (
                result_values[0]
                if len(result_values) == 1
                else next((v for v in reversed(result_values) if v is not None), None)
            )
            normalized = _normalize_from_surreal(_parse_record_ids(value))
            if normalized is None:
                return []
            if isinstance(normalized, dict):
                if normalized.get("status") == "ERR":
                    raise SurrealTransactionError([str(normalized.get("result") or normalized)])
                return [normalized]
            if isinstance(normalized, list):
                return normalized
            return [normalized]

    def query_with_retry(
        self,
        sql: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        max_retries: int = 12,
        retry_already_exists: bool = False,
        idempotent: bool = False,
    ) -> List[Any]:
        """Executa consulta com retentativas limitadas para conflitos abortados antes do commit."""
        last_exc: Optional[Exception] = None
        attempts = max(1, max_retries)
        for attempt in range(attempts):
            try:
                return self.query(sql, params, idempotent=idempotent)
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < attempts and _is_retryable_db_conflict(
                    exc, retry_already_exists=retry_already_exists
                ):
                    base_delay = min(0.05, 0.004 * (attempt + 1))
                    time.sleep(base_delay + random.uniform(0.0, 0.012))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def health_check(self) -> bool:
        try:
            res = self.query("RETURN 1;")
            return bool(res)
        except Exception:
            return False

    def upsert_model(self, table: str, record_id: str, model: BaseModel) -> None:
        raw = model.model_dump(mode="python")
        clean = _prepare_payload(table, raw)
        rid = to_record_id(table, record_id)
        # CONTENT substitui o registro inteiro com o snapshot do chamador. Repetir esse
        # UPSERT após conflito/resposta perdida pode sobrescrever alterações concorrentes
        # mais recentes com dados desatualizados; escritas de atualização concorrentes
        # devem usar transações/CAS específicos (ex.: upload de novas versões).
        self.query("UPSERT $rid CONTENT $data;", {"rid": rid, "data": clean})

    def patch_fields(
        self,
        table: str,
        record_id: str,
        updates: Dict[str, Any],
        *,
        where: Optional[str] = None,
        extra_params: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Atualiza campos específicos atomicamente via MERGE sem sobrescrever o documento inteiro."""
        rec_fields = RECORD_FIELDS_BY_TABLE.get(table, {})
        rec_list_fields = RECORD_LIST_FIELDS_BY_TABLE.get(table, {})
        patch_payload: Dict[str, Any] = {}
        for k, v in updates.items():
            if k == "id":
                continue
            if k in rec_fields:
                patch_payload[k] = _to_surreal_value(v, target_table=rec_fields[k])
            elif k in rec_list_fields and isinstance(v, (list, set, tuple)):
                patch_payload[k] = [_to_surreal_value(item, target_table=rec_list_fields[k]) for item in v]
            elif k in DATETIME_FIELDS:
                patch_payload[k] = _coerce_datetime(v)
            else:
                patch_payload[k] = _to_surreal_value(v)

        rid = to_record_id(table, record_id)
        params: Dict[str, Any] = {"rid": rid, "patch": patch_payload}
        if extra_params:
            params.update(extra_params)
        where_clause = f" WHERE {where}" if where else ""
        rows = self.query(
            f"UPDATE $rid MERGE $patch{where_clause} RETURN AFTER;",
            params,
        )
        return rows[0] if rows else None

    def get_by_id(self, record_id: str, *, table: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if table:
            rid = to_record_id(table, record_id)
        elif ":" in record_id:
            rid = RecordID.parse(record_id)
        else:
            return None
        rows = self.query("SELECT * FROM $rid;", {"rid": rid})
        return rows[0] if rows else None

    def find_one(
        self,
        table: str,
        field: str,
        value: Any,
        *,
        target_table: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        safe_table = _validate_surreal_ident(table, "tabela")
        safe_field = _validate_surreal_ident(field, "campo")
        val = _to_surreal_value(value, target_table=target_table)
        rows = self.query(
            f"SELECT * FROM {safe_table} WHERE {safe_field} = $val LIMIT 1;",
            {"val": val},
        )
        return rows[0] if rows else None

    def list_table(self, table: str, order_by: Optional[str] = None) -> List[Dict[str, Any]]:
        safe_table = _validate_surreal_ident(table, "tabela")
        clause = f" ORDER BY {_validate_surreal_order_by(order_by)}" if order_by else ""
        return self.query(f"SELECT * FROM {safe_table}{clause};")

    def delete_by_id(self, record_id: str, *, table: Optional[str] = None) -> bool:
        if table:
            rid = to_record_id(table, record_id)
        elif ":" in record_id:
            rid = RecordID.parse(record_id)
        else:
            return False
        rows = self.query("DELETE $rid RETURN BEFORE;", {"rid": rid})
        return len(rows) > 0

    def delete_where(
        self,
        table: str,
        field: str,
        value: Any,
        *,
        target_table: Optional[str] = None,
        batch_size: Optional[int] = None,
        before_batch: Optional[Callable[[], None]] = None,
        claim_guard: Optional[Dict[str, Any]] = None,
    ) -> int:
        safe_table = _validate_surreal_ident(table, "tabela")
        safe_field = _validate_surreal_ident(field, "campo")
        val = _to_surreal_value(value, target_table=target_table)
        if batch_size is None and before_batch is None and claim_guard is None:
            rows = self.query(
                f"DELETE FROM {safe_table} WHERE {safe_field} = $val RETURN BEFORE;",
                {"val": val},
            )
            return len(rows)

        limit = max(1, int(batch_size or 200))
        total_deleted = 0
        while True:
            if before_batch is not None:
                before_batch()
            params: Dict[str, Any] = {"val": val, "batch_limit": limit}
            guard_sql = ""
            if claim_guard is not None:
                lease_secs = max(5, int(claim_guard.get("lease_seconds") or 60))
                params["claim_rid"] = claim_guard["rid"]
                params["claim_key"] = str(claim_guard["rkey"])
                params["claim_owner"] = str(claim_guard["ctok"])
                guard_sql = (
                    f"LET $candidate_exp = time::now() + {lease_secs}s;\n"
                    "LET $claim = (\n"
                    "    UPDATE $claim_rid SET\n"
                    "        finished_at = IF finished_at > $candidate_exp THEN finished_at ELSE $candidate_exp END,\n"
                    "        version = (version ?? 1) + 1,\n"
                    "        updated_at = time::now()\n"
                    "    WHERE key = $claim_key\n"
                    "      AND state = 'rag_index_cleaning'\n"
                    "      AND owner = $claim_owner\n"
                    "      AND finished_at != NONE\n"
                    "      AND finished_at > time::now()\n"
                    "    RETURN AFTER\n"
                    ");\n"
                    "IF array::len($claim) != 1 {\n"
                    "    THROW \"RAG_CLAIM_AUTHORITY_LOST\";\n"
                    "};\n"
                )
            tx_sql = (
                "BEGIN TRANSACTION;\n"
                + guard_sql
                + f"LET $ids = (SELECT VALUE id FROM {safe_table} WHERE {safe_field} = $val LIMIT $batch_limit);\n"
                + "IF array::len($ids) > 0 {\n"
                + f"    DELETE FROM {safe_table} WHERE id IN $ids;\n"
                + "};\n"
                + "COMMIT TRANSACTION;\n"
                + "RETURN array::len($ids);\n"
            )
            try:
                res = self.run_transaction(tx_sql, params)
            except SurrealTransactionError as exc:
                if exc.has_marker("RAG_CLAIM_AUTHORITY_LOST"):
                    raise RagClaimAuthorityLostError(
                        "Autoridade do claim RAG expirada ou revogada no SurrealDB durante exclusão paginada."
                    ) from exc
                raise
            batch_deleted = int(res[0] or 0) if res else 0
            total_deleted += batch_deleted
            if batch_deleted < limit:
                break
        return total_deleted

    def _gpu_lock(self) -> "DistributedLeaseLock":
        return DistributedLeaseLock(
            backend=self,
            table="gpu_lease",
            record_key="t1000",
            holder_field="holder_id",
        )

    def acquire_gpu_lease(
        self,
        *,
        holder_id: str,
        label: str,
        ttl_seconds: int = 180,
        wait_timeout: float = 30.0,
    ) -> bool:
        """Adquire exclusividade distribuída da GPU via protocolo fenced `gpu_lease:t1000`."""
        deadline = time.monotonic() + wait_timeout
        lock = self._gpu_lock()
        while True:
            try:
                lock.acquire(
                    holder=holder_id,
                    ttl_seconds=ttl_seconds,
                    extra_fields={"task_label": label},
                )
                return True
            except DistributedLockConflictError:
                if time.monotonic() >= deadline:
                    return False
                time.sleep(min(0.15, max(0.01, (deadline - time.monotonic()) / 3.0)))

    def renew_gpu_lease(self, holder_id: str, *, ttl_seconds: int = 180) -> bool:
        """Renova atomicamente o lease de GPU somente se ainda pertencer a `holder_id`."""
        try:
            self._gpu_lock().renew(holder=holder_id, ttl_seconds=ttl_seconds)
            return True
        except DistributedLockConflictError:
            return False

    def release_gpu_lease(self, holder_id: str) -> None:
        try:
            self._gpu_lock().release(holder=holder_id, clear_extra_fields=("task_label",))
        except DistributedLockOwnershipError:
            return


class DistributedLeaseLock:
    """Trava distribuída exclusiva com confirmação em 2 fases, CAS por versão e fencing token."""

    def __init__(
        self,
        *,
        backend: SurrealBackend,
        table: str,
        record_key: str,
        holder_field: str = "holder",
        settle_seconds: Optional[float] = None,
        verify_seconds: Optional[float] = None,
        storage_engine: Optional[str] = None,
    ) -> None:
        self.backend = backend
        self.table = _validate_surreal_ident(table, "tabela de trava")
        self.record_key = _validate_surreal_ident(record_key, "chave de trava")
        self.holder_field = _validate_surreal_ident(holder_field, "campo holder")
        self.full_id = f"{self.table}:{self.record_key}"
        self.rid = RecordID(self.table, self.record_key)
        resolved_engine = (
            storage_engine
            if storage_engine is not None
            else getattr(backend, "storage_engine", os.environ.get("SURREAL_STORAGE_ENGINE", "rocksdb"))
        ).strip().lower()
        self.is_memory_engine = resolved_engine in ("memory", "mem")
        if self.is_memory_engine:
            app_env = os.environ.get("APP_ENV", "production").strip().lower()
            if app_env in ("production", "prod"):
                raise RuntimeError(
                    "Engine 'memory' do SurrealDB não fornece atomicidade transacional segura para travas distribuídas em produção."
                )
            self.settle_seconds = 0.02 if settle_seconds is None else max(0.0, float(settle_seconds))
            self.verify_seconds = 0.008 if verify_seconds is None else max(0.0, float(verify_seconds))
        else:
            # Em RocksDB a exclusividade é garantida pelo banco sem dependência de atrasos temporais
            self.settle_seconds = 0.0 if settle_seconds is None else max(0.0, float(settle_seconds))
            self.verify_seconds = 0.0 if verify_seconds is None else max(0.0, float(verify_seconds))

    def _ensure_exists(self) -> None:
        now = datetime.now(timezone.utc)
        self.backend.query_with_retry(
            """
            UPSERT $rid SET
                lock_state = lock_state ?? 'released',
                fencing_token = fencing_token ?? 0,
                version = version ?? 0,
                updated_at = updated_at ?? $now
            RETURN AFTER;
            """,
            {"rid": self.rid, "now": now},
            retry_already_exists=True,
            idempotent=True,
        )

    def acquire(
        self,
        *,
        holder: str,
        ttl_seconds: int = 180,
        owner_token: Optional[str] = None,
        extra_fields: Optional[Dict[str, Any]] = None,
    ) -> DistributedLockResult:
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava é obrigatório.")
        ttl = max(1, int(ttl_seconds))
        tok = owner_token or f"{clean_holder}:{uuid4().hex}"

        self._ensure_exists()
        cur = self.backend.get_by_id(self.full_id, table=self.table)
        if not cur:
            raise DistributedLockConflictError(f"Registro de trava '{self.full_id}' indisponível.")

        now = datetime.now(timezone.utc)
        cur_state = str(cur.get("lock_state") or "released")
        cur_exp = _parse_utc_dt(cur.get("expires_at"))
        cur_holder = cur.get(self.holder_field)
        if cur_state in ("active", "pending") and cur_exp is not None and cur_exp > now:
            raise DistributedLockConflictError(
                f"Trava '{self.full_id}' já ativa para '{cur_holder}' até {cur_exp.isoformat()}."
            )

        prev_ver = int(cur.get("version") or 0)
        prev_fence = int(cur.get("fencing_token") or 0)
        next_fence = prev_fence + 1
        pending_ver = prev_ver + 1
        confirm_ver = prev_ver + 2

        pending_until = now + timedelta(seconds=min(ttl, 5))
        confirm_until = now + timedelta(seconds=ttl)

        extra_sql = ""
        params: Dict[str, Any] = {
            "rid": self.rid,
            "h": clean_holder,
            "tok": tok,
            "fence": next_fence,
            "v0": prev_ver,
            "v1": pending_ver,
            "now": now,
            "pend_until": pending_until,
        }
        if extra_fields:
            for idx, (ek, ev) in enumerate(extra_fields.items()):
                extra_sql += f", {ek} = $ex_{idx}"
                params[f"ex_{idx}"] = ev

        # Fase 1: reinvindicação condicional 'pending' por CAS de versão
        try:
            phase1 = self.backend.query(
                f"""
                UPDATE $rid SET
                    {self.holder_field} = $h,
                    owner_token = $tok,
                    fencing_token = $fence,
                    lock_state = 'pending',
                    version = $v1,
                    acquired_at = $now,
                    expires_at = $pend_until,
                    updated_at = $now{extra_sql}
                WHERE version == $v0
                  AND (lock_state == 'released' OR lock_state == NONE OR expires_at == NONE OR expires_at <= $now)
                RETURN AFTER;
                """,
                params,
            )
        except Exception as exc:
            if _is_retryable_db_conflict(exc):
                raise DistributedLockConflictError(
                    f"Conflito transacional na disputa por '{self.full_id}'."
                ) from exc
            raise

        p1_row = validate_single_record(
            phase1,
            expected_id=self.full_id,
            required_fields={
                self.holder_field: clean_holder,
                "owner_token": tok,
                "lock_state": "pending",
                "fencing_token": next_fence,
                "version": pending_ver,
            },
        )
        if p1_row is None:
            raise DistributedLockConflictError(
                f"Disputa perdida na fase inicial de aquisição de '{self.full_id}'."
            )

        # Janela curta de estabilização para detectar commits sobrepostos em engines sem abort (ex.: memory)
        if self.settle_seconds > 0:
            time.sleep(self.settle_seconds)

        # Fase 2: promoção atômica para 'active' somente se ainda somos o único titular pendente
        now2 = datetime.now(timezone.utc)
        try:
            phase2 = self.backend.query(
                f"""
                UPDATE $rid SET
                    lock_state = 'active',
                    version = $v2,
                    expires_at = $conf_until,
                    updated_at = $now2
                WHERE lock_state == 'pending'
                  AND {self.holder_field} == $h
                  AND owner_token == $tok
                  AND fencing_token == $fence
                  AND version == $v1
                  AND expires_at > $now2
                RETURN AFTER;
                """,
                {
                    "rid": self.rid,
                    "h": clean_holder,
                    "tok": tok,
                    "fence": next_fence,
                    "v1": pending_ver,
                    "v2": confirm_ver,
                    "conf_until": confirm_until,
                    "now2": now2,
                },
            )
        except Exception as exc:
            if _is_retryable_db_conflict(exc):
                raise DistributedLockConflictError(
                    f"Conflito transacional na confirmação de '{self.full_id}'."
                ) from exc
            raise

        p2_row = validate_single_record(
            phase2,
            expected_id=self.full_id,
            required_fields={
                self.holder_field: clean_holder,
                "owner_token": tok,
                "lock_state": "active",
                "fencing_token": next_fence,
                "version": confirm_ver,
            },
        )
        if p2_row is None:
            raise DistributedLockConflictError(
                f"Disputa perdida na confirmação da trava '{self.full_id}'."
            )

        # Fase 3: releitura independente pós-confirmação antes de liberar o chamador
        if self.verify_seconds > 0:
            time.sleep(self.verify_seconds)
        verified = self.backend.get_by_id(self.full_id, table=self.table)
        now3 = datetime.now(timezone.utc)
        ver_exp = _parse_utc_dt(verified.get("expires_at")) if verified else None
        if (
            not verified
            or str(verified.get("id")) != self.full_id
            or verified.get("lock_state") != "active"
            or verified.get(self.holder_field) != clean_holder
            or verified.get("owner_token") != tok
            or int(verified.get("fencing_token") or -1) != next_fence
            or int(verified.get("version") or -1) != confirm_ver
            or ver_exp is None
            or ver_exp <= now3
        ):
            raise DistributedLockConflictError(
                f"Verificação independente pós-commit falhou para '{self.full_id}'."
            )

        return DistributedLockResult(
            holder=clean_holder,
            owner_token=tok,
            fencing_token=next_fence,
            version=confirm_ver,
            expires_at=ver_exp,
        )

    def renew(
        self,
        *,
        holder: str,
        ttl_seconds: int = 180,
        owner_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> DistributedLockResult:
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava é obrigatório.")
        ttl = max(1, int(ttl_seconds))
        eff_rpc_fn = getattr(self.backend, "effective_rpc_timeout", None)
        cas_budget = max(0.2, float(eff_rpc_fn()) * 1.6) if callable(eff_rpc_fn) else 10.0
        cas_deadline = time.monotonic() + cas_budget
        pinned_owner_token: Optional[str] = owner_token
        pinned_fencing_token: Optional[int] = fencing_token

        for cas_attempt in range(8):
            if cas_attempt > 0 and time.monotonic() >= cas_deadline:
                raise DistributedLockConflictError(
                    "Prazo limite excedido durante tentativas concorrentes de renovação da trava."
                )
            cur = self.backend.get_by_id(self.full_id, table=self.table)
            now = datetime.now(timezone.utc)
            if not cur or str(cur.get("lock_state") or "") != "active":
                raise DistributedLockConflictError("Trava inexistente ou inativa para renovação.")
            cur_exp = _parse_utc_dt(cur.get("expires_at"))
            if cur_exp is None or cur_exp <= now:
                raise DistributedLockConflictError("Trava expirada; não é possível renovar.")
            if cur.get(self.holder_field) != clean_holder:
                raise DistributedLockConflictError("Trava pertence a outro operador.")
            cur_tok = str(cur.get("owner_token") or "")
            if pinned_owner_token is not None and cur_tok != pinned_owner_token:
                raise DistributedLockConflictError("Token de propriedade divergente na renovação.")
            if pinned_owner_token is None:
                pinned_owner_token = cur_tok
            cur_fence = int(cur.get("fencing_token") or 0)
            if pinned_fencing_token is not None and cur_fence != pinned_fencing_token:
                raise DistributedLockConflictError("Fencing token antigo ou inválido na renovação.")
            if pinned_fencing_token is None:
                pinned_fencing_token = cur_fence

            cur_ver = int(cur.get("version") or 0)
            next_ver = cur_ver + 1
            new_exp = now + timedelta(seconds=ttl)
            tok = cur_tok

            conflict_exc: Optional[Exception] = None
            try:
                rows = self.backend.query(
                    f"""
                    UPDATE $rid SET
                        expires_at = $exp,
                        version = $v_next,
                        updated_at = $now
                    WHERE version == $v_cur
                      AND lock_state == 'active'
                      AND {self.holder_field} == $h
                      AND owner_token == $tok
                      AND fencing_token == $fence
                      AND expires_at > $now
                    RETURN AFTER;
                    """,
                    {
                        "rid": self.rid,
                        "exp": new_exp,
                        "v_next": next_ver,
                        "v_cur": cur_ver,
                        "h": clean_holder,
                        "tok": tok,
                        "fence": cur_fence,
                        "now": now,
                    },
                )
            except Exception as exc:
                if _is_retryable_db_conflict(exc):
                    rows = []
                    conflict_exc = exc
                else:
                    raise

            renewed = validate_single_record(
                rows,
                expected_id=self.full_id,
                required_fields={
                    self.holder_field: clean_holder,
                    "owner_token": tok,
                    "lock_state": "active",
                    "fencing_token": cur_fence,
                    "version": next_ver,
                },
            )
            if renewed is not None:
                verified = self.backend.get_by_id(self.full_id, table=self.table)
                ver_exp = _parse_utc_dt(verified.get("expires_at")) if verified else None
                if (
                    verified
                    and verified.get("owner_token") == tok
                    and int(verified.get("version") or -1) == next_ver
                    and ver_exp is not None
                    and ver_exp > datetime.now(timezone.utc)
                ):
                    return DistributedLockResult(
                        holder=clean_holder,
                        owner_token=tok,
                        fencing_token=cur_fence,
                        version=next_ver,
                        expires_at=ver_exp,
                    )

            # Retry estritamente limitado somente se releitura confirmar que o mesmo
            # proprietário ativo + owner_token + fencing_token avançaram a versão CAS.
            if cas_attempt < 7:
                latest = self.backend.get_by_id(self.full_id, table=self.table)
                latest_exp = _parse_utc_dt(latest.get("expires_at")) if latest else None
                if (
                    latest
                    and str(latest.get("lock_state") or "") == "active"
                    and latest.get(self.holder_field) == clean_holder
                    and str(latest.get("owner_token") or "") == pinned_owner_token
                    and int(latest.get("fencing_token") or -1) == pinned_fencing_token
                    and int(latest.get("version") or 0) > cur_ver
                    and latest_exp is not None
                    and latest_exp > datetime.now(timezone.utc)
                ):
                    if time.monotonic() >= cas_deadline:
                        raise DistributedLockConflictError(
                            "Prazo limite excedido durante tentativas concorrentes de renovação da trava."
                        )
                    continue
            if conflict_exc is not None:
                raise DistributedLockConflictError(
                    "Conflito concorrente durante renovação da trava."
                ) from conflict_exc
            if renewed is None:
                raise DistributedLockConflictError(
                    "Falha ao confirmar renovação exclusiva da trava."
                )
            raise DistributedLockConflictError("Leitura pós-renovação não confirmou exclusividade.")
        raise DistributedLockConflictError("Falha ao confirmar renovação exclusiva da trava.")

    def release(
        self,
        *,
        holder: str,
        owner_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
        clear_extra_fields: Tuple[str, ...] = (),
    ) -> bool:
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava é obrigatório.")

        cur = self.backend.get_by_id(self.full_id, table=self.table)
        if not cur:
            return False
        now = datetime.now(timezone.utc)
        cur_state = str(cur.get("lock_state") or "released")
        cur_exp = _parse_utc_dt(cur.get("expires_at"))
        cur_holder = cur.get(self.holder_field)
        cur_tok = cur.get("owner_token")
        cur_fence = int(cur.get("fencing_token") or 0)
        cur_ver = int(cur.get("version") or 0)
        is_live = cur_state in ("active", "pending") and cur_exp is not None and cur_exp > now

        if is_live:
            if cur_holder != clean_holder:
                raise DistributedLockOwnershipError(
                    f"Trava pertence a '{cur_holder}' e não pode ser liberada por '{clean_holder}'."
                )
            if owner_token is not None and cur_tok != owner_token:
                raise DistributedLockOwnershipError(
                    "Token de propriedade inválido/antigo ao tentar liberar trava ativa."
                )
            if fencing_token is not None and cur_fence != fencing_token:
                raise DistributedLockOwnershipError(
                    "Fencing token inválido/antigo ao tentar liberar trava ativa."
                )
        else:
            if fencing_token is not None and fencing_token < cur_fence:
                return False
            if cur_state == "released":
                return False

        extra_clear = "".join(f", {fld} = NONE" for fld in clear_extra_fields)
        next_ver = cur_ver + 1
        try:
            rows = self.backend.query(
                f"""
                UPDATE $rid SET
                    {self.holder_field} = NONE,
                    owner_token = NONE,
                    lock_state = 'released',
                    version = $v_next,
                    acquired_at = NONE,
                    expires_at = NONE,
                    updated_at = $now{extra_clear}
                WHERE version == $v_cur
                  AND lock_state IN ['active', 'pending']
                  AND {self.holder_field} == $h
                  AND fencing_token == $fence
                RETURN AFTER;
                """,
                {
                    "rid": self.rid,
                    "v_next": next_ver,
                    "v_cur": cur_ver,
                    "h": clean_holder,
                    "fence": cur_fence,
                    "now": now,
                },
            )
        except Exception as exc:
            if _is_retryable_db_conflict(exc):
                raise DistributedLockConflictError("Conflito concorrente ao liberar trava.") from exc
            raise
        rel = validate_single_record(
            rows,
            expected_id=self.full_id,
            required_fields={"lock_state": "released", "version": next_ver},
        )
        return rel is not None


class PersistentModelMap(MutableMapping[str, M], Generic[M]):
    """Mapeamento compatível com Dict[str, Model] com persistência direta no SurrealDB.

    Em testes unitários sem `backend`, opera em memória; quando `backend` está presente,
    todas as leituras e gravações vão diretamente ao SurrealDB (sem cache local estagnado).
    """

    def __init__(
        self,
        *,
        table: str,
        model_cls: Type[M],
        backend: Optional[SurrealBackend] = None,
        lookup_field: Optional[str] = None,
        lookup_target_table: Optional[str] = None,
        key_extractor: Optional[Callable[[M], str]] = None,
        id_extractor: Optional[Callable[[M], str]] = None,
    ) -> None:
        self._table = _validate_surreal_ident(table, "tabela")
        self._model_cls = model_cls
        self._backend = backend
        self._lookup_field = _validate_surreal_ident(lookup_field, "campo de busca") if lookup_field else None
        self._lookup_target_table = lookup_target_table
        self._key_extractor = key_extractor or (lambda m: str(getattr(m, "id")))
        self._id_extractor = id_extractor or (lambda m: str(getattr(m, "id")))
        self._mem: Dict[str, M] = {}

    def _hydrate(self, row: Dict[str, Any]) -> M:
        return self._model_cls.model_validate(row)

    def __getitem__(self, key: str) -> M:
        val = self.get(key)
        if val is None:
            raise KeyError(key)
        return val

    def get(self, key: str, default: Any = None) -> Any:
        if self._backend is None:
            return self._mem.get(key, default)
        if self._lookup_field is None:
            row = self._backend.get_by_id(key, table=self._table)
        else:
            row = self._backend.find_one(
                self._table,
                self._lookup_field,
                key,
                target_table=self._lookup_target_table,
            )
        return self._hydrate(row) if row else default

    def __setitem__(self, key: str, value: M) -> None:
        if self._backend is None:
            self._mem[key] = value
            return
        rec_id = self._id_extractor(value)
        if ":" not in rec_id:
            rec_id = f"{self._table}:{rec_id}"
        self._backend.upsert_model(self._table, rec_id, value)

    def patch(
        self,
        key: str,
        updates: Dict[str, Any],
        *,
        where: Optional[str] = None,
        extra_params: Optional[Dict[str, Any]] = None,
    ) -> Optional[M]:
        """Aplica atualização parcial atômica no registro sem sobrescrever alterações concorrentes."""
        if self._backend is None:
            existing = self._mem.get(key)
            if existing is None:
                return None
            updated_obj = self._model_cls.model_validate(
                {**existing.model_dump(mode="python"), **updates}
            )
            self._mem[key] = updated_obj
            return updated_obj

        rec_id = key
        if self._lookup_field is not None or ":" not in key:
            existing = self.get(key)
            if existing is None:
                return None
            rec_id = self._id_extractor(existing)
        row = self._backend.patch_fields(
            self._table, rec_id, updates, where=where, extra_params=extra_params
        )
        return self._hydrate(row) if row else None

    def __delitem__(self, key: str) -> None:
        if self._backend is None:
            del self._mem[key]
            return
        existing = self.get(key)
        if existing is None:
            raise KeyError(key)
        rec_id = self._id_extractor(existing)
        self._backend.delete_by_id(rec_id, table=self._table)

    def pop(self, key: str, default: Any = None) -> Any:
        if self._backend is None:
            return self._mem.pop(key, default)
        existing = self.get(key)
        if existing is None:
            return default
        rec_id = self._id_extractor(existing)
        self._backend.delete_by_id(rec_id, table=self._table)
        return existing

    def clear(self) -> None:
        if self._backend is None:
            self._mem.clear()
            return
        self._backend.query(f"DELETE FROM {self._table};")

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        if self._backend is None:
            return key in self._mem
        return self.get(key) is not None

    def _all_rows(self) -> List[M]:
        if self._backend is None:
            return list(self._mem.values())
        rows = self._backend.list_table(self._table)
        return [self._hydrate(r) for r in rows]

    def values(self):  # type: ignore[override]
        return self._all_rows()

    def keys(self):  # type: ignore[override]
        return [self._key_extractor(m) for m in self._all_rows()]

    def items(self):  # type: ignore[override]
        return [(self._key_extractor(m), m) for m in self._all_rows()]

    def __iter__(self) -> Iterator[str]:
        return iter(self.keys())

    def __len__(self) -> int:
        if self._backend is None:
            return len(self._mem)
        rows = self._backend.query(f"SELECT count() AS total FROM {self._table} GROUP ALL;")
        return int(rows[0]["total"]) if rows else 0


class PersistentIdentityMap(PersistentModelMap[M], Generic[M]):
    """Mapeamento específico de `user_identity` indexado por id ou `<provider>:<subject>`."""

    def get(self, key: str, default: Any = None) -> Any:
        if self._backend is None:
            return self._mem.get(key, default)
        if key.startswith("user_identity:") or key.startswith("ident:"):
            row = self._backend.get_by_id(key, table="user_identity")
            return self._hydrate(row) if row else default
        if ":" in key:
            provider, subject = key.split(":", 1)
            rows = self._backend.query(
                "SELECT * FROM user_identity WHERE provider = $p AND subject = $s LIMIT 1;",
                {"p": provider, "s": subject},
            )
            return self._hydrate(rows[0]) if rows else default
        return super().get(key, default)


class PersistentModelList(Generic[M]):
    """Coleção ordenada persistida em tabela SurrealDB (com fallback em memória em testes unitários)."""

    def __init__(
        self,
        *,
        table: str,
        model_cls: Type[M],
        backend: Optional[SurrealBackend] = None,
        order_by: Optional[str] = "created_at",
        id_prefix: Optional[str] = None,
    ) -> None:
        self._table = _validate_surreal_ident(table, "tabela")
        self._model_cls = model_cls
        self._backend = backend
        self._order_by = _validate_surreal_order_by(order_by) if order_by else None
        self._id_prefix = id_prefix or table
        self._mem: List[M] = []

    def append(self, item: M) -> None:
        if self._backend is None:
            self._mem.append(item)
            return
        raw_id = getattr(item, "id", None)
        if not raw_id:
            from uuid import uuid4

            raw_id = f"{self._table}:{uuid4().hex}"
        elif ":" not in str(raw_id):
            raw_id = f"{self._table}:{raw_id}"
        self._backend.upsert_model(self._table, str(raw_id), item)

    def clear(self) -> None:
        if self._backend is None:
            self._mem.clear()
            return
        self._backend.query(f"DELETE FROM {self._table};")

    def remove_by_id(self, item_id: str) -> bool:
        """Remove o item cujo id (com ou sem prefixo de tabela) coincide."""
        target = str(item_id)
        if self._backend is None:
            before = len(self._mem)
            self._mem = [
                m
                for m in self._mem
                if getattr(m, "id", None) not in (target, f"{self._id_prefix}:{target}")
            ]
            return len(self._mem) != before
        raw = target if ":" in target else f"{self._id_prefix}:{target}"
        rows = self._backend.query_with_retry(
            "DELETE FROM $rid RETURN BEFORE;", {"rid": to_record_id(self._table, raw)}
        )
        return bool(rows)

    def _all(self) -> List[M]:
        if self._backend is None:
            return list(self._mem)
        rows = self._backend.list_table(self._table, order_by=self._order_by)
        return [self._model_cls.model_validate(r) for r in rows]

    def __iter__(self) -> Iterator[M]:
        return iter(self._all())

    def __len__(self) -> int:
        if self._backend is None:
            return len(self._mem)
        rows = self._backend.query(f"SELECT count() AS total FROM {self._table} GROUP ALL;")
        return int(rows[0]["total"]) if rows else 0

    def __getitem__(self, index: Any) -> Any:
        return self._all()[index]

    def __bool__(self) -> bool:
        return len(self) > 0


def build_backend_from_env(*, require_for_prod: bool = True) -> Optional[SurrealBackend]:
    """Cria `SurrealBackend` quando `SURREAL_URL` está definido (ou falha fechado em produção)."""
    surreal_url = os.environ.get("SURREAL_URL", "").strip()
    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    storage_engine = os.environ.get("SURREAL_STORAGE_ENGINE", "").strip().lower()
    if app_env in ("production", "prod", "staging") and (
        storage_engine in ("memory", "mem") or surreal_url.lower().startswith(("mem://", "memory"))
    ):
        raise RuntimeError(
            "SurrealDB com engine 'memory' é proibido em produção/staging; utilize RocksDB persistente."
        )
    if not surreal_url:
        if require_for_prod and app_env in ("production", "prod", "staging"):
            raise RuntimeError(
                "SURREAL_URL obrigatório em produção: persistência exclusivamente em memória é proibida."
            )
        return None
    backend = SurrealBackend(url=surreal_url, storage_engine=storage_engine or None)
    if require_for_prod and app_env in ("production", "prod", "staging"):
        if not backend.health_check():
            raise RuntimeError(
                f"Falha ao conectar ao SurrealDB ({surreal_url}) durante inicialização em {app_env}."
            )
    return backend
