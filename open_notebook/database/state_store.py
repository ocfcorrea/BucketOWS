"""Camada unificada de persistência em SurrealDB v2 para o BucketOWS.

Quando conectado ao SurrealDB (produção, desenvolvimento, integração e E2E),
todas as mutações escrevem diretamente no banco e todas as consultas leem do banco,
garantindo consistência entre API, worker, transcriber e reinicializações.
"""

from __future__ import annotations

import os
import random
import threading
import time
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

from loguru import logger
from pydantic import BaseModel
from surrealdb import RecordID, Surreal  # type: ignore
from surrealdb.data.types.datetime import Datetime as SurrealDatetime  # type: ignore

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
    return os.getenv("SURREAL_PASSWORD") or os.getenv("SURREAL_PASS") or "root"


def _parse_record_ids(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _parse_record_ids(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_parse_record_ids(item) for item in obj]
    if isinstance(obj, RecordID):
        return str(obj)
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
        "used_at",
        "revoked_at",
        "granted_at",
        "av_scanned_at",
        "lease_until",
        "acquired_at",
        "executed_at",
        "backup_quiesce_until",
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
    },
    "document_version": {
        "size_bytes": 0,
        "mime_type": "application/octet-stream",
        "quarantine_status": "approved",
    },
    "extracted_chunk": {"document_title": "", "classification": "internal"},
    "transcript": {
        "model_name": "Systran/faster-whisper-small",
        "version": 1,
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
        "schema_version": 31,
        "key_id": "k1",
        "database_dump_sha256": "",
        "document_count": 0,
        "user_count": 0,
        "encrypted": True,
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
    """Converte string `<prefix>:<id>` ou `<id>` em `RecordID(table, id)`."""
    if ":" in value:
        _, _, suffix = value.partition(":")
        return RecordID(table, suffix)
    return RecordID(table, value)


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
        return str(obj)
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
    ) -> None:
        self.url = url or _get_database_url()
        self.namespace = namespace or _get_database_namespace()
        self.database = database or _get_database_name()
        self.username = username or os.environ.get("SURREAL_USER", "bucketows_app")
        self.password = password or _get_database_password()
        self.auth_scope = (auth_scope or os.environ.get("SURREAL_AUTH_SCOPE", "auto")).strip().lower()
        self._lock = threading.RLock()
        self._conn: Any = None

    def _connect(self) -> Any:
        db = Surreal(self.url)
        if self.auth_scope == "root":
            db.signin({"username": self.username, "password": self.password})
        elif self.auth_scope == "database":
            db.signin(
                {
                    "username": self.username,
                    "password": self.password,
                    "namespace": self.namespace,
                    "database": self.database,
                }
            )
        else:
            try:
                db.signin(
                    {
                        "username": self.username,
                        "password": self.password,
                        "namespace": self.namespace,
                        "database": self.database,
                    }
                )
            except Exception as exc:
                msg = str(exc).lower()
                if "authentication" in msg or "namespace" in msg:
                    db.signin({"username": self.username, "password": self.password})
                else:
                    raise
        db.use(self.namespace, self.database)
        return db

    def _get_conn(self) -> Any:
        if self._conn is None:
            self._conn = self._connect()
        return self._conn

    def reset_connection(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def query(self, sql: str, params: Optional[Dict[str, Any]] = None) -> List[Any]:
        with self._lock:
            for attempt in range(2):
                try:
                    conn = self._get_conn()
                    res = conn.query(sql, params or {})
                    if isinstance(res, str):
                        raise RuntimeError(res)
                    normalized = _normalize_from_surreal(_parse_record_ids(res))
                    return normalized if isinstance(normalized, list) else [normalized]
                except Exception as exc:
                    if attempt == 0 and any(
                        tok in str(exc).lower()
                        for tok in ("closed", "broken pipe", "connection", "eof", "timeout")
                    ):
                        logger.warning("Reconectando ao SurrealDB após erro transitório: {}", exc)
                        self.reset_connection()
                        continue
                    raise
            return []

    def query_with_retry(
        self,
        sql: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        max_retries: int = 12,
        retry_already_exists: bool = False,
    ) -> List[Any]:
        """Executa consulta com retentativas limitadas para conflitos transitórios de transação."""
        last_exc: Optional[Exception] = None
        attempts = max(1, max_retries)
        for attempt in range(attempts):
            try:
                return self.query(sql, params)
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
        val = _to_surreal_value(value, target_table=target_table)
        rows = self.query(
            f"SELECT * FROM {table} WHERE {field} = $val LIMIT 1;",
            {"val": val},
        )
        return rows[0] if rows else None

    def list_table(self, table: str, order_by: Optional[str] = None) -> List[Dict[str, Any]]:
        clause = f" ORDER BY {order_by}" if order_by else ""
        return self.query(f"SELECT * FROM {table}{clause};")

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
    ) -> int:
        val = _to_surreal_value(value, target_table=target_table)
        rows = self.query(
            f"DELETE FROM {table} WHERE {field} = $val RETURN BEFORE;",
            {"val": val},
        )
        return len(rows)

    def acquire_gpu_lease(
        self,
        *,
        holder_id: str,
        label: str,
        ttl_seconds: int = 180,
        wait_timeout: float = 30.0,
    ) -> bool:
        """Adquire exclusividade distribuída da GPU via registro `gpu_lease:t1000` no SurrealDB."""
        deadline = time.monotonic() + wait_timeout
        rid = RecordID("gpu_lease", "t1000")
        while True:
            now = datetime.now(timezone.utc)
            expires = now + timedelta(seconds=ttl_seconds)
            existing = self.get_by_id("gpu_lease:t1000")
            free = False
            if not existing or not existing.get("holder_id"):
                free = True
            else:
                exp_raw = existing.get("expires_at")
                if exp_raw:
                    exp_dt = (
                        datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
                        if not isinstance(exp_raw, datetime)
                        else exp_raw
                    )
                    if exp_dt <= now:
                        free = True
            if free:
                if not existing:
                    try:
                        self.query(
                            "CREATE $rid SET holder_id = $h, task_label = $l, acquired_at = $a, expires_at = $e;",
                            {"rid": rid, "h": holder_id, "l": label, "a": now, "e": expires},
                        )
                        return True
                    except Exception:
                        pass
                else:
                    updated = self.query(
                        """
                        UPDATE $rid SET holder_id = $h, task_label = $l, acquired_at = $a, expires_at = $e
                        WHERE holder_id = NONE OR holder_id = $prev OR expires_at <= $a
                        RETURN AFTER;
                        """,
                        {
                            "rid": rid,
                            "h": holder_id,
                            "l": label,
                            "a": now,
                            "e": expires,
                            "prev": existing.get("holder_id"),
                        },
                    )
                    if updated and updated[0].get("holder_id") == holder_id:
                        return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.2)

    def renew_gpu_lease(self, holder_id: str, *, ttl_seconds: int = 180) -> bool:
        """Renova atomicamente o lease de GPU somente se ainda pertencer a `holder_id`."""
        rid = RecordID("gpu_lease", "t1000")
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds)
        rows = self.query(
            "UPDATE $rid SET expires_at = $e WHERE holder_id = $h AND expires_at > $now RETURN AFTER;",
            {"rid": rid, "h": holder_id, "e": expires, "now": now},
        )
        return bool(rows)

    def release_gpu_lease(self, holder_id: str) -> None:
        rid = RecordID("gpu_lease", "t1000")
        self.query(
            "UPDATE $rid SET holder_id = NONE, task_label = NONE, expires_at = NONE WHERE holder_id = $h;",
            {"rid": rid, "h": holder_id},
        )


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
        self._table = table
        self._model_cls = model_cls
        self._backend = backend
        self._lookup_field = lookup_field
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
            updated_obj = existing.model_copy(update=updates)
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
        self._table = table
        self._model_cls = model_cls
        self._backend = backend
        self._order_by = order_by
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
    if not surreal_url:
        if require_for_prod and app_env in ("production", "prod", "staging"):
            raise RuntimeError(
                "SURREAL_URL obrigatório em produção: persistência exclusivamente em memória é proibida."
            )
        return None
    backend = SurrealBackend(url=surreal_url)
    if require_for_prod and app_env in ("production", "prod", "staging"):
        if not backend.health_check():
            raise RuntimeError(
                f"Falha ao conectar ao SurrealDB ({surreal_url}) durante inicialização em {app_env}."
            )
    return backend
