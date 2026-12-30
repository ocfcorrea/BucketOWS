"""Contêiner de runtime e dependências autenticadas/autorizadas da API `/api/v1`."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import secrets
import stat
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Set
from uuid import uuid4

from fastapi import Cookie, Depends, Header, HTTPException, Request

from open_notebook.ai.isolated_client import IsolatedAIClientService
from open_notebook.auth.models import (
    ApiToken,
    ScopeType,
    ServiceAccount,
    User,
    UserSession,
)
from open_notebook.auth.rbac import PolicyDecisionPoint, ResourceNode
from open_notebook.auth.service import AuthService
from open_notebook.availability import (
    ExecutorSaturatedError,
    not_ready_payload,
    readiness_timeout_seconds,
    submit_bounded,
)
from open_notebook.backup.service import BackupService
from open_notebook.chat.service import IsolatedChatService
from open_notebook.database.maintenance import (
    assert_schema_compatible_for_startup,
    evaluate_compatibility,
    read_system_state,
)
from open_notebook.database.state_store import (
    DistributedLeaseLock,
    DistributedLockConflictError,
    DistributedLockOwnershipError,
    DistributedLockResult,
    SurrealBackend,
    build_backend_from_env,
    to_record_id,
)
from open_notebook.processing.queue import GPUConcurrencyController, ProcessingQueue
from open_notebook.rag.engine import IsolatedRAGEngine
from open_notebook.security.audit import AuditLogger, AuditOutboxReconciler
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.egress import EgressPolicyGuard
from open_notebook.security.secrets import get_secret_provider, validate_startup_secrets
from open_notebook.transcriber.service import TranscriberService
from open_notebook.vault.library import LibraryService
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import VaultStorage

SESSION_COOKIE_NAME = "bucketows_session"
CSRF_COOKIE_NAME = "bucketows_csrf"


class BackupLockConflictError(DistributedLockConflictError):
    """Indica conflito ou expiração na aquisição/renovação exclusiva da trava de backup."""


class BackupLockOwnershipError(DistributedLockOwnershipError):
    """Indica tentativa de liberação da trava de backup por proprietário não autorizado."""


def _parse_optional_dt(raw: Any) -> Optional[datetime]:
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


@dataclass
class AuthenticatedActor:
    actor_id: str
    username: str
    is_service_account: bool = False
    user: Optional[User] = None
    session: Optional[UserSession] = None
    service_account: Optional[ServiceAccount] = None
    api_token: Optional[ApiToken] = None

    @property
    def token_scopes(self) -> Optional[Set[str]]:
        if self.is_service_account:
            return set(self.api_token.scopes) if self.api_token else set()
        return None


def _load_or_init_dev_secrets(dev_root: Path) -> tuple[str, str]:
    """Carrega ou inicializa atomicamente segredos locais de desenvolvimento (nunca hardcoded).

    Garante consistência entre reinicializações e múltiplos workers sem usar literais fixos.
    """
    dev_root.mkdir(parents=True, exist_ok=True)
    secret_file = dev_root / ".bucketows-dev-secrets.json"
    if secret_file.is_symlink():
        raise PermissionError(f"Arquivo de segredos dev '{secret_file}' é link simbólico proibido.")

    def _read_existing() -> Optional[tuple[str, str]]:
        if not secret_file.is_file():
            return None
        if os.name == "posix":
            mode = stat.S_IMODE(secret_file.lstat().st_mode)
            if mode & 0o077:
                os.chmod(secret_file, 0o600)
        data = json.loads(secret_file.read_text(encoding="utf-8"))
        ek = str(data.get("OPEN_NOTEBOOK_ENCRYPTION_KEY") or "").strip()
        sk = str(data.get("SESSION_SECRET") or "").strip()
        if len(ek) >= 32 and len(sk) >= 32:
            return ek, sk
        return None

    existing = _read_existing()
    if existing is not None:
        return existing

    payload = json.dumps(
        {
            "OPEN_NOTEBOOK_ENCRYPTION_KEY": secrets.token_hex(32),
            "SESSION_SECRET": secrets.token_hex(32),
        },
        ensure_ascii=False,
    )
    tmp_secret = dev_root / f".bucketows-dev-secrets.json.tmp.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: Optional[int] = None
    try:
        fd = os.open(str(tmp_secret), flags, 0o600)
        if os.name == "posix":
            os.chmod(tmp_secret, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            os.chmod(tmp_secret, 0o600)
        try:
            os.link(str(tmp_secret), str(secret_file))
        except FileExistsError:
            existing_race = _read_existing()
            if existing_race is not None:
                return existing_race
            raise
        except OSError:
            # Sistemas sem hardlink: fallback exclusivo ainda usa O_EXCL e não publica vazio antes de escrever
            excl_fd = os.open(str(secret_file), flags, 0o600)
            with os.fdopen(excl_fd, "w", encoding="utf-8", newline="\n") as dst_fh:
                dst_fh.write(payload)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
            if os.name == "posix":
                os.chmod(secret_file, 0o600)
    except FileExistsError:
        existing_race = _read_existing()
        if existing_race is not None:
            return existing_race
        raise
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        tmp_secret.unlink(missing_ok=True)
    created = _read_existing()
    if created is None:
        raise RuntimeError("Falha ao ler segredos persistidos de desenvolvimento.")
    return created


class BucketOWSRuntime:
    """Agrega os serviços determinísticos do BucketOWS em execução."""

    def __init__(
        self,
        storage_root: Optional[str] = None,
        *,
        backend: Optional[SurrealBackend] = None,
        persist: Optional[bool] = None,
    ) -> None:
        sec_provider = get_secret_provider()
        app_env = os.environ.get("APP_ENV", "production").strip().lower()
        in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))
        should_persist = (not in_pytest) if persist is None else persist
        enforce_prod_policy = (
            os.environ.get("BUCKETOWS_ENFORCE_PRODUCTION_POLICY", "false").strip().lower()
            == "true"
        )
        if enforce_prod_policy:
            if app_env not in ("production", "prod", "staging"):
                raise RuntimeError(
                    f"BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true proíbe APP_ENV={app_env!r} (exigido 'production' ou 'staging')."
                )
            if os.environ.get("CLAMAV_REQUIRED", "true").strip().lower() != "true":
                raise RuntimeError(
                    "BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true proíbe CLAMAV_REQUIRED=false."
                )

        if not in_pytest:
            validate_startup_secrets(sec_provider, app_env=app_env)

        if backend is not None:
            self.backend: Optional[SurrealBackend] = backend
        elif should_persist or os.environ.get("SURREAL_URL", "").strip():
            self.backend = build_backend_from_env(require_for_prod=bool(should_persist))
        else:
            self.backend = None

        # Fail-closed de compatibilidade schema/runtime ANTES de qualquer escrita do runtime
        # (inclusive migração idempotente de papéis nativos do PDP).
        self._operational_state: Dict[str, Any] = {}
        self._operational_compat: Dict[str, Any] = {
            "schema_version": 0 if self.backend is None else -1,
            "schema_compatible": True,
            "maintenance_state": "normal",
            "migration_state": "idle",
            "mutations_allowed": True,
            "read_available": True,
            "ready": True,
            "readiness_reason": None,
        }
        if self.backend is not None:
            compat_info = assert_schema_compatible_for_startup(self.backend, environment=app_env)
            self._operational_state = compat_info["state"]
            self._operational_compat = compat_info["compatibility"]

        enc_key = sec_provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY")
        session_secret = sec_provider.get_secret("SESSION_SECRET")
        if not enc_key or not session_secret:
            if app_env in ("production", "prod", "staging") and not in_pytest:
                raise RuntimeError("OPEN_NOTEBOOK_ENCRYPTION_KEY e SESSION_SECRET são obrigatórios em produção.")
            if in_pytest or not should_persist:
                enc_key = enc_key or secrets.token_hex(32)
                session_secret = session_secret or secrets.token_hex(32)
            else:
                dev_root = Path(storage_root or os.environ.get("STORAGE_ROOT", "./data/vault")).resolve()
                persisted_enc, persisted_ses = _load_or_init_dev_secrets(dev_root)
                enc_key = enc_key or persisted_enc
                session_secret = session_secret or persisted_ses

        self.keyring = KeyRing.from_secret_provider(
            active_secret=enc_key,
            provider=sec_provider,
        )
        self.audit = AuditLogger(backend=self.backend)
        self.cipher = SecretCipher(self.keyring)
        self.pdp = PolicyDecisionPoint(backend=self.backend)
        self.auth = AuthService(
            pdp=self.pdp,
            audit=self.audit,
            cipher=self.cipher,
            session_pepper=session_secret,
            backend=self.backend,
        )
        raw_writable_areas = os.environ.get("BUCKETOWS_STORAGE_WRITABLE_AREAS", "").strip()
        if raw_writable_areas:
            writable_areas = tuple(
                area.strip() for area in raw_writable_areas.split(",") if area.strip()
            )
        else:
            # API monta derivatives/extracted/transcripts/previews como somente leitura;
            # exige escrita apenas nas áreas efetivamente gravadas pelo processo API.
            writable_areas = ("originals", "quarantine", "tmp", "exports")
        self.storage = VaultStorage(root=storage_root, writable_areas=writable_areas)
        self.quarantine = QuarantinePipeline()
        self.library = LibraryService(
            pdp=self.pdp,
            storage=self.storage,
            quarantine=self.quarantine,
            audit=self.audit,
            backend=self.backend,
        )
        self.library.set_backup_quiesce_checker(self.is_backup_quiesce_active)
        # Resolve nós reais (biblioteca/diretório/documento) para validar concessões de grupo
        # no recurso correspondente (FIX-006).
        self.pdp.set_resource_resolver(self._resolve_resource_node)
        self.queue = ProcessingQueue(backend=self.backend)
        self.gpu = GPUConcurrencyController(
            max_gpu_tasks=int(os.environ.get("GPU_CONCURRENCY", "1")),
            backend=self.backend,
        )
        self.transcriber = TranscriberService(backend=self.backend)
        self.rag = IsolatedRAGEngine(self.library, backend=self.backend)
        self.chat = IsolatedChatService(
            pdp=self.pdp,
            library_service=self.library,
            rag=self.rag,
            audit=self.audit,
            backend=self.backend,
        )
        self.egress_guard = EgressPolicyGuard(backend=self.backend)
        self.ai_client = IsolatedAIClientService(
            cipher=self.cipher,
            egress_guard=self.egress_guard,
            audit=self.audit,
            gpu_controller=self.gpu,
            backend=self.backend,
        )
        self.backup = BackupService(
            library_service=self.library,
            auth_service=self.auth,
            audit=self.audit,
            backend=self.backend,
        )
        self._readiness_lock = threading.Lock()
        self._readiness_inflight: Optional[concurrent.futures.Future] = None
        self._op_backend_local = threading.local()
        self._backup_audit_lock = threading.Lock()
        self._pending_backup_audit_writes: int = 0
        self._unresolved_audit_guards: Set[str] = set()
        self._flag_lock = threading.RLock()
        self._maintenance_mode: bool = False
        self._uploads_blocked: bool = False
        self._backup_quiesce_until: Optional[datetime] = None
        self._backup_quiesce_holder: Optional[str] = None
        self._backup_owner_token: Optional[str] = None
        self._backup_fencing_token: int = 0
        self._load_system_flags()
        self.audit_reconciler = AuditOutboxReconciler(self.audit)

    def refresh_operational_state(self) -> Dict[str, Any]:
        """Relê o estado persistido de schema/manutenção (sem cache para decisões críticas)."""
        if self.backend is None:
            self._operational_compat = {
                "schema_version": 0,
                "schema_compatible": True,
                "maintenance_state": "normal",
                "migration_state": "idle",
                "mutations_allowed": True,
                "read_available": True,
                "ready": True,
                "readiness_reason": None,
            }
            return self._operational_compat
        try:
            state = read_system_state(self.backend)
            compat = evaluate_compatibility(state)
            compat["operation_revision"] = state.get("operation_revision")
            compat["restore_epoch"] = state.get("restore_epoch")
            self._operational_state = state
            self._operational_compat = compat
            return compat
        except Exception as exc:
            compat = {
                "schema_version": -1,
                "schema_compatible": False,
                "maintenance_state": "unavailable",
                "migration_state": "unavailable",
                "mutations_allowed": False,
                "read_available": False,
                "ready": False,
                "readiness_reason": f"Banco/estado operacional indisponível: {type(exc).__name__}.",
            }
            self._operational_compat = compat
            return compat

    def mutations_allowed(self) -> bool:
        return bool(self.refresh_operational_state().get("mutations_allowed"))

    def require_mutations_allowed(self) -> None:
        compat = self.refresh_operational_state()
        if not compat.get("mutations_allowed"):
            from open_notebook.auth.rbac import MaintenanceModeError

            raise MaintenanceModeError(
                compat.get("readiness_reason")
                or "Sistema em manutenção/migração: mutações bloqueadas."
            )

    def readiness_status(self) -> Dict[str, Any]:
        """Diferencia liveness (processo), leitura, mutações, schema e auditoria/outbox."""
        compat = self.refresh_operational_state()
        outbox_available: Optional[bool] = None
        outbox_pending: Optional[int] = None
        outbox_error: Optional[str] = None
        try:
            outbox = self.audit.outbox_status() if self.backend is not None else None
            if isinstance(outbox, dict):
                outbox_available = bool(outbox.get("available"))
                outbox_pending = (
                    int(outbox.get("pending_count") or 0)
                    if outbox_available and outbox.get("pending_count") is not None
                    else None
                )
                if not outbox_available:
                    outbox_error = outbox.get("error")
        except Exception as exc:
            outbox_available = False
            outbox_error = f"{type(exc).__name__}: {exc}"[:300]
        ready = bool(compat.get("ready")) and outbox_available is not False
        reason = compat.get("readiness_reason")
        if ready is False and not reason:
            reason = outbox_error or "Dependência de auditoria indisponível."
        reason_code: Optional[str] = None
        if not ready:
            maint = str(compat.get("maintenance_state") or "")
            if outbox_available is False:
                reason_code = "outbox_unavailable"
            elif not compat.get("schema_compatible"):
                reason_code = "schema_incompatible"
            elif maint and maint != "normal":
                reason_code = f"maintenance_{maint}"
            else:
                reason_code = "dependency_unavailable"
        return {
            "status": "ready" if ready else "not_ready",
            "ready": ready,
            "liveness": "alive",
            "read_available": bool(compat.get("read_available")),
            "mutations_allowed": bool(compat.get("mutations_allowed")),
            "schema_compatible": bool(compat.get("schema_compatible")),
            "schema_version": compat.get("schema_version"),
            "min_supported_schema": compat.get("min_supported_schema"),
            "max_supported_schema": compat.get("max_supported_schema"),
            "maintenance_state": compat.get("maintenance_state"),
            "migration_state": compat.get("migration_state"),
            "operation_revision": compat.get("operation_revision"),
            "restore_epoch": compat.get("restore_epoch"),
            "outbox_available": outbox_available,
            "outbox_pending_count": outbox_pending,
            "outbox_error": outbox_error,
            "reason_code": reason_code,
            "reason": reason,
        }

    def _clear_readiness_inflight(self, future: concurrent.futures.Future) -> None:
        with self._readiness_lock:
            if self._readiness_inflight is future:
                self._readiness_inflight = None

    async def readiness_status_bounded(
        self, *, timeout: Optional[float] = None
    ) -> Dict[str, Any]:
        """Readiness com executor limitado, deadline por resposta e singleflight real.

        A verificação síncrona compartilhada só é removida de ``_readiness_inflight``
        quando o trabalho subjacente termina de fato; o timeout de cada chamada limita
        apenas a espera da resposta, evitando trabalho duplicado enquanto o banco lento
        ainda está em execução.
        """
        timeout_s = readiness_timeout_seconds(timeout)
        loop = asyncio.get_running_loop()
        created = False
        with self._readiness_lock:
            inflight = self._readiness_inflight
            if inflight is None:
                try:
                    inflight = submit_bounded("readiness", self.readiness_status)
                except ExecutorSaturatedError:
                    return not_ready_payload(
                        "readiness_saturated",
                        "Capacidade de verificação de prontidão esgotada; tente novamente.",
                    )
                self._readiness_inflight = inflight
                created = True
        if created:
            # Fora do lock: se o Future já tiver concluído, o callback roda na hora.
            inflight.add_done_callback(self._clear_readiness_inflight)
        try:
            result = await asyncio.wait_for(
                asyncio.shield(asyncio.wrap_future(inflight, loop=loop)),
                timeout=timeout_s,
            )
        except asyncio.TimeoutError:
            return not_ready_payload(
                "readiness_timeout",
                "Tempo limite excedido ao aguardar verificação de prontidão.",
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            return not_ready_payload(
                "readiness_error", "Falha ao verificar prontidão do runtime."
            )
        if not isinstance(result, dict):
            return not_ready_payload(
                "readiness_error", "Resposta inválida da verificação de prontidão."
            )
        return result

    def _resolve_resource_node(
        self, scope_type: ScopeType, scope_id: str
    ) -> Optional[ResourceNode]:
        """Resolve o nó de autorização correspondente ao escopo (None quando inexistente)."""
        if scope_type == ScopeType.SYSTEM:
            return ResourceNode(
                scope_type=ScopeType.SYSTEM, scope_id="system", inherit_permissions=False
            )
        if scope_type == ScopeType.LIBRARY:
            if scope_id in getattr(self.library, "libraries", {}):
                return self.library.library_node(scope_id)
            return None
        if scope_type == ScopeType.FOLDER:
            if scope_id in getattr(self.library, "folders", {}):
                return self.library.folder_node(scope_id)
            return None
        if scope_type == ScopeType.DOCUMENT:
            if scope_id in getattr(self.library, "documents", {}):
                return self.library.document_node(scope_id)
            return None
        return None

    def recover_audit_outbox_on_startup(self, limit: int = 200) -> int:
        """Tenta publicar pendências da outbox no startup do runtime (idempotente)."""
        if self.backend is None or not self.audit.is_persistent:
            return 0
        try:
            published = self.audit.drain_outbox(
                limit, owner=self.audit_reconciler.owner
            )
            self.audit_reconciler.last_run_at = datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%f+00:00"
            )
            self.audit_reconciler.last_published_count = published
            self.audit_reconciler.last_error = self.audit._outbox_last_reconciliation_error
            return published
        except Exception as exc:
            self.audit_reconciler.last_error = f"{type(exc).__name__}: {exc}"[:400]
            return 0

    async def start_audit_reconciliation(self) -> None:
        """Inicia UM reconciliador em background; o primeiro ciclo drena sem bloquear o startup.

        Recuperação síncrona explícita permanece disponível via
        ``recover_audit_outbox_on_startup`` para manutenção/testes.
        """
        if self.backend is None:
            return
        self.audit_reconciler.start()

    async def stop_audit_reconciliation(self) -> None:
        await self.audit_reconciler.stop()

    def audit_reconciler_status(self) -> Dict[str, Any]:
        reconciler = self.audit_reconciler
        return {
            "running": bool(reconciler._task is not None and not reconciler._task.done()),
            "interval_seconds": reconciler.interval_seconds,
            "owner": reconciler.owner,
            "last_run_at": reconciler.last_run_at,
            "last_error": reconciler.last_error,
            "last_published_count": reconciler.last_published_count,
        }

    def _effective_backend(self) -> Any:
        scoped = getattr(self._op_backend_local, "backend", None)
        return scoped if scoped is not None else self.backend

    @contextmanager
    def _scoped_backend(self, backend: Any) -> Iterator[None]:
        """Sobrescreve temporariamente o backend utilizado pela thread atual em operações isoladas."""
        prev = getattr(self._op_backend_local, "backend", None)
        self._op_backend_local.backend = backend
        try:
            yield
        finally:
            self._op_backend_local.backend = prev

    def _backup_lock(self) -> DistributedLeaseLock:
        be = self._effective_backend()
        if be is None:
            raise RuntimeError("Backend SurrealDB indisponível para trava distribuída.")
        return DistributedLeaseLock(
            backend=be,
            table="backup_lock",
            record_key="singleton",
            holder_field="holder",
        )

    def _read_setting_bool(self, key: str, legacy_row: Optional[Dict[str, Any]]) -> bool:
        if self.backend is None:
            return False
        row = self.backend.get_by_id(f"system_setting:{key}", table="system_setting")
        if row is not None and row.get("bool_value") is not None:
            return bool(row.get("bool_value"))
        if legacy_row is not None and key in legacy_row:
            return bool(legacy_row.get(key, False))
        return False

    def _load_system_flags(self) -> None:
        if self.backend is None:
            return
        legacy_row = self.backend.get_by_id("system_flag:singleton")
        mm = self._read_setting_bool("maintenance_mode", legacy_row)
        ub = self._read_setting_bool("uploads_blocked", legacy_row)
        b_row = self.backend.get_by_id("backup_lock:singleton", table="backup_lock")
        with self._flag_lock:
            self._maintenance_mode = mm
            self._uploads_blocked = ub
            if b_row is not None and str(b_row.get("lock_state") or "") in ("active", "pending"):
                self._backup_quiesce_until = _parse_optional_dt(b_row.get("expires_at"))
                self._backup_quiesce_holder = b_row.get("holder")
                self._backup_owner_token = b_row.get("owner_token")
                self._backup_fencing_token = int(b_row.get("fencing_token") or 0)
            else:
                self._backup_quiesce_until = None
                self._backup_quiesce_holder = None
                self._backup_owner_token = None

    @property
    def maintenance_mode(self) -> bool:
        if self.backend is not None:
            self._load_system_flags()
        return self._maintenance_mode

    @maintenance_mode.setter
    def maintenance_mode(self, value: bool) -> None:
        self.set_system_flag(maintenance_mode=value)

    @property
    def uploads_blocked(self) -> bool:
        if self.backend is not None:
            self._load_system_flags()
        return self._uploads_blocked

    @uploads_blocked.setter
    def uploads_blocked(self, value: bool) -> None:
        self.set_system_flag(uploads_blocked=value)

    def _write_setting_bool(self, key: str, value: bool) -> bool:
        assert self.backend is not None
        rid = to_record_id("system_setting", key)
        full_id = f"system_setting:{key}"
        expected = bool(value)
        for _ in range(4):
            now = datetime.now(timezone.utc)
            self.backend.query_with_retry(
                """
                UPSERT $rid SET
                    key = $k,
                    bool_value = $v,
                    version = (version ?? 0) + 1,
                    updated_at = $now
                RETURN AFTER;
                """,
                {"rid": rid, "k": key, "v": expected, "now": now},
                retry_already_exists=True,
                idempotent=True,
            )
            verified = self.backend.get_by_id(full_id, table="system_setting")
            if verified is not None and bool(verified.get("bool_value")) is expected:
                return expected
        raise RuntimeError(f"Falha ao confirmar persistência da configuração '{key}' no SurrealDB.")

    def set_system_flag(
        self,
        *,
        maintenance_mode: Optional[bool] = None,
        uploads_blocked: Optional[bool] = None,
    ) -> None:
        with self._flag_lock:
            if maintenance_mode is not None:
                self._maintenance_mode = bool(maintenance_mode)
            if uploads_blocked is not None:
                self._uploads_blocked = bool(uploads_blocked)
            if self.backend is None:
                return
            if maintenance_mode is not None:
                self._maintenance_mode = self._write_setting_bool(
                    "maintenance_mode", bool(maintenance_mode)
                )
            if uploads_blocked is not None:
                self._uploads_blocked = self._write_setting_bool(
                    "uploads_blocked", bool(uploads_blocked)
                )

    def acquire_backup_quiesce_lease(
        self,
        *,
        holder: str = "bucketows-backup",
        ttl_seconds: int = 180,
        owner_token: Optional[str] = None,
    ) -> DistributedLockResult:
        """Adquire exclusivamente a trava distribuída `backup_lock:singleton` com fencing token."""
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava de backup é obrigatório.")
        ttl = max(1, int(ttl_seconds))
        be = self._effective_backend()
        if be is None:
            with self._flag_lock:
                now = datetime.now(timezone.utc)
                until = now + timedelta(seconds=ttl)
                if self._backup_quiesce_until is not None and self._backup_quiesce_until > now:
                    raise BackupLockConflictError(
                        f"Trava de backup já ativa para '{self._backup_quiesce_holder}' até "
                        f"{self._backup_quiesce_until.isoformat()}."
                    )
                self._backup_fencing_token += 1
                tok = owner_token or f"{clean_holder}:{uuid4().hex}"
                self._backup_quiesce_until = until
                self._backup_quiesce_holder = clean_holder
                self._backup_owner_token = tok
                return DistributedLockResult(
                    holder=clean_holder,
                    owner_token=tok,
                    fencing_token=self._backup_fencing_token,
                    version=self._backup_fencing_token,
                    expires_at=until,
                )

        try:
            from open_notebook.database.state_store import (
                SurrealBackend,
                get_surreal_backup_coord_timeout,
            )

            if isinstance(be, SurrealBackend):
                with be.timeout_scope(get_surreal_backup_coord_timeout()):
                    lease = self._backup_lock().acquire(
                        holder=clean_holder,
                        ttl_seconds=ttl,
                        owner_token=owner_token,
                    )
            else:
                lease = self._backup_lock().acquire(
                    holder=clean_holder,
                    ttl_seconds=ttl,
                    owner_token=owner_token,
                )
        except DistributedLockConflictError as exc:
            raise BackupLockConflictError(str(exc)) from exc

        with self._flag_lock:
            self._backup_quiesce_until = lease.expires_at
            self._backup_quiesce_holder = lease.holder
            self._backup_owner_token = lease.owner_token
            self._backup_fencing_token = lease.fencing_token
        return lease

    def acquire_backup_quiesce(
        self,
        *,
        holder: str = "bucketows-backup",
        ttl_seconds: int = 180,
    ) -> datetime:
        return self.acquire_backup_quiesce_lease(
            holder=holder, ttl_seconds=ttl_seconds
        ).expires_at

    def renew_backup_quiesce_lease(
        self,
        *,
        holder: str,
        ttl_seconds: int = 180,
        owner_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> DistributedLockResult:
        """Renova a trava somente para o titular + owner_token + fencing_token ativos."""
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava de backup é obrigatório.")
        ttl = max(1, int(ttl_seconds))
        be = self._effective_backend()
        if be is None:
            with self._flag_lock:
                now = datetime.now(timezone.utc)
                until = now + timedelta(seconds=ttl)
                if (
                    self._backup_quiesce_holder != clean_holder
                    or self._backup_quiesce_until is None
                    or self._backup_quiesce_until <= now
                    or (owner_token is not None and self._backup_owner_token != owner_token)
                    or (fencing_token is not None and self._backup_fencing_token != fencing_token)
                ):
                    raise BackupLockConflictError(
                        "Não foi possível renovar a trava de backup: inexistente, expirada ou pertencente a outro operador."
                    )
                self._backup_quiesce_until = until
                return DistributedLockResult(
                    holder=clean_holder,
                    owner_token=self._backup_owner_token or "",
                    fencing_token=self._backup_fencing_token,
                    version=self._backup_fencing_token,
                    expires_at=until,
                )

        try:
            from open_notebook.database.state_store import (
                SurrealBackend,
                get_surreal_backup_coord_timeout,
            )

            if isinstance(be, SurrealBackend):
                with be.timeout_scope(get_surreal_backup_coord_timeout()):
                    lease = self._backup_lock().renew(
                        holder=clean_holder,
                        ttl_seconds=ttl,
                        owner_token=owner_token,
                        fencing_token=fencing_token,
                    )
            else:
                lease = self._backup_lock().renew(
                    holder=clean_holder,
                    ttl_seconds=ttl,
                    owner_token=owner_token,
                    fencing_token=fencing_token,
                )
        except DistributedLockConflictError as exc:
            raise BackupLockConflictError(str(exc)) from exc
        with self._flag_lock:
            self._backup_quiesce_until = lease.expires_at
        return lease

    def renew_backup_quiesce(
        self,
        *,
        holder: str,
        ttl_seconds: int = 180,
        owner_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> datetime:
        return self.renew_backup_quiesce_lease(
            holder=holder,
            ttl_seconds=ttl_seconds,
            owner_token=owner_token,
            fencing_token=fencing_token,
        ).expires_at

    def release_backup_quiesce(
        self,
        *,
        holder: str,
        owner_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> bool:
        """Libera a trava de backup apenas pelo proprietário/fence autorizado."""
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava de backup é obrigatório.")
        be = self._effective_backend()
        if be is None:
            with self._flag_lock:
                now = datetime.now(timezone.utc)
                is_live = self._backup_quiesce_until is not None and self._backup_quiesce_until > now
                if is_live:
                    if self._backup_quiesce_holder not in (None, clean_holder):
                        raise BackupLockOwnershipError(
                            f"Trava de backup pertence a '{self._backup_quiesce_holder}' e não pode ser liberada por '{clean_holder}'."
                        )
                    if owner_token is not None and self._backup_owner_token != owner_token:
                        raise BackupLockOwnershipError("Token de propriedade divergente na liberação.")
                    if fencing_token is not None and self._backup_fencing_token != fencing_token:
                        raise BackupLockOwnershipError("Fencing token divergente na liberação.")
                if (
                    self._backup_quiesce_holder == clean_holder
                    and (fencing_token is None or fencing_token == self._backup_fencing_token)
                ):
                    self._backup_quiesce_until = None
                    self._backup_quiesce_holder = None
                    self._backup_owner_token = None
                    return True
                return False

        try:
            from open_notebook.database.state_store import (
                SurrealBackend,
                get_surreal_backup_coord_timeout,
            )

            if isinstance(be, SurrealBackend):
                with be.timeout_scope(get_surreal_backup_coord_timeout()):
                    released = self._backup_lock().release(
                        holder=clean_holder,
                        owner_token=owner_token,
                        fencing_token=fencing_token,
                    )
            else:
                released = self._backup_lock().release(
                    holder=clean_holder,
                    owner_token=owner_token,
                    fencing_token=fencing_token,
                )
        except DistributedLockOwnershipError as exc:
            raise BackupLockOwnershipError(str(exc)) from exc
        except DistributedLockConflictError as exc:
            raise BackupLockConflictError(str(exc)) from exc

        if released:
            with self._flag_lock:
                self._backup_quiesce_until = None
                self._backup_quiesce_holder = None
                self._backup_owner_token = None
        return released

    def set_backup_quiesce(
        self,
        *,
        active: bool,
        holder: str = "bucketows-backup",
        ttl_seconds: int = 180,
    ) -> Optional[datetime]:
        """Compatibilidade para coordenação de janela de quiesce consistente."""
        if active:
            return self.acquire_backup_quiesce(holder=holder, ttl_seconds=ttl_seconds)
        self.release_backup_quiesce(holder=holder)
        return None

    def get_backup_quiesce_status(self) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        if self.backend is not None:
            row = self.backend.get_by_id("backup_lock:singleton", table="backup_lock")
            if not row:
                return {"active": False, "holder": None, "until": None, "fencing_token": 0, "owner_token": None}
            state = str(row.get("lock_state") or "released")
            until = _parse_optional_dt(row.get("expires_at"))
            holder = row.get("holder")
            active = state in ("active", "pending") and bool(until and until > now)
            return {
                "active": active,
                "holder": holder if active else None,
                "until": until if active else None,
                "fencing_token": int(row.get("fencing_token") or 0),
                "owner_token": row.get("owner_token") if active else None,
                "lock_state": state if active else "released",
            }
        with self._flag_lock:
            until_mem = self._backup_quiesce_until
            active = bool(until_mem and until_mem > now)
            return {
                "active": active,
                "holder": self._backup_quiesce_holder if active else None,
                "until": until_mem if active else None,
                "fencing_token": self._backup_fencing_token,
                "owner_token": self._backup_owner_token if active else None,
                "lock_state": "active" if active else "released",
            }

    def is_backup_quiesce_active(self) -> bool:
        return bool(self.get_backup_quiesce_status()["active"])

    def begin_backup_audit_write(self) -> None:
        with self._backup_audit_lock:
            self._pending_backup_audit_writes += 1

    def end_backup_audit_write(self) -> None:
        with self._backup_audit_lock:
            self._pending_backup_audit_writes = max(
                0, self._pending_backup_audit_writes - 1
            )

    def register_unresolved_audit_guard(self, guard_key: str) -> None:
        with self._backup_audit_lock:
            self._unresolved_audit_guards.add(guard_key)

    def resolve_pending_audit_guards(self, be: Any) -> None:
        """Liquida cercas de auditoria pendentes antes de liberar drenagem de backup."""
        if be is None or not callable(getattr(be, "query_with_retry", None)):
            return
        with self._backup_audit_lock:
            guards = list(self._unresolved_audit_guards)
        if not guards:
            return
        for gk in guards:
            try:
                rows = be.query_with_retry(
                    """
                    UPSERT $guard_rid SET
                        key = $gk,
                        state = (IF state == 'committed' THEN 'committed' ELSE 'aborted' END),
                        updated_at = $now
                    RETURN AFTER;
                    """,
                    {
                        "guard_rid": to_record_id("system_state", gk),
                        "gk": gk,
                        "now": datetime.now(timezone.utc),
                    },
                    retry_already_exists=True,
                    idempotent=True,
                )
            except Exception:
                continue
            if rows and isinstance(rows[0], dict) and rows[0].get("state") in ("committed", "aborted"):
                with self._backup_audit_lock:
                    if gk in self._unresolved_audit_guards:
                        self._unresolved_audit_guards.remove(gk)
                        self._pending_backup_audit_writes = max(
                            0, self._pending_backup_audit_writes - 1
                        )

    def pending_backup_audit_writes_count(self) -> int:
        with self._backup_audit_lock:
            return int(self._pending_backup_audit_writes)

    def count_inflight_vault_physical_ops(self) -> Dict[str, int]:
        """Conta operações físicas do Vault e limpezas RAG admitidas e em andamento."""
        be = self._effective_backend()
        if be is None:
            in_mem = self.library.inflight_physical_ops_count()
            pending_audit = self.pending_backup_audit_writes_count()
            return {
                "file_object_deleting": in_mem,
                "physical_unlink_inflight": 0,
                "replaced_original_deleting": 0,
                "prepared_original_deleting": 0,
                "prepared_original_publishing": 0,
                "rag_index_cleaning": 0,
                "pending_backup_audit_writes": pending_audit,
                "total": in_mem + pending_audit,
            }
        self.resolve_pending_audit_guards(be)
        rows = be.query(
            """
            RETURN {
                file_object_deleting: (
                    SELECT count() AS total FROM file_object
                    WHERE quarantine_status = 'deleting'
                      AND delete_claim_token != NONE
                      AND delete_claim_expires_at != NONE
                      AND delete_claim_expires_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                physical_unlink_inflight: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'physical_unlink_inflight'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                replaced_original_deleting: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'replaced_original_deleting'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                prepared_original_deleting: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'prepared_original_deleting'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                prepared_original_publishing: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'prepared_original_active'
                      AND lease_until != NONE
                      AND lease_until > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                rag_index_cleaning: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'rag_index_cleaning'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                expired_rag_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'rag_index_cleaning'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                ),
                expired_prep_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'prepared_original_deleting'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                ),
                pending_prep_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'prepared_original_pending_unlink'
                       OR (
                           state = 'prepared_original_active'
                           AND lease_until != NONE
                           AND lease_until <= time::now()
                       )
                ),
                expired_phys_unlink_keys: (
                    SELECT VALUE (details.os_lock_key ?? key) FROM system_state
                    WHERE state = 'physical_unlink_inflight'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                ),
                expired_repdel_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'replaced_original_deleting'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                )
            };
            """
        )
        if not rows or not isinstance(rows[0], dict):
            raise RuntimeError(
                "Falha ao consultar operações físicas do Vault em andamento no SurrealDB (fail-closed)."
            )
        from open_notebook.vault.library import finalize_vault_inflight_ops_counts

        counts = finalize_vault_inflight_ops_counts(
            rows[0],
            storage=self.storage,
            local_inflight=self.library.inflight_physical_ops_count(),
            fail_closed_error_cls=RuntimeError,
            include_totals=True,
        )
        pending_audit = self.pending_backup_audit_writes_count()
        counts["pending_backup_audit_writes"] = pending_audit
        counts["total"] = int(counts.get("total") or 0) + pending_audit
        return counts

    def wait_for_backup_quiesce_drain(
        self,
        *,
        timeout_seconds: float = 15.0,
        poll_interval: float = 0.1,
        holder: Optional[str] = None,
        owner_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Aguarda drenagem de jobs e operações físicas do Vault após aquisição de backup_lock."""
        from open_notebook.backup.service import BackupNotQuiescedError

        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        step = max(0.02, min(1.0, float(poll_interval)))
        pin_holder = holder is not None
        expected_holder: Optional[str] = holder
        pin_owner_token = owner_token is not None
        expected_owner_token: Optional[str] = owner_token
        expected_fencing_token: Optional[int] = (
            int(fencing_token) if fencing_token is not None else None
        )
        while True:
            status = self.get_backup_quiesce_status()
            if not status.get("active"):
                raise BackupNotQuiescedError(
                    "Trava de quiesce de backup inativa ou expirada durante a drenagem."
                )
            cur_holder = status.get("holder")
            if pin_holder and cur_holder != expected_holder:
                raise BackupNotQuiescedError(
                    f"Trava de quiesce pertence a '{cur_holder}', não a '{expected_holder}'."
                )
            if not pin_holder:
                expected_holder = cur_holder
                pin_holder = True

            cur_owner_token = status.get("owner_token")
            if pin_owner_token and cur_owner_token != expected_owner_token:
                raise BackupNotQuiescedError(
                    "Token de propriedade da trava de quiesce divergente durante a drenagem."
                )
            if not pin_owner_token:
                expected_owner_token = cur_owner_token
                pin_owner_token = True

            cur_fence = int(status.get("fencing_token") or 0)
            if expected_fencing_token is not None and cur_fence != expected_fencing_token:
                raise BackupNotQuiescedError(
                    "Fencing token da trava de quiesce divergente durante a drenagem."
                )
            if expected_fencing_token is None:
                expected_fencing_token = cur_fence

            if self.backend is not None:
                running_rows = self.backend.query(
                    "SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL;"
                )
                running_jobs = (
                    int(running_rows[0].get("total") or 0)
                    if running_rows and isinstance(running_rows[0], dict)
                    else 0
                )
            else:
                running_jobs = 0

            vault_ops = self.count_inflight_vault_physical_ops()
            if running_jobs == 0 and vault_ops["total"] == 0:
                status_after = self.get_backup_quiesce_status()
                if (
                    not status_after.get("active")
                    or status_after.get("holder") != expected_holder
                    or status_after.get("owner_token") != expected_owner_token
                    or int(status_after.get("fencing_token") or 0) != expected_fencing_token
                ):
                    raise BackupNotQuiescedError(
                        "Trava de quiesce de backup expirou ou mudou de titularidade durante a verificação de drenagem."
                    )
                return {
                    "drained": True,
                    "running_jobs": 0,
                    "vault_physical_ops": vault_ops,
                    "fencing_token": expected_fencing_token,
                }
            if time.monotonic() >= deadline:
                raise BackupNotQuiescedError(
                    f"Drenagem de quiesce expirou com {running_jobs} job(s) e "
                    f"{vault_ops['total']} operação(ões) física(s) do Vault em andamento "
                    f"({vault_ops})."
                )
            time.sleep(step)


_runtime_instance: Optional[BucketOWSRuntime] = None


def get_runtime() -> BucketOWSRuntime:
    global _runtime_instance
    if _runtime_instance is None:
        _runtime_instance = BucketOWSRuntime()
    return _runtime_instance


def set_runtime(rt: BucketOWSRuntime) -> None:
    global _runtime_instance
    _runtime_instance = rt


async def get_current_actor(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    bucketows_session: Optional[str] = Cookie(default=None),
    rt: BucketOWSRuntime = Depends(get_runtime),
) -> AuthenticatedActor:
    """Autentica via cookie de sessão HttpOnly ou Bearer token de Service Account."""
    if bucketows_session:
        try:
            user, sess = rt.auth.authenticate_session(bucketows_session)
            return AuthenticatedActor(
                actor_id=user.id,
                username=user.username,
                is_service_account=False,
                user=user,
                session=sess,
            )
        except Exception as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    if authorization and authorization.lower().startswith("bearer "):
        raw_tok = authorization.split(" ", 1)[1].strip()
        if raw_tok.startswith("bkt_"):
            try:
                svc, tok = rt.auth.authenticate_api_token(raw_tok)
                return AuthenticatedActor(
                    actor_id=svc.id,
                    username=svc.name,
                    is_service_account=True,
                    service_account=svc,
                    api_token=tok,
                )
            except Exception as exc:
                raise HTTPException(status_code=401, detail=str(exc)) from exc

    raise HTTPException(status_code=401, detail="Autenticação obrigatória.")


def require_permission(
    rt: BucketOWSRuntime,
    actor: AuthenticatedActor,
    permission: str,
    node: Optional[ResourceNode] = None,
) -> None:
    decision = rt.pdp.evaluate(
        actor.actor_id,
        permission,
        node,
        token_scopes=actor.token_scopes,
    )
    if not decision.allowed:
        rt.audit.record(
            action=f"authz.denied.{permission}",
            resource_type=node.scope_type.value if node else "system",
            resource_id=node.scope_id if node else None,
            outcome="denied",
            actor_id=actor.actor_id,
            reason=decision.reason,
        )
        raise HTTPException(status_code=403, detail=decision.reason)
