"""Contêiner de runtime e dependências autenticadas/autorizadas da API `/api/v1`."""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import Cookie, Depends, Header, HTTPException, Request

from open_notebook.ai.isolated_client import IsolatedAIClientService
from open_notebook.auth.models import ApiToken, ServiceAccount, User, UserSession
from open_notebook.auth.rbac import PolicyDecisionPoint, ResourceNode
from open_notebook.auth.service import AuthService
from open_notebook.backup.service import BackupService
from open_notebook.chat.service import IsolatedChatService
from open_notebook.database.state_store import SurrealBackend, build_backend_from_env
from open_notebook.processing.queue import GPUConcurrencyController, ProcessingQueue
from open_notebook.rag.engine import IsolatedRAGEngine
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.egress import EgressPolicyGuard
from open_notebook.security.secrets import get_secret_provider, validate_startup_secrets
from open_notebook.transcriber.service import TranscriberService
from open_notebook.vault.library import LibraryService
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import VaultStorage

SESSION_COOKIE_NAME = "bucketows_session"
CSRF_COOKIE_NAME = "bucketows_csrf"


class BackupLockConflictError(RuntimeError):
    """Indica conflito ou expiração na aquisição/renovação exclusiva da trava de backup."""


class BackupLockOwnershipError(PermissionError):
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

        if not in_pytest:
            validate_startup_secrets(sec_provider, app_env=app_env)

        if backend is not None:
            self.backend: Optional[SurrealBackend] = backend
        elif should_persist or os.environ.get("SURREAL_URL", "").strip():
            self.backend = build_backend_from_env(require_for_prod=bool(should_persist))
        else:
            self.backend = None

        enc_key = sec_provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY")
        session_secret = sec_provider.get_secret("SESSION_SECRET")
        if not enc_key:
            if app_env in ("production", "prod", "staging") and not in_pytest:
                raise RuntimeError("OPEN_NOTEBOOK_ENCRYPTION_KEY obrigatório.")
            enc_key = "dev-local-enc-key-min16"
        if not session_secret:
            if app_env in ("production", "prod", "staging") and not in_pytest:
                raise RuntimeError("SESSION_SECRET obrigatório.")
            session_secret = "dev-local-session-secret-16"

        self.audit = AuditLogger(backend=self.backend)
        self.keyring = KeyRing.from_master_secret(enc_key)
        self.cipher = SecretCipher(self.keyring)
        self.pdp = PolicyDecisionPoint(backend=self.backend)
        self.auth = AuthService(
            pdp=self.pdp,
            audit=self.audit,
            cipher=self.cipher,
            session_pepper=session_secret,
            backend=self.backend,
        )
        self.storage = VaultStorage(root=storage_root)
        self.quarantine = QuarantinePipeline()
        self.library = LibraryService(
            pdp=self.pdp,
            storage=self.storage,
            quarantine=self.quarantine,
            audit=self.audit,
            backend=self.backend,
        )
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
        self._flag_lock = threading.RLock()
        self._maintenance_mode: bool = False
        self._uploads_blocked: bool = False
        self._backup_quiesce_until: Optional[datetime] = None
        self._backup_quiesce_holder: Optional[str] = None
        self._load_system_flags()

    def _load_system_flags(self) -> None:
        if self.backend is None:
            return
        row = self.backend.get_by_id("system_flag:singleton")
        if row:
            with self._flag_lock:
                self._maintenance_mode = bool(row.get("maintenance_mode", False))
                self._uploads_blocked = bool(row.get("uploads_blocked", False))
                self._backup_quiesce_until = _parse_optional_dt(row.get("backup_quiesce_until"))
                self._backup_quiesce_holder = row.get("backup_quiesce_holder")

    def _ensure_system_flag_singleton(self) -> None:
        """Inicializa `system_flag:singleton` idempotentemente sem sobrescrever campos existentes."""
        if self.backend is None:
            return
        now = datetime.now(timezone.utc)
        self.backend.query_with_retry(
            """
            UPSERT system_flag:singleton SET
                updated_at = updated_at ?? $now
            RETURN AFTER;
            """,
            {"now": now},
            retry_already_exists=True,
        )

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
            now = datetime.now(timezone.utc)
            set_clauses = ["updated_at = $now"]
            params: Dict[str, Any] = {"now": now}
            if maintenance_mode is not None:
                set_clauses.append("maintenance_mode = $mm")
                params["mm"] = bool(maintenance_mode)
            if uploads_blocked is not None:
                set_clauses.append("uploads_blocked = $ub")
                params["ub"] = bool(uploads_blocked)
            sql = f"UPSERT system_flag:singleton SET {', '.join(set_clauses)} RETURN AFTER;"
            rows = self.backend.query_with_retry(sql, params, retry_already_exists=True)
            if rows and isinstance(rows[0], dict):
                self._maintenance_mode = bool(rows[0].get("maintenance_mode", False))
                self._uploads_blocked = bool(rows[0].get("uploads_blocked", False))

    def acquire_backup_quiesce(
        self,
        *,
        holder: str = "bucketows-backup",
        ttl_seconds: int = 180,
    ) -> datetime:
        """Adquire exclusivamente a trava de quiesce sem afetar manutenção ou bloqueio de uploads."""
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava de backup é obrigatório.")
        ttl = max(1, int(ttl_seconds))
        with self._flag_lock:
            now = datetime.now(timezone.utc)
            until = now + timedelta(seconds=ttl)
            if self.backend is None:
                if (
                    self._backup_quiesce_until is not None
                    and self._backup_quiesce_until > now
                    and self._backup_quiesce_holder != clean_holder
                ):
                    raise BackupLockConflictError(
                        f"Trava de backup já ativa para '{self._backup_quiesce_holder}' até "
                        f"{self._backup_quiesce_until.isoformat()}."
                    )
                self._backup_quiesce_until = until
                self._backup_quiesce_holder = clean_holder
                return until

            for attempt in range(8):
                self._ensure_system_flag_singleton()
                now = datetime.now(timezone.utc)
                until = now + timedelta(seconds=ttl)
                rows = self.backend.query_with_retry(
                    """
                    UPDATE system_flag:singleton SET
                        backup_quiesce_until = $until,
                        backup_quiesce_holder = $holder,
                        updated_at = $now
                    WHERE (
                        backup_quiesce_until == NONE
                        OR backup_quiesce_until <= $now
                        OR backup_quiesce_holder == $holder
                    )
                    RETURN AFTER;
                    """,
                    {"until": until, "holder": clean_holder, "now": now},
                )
                if rows:
                    self._backup_quiesce_until = _parse_optional_dt(rows[0].get("backup_quiesce_until")) or until
                    self._backup_quiesce_holder = str(rows[0].get("backup_quiesce_holder") or clean_holder)
                    return self._backup_quiesce_until

                row = self.backend.get_by_id("system_flag:singleton")
                if row is None:
                    continue
                current_until = _parse_optional_dt(row.get("backup_quiesce_until"))
                current_holder = row.get("backup_quiesce_holder")
                check_now = datetime.now(timezone.utc)
                if current_until is not None and current_until > check_now and current_holder != clean_holder:
                    raise BackupLockConflictError(
                        f"Trava de backup já ativa para '{current_holder}' até {current_until.isoformat()}."
                    )
                if attempt == 7:
                    raise BackupLockConflictError("Falha ao adquirir trava exclusiva de backup.")
            raise BackupLockConflictError("Falha ao adquirir trava exclusiva de backup.")

    def renew_backup_quiesce(
        self,
        *,
        holder: str,
        ttl_seconds: int = 180,
    ) -> datetime:
        """Renova a validade da trava apenas se ainda estiver ativa para o mesmo proprietário."""
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava de backup é obrigatório.")
        ttl = max(1, int(ttl_seconds))
        with self._flag_lock:
            now = datetime.now(timezone.utc)
            until = now + timedelta(seconds=ttl)
            if self.backend is None:
                if (
                    self._backup_quiesce_holder != clean_holder
                    or self._backup_quiesce_until is None
                    or self._backup_quiesce_until <= now
                ):
                    raise BackupLockConflictError(
                        "Não foi possível renovar a trava de backup: inexistente, expirada ou pertencente a outro operador."
                    )
                self._backup_quiesce_until = until
                return until

            rows = self.backend.query_with_retry(
                """
                UPDATE system_flag:singleton SET
                    backup_quiesce_until = $until,
                    updated_at = $now
                WHERE backup_quiesce_holder == $holder
                  AND backup_quiesce_until != NONE
                  AND backup_quiesce_until > $now
                RETURN AFTER;
                """,
                {"until": until, "holder": clean_holder, "now": now},
            )
            if not rows:
                raise BackupLockConflictError(
                    "Não foi possível renovar a trava de backup: inexistente, expirada ou pertencente a outro operador."
                )
            self._backup_quiesce_until = _parse_optional_dt(rows[0].get("backup_quiesce_until")) or until
            return self._backup_quiesce_until

    def release_backup_quiesce(self, *, holder: str) -> bool:
        """Libera a trava de backup apenas pelo proprietário autorizado."""
        clean_holder = holder.strip()
        if not clean_holder:
            raise ValueError("Identificador do proprietário da trava de backup é obrigatório.")
        with self._flag_lock:
            now = datetime.now(timezone.utc)
            if self.backend is None:
                if (
                    self._backup_quiesce_until is not None
                    and self._backup_quiesce_until > now
                    and self._backup_quiesce_holder not in (None, clean_holder)
                ):
                    raise BackupLockOwnershipError(
                        f"Trava de backup pertence a '{self._backup_quiesce_holder}' e não pode ser liberada por '{clean_holder}'."
                    )
                if self._backup_quiesce_holder == clean_holder:
                    self._backup_quiesce_until = None
                    self._backup_quiesce_holder = None
                    return True
                return False

            rows = self.backend.query_with_retry(
                """
                UPDATE system_flag:singleton SET
                    backup_quiesce_until = NONE,
                    backup_quiesce_holder = NONE,
                    updated_at = $now
                WHERE backup_quiesce_holder == $holder
                  AND backup_quiesce_until != NONE
                RETURN AFTER;
                """,
                {"holder": clean_holder, "now": now},
            )
            if rows:
                self._backup_quiesce_until = None
                self._backup_quiesce_holder = None
                return True

            row = self.backend.get_by_id("system_flag:singleton")
            if row:
                current_until = _parse_optional_dt(row.get("backup_quiesce_until"))
                current_holder = row.get("backup_quiesce_holder")
                if (
                    current_until is not None
                    and current_until > datetime.now(timezone.utc)
                    and current_holder not in (None, clean_holder)
                ):
                    raise BackupLockOwnershipError(
                        f"Trava de backup pertence a '{current_holder}' e não pode ser liberada por '{clean_holder}'."
                    )
            return False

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
            row = self.backend.get_by_id("system_flag:singleton")
            if not row:
                return {"active": False, "holder": None, "until": None}
            until = _parse_optional_dt(row.get("backup_quiesce_until"))
            holder = row.get("backup_quiesce_holder")
            active = bool(until and until > now)
            return {
                "active": active,
                "holder": holder if active else None,
                "until": until if active else None,
            }
        with self._flag_lock:
            until_mem = self._backup_quiesce_until
            active = bool(until_mem and until_mem > now)
            return {
                "active": active,
                "holder": self._backup_quiesce_holder if active else None,
                "until": until_mem if active else None,
            }

    def is_backup_quiesce_active(self) -> bool:
        return bool(self.get_backup_quiesce_status()["active"])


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
    if actor.is_service_account and actor.api_token is not None:
        if permission not in actor.api_token.scopes:
            rt.audit.record(
                action=f"authz.denied.{permission}",
                resource_type=node.scope_type.value if node else "system",
                resource_id=node.scope_id if node else None,
                outcome="denied",
                actor_id=actor.actor_id,
                reason="Escopo ausente no token de serviço.",
            )
            raise HTTPException(status_code=403, detail="Escopo de token insuficiente.")
        if node and actor.service_account and actor.service_account.library_ids:
            # Verifica se o recurso pertence às bibliotecas permitidas à service account
            lib_id = node.scope_id if node.scope_type.value == "library" else None
            if not lib_id:
                for anc_t, anc_id, _ in node.ancestors:
                    if anc_t.value == "library":
                        lib_id = anc_id
                        break
            if lib_id and lib_id not in actor.service_account.library_ids:
                raise HTTPException(status_code=403, detail="Biblioteca fora do escopo do token.")
        return

    decision = rt.pdp.evaluate(actor.actor_id, permission, node)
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
