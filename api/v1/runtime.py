"""Contêiner de runtime e dependências autenticadas/autorizadas da API `/api/v1`."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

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
        self._maintenance_mode: bool = False
        self._uploads_blocked: bool = False
        self._load_system_flags()

    def _load_system_flags(self) -> None:
        if self.backend is None:
            return
        row = self.backend.get_by_id("system_flag:singleton")
        if row:
            self._maintenance_mode = bool(row.get("maintenance_mode", False))
            self._uploads_blocked = bool(row.get("uploads_blocked", False))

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
        if maintenance_mode is not None:
            self._maintenance_mode = maintenance_mode
        if uploads_blocked is not None:
            self._uploads_blocked = uploads_blocked
        if self.backend is not None:
            now = datetime.now(timezone.utc)
            existing = self.backend.get_by_id("system_flag:singleton")
            if not existing:
                self.backend.query(
                    """
                    CREATE system_flag:singleton SET
                        maintenance_mode = $mm,
                        uploads_blocked = $ub,
                        updated_at = $now;
                    """,
                    {
                        "mm": bool(maintenance_mode) if maintenance_mode is not None else False,
                        "ub": bool(uploads_blocked) if uploads_blocked is not None else False,
                        "now": now,
                    },
                )
                return
            updates: dict[str, object] = {"updated_at": now}
            if maintenance_mode is not None:
                updates["maintenance_mode"] = maintenance_mode
            if uploads_blocked is not None:
                updates["uploads_blocked"] = uploads_blocked
            self.backend.patch_fields("system_flag", "system_flag:singleton", updates)

    def set_backup_quiesce(
        self,
        *,
        active: bool,
        holder: str = "backup",
        ttl_seconds: int = 180,
    ) -> Optional[datetime]:
        """Coordena janela de quiesce consistente entre banco SurrealDB e Vault."""
        now = datetime.now(timezone.utc)
        if active:
            from datetime import timedelta

            until = now + timedelta(seconds=max(10, ttl_seconds))
            if self.backend is not None:
                existing = self.backend.get_by_id("system_flag:singleton")
                if not existing:
                    self.backend.query(
                        """
                        CREATE system_flag:singleton SET
                            maintenance_mode = false,
                            uploads_blocked = false,
                            backup_quiesce_until = $until,
                            backup_quiesce_holder = $holder,
                            updated_at = $now;
                        """,
                        {"until": until, "holder": holder, "now": now},
                    )
                else:
                    self.backend.patch_fields(
                        "system_flag",
                        "system_flag:singleton",
                        {
                            "backup_quiesce_until": until,
                            "backup_quiesce_holder": holder,
                            "updated_at": now,
                        },
                    )
            else:
                self._backup_quiesce_until: Optional[datetime] = until
            return until

        if self.backend is not None:
            self.backend.query(
                """
                UPDATE system_flag:singleton SET
                    backup_quiesce_until = NONE,
                    backup_quiesce_holder = NONE,
                    updated_at = $now;
                """,
                {"now": now},
            )
        else:
            self._backup_quiesce_until = None
        return None

    def is_backup_quiesce_active(self) -> bool:
        now = datetime.now(timezone.utc)
        if self.backend is not None:
            row = self.backend.get_by_id("system_flag:singleton")
            if not row:
                return False
            raw_until = row.get("backup_quiesce_until")
            if not raw_until:
                return False
            until = (
                datetime.fromisoformat(str(raw_until).replace("Z", "+00:00"))
                if not isinstance(raw_until, datetime)
                else raw_until
            )
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
            return until > now
        until_mem = getattr(self, "_backup_quiesce_until", None)
        return bool(until_mem and until_mem > now)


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
