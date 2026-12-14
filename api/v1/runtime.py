"""Contêiner de runtime e dependências autenticadas/autorizadas da API `/api/v1`."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from fastapi import Cookie, Depends, Header, HTTPException, Request

from open_notebook.ai.isolated_client import IsolatedAIClientService
from open_notebook.auth.models import ApiToken, ServiceAccount, User, UserSession
from open_notebook.auth.rbac import PolicyDecisionPoint, ResourceNode
from open_notebook.auth.service import AuthService
from open_notebook.backup.service import BackupService
from open_notebook.chat.service import IsolatedChatService
from open_notebook.processing.queue import GPUConcurrencyController, ProcessingQueue
from open_notebook.rag.engine import IsolatedRAGEngine
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.egress import EgressPolicyGuard
from open_notebook.security.secrets import get_secret_provider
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

    def __init__(self, storage_root: Optional[str] = None) -> None:
        sec_provider = get_secret_provider()
        enc_key = sec_provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY") or "dev-local-enc-key-min16"
        session_secret = sec_provider.get_secret("SESSION_SECRET") or "dev-local-session-secret-16"

        self.audit = AuditLogger()
        self.keyring = KeyRing.from_master_secret(enc_key)
        self.cipher = SecretCipher(self.keyring)
        self.pdp = PolicyDecisionPoint()
        self.auth = AuthService(
            pdp=self.pdp,
            audit=self.audit,
            cipher=self.cipher,
            session_pepper=session_secret,
        )
        self.storage = VaultStorage(root=storage_root)
        self.quarantine = QuarantinePipeline()
        self.library = LibraryService(
            pdp=self.pdp,
            storage=self.storage,
            quarantine=self.quarantine,
            audit=self.audit,
        )
        self.queue = ProcessingQueue()
        self.gpu = GPUConcurrencyController(
            max_gpu_tasks=int(os.environ.get("GPU_CONCURRENCY", "1"))
        )
        self.transcriber = TranscriberService()
        self.rag = IsolatedRAGEngine(self.library)
        self.chat = IsolatedChatService(
            pdp=self.pdp,
            library_service=self.library,
            rag=self.rag,
            audit=self.audit,
        )
        self.egress_guard = EgressPolicyGuard()
        self.ai_client = IsolatedAIClientService(
            cipher=self.cipher,
            egress_guard=self.egress_guard,
            audit=self.audit,
            gpu_controller=self.gpu,
        )
        self.backup = BackupService(
            library_service=self.library,
            auth_service=self.auth,
            audit=self.audit,
        )
        self.maintenance_mode: bool = False
        self.uploads_blocked: bool = False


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
