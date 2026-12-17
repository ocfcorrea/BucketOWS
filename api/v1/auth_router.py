"""Router `/api/v1/auth` — Autenticação individual, sessões em cookie HttpOnly, recuperação e Google OIDC."""

from __future__ import annotations

import os
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from api.v1.runtime import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    AuthenticatedActor,
    BucketOWSRuntime,
    get_current_actor,
    get_runtime,
    require_permission,
)
from open_notebook.auth.models import GoogleAuthMode, PermissionCatalog
from open_notebook.auth.service import (
    AccountLockedError,
    AuthenticationFailure,
    BootstrapUnavailableError,
)
from open_notebook.security.headers import resolve_client_ip
from open_notebook.security.passwords import PasswordPolicyError

router = APIRouter(prefix="/auth", tags=["v1-auth"])


class BootstrapRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=15, max_length=256)
    email: Optional[str] = None
    bootstrap_token: Optional[str] = None


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=1, max_length=256)
    totp_code: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=15, max_length=256)


class RecoveryConfirmRequest(BaseModel):
    token: str
    new_password: str = Field(..., min_length=15, max_length=256)


class StepUpAuthRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class GoogleConfigUpdateRequest(BaseModel):
    local_auth_enabled: Optional[bool] = None
    google_auth_enabled: Optional[bool] = None
    mode: Optional[GoogleAuthMode] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    allowed_domains: Optional[List[str]] = None
    allowed_emails: Optional[List[str]] = None
    require_admin_approval_for_new_links: Optional[bool] = None
    mfa_required_for_admins: Optional[bool] = None


def _is_secure_cookie() -> bool:
    override = os.environ.get("COOKIE_SECURE", "").strip().lower()
    if override in ("true", "false"):
        return override == "true"
    return os.environ.get("APP_ENV", "production").strip().lower() == "production"


def _set_session_cookies(response: Response, raw_token: str, csrf_token: str) -> None:
    secure = _is_secure_cookie()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


@router.get("/status")
async def auth_status(rt: BucketOWSRuntime = Depends(get_runtime)):
    bootstrap_req = not rt.auth.is_bootstrap_completed() and not rt.auth.has_superadmin()
    return {
        "auth_enabled": True,
        "public_registration_enabled": False,
        "bootstrap_required": bootstrap_req,
        "bootstrap_token_required": bootstrap_req and rt.auth.requires_bootstrap_token(),
        "google_auth_enabled": rt.auth.google_settings.google_auth_enabled,
        "local_auth_enabled": rt.auth.google_settings.local_auth_enabled,
    }


@router.post("/bootstrap", status_code=201)
async def bootstrap_superadmin(
    payload: BootstrapRequest,
    request: Request,
    x_bootstrap_token: Optional[str] = Header(default=None),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    token = payload.bootstrap_token or x_bootstrap_token
    source_ip = resolve_client_ip(request)
    try:
        user = rt.auth.bootstrap_superadmin(
            username=payload.username,
            full_name=payload.full_name,
            password=payload.password,
            email=payload.email,
            bootstrap_token=token,
            source_ip=source_ip,
            via_cli=False,
        )
    except AccountLockedError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except BootstrapUnavailableError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (PasswordPolicyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "message": "Superadministrador inicial criado com sucesso.",
    }


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if not rt.auth.google_settings.local_auth_enabled:
        raise HTTPException(status_code=403, detail="Autenticação local desabilitada.")

    source_ip = resolve_client_ip(request)
    user_agent = request.headers.get("user-agent", "unknown")

    try:
        user, raw_token, session = rt.auth.login_local(
            username=payload.username,
            password=payload.password,
            source_ip=source_ip,
            user_agent=user_agent,
            totp_code=payload.totp_code,
        )
    except AccountLockedError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except AuthenticationFailure as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    _set_session_cookies(response, raw_token, session.csrf_token)
    perms = sorted(rt.pdp.get_system_permissions(user.id))
    return {
        "user": {
            "id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "email": user.email,
            "mfa_enabled": user.mfa_enabled,
            "preferences": user.preferences,
        },
        "permissions": perms,
        "csrf_token": session.csrf_token,
    }


@router.post("/logout")
async def logout(
    response: Response,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if actor.session:
        rt.auth.revoke_session_by_id(actor.actor_id, actor.session.id, actor.actor_id)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return {"message": "Sessão encerrada com sucesso."}


@router.get("/me")
async def me(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if not actor.user:
        return {"service_account": actor.username, "scopes": sorted(actor.api_token.scopes if actor.api_token else [])}
    perms = sorted(rt.pdp.get_system_permissions(actor.user.id))
    return {
        "user": {
            "id": actor.user.id,
            "username": actor.user.username,
            "full_name": actor.user.full_name,
            "email": actor.user.email,
            "status": actor.user.status.value,
            "mfa_enabled": actor.user.mfa_enabled,
            "preferences": actor.user.preferences,
        },
        "permissions": perms,
    }


@router.get("/sessions")
async def list_sessions(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if actor.is_service_account:
        raise HTTPException(
            status_code=403, detail="Operação de sessões indisponível para contas de serviço."
        )
    sessions = rt.auth.list_active_sessions(actor.actor_id)
    return [
        {
            "id": s.id,
            "created_at": s.created_at.isoformat(),
            "last_activity_at": s.last_activity_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "current": (actor.session is not None and s.id == actor.session.id),
        }
        for s in sessions
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if actor.is_service_account:
        raise HTTPException(
            status_code=403, detail="Operação de sessões indisponível para contas de serviço."
        )
    ok = rt.auth.revoke_session_by_id(actor.actor_id, session_id, actor.actor_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Sessão não encontrada.")
    return {"message": "Sessão revogada."}


@router.post("/sessions/revoke-all")
async def revoke_all_sessions(
    response: Response,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if actor.is_service_account:
        raise HTTPException(
            status_code=403, detail="Operação de sessões indisponível para contas de serviço."
        )
    count = rt.auth.revoke_all_user_sessions(
        actor.actor_id, reason="user_requested", actor_id=actor.actor_id
    )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return {"revoked_count": count}


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if actor.is_service_account:
        raise HTTPException(
            status_code=403, detail="Alteração de senha indisponível para contas de serviço."
        )
    try:
        rt.auth.change_password(
            user_id=actor.actor_id,
            current_password=payload.current_password,
            new_password=payload.new_password,
            actor_id=actor.actor_id,
        )
    except AuthenticationFailure as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return {"message": "Senha alterada. Todas as sessões anteriores foram revogadas."}


@router.post("/step-up")
async def step_up_auth(
    payload: StepUpAuthRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if not actor.session or actor.is_service_account:
        raise HTTPException(status_code=403, detail="Reautenticação step-up exige sessão humana ativa.")
    try:
        sess = rt.auth.verify_step_up(
            user_id=actor.actor_id,
            session_id=actor.session.id,
            password=payload.password,
        )
    except AuthenticationFailure as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return {
        "step_up_verified": True,
        "verified_at": sess.last_step_up_at.isoformat() if sess.last_step_up_at else None,
    }


@router.post("/recovery/confirm")
async def confirm_recovery(
    payload: RecoveryConfirmRequest,
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        rt.auth.consume_recovery_token(
            raw_token=payload.token,
            new_password=payload.new_password,
            library_service=rt.library,
        )
    except AuthenticationFailure as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"message": "Senha redefinida com sucesso."}


@router.get("/policy")
async def get_auth_policy():
    """Política pública de senha/sessão para validação antecipada no frontend."""
    from open_notebook.security.passwords import PasswordService

    def _int_env(name: str, default: int, *, minimum: int = 1, maximum: int = 86400) -> int:
        raw = os.environ.get(name, "").strip()
        try:
            value = int(raw) if raw else default
        except ValueError:
            value = default
        return max(minimum, min(maximum, value))

    return {
        "password_min_length": PasswordService.MIN_LENGTH,
        "password_max_length": PasswordService.MAX_LENGTH,
        "username_min_length": 3,
        "username_max_length": 64,
        "full_name_min_length": 2,
        "full_name_max_length": 120,
        "bootstrap_token_ttl_hours": _int_env("BOOTSTRAP_TOKEN_TTL_HOURS", 24, maximum=720),
        "session_idle_timeout_seconds": _int_env(
            "SESSION_IDLE_TIMEOUT_SECONDS", 1800, minimum=60, maximum=604800
        ),
        "legacy_unscoped_routers_enabled": False,
        "mfa_totp_enabled": True,
    }


@router.get("/providers/settings")
async def get_auth_provider_settings(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_READ)
    gs = rt.auth.google_settings
    return {
        "local_auth_enabled": gs.local_auth_enabled,
        "google_auth_enabled": gs.google_auth_enabled,
        "mode": gs.mode.value,
        "client_id": gs.client_id,
        "client_secret_configured": bool(gs.client_secret_encrypted),
        "allowed_domains": gs.allowed_domains,
        "allowed_emails": gs.allowed_emails,
        "require_admin_approval_for_new_links": gs.require_admin_approval_for_new_links,
        "allow_auto_link_by_email": gs.allow_auto_link_by_email,
        "mfa_required_for_admins": gs.mfa_required_for_admins,
    }


@router.put("/providers/settings")
async def update_auth_provider_settings(
    payload: GoogleConfigUpdateRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_UPDATE)
    gs = rt.auth.google_settings

    target_local = (
        payload.local_auth_enabled
        if payload.local_auth_enabled is not None
        else gs.local_auth_enabled
    )
    target_google = (
        payload.google_auth_enabled
        if payload.google_auth_enabled is not None
        else gs.google_auth_enabled
    )
    target_client_id = (
        payload.client_id.strip() or None
        if payload.client_id is not None
        else gs.client_id
    )
    cleaned_secret: Optional[str] = None
    if payload.client_secret is not None:
        cleaned_secret = payload.client_secret.strip()
        if not cleaned_secret:
            raise HTTPException(
                status_code=400,
                detail="client_secret explícito não pode ser vazio ou conter apenas espaços.",
            )
    target_has_secret = bool(cleaned_secret) or bool(gs.client_secret_encrypted)
    target_domains = (
        payload.allowed_domains
        if payload.allowed_domains is not None
        else gs.allowed_domains
    )
    target_emails = (
        payload.allowed_emails
        if payload.allowed_emails is not None
        else gs.allowed_emails
    )

    if target_google and (not target_client_id or not target_has_secret):
        raise HTTPException(
            status_code=400,
            detail="Para habilitar Google OIDC é obrigatório informar client_id e client_secret.",
        )
    if target_google and not target_domains and not target_emails:
        raise HTTPException(
            status_code=400,
            detail="Defina ao menos um domínio ou e-mail permitido em Google OIDC antes de habilitá-lo.",
        )
    if target_local is False:
        raise HTTPException(
            status_code=400,
            detail="Não é permitido desabilitar autenticação local neste release enquanto o fluxo OIDC completo não estiver operacional.",
        )

    if payload.local_auth_enabled is not None:
        gs.local_auth_enabled = payload.local_auth_enabled
    if payload.google_auth_enabled is not None:
        gs.google_auth_enabled = payload.google_auth_enabled
    if payload.mode is not None:
        gs.mode = payload.mode
    if payload.client_id is not None:
        gs.client_id = payload.client_id.strip() or None
    if cleaned_secret is not None:
        gs.client_secret_encrypted = rt.cipher.encrypt(
            cleaned_secret, context="google_oidc_secret"
        )
    if payload.allowed_domains is not None:
        gs.allowed_domains = payload.allowed_domains
    if payload.allowed_emails is not None:
        gs.allowed_emails = payload.allowed_emails
    if payload.require_admin_approval_for_new_links is not None:
        gs.require_admin_approval_for_new_links = payload.require_admin_approval_for_new_links
    if payload.mfa_required_for_admins is not None:
        gs.mfa_required_for_admins = payload.mfa_required_for_admins

    rt.auth.save_google_settings(gs)
    rt.audit.record(
        action="auth.provider_settings.update",
        resource_type="system",
        outcome="success",
        actor_id=actor.actor_id,
    )
    return {"message": "Configurações de autenticação atualizadas."}
