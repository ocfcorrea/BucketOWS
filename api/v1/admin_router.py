"""Router `/api/v1/admin` — Usuários, Papéis, Matriz/Simulador, Segurança, Egress, Auditoria e Backup."""

from __future__ import annotations

import asyncio
import hmac
import math
import os
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Set, Tuple, TypeVar
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from api.v1.runtime import (
    AuthenticatedActor,
    BackupLockConflictError,
    BackupLockOwnershipError,
    BucketOWSRuntime,
    get_current_actor,
    get_runtime,
    require_permission,
)
from open_notebook.auth.models import (
    SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES,
    Group,
    PermissionCatalog,
    ResourcePermissionRule,
    Role,
    RoleAssignment,
    ScopeType,
    UserStatus,
)
from open_notebook.auth.rbac import (
    GroupConflictError,
    MaintenanceModeError,
    PolicyRevisionConflictError,
)
from open_notebook.security.audit import VerificationInProgressError
from open_notebook.security.egress import DataClassification, EgressPolicyViolation
from open_notebook.security.passwords import PasswordPolicyError

router = APIRouter(prefix="/admin", tags=["v1-admin"])


def _new_mutation_id() -> str:
    """Identidade única por mutação (nunca derivada de versão/estado do recurso)."""
    return uuid4().hex


def _mutation_occurred_at() -> datetime:
    """Instante original da operação (preservado na outbox até a publicação)."""
    return datetime.now(timezone.utc)


MAX_POLICY_REAUTH_ATTEMPTS = 3


def _maintenance_http_error(exc: MaintenanceModeError) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail=str(exc),
        headers={"Retry-After": "5"},
    )


def _policy_conflict_http_error(exc: PolicyRevisionConflictError) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail=f"{exc} Recarregue o estado e tente novamente.",
    )


class AdminCreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=15, max_length=256)
    email: Optional[str] = None
    role_ids: List[str] = Field(default_factory=list)


class UserStatusUpdateRequest(BaseModel):
    status: UserStatus


class AssignRoleRequest(BaseModel):
    subject_type: Literal["user", "group"] = "user"
    subject_id: str
    role_id: str
    scope_type: ScopeType = ScopeType.SYSTEM
    scope_id: str = "system"


class CreateCustomRoleRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    description: str = ""
    permissions: Set[str]
    applicable_scopes: Set[ScopeType] = Field(default_factory=lambda: {ScopeType.LIBRARY, ScopeType.FOLDER})


class PermissionRuleRequest(BaseModel):
    subject_type: Literal["user", "group"] = "user"
    subject_id: str
    scope_type: ScopeType
    scope_id: str
    permission: str
    effect: Literal["allow", "deny"]


class CreateGroupRequest(BaseModel):
    name: str
    description: str = ""
    member_user_ids: Set[str] = Field(default_factory=set)


class EgressPolicyUpdateRequest(BaseModel):
    allow_external_ai: Optional[bool] = None
    authorized_providers: Optional[Set[str]] = None
    authorized_models: Optional[Set[str]] = None
    authorized_user_ids: Optional[Set[str]] = None
    authorized_library_ids: Optional[Set[str]] = None
    allowed_classifications: Optional[Set[DataClassification]] = None
    require_explicit_approval: Optional[bool] = None
    dlp_mode: Optional[Literal["block", "alert", "require_approval", "mask"]] = None
    emergency_kill_switch: Optional[bool] = None


class RegisterCredentialRequest(BaseModel):
    name: str
    provider: str
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    is_local: bool = False
    enabled: bool = False
    models: List[str] = Field(default_factory=list)


class AdminRecoveryTokenRequest(BaseModel):
    step_up_password: Optional[str] = None


class CreateServiceTokenRequest(BaseModel):
    name: str
    scopes: Set[str]
    library_ids: Set[str] = Field(default_factory=set)
    expires_days: int = Field(default=90, ge=1, le=365)


class UpdateServiceAccountRequest(BaseModel):
    library_ids: Optional[Set[str]] = None
    scopes: Optional[Set[str]] = None
    active: Optional[bool] = None


class EmergencyToggleRequest(BaseModel):
    maintenance_mode: Optional[bool] = None
    uploads_blocked: Optional[bool] = None
    external_ai_kill_switch: Optional[bool] = None
    reason: Optional[str] = Field(default=None, max_length=300)


@router.get("/users")
async def list_users(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_READ)
    return [
        {
            "id": u.id,
            "username": u.username,
            "full_name": u.full_name,
            "email": u.email,
            "status": u.status.value,
            "mfa_enabled": u.mfa_enabled,
            "created_at": u.created_at.isoformat(),
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        }
        for u in rt.auth.users.values()
    ]


@router.post("/users", status_code=201)
async def create_user(
    payload: AdminCreateUserRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_CREATE)
    if payload.role_ids:
        require_permission(rt, actor, PermissionCatalog.ROLES_ASSIGN)
    created_user: Any = None
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        require_permission(rt, actor, PermissionCatalog.USERS_CREATE)
        if payload.role_ids:
            require_permission(rt, actor, PermissionCatalog.ROLES_ASSIGN)
        expected_revision = rt.pdp.current_policy_revision()
        actor_is_super = rt.pdp.is_superadmin(actor.actor_id)
        actor_perms = rt.pdp.get_system_permissions(actor.actor_id)
        try:
            created_user = rt.auth.create_user_with_roles(
                username=payload.username,
                full_name=payload.full_name,
                password=payload.password,
                email=payload.email,
                actor_id=actor.actor_id,
                role_ids=payload.role_ids,
                actor_is_superadmin=actor_is_super,
                actor_permissions=actor_perms,
                expected_policy_revision=expected_revision,
            )
            break
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except (PasswordPolicyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    if created_user is None:
        raise HTTPException(
            status_code=409,
            detail="Conflito concorrente ao criar usuário; reavalie e tente novamente.",
        )
    rt.audit.drain_outbox()
    if payload.role_ids:
        rt.rag.invalidate_cache(bump_epoch=False)
    return {
        "id": created_user.id,
        "username": created_user.username,
        "status": created_user.status.value,
    }


@router.patch("/users/{user_id}/status")
async def update_user_status(
    user_id: str,
    payload: UserStatusUpdateRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_DISABLE)
    try:
        user = rt.auth.set_user_status(
            user_id,
            payload.status,
            actor_id=actor.actor_id,
            library_service=rt.library,
            required_permission=PermissionCatalog.USERS_DISABLE,
        )
        return {"id": user.id, "status": user.status.value}
    except MaintenanceModeError as exc:
        raise _maintenance_http_error(exc) from exc
    except PolicyRevisionConflictError as exc:
        raise _policy_conflict_http_error(exc) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/users/{user_id}/revoke-sessions")
async def admin_revoke_user_sessions(
    user_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_REVOKE_SESSIONS)
    target = rt.auth.users.get(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Usuário não encontrado.")
    try:
        rt.pdp.ensure_can_administer_target(
            actor.actor_id,
            user_id,
            action="revoke_sessions",
            library_service=rt.library,
            target_is_emergency_admin=target.is_emergency_admin,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    count = rt.auth.revoke_all_user_sessions(
        user_id, reason="admin_revoke", actor_id=actor.actor_id
    )
    return {"revoked_count": count}


@router.post("/users/{user_id}/recovery-token")
async def admin_create_recovery_token(
    user_id: str,
    payload: Optional[AdminRecoveryTokenRequest] = None,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    from open_notebook.auth.service import AuthenticationFailure

    require_permission(rt, actor, PermissionCatalog.USERS_RESET_PASSWORD)
    try:
        token = rt.auth.create_recovery_token(
            target_user_id=user_id,
            created_by=actor.actor_id,
            library_service=rt.library,
            session=actor.session,
            step_up_password=payload.step_up_password if payload else None,
        )
        return {"recovery_token": token, "expires_in_minutes": 30}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AuthenticationFailure as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/roles")
async def list_roles(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.ROLES_READ)
    return [
        {
            "id": r.id,
            "name": r.name,
            "description": r.description,
            "is_system_role": r.is_system_role,
            "is_protected": r.is_protected,
            "permissions": sorted(r.permissions),
            "version": r.version,
        }
        for r in rt.pdp.roles.values()
    ]


@router.post("/roles", status_code=201)
async def create_custom_role(
    payload: CreateCustomRoleRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.ROLES_CREATE)
    role = Role(
        id=f"role:custom_{uuid4().hex[:12]}",
        name=payload.name,
        description=payload.description,
        permissions=payload.permissions,
        applicable_scopes=payload.applicable_scopes,
        created_by=actor.actor_id,
    )
    outbox_id = _new_mutation_id()
    occurred_at = _mutation_occurred_at()
    outbox_kwargs: Dict[str, Any] = {
        "action": "roles.create",
        "resource_type": "system",
        "resource_id": role.id,
        "outcome": "success",
        "actor_id": actor.actor_id,
        "occurred_at": occurred_at,
        "details": {
            "name": role.name,
            "permissions": sorted(role.permissions),
            "scopes": sorted(s.value for s in role.applicable_scopes),
        },
    }
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        expected_revision = rt.pdp.current_policy_revision()
        require_permission(rt, actor, PermissionCatalog.ROLES_CREATE)
        actor_perms = (
            None
            if rt.pdp.is_superadmin(actor.actor_id)
            else rt.pdp.get_system_permissions(actor.actor_id)
        )
        try:
            rt.pdp.add_role(
                role,
                actor_permissions=actor_perms,
                expected_policy_revision=expected_revision,
                audit_outbox=(outbox_id, outbox_kwargs),
            )
            break
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:  # pragma: no cover
        raise HTTPException(status_code=409, detail="Conflito concorrente ao criar papel.")
    rt.audit.drain_outbox()
    if not rt.audit.is_persistent:
        rt.audit.record(**outbox_kwargs)
    return {"id": role.id, "name": role.name}


@router.post("/roles/assign", status_code=201)
async def assign_role(
    payload: AssignRoleRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.ROLES_ASSIGN)
    assignment = RoleAssignment(
        subject_type=payload.subject_type,
        subject_id=payload.subject_id,
        role_id=payload.role_id,
        scope_type=payload.scope_type,
        scope_id=payload.scope_id,
        granted_by=actor.actor_id,
    )
    outbox_id = _new_mutation_id()
    outbox_kwargs: Dict[str, Any] = {
        "action": "roles.assign",
        "resource_type": payload.scope_type.value,
        "resource_id": payload.scope_id,
        "outcome": "success",
        "actor_id": actor.actor_id,
        "occurred_at": _mutation_occurred_at(),
        "details": {"subject": payload.subject_id, "role": payload.role_id},
    }
    try:
        for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
            expected_revision = rt.pdp.current_policy_revision()
            require_permission(rt, actor, PermissionCatalog.ROLES_ASSIGN)
            target_user = rt.auth.users.get(payload.subject_id) if payload.subject_type == "user" else None
            try:
                rt.pdp.assign_role(
                    assignment,
                    actor_is_superadmin=rt.pdp.is_superadmin(actor.actor_id),
                    actor_permissions=rt.pdp.get_system_permissions(actor.actor_id),
                    actor_id=actor.actor_id,
                    target_is_privileged=bool(target_user and target_user.is_emergency_admin),
                    expected_policy_revision=expected_revision,
                    audit_outbox=(outbox_id, outbox_kwargs),
                )
                break
            except PolicyRevisionConflictError as exc:
                if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                    raise _policy_conflict_http_error(exc) from exc
                continue
            except MaintenanceModeError as exc:
                raise _maintenance_http_error(exc) from exc
        else:  # pragma: no cover
            raise HTTPException(status_code=409, detail="Conflito concorrente ao atribuir papel.")
        rt.rag.invalidate_cache(bump_epoch=False)
        rt.audit.drain_outbox()
        if not rt.audit.is_persistent:
            rt.audit.record(**outbox_kwargs)
        return assignment.model_dump(mode="json")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/permissions/rules", status_code=201)
async def add_permission_rule(
    payload: PermissionRuleRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.PERMISSIONS_MANAGE)
    rule = ResourcePermissionRule(
        subject_type=payload.subject_type,
        subject_id=payload.subject_id,
        scope_type=payload.scope_type,
        scope_id=payload.scope_id,
        permission=payload.permission,
        effect=payload.effect,
        granted_by=actor.actor_id,
    )
    outbox_id = _new_mutation_id()
    outbox_kwargs: Dict[str, Any] = {
        "action": "permissions.rule.add",
        "resource_type": payload.scope_type.value,
        "resource_id": payload.scope_id,
        "outcome": "success",
        "actor_id": actor.actor_id,
        "occurred_at": _mutation_occurred_at(),
        "details": {
            "rule_id": rule.id,
            "subject": payload.subject_id,
            "permission": payload.permission,
            "effect": payload.effect,
        },
    }
    try:
        for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
            expected_revision = rt.pdp.current_policy_revision()
            require_permission(rt, actor, PermissionCatalog.PERMISSIONS_MANAGE)
            node = None
            if payload.scope_type == ScopeType.LIBRARY and payload.scope_id in rt.library.libraries:
                node = rt.library.library_node(payload.scope_id)
            elif payload.scope_type == ScopeType.FOLDER and payload.scope_id in rt.library.folders:
                node = rt.library.folder_node(payload.scope_id)
            elif payload.scope_type == ScopeType.DOCUMENT and payload.scope_id in rt.library.documents:
                node = rt.library.document_node(payload.scope_id)
            try:
                rt.pdp.add_rule(
                    rule,
                    actor_id=actor.actor_id,
                    resource=node,
                    expected_policy_revision=expected_revision,
                    audit_outbox=(outbox_id, outbox_kwargs),
                )
                break
            except PolicyRevisionConflictError as exc:
                if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                    raise _policy_conflict_http_error(exc) from exc
                continue
            except MaintenanceModeError as exc:
                raise _maintenance_http_error(exc) from exc
        else:  # pragma: no cover
            raise HTTPException(status_code=409, detail="Conflito concorrente ao criar regra.")
        rt.rag.invalidate_cache(bump_epoch=False)
        rt.audit.drain_outbox()
        if not rt.audit.is_persistent:
            rt.audit.record(**outbox_kwargs)
        return rule.model_dump(mode="json")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/permissions/catalog")
async def permission_catalog(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Catálogo oficial de permissões com categorias e descrições (pt-BR).

    Avalia cada permissão alternativa via PDP (respeitando negativas e escopos do token).
    """
    allowed = any(
        rt.pdp.evaluate(actor.actor_id, perm, token_scopes=actor.token_scopes).allowed
        for perm in (
            PermissionCatalog.ROLES_READ,
            PermissionCatalog.USERS_READ,
            PermissionCatalog.PERMISSIONS_MANAGE,
            PermissionCatalog.API_TOKENS_READ,
            PermissionCatalog.API_TOKENS_CREATE,
        )
    )
    if not allowed:
        require_permission(rt, actor, PermissionCatalog.ROLES_READ)
    from open_notebook.auth.permission_catalog import catalog_payload

    return catalog_payload()


@router.get("/roles/assignments")
async def list_role_assignments(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.ROLES_READ)
    return [a.model_dump(mode="json") for a in rt.pdp.assignments]


@router.delete("/roles/assignments/{assignment_id}")
async def revoke_role_assignment(
    assignment_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.ROLES_ASSIGN)
    outbox_id = _new_mutation_id()
    occurred_at = _mutation_occurred_at()
    removed = None
    outbox_kwargs: Dict[str, Any] = {}
    try:
        for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
            expected_revision = rt.pdp.current_policy_revision()
            require_permission(rt, actor, PermissionCatalog.ROLES_ASSIGN)
            target_preview = next((a for a in rt.pdp.assignments if a.id == assignment_id), None)
            candidate_outbox: Dict[str, Any] = {
                "action": "roles.assignment.revoke",
                "resource_type": target_preview.scope_type.value if target_preview else "system",
                "resource_id": target_preview.scope_id if target_preview else None,
                "outcome": "success",
                "actor_id": actor.actor_id,
                "occurred_at": occurred_at,
                "details": {
                    "assignment_id": assignment_id,
                    "role_id": target_preview.role_id if target_preview else None,
                    "subject_id": target_preview.subject_id if target_preview else None,
                },
            }
            try:
                removed = rt.pdp.revoke_assignment(
                    assignment_id,
                    actor_id=actor.actor_id,
                    actor_is_superadmin=rt.pdp.is_superadmin(actor.actor_id),
                    actor_permissions=rt.pdp.get_system_permissions(actor.actor_id),
                    audit_outbox=(outbox_id, candidate_outbox),
                    expected_policy_revision=expected_revision,
                )
                outbox_kwargs = candidate_outbox
                break
            except PolicyRevisionConflictError as exc:
                if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                    raise _policy_conflict_http_error(exc) from exc
                continue
            except MaintenanceModeError as exc:
                raise _maintenance_http_error(exc) from exc
        else:  # pragma: no cover
            raise HTTPException(status_code=409, detail="Conflito concorrente ao revogar atribuição.")
        rt.rag.invalidate_cache(bump_epoch=False)
    except GroupConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Reconciliação idempotente da outbox (transação já garantiu a evidência durável)
    rt.audit.drain_outbox()
    if not rt.audit.is_persistent:
        rt.audit.record(**outbox_kwargs)
    assert removed is not None
    return {"id": removed.id, "revoked": True}


@router.get("/permissions/rules")
async def list_permission_rules(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.ROLES_READ)
    return [r.model_dump(mode="json") for r in rt.pdp.rules]


@router.delete("/permissions/rules/{rule_id}")
async def delete_permission_rule(
    rule_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.PERMISSIONS_MANAGE)
    outbox_id = _new_mutation_id()
    occurred_at = _mutation_occurred_at()
    removed = None
    outbox_kwargs: Dict[str, Any] = {}
    try:
        for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
            expected_revision = rt.pdp.current_policy_revision()
            require_permission(rt, actor, PermissionCatalog.PERMISSIONS_MANAGE)
            target_preview = next((r for r in rt.pdp.rules if r.id == rule_id), None)
            resource_node = None
            if target_preview is not None:
                if target_preview.scope_type == ScopeType.LIBRARY and target_preview.scope_id in rt.library.libraries:
                    resource_node = rt.library.library_node(target_preview.scope_id)
                elif target_preview.scope_type == ScopeType.FOLDER and target_preview.scope_id in rt.library.folders:
                    resource_node = rt.library.folder_node(target_preview.scope_id)
                elif target_preview.scope_type == ScopeType.DOCUMENT and target_preview.scope_id in rt.library.documents:
                    resource_node = rt.library.document_node(target_preview.scope_id)
            candidate_outbox: Dict[str, Any] = {
                "action": "permissions.rule.remove",
                "resource_type": target_preview.scope_type.value if target_preview else "system",
                "resource_id": target_preview.scope_id if target_preview else None,
                "outcome": "success",
                "actor_id": actor.actor_id,
                "occurred_at": occurred_at,
                "details": {
                    "rule_id": rule_id,
                    "permission": target_preview.permission if target_preview else None,
                    "effect": target_preview.effect if target_preview else None,
                },
            }
            try:
                removed = rt.pdp.remove_rule(
                    rule_id,
                    actor_id=actor.actor_id,
                    actor_is_superadmin=rt.pdp.is_superadmin(actor.actor_id),
                    resource=resource_node,
                    audit_outbox=(outbox_id, candidate_outbox),
                    expected_policy_revision=expected_revision,
                )
                outbox_kwargs = candidate_outbox
                break
            except PolicyRevisionConflictError as exc:
                if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                    raise _policy_conflict_http_error(exc) from exc
                continue
            except MaintenanceModeError as exc:
                raise _maintenance_http_error(exc) from exc
        else:  # pragma: no cover
            raise HTTPException(status_code=409, detail="Conflito concorrente ao remover regra.")
        rt.rag.invalidate_cache(bump_epoch=False)
    except GroupConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    rt.audit.drain_outbox()
    if not rt.audit.is_persistent:
        rt.audit.record(**outbox_kwargs)
    assert removed is not None
    return {"id": removed.id, "removed": True}


@router.get("/access/simulate")
async def simulate_access(
    user_id: str = Query(...),
    permission: str = Query(...),
    scope_type: ScopeType = Query(default=ScopeType.SYSTEM),
    scope_id: Optional[str] = Query(default=None),
    token_scopes: Optional[List[str]] = Query(default=None),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Simulador administrativo de permissões efetivas sem impersonar o usuário (Seção 24).

    Valida existência do usuário, permissão conhecida, existência/coerência do recurso e
    autorização do operador sobre o recurso simulado. Nunca cai silenciosamente para
    escopo ``system`` quando um recurso específico é inexistente.
    """
    require_permission(rt, actor, PermissionCatalog.USERS_READ)

    target_user = rt.auth.users.get(user_id)
    if target_user is None:
        raise HTTPException(status_code=404, detail="Usuário da simulação não encontrado.")
    if permission not in PermissionCatalog.all_permissions():
        raise HTTPException(status_code=400, detail="Permissão desconhecida no catálogo oficial.")

    node = None
    effective_scope_id = scope_id
    if scope_type == ScopeType.SYSTEM:
        effective_scope_id = effective_scope_id or "system"
        if effective_scope_id != "system":
            raise HTTPException(
                status_code=400,
                detail="Escopo 'system' não aceita scope_id de recurso; use system.",
            )
    elif scope_type == ScopeType.LIBRARY:
        if not effective_scope_id or effective_scope_id not in rt.library.libraries:
            raise HTTPException(status_code=404, detail="Biblioteca do escopo não encontrada.")
        node = rt.library.library_node(effective_scope_id)
    elif scope_type == ScopeType.FOLDER:
        if not effective_scope_id or effective_scope_id not in rt.library.folders:
            raise HTTPException(status_code=404, detail="Pasta do escopo não encontrada.")
        node = rt.library.folder_node(effective_scope_id)
    elif scope_type == ScopeType.DOCUMENT:
        if not effective_scope_id or effective_scope_id not in rt.library.documents:
            raise HTTPException(status_code=404, detail="Documento do escopo não encontrado.")
        node = rt.library.document_node(effective_scope_id)
    else:
        raise HTTPException(status_code=400, detail="Tipo de escopo não suportado pelo simulador.")
    if node is not None and node.scope_type != scope_type:
        raise HTTPException(
            status_code=400,
            detail="Identificador incompatível com o tipo de escopo informado.",
        )

    # O operador só pode simular recursos sobre os quais possui autorização de leitura.
    if node is not None:
        operator_permission = {
            ScopeType.LIBRARY: PermissionCatalog.LIBRARIES_READ,
            ScopeType.FOLDER: PermissionCatalog.FOLDERS_READ,
            ScopeType.DOCUMENT: PermissionCatalog.DOCUMENTS_READ_METADATA,
        }[scope_type]
        operator_decision = rt.pdp.evaluate(
            actor.actor_id,
            operator_permission,
            node,
            token_scopes=actor.token_scopes,
        )
        if not operator_decision.allowed:
            rt.audit.record(
                action="admin.access.simulate.denied",
                resource_type=scope_type.value,
                resource_id=effective_scope_id,
                outcome="denied",
                actor_id=actor.actor_id,
                reason=operator_decision.reason,
            )
            raise HTTPException(
                status_code=403,
                detail="Operador não possui autorização de leitura sobre o recurso simulado.",
            )

    decision = rt.pdp.evaluate(
        user_id,
        permission,
        node,
        token_scopes=set(token_scopes) if token_scopes is not None else None,
    )
    rt.audit.record(
        action="admin.access.simulate",
        resource_type=scope_type.value,
        resource_id=effective_scope_id,
        outcome="success",
        actor_id=actor.actor_id,
        details={"target_user_id": user_id, "permission": permission, "allowed": decision.allowed},
    )
    return {
        "user_id": user_id,
        "permission": permission,
        "scope_type": scope_type.value,
        "scope_id": effective_scope_id,
        "allowed": decision.allowed,
        "state": decision.state,
        "reason": decision.reason,
        "matched_rule": decision.matched_rule,
    }


@router.get("/groups")
async def list_groups(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_READ)
    return [g.model_dump(mode="json") for g in rt.pdp.groups.values()]


@router.post("/groups", status_code=201)
async def create_group(
    payload: CreateGroupRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_UPDATE)
    for uid in payload.member_user_ids:
        if uid not in rt.auth.users:
            raise HTTPException(status_code=400, detail=f"Usuário inexistente no grupo: {uid}")
    grp = Group(
        name=payload.name,
        description=payload.description,
        member_user_ids=payload.member_user_ids,
    )
    outbox_id = _new_mutation_id()
    occurred_at = _mutation_occurred_at()
    outbox_kwargs: Dict[str, Any] = {
        "action": "groups.create",
        "resource_type": "group",
        "resource_id": grp.id,
        "outcome": "success",
        "actor_id": actor.actor_id,
        "occurred_at": occurred_at,
        "details": {"name": grp.name, "members": len(grp.member_user_ids)},
    }
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        # Captura a revisão ANTES da leitura/autorização e vincula a decisão ao commit.
        expected_revision = rt.pdp.current_policy_revision()
        require_permission(rt, actor, PermissionCatalog.USERS_UPDATE)
        try:
            rt.pdp.authorize_group_change(
                actor.actor_id,
                group_id=grp.id,
                before_members=set(),
                after_members=set(payload.member_user_ids),
                is_create=True,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        try:
            rt.pdp.persist_group_change(
                grp,
                audit_outbox=(outbox_id, outbox_kwargs),
                expected_policy_revision=expected_revision,
            )
            break
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    else:  # pragma: no cover - defesa
        raise HTTPException(status_code=409, detail="Conflito concorrente ao criar grupo.")
    rt.audit.drain_outbox()
    if not rt.audit.is_persistent:
        rt.audit.record(**outbox_kwargs)
    rt.rag.invalidate_cache(bump_epoch=False)
    return grp.model_dump(mode="json")


class UpdateGroupRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    description: Optional[str] = None
    member_user_ids: Optional[Set[str]] = None
    expected_version: Optional[int] = Field(default=None, ge=1)
    expected_member_user_ids: Optional[Set[str]] = None


@router.patch("/groups/{group_id}")
async def update_group(
    group_id: str,
    payload: UpdateGroupRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.USERS_UPDATE)
    outbox_id = _new_mutation_id()
    occurred_at = _mutation_occurred_at()
    updated = None
    outbox_kwargs: Dict[str, Any] = {}
    removed_members: Set[str] = set()
    added_members: Set[str] = set()
    had_authz_effect_after = False
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        # Revisão lida ANTES de reler estado/autorizar; qualquer mutação de política concorrente
        # entre esta leitura e o commit invalida a decisão e força reautorização.
        expected_revision = rt.pdp.current_policy_revision()
        require_permission(rt, actor, PermissionCatalog.USERS_UPDATE)
        grp = rt.pdp.groups.get(group_id)
        if not grp:
            raise HTTPException(status_code=404, detail="Grupo não encontrado.")
        before_members = set(grp.member_user_ids)
        current_version = int(getattr(grp, "version", 1) or 1)
        if payload.expected_version is not None and int(payload.expected_version) != current_version:
            raise HTTPException(
                status_code=409,
                detail="Grupo foi alterado por outro administrador (versão desatualizada). Recarregue a lista.",
            )
        if payload.expected_member_user_ids is not None and set(payload.expected_member_user_ids) != before_members:
            raise HTTPException(
                status_code=409,
                detail="Os membros do grupo foram alterados por outro administrador. Recarregue a lista.",
            )
        new_members = set(grp.member_user_ids) if payload.member_user_ids is None else set(payload.member_user_ids)
        if payload.member_user_ids is not None:
            for uid in payload.member_user_ids:
                if uid not in rt.auth.users:
                    raise HTTPException(status_code=400, detail=f"Usuário inexistente no grupo: {uid}")
        try:
            rt.pdp.authorize_group_change(
                actor.actor_id,
                group_id=group_id,
                before_members=before_members,
                after_members=new_members,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        candidate = grp.model_copy(deep=True)
        candidate.member_user_ids = new_members
        if payload.name is not None:
            candidate.name = payload.name
        if payload.description is not None:
            candidate.description = payload.description
        candidate.version = current_version + 1
        candidate.updated_at = datetime.now(timezone.utc)
        added = new_members - before_members
        removed = before_members - new_members
        candidate_epoch_users = sorted(added | removed)
        candidate_outbox: Dict[str, Any] = {
            "action": "groups.update",
            "resource_type": "group",
            "resource_id": group_id,
            "outcome": "success",
            "actor_id": actor.actor_id,
            "occurred_at": occurred_at,
            "details": {
                "name": candidate.name,
                "members": len(candidate.member_user_ids),
                "added": sorted(added),
                "removed": sorted(removed),
                "version": candidate.version,
            },
        }
        try:
            # A transação decide, pelo snapshot de vínculos, se epochs individuais avançam.
            rt.pdp.persist_group_change(
                candidate,
                audit_outbox=(outbox_id, candidate_outbox),
                expected_version=current_version,
                expected_member_user_ids=before_members,
                epoch_user_ids=candidate_epoch_users,
                expected_policy_revision=expected_revision,
            )
            updated = candidate
            outbox_kwargs = candidate_outbox
            added_members = added
            removed_members = removed
            had_authz_effect_after = bool(
                rt.pdp.group_assignments(group_id) or rt.pdp.group_rules(group_id)
            )
            break
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except GroupConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=409, detail="Conflito concorrente ao atualizar o grupo.")
    if had_authz_effect_after and (added_members or removed_members):
        rt.rag.invalidate_cache(bump_epoch=False)
    rt.audit.drain_outbox()
    if not rt.audit.is_persistent:
        rt.audit.record(**outbox_kwargs)
    return updated.model_dump(mode="json")


@router.delete("/groups/{group_id}")
async def delete_group(
    group_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
    expected_version: Optional[int] = Query(default=None, ge=1),
):
    require_permission(rt, actor, PermissionCatalog.USERS_UPDATE)
    outbox_id = _new_mutation_id()
    occurred_at = _mutation_occurred_at()
    result = None
    outbox_kwargs: Dict[str, Any] = {}
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        expected_revision = rt.pdp.current_policy_revision()
        require_permission(rt, actor, PermissionCatalog.USERS_UPDATE)
        grp = rt.pdp.groups.get(group_id)
        if not grp:
            raise HTTPException(status_code=404, detail="Grupo não encontrado.")
        current_version = int(getattr(grp, "version", 1) or 1)
        if expected_version is not None and int(expected_version) != current_version:
            raise HTTPException(
                status_code=409,
                detail="Grupo foi alterado por outro administrador (versão desatualizada). Recarregue a lista.",
            )
        before_members = set(grp.member_user_ids)
        try:
            rt.pdp.authorize_group_change(
                actor.actor_id,
                group_id=group_id,
                before_members=before_members,
                after_members=set(),
                is_delete=True,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        candidate_outbox: Dict[str, Any] = {
            "action": "groups.delete",
            "resource_type": "group",
            "resource_id": group_id,
            "outcome": "success",
            "actor_id": actor.actor_id,
            "occurred_at": occurred_at,
            "details": {
                "name": grp.name,
                "members": sorted(before_members),
                "version": current_version,
            },
        }
        try:
            # Contagens/assignment_ids da outbox e epochs são derivados dentro da transação.
            result = rt.pdp.persist_group_change(
                grp,
                audit_outbox=(outbox_id, candidate_outbox),
                remove_group=True,
                remove_group_id=group_id,
                expected_version=current_version,
                expected_member_user_ids=before_members,
                epoch_user_ids=sorted(before_members),
                expected_policy_revision=expected_revision,
            )
            outbox_kwargs = candidate_outbox
            break
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except GroupConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    if result is None:
        raise HTTPException(status_code=409, detail="Conflito concorrente ao excluir o grupo.")
    if result.removed_assignments or result.removed_rules:
        rt.rag.invalidate_cache(bump_epoch=False)
    rt.audit.drain_outbox()
    if not rt.audit.is_persistent:
        # Em memória, enriquece os detalhes com contagens/ids reais da remoção.
        outbox_kwargs["details"] = {
            **outbox_kwargs.get("details", {}),
            "removed_assignments": result.removed_assignments,
            "removed_rules": result.removed_rules,
        }
        rt.audit.record(**outbox_kwargs)
    return {
        "id": group_id,
        "deleted": True,
        "removed_assignments": result.removed_assignments,
        "removed_rules": result.removed_rules,
    }


async def _apply_egress_policy_update(
    rt: BucketOWSRuntime, updates: Dict[str, Any]
) -> Any:
    """Aplica alteração sobre a política efetiva e persiste o snapshot candidato explícito.

    Recarrega a linha persistida antes de compor a alteração (não sobrescreve campos
    alterados por outro processo) e devolve o snapshot efetivamente confirmado pela
    transação; falha não altera a configuração local.
    """
    guard = rt.egress_guard
    try:
        base = await asyncio.to_thread(
            guard.resolve_effective_config, allow_unconfigured=True
        )
    except EgressPolicyViolation as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    candidate = base.model_copy(deep=True)
    for field_name, val in updates.items():
        if field_name == "config_version":
            continue
        setattr(candidate, field_name, val)
    try:
        saved = await asyncio.to_thread(guard.save_to_backend, candidate)
    except EgressPolicyViolation as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=(
                "Falha ao persistir a política de comunicação externa; alteração não "
                f"confirmada (fail-closed): {type(exc).__name__}"
            ),
        ) from exc
    return saved


@router.get("/egress")
async def get_egress_policy(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_READ)
    try:
        cfg = await asyncio.to_thread(
            rt.egress_guard.resolve_effective_config, allow_unconfigured=True
        )
    except EgressPolicyViolation as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return cfg.model_dump(mode="json")


@router.put("/egress")
async def update_egress_policy(
    payload: EgressPolicyUpdateRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_UPDATE)
    cfg = await _apply_egress_policy_update(
        rt, payload.model_dump(exclude_none=True)
    )
    rt.audit.record(
        action="egress.policy.update",
        resource_type="system",
        outcome="success",
        actor_id=actor.actor_id,
        details={"config_version": cfg.config_version},
    )
    return cfg.model_dump(mode="json")


@router.get("/providers/credentials")
async def list_provider_credentials(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.AI_PROVIDERS_READ)
    return [
        {
            "id": c.id,
            "name": c.name,
            "provider": c.provider,
            "is_local": c.is_local,
            "base_url": c.base_url,
            "has_api_key": bool(c.api_key_encrypted),
            "enabled": c.enabled,
            "models": c.models,
        }
        for c in rt.ai_client.credentials.values()
    ]


@router.post("/providers/credentials", status_code=201)
async def register_provider_credential(
    payload: RegisterCredentialRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    from open_notebook.security.egress import SSRFViolationError

    require_permission(rt, actor, PermissionCatalog.AI_CREDENTIALS_MANAGE)
    try:
        # is_local derivado estritamente pelo servidor (nunca do payload do cliente)
        rec = rt.ai_client.register_credential(
            name=payload.name,
            provider=payload.provider,
            api_key=payload.api_key,
            base_url=payload.base_url,
            is_local=False,
            enabled=payload.enabled,
            models=payload.models,
            actor_id=actor.actor_id,
        )
    except (SSRFViolationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "id": rec.id,
        "name": rec.name,
        "provider": rec.provider,
        "is_local": rec.is_local,
        "has_api_key": bool(rec.api_key_encrypted),
        "enabled": rec.enabled,
    }


@router.get("/integrity/report")
async def integrity_diagnostic_report(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Diagnóstico administrativo somente leitura das invariantes do cofre (RG05-003)."""
    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_READ)
    return rt.library.diagnose_integrity()


def _normalize_audit_time_range(since: Optional[str], until: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """Valida e normaliza limites temporais (UTC ISO) para lista/conta/exportação."""
    from open_notebook.security.audit import parse_utc_datetime

    since_dt = parse_utc_datetime(since)
    until_dt = parse_utc_datetime(until, end_of_minute=True)
    if since and since_dt is None:
        raise HTTPException(status_code=400, detail="Parâmetro 'since' inválido (use data/hora ISO 8601).")
    if until and until_dt is None:
        raise HTTPException(status_code=400, detail="Parâmetro 'until' inválido (use data/hora ISO 8601).")
    if since_dt is not None and until_dt is not None and since_dt > until_dt:
        raise HTTPException(status_code=400, detail="Intervalo invertido: 'since' deve ser anterior ou igual a 'until'.")
    return (
        since_dt.isoformat() if since_dt is not None else None,
        until_dt.isoformat() if until_dt is not None else None,
    )


def _audit_export_max_events() -> int:
    raw = os.environ.get("AUDIT_EXPORT_MAX_EVENTS", "50000")
    try:
        value = int(str(raw).strip() or "50000")
    except ValueError as exc:
        raise HTTPException(
            status_code=500,
            detail="Configuração AUDIT_EXPORT_MAX_EVENTS inválida (esperado inteiro positivo).",
        ) from exc
    if value < 1:
        raise HTTPException(
            status_code=500,
            detail="Configuração AUDIT_EXPORT_MAX_EVENTS inválida (esperado inteiro positivo).",
        )
    return value


@router.get("/audit")
async def list_audit_events(
    action: Optional[str] = Query(default=None),
    actor_id: Optional[str] = Query(default=None),
    actor_username: Optional[str] = Query(default=None),
    outcome: Optional[str] = Query(default=None, pattern="^(success|denied|failure)$"),
    resource_type: Optional[str] = Query(default=None),
    resource_id: Optional[str] = Query(default=None),
    since: Optional[str] = Query(default=None, max_length=64),
    until: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=120),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Consulta paginada e filtrada da trilha append-only.

    A consulta não executa verificação integral da cadeia (operação custosa separada);
    retorna apenas o resultado da última verificação efetiva (``chain_verification``).
    """
    require_permission(rt, actor, PermissionCatalog.AUDIT_READ)
    since_norm, until_norm = _normalize_audit_time_range(since, until)
    filters = dict(
        actor_id=actor_id,
        actor_username=actor_username,
        action=action,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=resource_id,
        since=since_norm,
        until=until_norm,
        search=search,
    )
    total = await asyncio.to_thread(rt.audit.count, **filters)
    events = await asyncio.to_thread(rt.audit.query, **filters, order=order, limit=limit, offset=offset)
    integrity = await asyncio.to_thread(rt.audit.integrity_report)
    return {
        "chain_verification": integrity["chain_verification"],
        "chain_status": integrity["chain_status"],
        "integrity_state": integrity["state"],
        "legacy_chain_status": integrity["legacy_chain_status"],
        "chain_status_version": "p0.4",
        "integrity": integrity,
        "outbox": integrity["outbox"],
        "total": total,
        "limit": limit,
        "offset": offset,
        "order": order,
        "events": [e.model_dump(mode="json") for e in events],
        "filters": {k: v for k, v in {**filters, "since": since, "until": until}.items() if v},
    }


@router.get("/audit/outbox")
async def get_audit_outbox_status(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Indicadores independentes da outbox durável de auditoria e da reconciliação."""
    require_permission(rt, actor, PermissionCatalog.AUDIT_READ)
    integrity = await asyncio.to_thread(rt.audit.integrity_report)
    outbox = integrity["outbox"]
    reconciler = rt.audit_reconciler_status()
    return {
        **outbox,
        "chain_status": integrity["chain_status"],
        "integrity_state": integrity["state"],
        "legacy_chain_status": integrity["legacy_chain_status"],
        "chain_status_version": "p0.4",
        "last_chain_verification": integrity["last_manual_verification"],
        "integrity": integrity,
        "reconciler": reconciler,
    }


@router.get("/audit/chain-verify")
async def get_audit_chain_verification(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Consulta a evidência persistida da última verificação da cadeia (NÃO executa nem muta).

    Contrato GET/POST (FINAL-01 / V11):
    - GET é estritamente leitura: retorna a evidência durável disponível e o estado atual
      derivado dela (``chain_status``/``integrity_state``/``outbox``), sem iniciar
      verificação integral nem escrever em ``system_state:audit_verification``.
    - A execução explícita da verificação (com persistência da evidência) é feita por
      ``POST /api/v1/admin/audit/chain-verify``, protegida por CSRF e permissão própria.
    """
    require_permission(rt, actor, PermissionCatalog.AUDIT_READ)
    integrity = await asyncio.to_thread(rt.audit.integrity_report)
    return {
        "read_only": True,
        "chain_verification": integrity["chain_verification"],
        "last_manual_verification": integrity["last_manual_verification"],
        "persisted_verification_record": integrity.get("persisted_verification_record"),
        "chain_status": integrity["chain_status"],
        "integrity_state": integrity["state"],
        "legacy_chain_status": integrity["legacy_chain_status"],
        "chain_status_version": "p0.4",
        "outbox": integrity["outbox"],
        "integrity": integrity,
    }


@router.post("/audit/chain-verify")
async def verify_audit_chain(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Executa verificação integral explícita da cadeia e persiste a evidência (mutante).

    Requer ``audit.export`` (capacidade de auditoria plena) + CSRF de sessão aplicado pelo
    middleware. Concorrência é limitada por singleflight persistente com fencing; se outra
    verificação está em andamento responde 409 sem executar uma segunda varredura.
    """
    require_permission(rt, actor, PermissionCatalog.AUDIT_EXPORT)
    try:
        result = await asyncio.to_thread(
            rt.audit.verify_chain_full, actor_id=actor.actor_id
        )
    except VerificationInProgressError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    try:
        await asyncio.to_thread(
            rt.audit.record_security,
            severity="info" if result.get("valid") else "high",
            category="audit",
            message=(
                "Verificação manual da cadeia de auditoria executada "
                f"(valid={result.get('valid')}, persisted={result.get('persisted')})."
            ),
            actor_id=actor.actor_id,
            metadata={
                "valid": result.get("valid"),
                "persisted": result.get("persisted"),
                "run_id": result.get("run_id"),
                "generation": result.get("generation"),
                "events_checked": result.get("events_checked"),
                "last_seq": result.get("last_seq"),
                "tail_hash": result.get("tail_hash"),
                "failure_reason": result.get("failure_reason"),
            },
        )
    except Exception:
        pass
    integrity = await asyncio.to_thread(rt.audit.integrity_report)
    return {
        **result,
        "persisted_verification_record": result.get("persisted_record"),
        "outbox": integrity["outbox"],
        "chain_status": integrity["chain_status"],
        "integrity_state": integrity["state"],
        "legacy_chain_status": integrity["legacy_chain_status"],
        "chain_status_version": "p0.4",
        "integrity": integrity,
    }


@router.get("/audit/export")
async def export_audit_events(
    action: Optional[str] = Query(default=None),
    actor_id: Optional[str] = Query(default=None),
    actor_username: Optional[str] = Query(default=None),
    outcome: Optional[str] = Query(default=None, pattern="^(success|denied|failure)$"),
    resource_type: Optional[str] = Query(default=None),
    resource_id: Optional[str] = Query(default=None),
    since: Optional[str] = Query(default=None, max_length=64),
    until: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=120),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Exportação integral autorizada (permissão ``audit.export``) com limite operacional de segurança.

    Não recalcula a cadeia inteira; retorna ``chain_verification`` (última verificação efetiva).
    """
    require_permission(rt, actor, PermissionCatalog.AUDIT_EXPORT)
    max_export = _audit_export_max_events()
    since_norm, until_norm = _normalize_audit_time_range(since, until)
    filters = dict(
        actor_id=actor_id,
        actor_username=actor_username,
        action=action,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=resource_id,
        since=since_norm,
        until=until_norm,
        search=search,
    )
    snapshot = await asyncio.to_thread(
        rt.audit.export_snapshot,
        **filters,
        order=order,
        limit=max_export,
    )
    total = int(snapshot["total_matched"])
    events = snapshot["events"]
    rt.audit.record(
        action="audit.export",
        resource_type="audit",
        outcome="success",
        actor_id=actor.actor_id,
        details={
            "total_matched": total,
            "exported": len(events),
            "boundary_seq": snapshot["boundary_seq"],
            "filters": {k: v for k, v in filters.items() if v},
        },
    )
    integrity = await asyncio.to_thread(rt.audit.integrity_report)
    return {
        "chain_verification": integrity["chain_verification"],
        "chain_status": integrity["chain_status"],
        "integrity_state": integrity["state"],
        "legacy_chain_status": integrity["legacy_chain_status"],
        "chain_status_version": "p0.4",
        "integrity": integrity,
        "outbox": integrity["outbox"],
        "total_matched": total,
        "exported": len(events),
        "truncated": snapshot["truncated"],
        "max_export": max_export,
        "complete": snapshot["consistency"]["complete"],
        "consistency": snapshot["consistency"],
        "reference_time": snapshot["reference_time"],
        "boundary_seq": snapshot["boundary_seq"],
        "boundary_event_id": snapshot["boundary_event_id"],
        "boundary_tail_hash": snapshot["boundary_tail_hash"],
        "outbox_snapshot": snapshot["outbox_snapshot"],
        "filters": {k: v for k, v in {**filters, "since": since, "until": until}.items() if v},
        "events": [e.model_dump(mode="json") for e in events],
    }


@router.get("/security-center")
async def security_center(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Central de Segurança (Seção 69) — sem expor credenciais ou conteúdo privado."""
    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_READ)
    import asyncio

    storage_rep = await asyncio.to_thread(lambda: rt.storage.storage_report(include_logical=False))
    primary_area = next(
        (a for a in storage_rep.get("areas", []) if a.get("area") == "originals"),
        next((a for a in storage_rep.get("areas", []) if a.get("area") == "quarantine"), None),
    )
    disk = {
        "used_percent": primary_area.get("used_percent") if primary_area else None,
        "level": primary_area.get("level") if primary_area else None,
        "free_bytes": primary_area.get("free_bytes") if primary_area else None,
        "total_bytes": primary_area.get("total_bytes") if primary_area else None,
        "used_bytes": primary_area.get("used_bytes") if primary_area else None,
        "area": primary_area.get("area") if primary_area else None,
        "path": primary_area.get("path") if primary_area else None,
        "available": primary_area.get("available") if primary_area else None,
        "measured_at": storage_rep.get("measured_at"),
    }
    quarantined = sum(
        1 for d in rt.library.documents.values() if d.status.value == "quarantined"
    )
    # Indicador sustentado por evidência manual + cauda atual + outbox (nunca cache obsoleto
    # promovido a intact; nova publicação exige nova verificação).
    audit_integrity = await asyncio.to_thread(rt.audit.integrity_report)
    audit_outbox = audit_integrity["outbox"]
    chain_integrity = audit_integrity["chain_status"]
    last_chain_verification = audit_integrity["last_manual_verification"]
    chain_verification = audit_integrity["chain_verification"]
    try:
        egress_effective = await asyncio.to_thread(
            rt.egress_guard.resolve_effective_config, allow_unconfigured=True
        )
        egress_policy_available = True
        external_ai_enabled = bool(egress_effective.allow_external_ai)
        emergency_kill_switch = bool(egress_effective.emergency_kill_switch)
    except EgressPolicyViolation:
        # Estado indisponível/corrompido: visão conservadora fail-closed.
        egress_policy_available = False
        external_ai_enabled = False
        emergency_kill_switch = True
    try:
        bounded = getattr(rt, "readiness_status_bounded", None)
        readiness = await bounded() if callable(bounded) else rt.readiness_status()
    except Exception:
        readiness = {
            "ready": False,
            "mutations_allowed": False,
            "maintenance_state": "unavailable",
            "migration_state": "unavailable",
            "reason": "Estado operacional indisponível.",
        }
    maintenance_state = str(readiness.get("maintenance_state") or "unknown")
    migration_state = str(readiness.get("migration_state") or "unknown")
    return {
        "auth_mode": rt.auth.google_settings.mode.value,
        "public_registration": False,
        "active_users_count": sum(
            1 for u in rt.auth.users.values() if u.status == UserStatus.ACTIVE
        ),
        "active_sessions_count": sum(
            1 for s in rt.auth.sessions_by_hash.values() if not s.revoked
        ),
        "quarantined_documents": quarantined,
        "egress_policy_available": egress_policy_available,
        "external_ai_enabled": external_ai_enabled,
        "emergency_kill_switch": emergency_kill_switch,
        "uploads_blocked": rt.uploads_blocked,
        "maintenance_mode": (maintenance_state != "normal") or rt.maintenance_mode,
        "legacy_maintenance_mode": rt.maintenance_mode,
        "maintenance_state": maintenance_state,
        "migration_state": migration_state,
        "operational_ready": bool(readiness.get("ready")),
        "mutations_allowed": bool(readiness.get("mutations_allowed")),
        "readiness_reason": readiness.get("reason"),
        "audit_chain_valid": chain_integrity == "intact",
        "audit_chain_status": chain_integrity,
        "audit_integrity_state": audit_integrity["state"],
        "audit_integrity": audit_integrity,
        "chain_verification": chain_verification,
        "last_chain_verification": last_chain_verification,
        "audit_outbox": audit_outbox,
        "disk": disk,
        "filesystems": storage_rep.get("filesystems", []),
        "storage_measured_at": storage_rep.get("measured_at"),
        "last_tested_restore_at": (
            rt.backup.last_tested_restore_at.isoformat()
            if rt.backup.last_tested_restore_at
            else None
        ),
        "security_events": [e.model_dump(mode="json") for e in rt.audit.security_events[-50:]],
    }


@router.post("/security-center/emergency")
async def emergency_controls(
    payload: EmergencyToggleRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.SYSTEM_MAINTENANCE_EXECUTE)
    reason = (payload.reason or "security_center_emergency").strip() or "security_center_emergency"
    maintenance_state = "normal"
    if payload.maintenance_mode is not None:
        if rt.backend is not None:
            from open_notebook.database.maintenance import (
                MaintenanceError,
                enter_full_maintenance,
                leave_maintenance,
            )

            try:
                if payload.maintenance_mode:
                    st = await asyncio.to_thread(
                        enter_full_maintenance,
                        rt.backend,
                        reason=reason,
                        timeout_seconds=float(
                            os.environ.get("EMERGENCY_MAINTENANCE_TIMEOUT_SECONDS", "5")
                        ),
                    )
                else:
                    st = await asyncio.to_thread(
                        leave_maintenance, rt.backend, reason=reason
                    )
                maintenance_state = str(st.get("maintenance_state") or "unknown")
            except MaintenanceError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except PermissionError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        rt.set_system_flag(maintenance_mode=payload.maintenance_mode)
    if payload.uploads_blocked is not None:
        rt.set_system_flag(uploads_blocked=payload.uploads_blocked)
    saved_egress = None
    egress_state = "not_requested"
    if payload.external_ai_kill_switch is not None:
        saved_egress = await _apply_egress_policy_update(
            rt,
            {"emergency_kill_switch": bool(payload.external_ai_kill_switch)},
        )
        egress_state = "confirmed"
    if payload.maintenance_mode is None and rt.backend is not None:
        try:
            st_read = await asyncio.to_thread(
                __import__(
                    "open_notebook.database.maintenance",
                    fromlist=["read_system_state"],
                ).read_system_state,
                rt.backend,
            )
            maintenance_state = str(st_read.get("maintenance_state") or "normal")
        except Exception:
            maintenance_state = "unknown"
    if saved_egress is not None:
        external_ai_kill_switch: Optional[bool] = saved_egress.emergency_kill_switch
    elif payload.external_ai_kill_switch is None:
        # A confirmação de manutenção/uploads não pode depender da leitura de egress.
        # Em indisponibilidade, não apresente cache local como valor confirmado.
        try:
            effective_egress = await asyncio.to_thread(
                rt.egress_guard.resolve_effective_config,
                allow_unconfigured=True,
            )
            external_ai_kill_switch = effective_egress.emergency_kill_switch
            egress_state = "confirmed"
        except EgressPolicyViolation:
            external_ai_kill_switch = None
            egress_state = "unavailable"
    else:
        external_ai_kill_switch = None
    rt.audit.record(
        action="security.emergency.toggle",
        resource_type="system",
        outcome="success",
        actor_id=actor.actor_id,
        details={**payload.model_dump(exclude_none=True), "reason": reason},
    )
    return {
        "maintenance_mode": (maintenance_state != "normal") or rt.maintenance_mode,
        "maintenance_state": maintenance_state,
        "uploads_blocked": rt.uploads_blocked,
        "external_ai_kill_switch": external_ai_kill_switch,
        "egress_policy_available": egress_state != "unavailable",
        "egress_state": egress_state,
    }


@router.get("/tokens")
async def list_service_accounts(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Lista contas de serviço sem jamais expor tokens ou segredos."""
    require_permission(rt, actor, PermissionCatalog.API_TOKENS_READ)
    return [
        {
            "id": svc.id,
            "name": svc.name,
            "active": svc.active,
            "scopes": sorted(svc.scopes),
            "library_ids": sorted(svc.library_ids),
            "created_at": svc.created_at.isoformat() if svc.created_at else None,
        }
        for svc in rt.auth.service_accounts.values()
    ]


@router.get("/tokens/delegable-scopes")
async def list_delegable_service_scopes(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Escopos efetivamente delegáveis a contas de serviço pelo operador atual.

    Exclui ``SERVICE_ACCOUNT_FORBIDDEN_SCOPES`` e, para não-superadmin, apenas escopos que o
    operador pode delegar no sistema (mesma regra de ``create_service_token``).
    """
    from open_notebook.auth.models import SERVICE_ACCOUNT_FORBIDDEN_SCOPES
    from open_notebook.auth.permission_catalog import catalog_payload

    require_permission(rt, actor, PermissionCatalog.API_TOKENS_READ)
    payload = catalog_payload()
    is_super = rt.pdp.is_superadmin(actor.actor_id)
    allowed_system: List[Dict[str, Any]] = []
    scoped_documental: List[Dict[str, Any]] = []
    for item in payload["permissions"]:
        perm = item["permission"]
        if perm in SERVICE_ACCOUNT_FORBIDDEN_SCOPES:
            continue
        # Política efetiva do token: apenas SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES funcionam
        # sem biblioteca; a categoria do catálogo não determina isso (FIX-011).
        if perm in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES:
            if is_super or rt.pdp.evaluate(
                actor.actor_id, perm, token_scopes=actor.token_scopes
            ).allowed:
                allowed_system.append(item)
            continue
        # Demais escopos (inclusive jobs.retry) exigem biblioteca(s) e autorização nelas
        scoped_documental.append(item)
    return {
        "system_scopes": allowed_system,
        "document_scopes": scoped_documental,
        "requires_library_for_document_scopes": True,
        "forbidden_count": len(SERVICE_ACCOUNT_FORBIDDEN_SCOPES) if is_super else None,
    }


@router.post("/tokens", status_code=201)
async def create_service_token(
    payload: CreateServiceTokenRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    created: Optional[Tuple[Any, str, Any]] = None
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        require_permission(rt, actor, PermissionCatalog.API_TOKENS_CREATE)
        expected_revision = rt.pdp.current_policy_revision()
        try:
            created = rt.auth.create_service_token(
                name=payload.name,
                scopes=payload.scopes,
                library_ids=payload.library_ids,
                created_by=actor.actor_id,
                expires_days=payload.expires_days,
                library_service=rt.library,
                expected_policy_revision=expected_revision,
            )
            break
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if created is None:
        raise HTTPException(
            status_code=409,
            detail="Política alterada durante a criação do token; reavalie e tente novamente.",
        )
    svc, raw_tok, tok = created
    rt.audit.drain_outbox()
    return {
        "service_account_id": svc.id,
        "token_id": tok.id,
        "prefix": tok.prefix,
        "token_once": raw_tok,
    }


@router.patch("/tokens/{service_account_id}")
async def update_service_account(
    service_account_id: str,
    payload: UpdateServiceAccountRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    will_deactivate = payload.active is False
    has_config_changes = (
        payload.library_ids is not None
        or payload.scopes is not None
        or payload.active is True
    )
    updated_svc: Any = None
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        if will_deactivate:
            require_permission(rt, actor, PermissionCatalog.API_TOKENS_REVOKE)
        if has_config_changes or not will_deactivate:
            require_permission(rt, actor, PermissionCatalog.API_TOKENS_CREATE)
        expected_revision = rt.pdp.current_policy_revision()
        try:
            updated_svc = rt.auth.update_service_account(
                service_account_id,
                actor_id=actor.actor_id,
                library_ids=payload.library_ids,
                scopes=payload.scopes,
                active=payload.active,
                library_service=rt.library,
                expected_policy_revision=expected_revision,
            )
            break
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if updated_svc is None:
        raise HTTPException(
            status_code=409,
            detail="Política alterada durante a atualização da conta de serviço; reavalie e tente novamente.",
        )
    rt.audit.drain_outbox()
    rt.rag.invalidate_cache(bump_epoch=False)
    return updated_svc.model_dump(mode="json")


@router.post("/tokens/{service_account_id}/revoke")
async def revoke_service_account(
    service_account_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    revoked: Optional[int] = None
    for attempt in range(MAX_POLICY_REAUTH_ATTEMPTS):
        require_permission(rt, actor, PermissionCatalog.API_TOKENS_REVOKE)
        expected_revision = rt.pdp.current_policy_revision()
        try:
            revoked = rt.auth.revoke_service_account(
                service_account_id,
                actor_id=actor.actor_id,
                expected_policy_revision=expected_revision,
            )
            break
        except MaintenanceModeError as exc:
            raise _maintenance_http_error(exc) from exc
        except PolicyRevisionConflictError as exc:
            if attempt + 1 >= MAX_POLICY_REAUTH_ATTEMPTS:
                raise _policy_conflict_http_error(exc) from exc
            continue
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    if revoked is None:
        raise HTTPException(
            status_code=409,
            detail="Política alterada durante a revogação da conta de serviço; reavalie e tente novamente.",
        )
    rt.audit.drain_outbox()
    rt.rag.invalidate_cache(bump_epoch=False)
    return {"service_account_id": service_account_id, "revoked_tokens": revoked}


@router.get("/system/health")
async def system_health(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Sondas reais (timeout curto) de API, DB, Ollama, ClamAV, worker, transcriber,
    armazenamento, egress, backup e frontend — nunca ``healthy`` fixo."""
    require_permission(rt, actor, PermissionCatalog.SYSTEM_HEALTH_READ)
    import asyncio

    from open_notebook.admin_health import build_health_report
    from open_notebook.availability import (
        ExecutorDeadlineExceeded,
        ExecutorSaturatedError,
        not_ready_payload,
        run_bounded,
    )

    report = await build_health_report(rt)
    components = report["components"]
    storage_comp = components.get("storage", {})
    storage_report = (storage_comp.get("extra") or {}).get("report") or {}
    # Métricas derivadas do relatório real de armazenamento (áreas graváveis em disco documental)
    primary_area = next(
        (a for a in storage_report.get("areas", []) if a.get("area") == "originals"),
        next((a for a in storage_report.get("areas", []) if a.get("area") == "quarantine"), None),
    )

    # Contagens isoladas: uma falha (ex.: banco caiu após a autorização) não impede o relatório
    counts: Optional[Dict[str, int]] = None
    counts_error: Optional[str] = None
    try:
        counts = await run_bounded(
            "ops", rt.queue.count_jobs_by_status, timeout=3.0
        )
    except (asyncio.TimeoutError, ExecutorDeadlineExceeded):
        counts_error = "Timeout ao agregar a fila de jobs."
    except ExecutorSaturatedError:
        counts_error = "Executor de diagnósticos saturado."
    except Exception as exc:
        counts_error = f"Indisponível ({type(exc).__name__})."
    libraries_count: Optional[int] = None
    documents_count: Optional[int] = None
    try:
        libraries_count = await run_bounded(
            "ops", lambda: len(rt.library.libraries), timeout=3.0
        )
        documents_count = await run_bounded(
            "ops", lambda: len(rt.library.documents), timeout=3.0
        )
    except Exception:
        libraries_count = None
        documents_count = None
    audit_integrity: Optional[Dict[str, Any]] = None
    audit_outbox: Optional[Dict[str, Any]] = None
    audit_outbox_error: Optional[str] = None
    try:
        audit_integrity = await run_bounded(
            "ops", rt.audit.integrity_report, timeout=3.0
        )
        raw_outbox = audit_integrity.get("outbox")
        audit_outbox = raw_outbox if isinstance(raw_outbox, dict) else None
    except (asyncio.TimeoutError, ExecutorDeadlineExceeded):
        audit_outbox_error = "Timeout ao consultar indicadores da outbox de auditoria."
    except ExecutorSaturatedError:
        audit_outbox_error = "Executor de diagnósticos saturado."
    except Exception as exc:
        audit_outbox_error = f"Indisponível ({type(exc).__name__})."
    outbox_available = audit_outbox is not None and audit_outbox.get("available") is True
    if audit_outbox is not None and not outbox_available and not audit_outbox_error:
        audit_outbox_error = str(audit_outbox.get("error") or "Outbox indisponível.")
    audit_outbox_pending: Optional[int] = None
    raw_pending_count = audit_outbox.get("pending_count") if audit_outbox is not None else None
    if outbox_available and raw_pending_count is not None:
        try:
            audit_outbox_pending = int(raw_pending_count)
        except (TypeError, ValueError):
            audit_outbox_pending = None
    audit_chain_status = (
        audit_integrity.get("chain_status")
        if isinstance(audit_integrity, dict)
        else ("unavailable" if audit_outbox_error else "verification_required")
    )
    bounded_readiness = getattr(rt, "readiness_status_bounded", None)
    if callable(bounded_readiness):
        readiness = await bounded_readiness()
    else:
        try:
            readiness = await run_bounded("ops", rt.readiness_status, timeout=3.0)
        except Exception:
            readiness = not_ready_payload(
                "readiness_error", "Não foi possível verificar prontidão."
            )
    return {
        "status": report["status"],
        "checked_at": report["checked_at"],
        "components": components,
        "unknown_components": report.get("unknown_components", []),
        "unavailable_components": report.get("unavailable_components", []),
        "degraded_components": report.get("degraded_components", []),
        "libraries_count": libraries_count,
        "documents_count": documents_count,
        "jobs_pending": counts.get("pending") if counts is not None else None,
        "jobs_running": counts.get("running") if counts is not None else None,
        "jobs_by_status": counts,
        "jobs_counts_available": counts is not None,
        "jobs_counts_error": counts_error,
        "libraries_counts_available": libraries_count is not None and documents_count is not None,
        "gpu_active_task": rt.gpu.active_task_label,
        "gpu_coordinator_note": (
            "Tarefa conhecida apenas pelo coordenador de GPU deste processo; "
            "não comprova uso físico da GPU por outros containers."
        ),
        "disk_used_percent": primary_area.get("used_percent") if primary_area else None,
        "disk_level": primary_area.get("level") if primary_area else None,
        "disk_area": primary_area.get("area") if primary_area else None,
        "disk_path": primary_area.get("path") if primary_area else None,
        "disk_free_bytes": primary_area.get("free_bytes") if primary_area else None,
        "disk_total_bytes": primary_area.get("total_bytes") if primary_area else None,
        "disk_used_bytes": primary_area.get("used_bytes") if primary_area else None,
        "disk_measured_at": primary_area.get("measured_at") if primary_area else None,
        "disk_available": primary_area.get("available") if primary_area else None,
        "audit_outbox": audit_outbox,
        "audit_outbox_available": outbox_available,
        "audit_outbox_pending": audit_outbox_pending,
        "audit_outbox_error": audit_outbox_error,
        "audit_chain_status": audit_chain_status,
        "audit_integrity_state": audit_chain_status,
        "audit_integrity": audit_integrity,
        "readiness": readiness,
        "schema_compatible": readiness.get("schema_compatible"),
        "maintenance_state": readiness.get("maintenance_state"),
        "migration_state": readiness.get("migration_state"),
        "mutations_allowed": readiness.get("mutations_allowed"),
    }


@router.get("/storage")
async def storage_report(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Relatório de armazenamento físico deduplicado por filesystem + consumo lógico por área."""
    require_permission(rt, actor, PermissionCatalog.SYSTEM_HEALTH_READ)
    import asyncio

    return await asyncio.to_thread(rt.storage.storage_report)


def _parse_job_query(status: Optional[str], order: str) -> tuple[Any, str]:
    from open_notebook.processing.queue import JobStatus

    try:
        st_enum = JobStatus(status) if status else None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Status de job inválido.") from exc
    allowed_orders = {"created_asc", "created_desc", "priority_asc", "updated_desc"}
    if order not in allowed_orders:
        raise HTTPException(status_code=400, detail="Ordenação de jobs inválida.")
    return st_enum, order


@router.get("/jobs")
async def list_processing_jobs(
    status: Optional[str] = Query(default=None),
    job_type: Optional[str] = Query(default=None),
    document_id: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=200, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    order: str = Query(default="created_desc"),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Lista de jobs (contrato histórico preservado: array JSON — compatível com consumidores
    anteriores ao PR #23). Para totais agregados/paginação completa use ``/jobs/page``.
    """
    require_permission(rt, actor, PermissionCatalog.SYSTEM_HEALTH_READ)
    st_enum, order = _parse_job_query(status, order)
    items = await asyncio.to_thread(
        rt.queue.list_jobs,
        status=st_enum,
        limit=limit,
        offset=offset,
        job_type=job_type,
        document_id=document_id,
        search=search,
        order=order,
    )
    return [j.model_dump(mode="json") for j in items]


@router.get("/jobs/page")
async def list_processing_jobs_page(
    status: Optional[str] = Query(default=None),
    job_type: Optional[str] = Query(default=None),
    document_id: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    order: str = Query(default="created_desc"),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Página de jobs com total e contadores por estado (contrato novo, endpoint próprio)."""
    require_permission(rt, actor, PermissionCatalog.SYSTEM_HEALTH_READ)
    st_enum, order = _parse_job_query(status, order)
    items = await asyncio.to_thread(
        rt.queue.list_jobs,
        status=st_enum,
        limit=limit,
        offset=offset,
        job_type=job_type,
        document_id=document_id,
        search=search,
        order=order,
    )
    total = await asyncio.to_thread(
        rt.queue.count_jobs, status=st_enum, job_type=job_type, document_id=document_id, search=search
    )
    counts = await asyncio.to_thread(rt.queue.count_jobs_by_status)
    return {
        "items": [j.model_dump(mode="json") for j in items],
        "total": total,
        "counts": counts,
        "limit": limit,
        "offset": offset,
        "order": order,
    }


@router.get("/security/routes-inventory")
async def routes_inventory(
    request: Request,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Inventário real das rotas registradas no aplicativo FastAPI para auditoria de autorização."""
    from api.bucketows_app import iter_registered_routes

    require_permission(rt, actor, PermissionCatalog.SYSTEM_SECURITY_READ)
    items = []
    for route in iter_registered_routes(request.app.routes):
        path = getattr(route, "path", None)
        methods = sorted(getattr(route, "methods", set()) or [])
        if not path or not methods:
            continue
        items.append(
            {
                "path": path,
                "methods": methods,
                "scope": "v1_rbac" if path.startswith("/api/v1") else "system_or_legacy",
                "name": getattr(route, "name", ""),
            }
        )
    return {"total": len(items), "routes": sorted(items, key=lambda x: x["path"])}


@router.get("/backup/status")
async def backup_status(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.BACKUP_READ)
    max_age = max(1, int(os.environ.get("BACKUP_MAX_AGE_HOURS", "36")))
    return {
        "manifests": [m.model_dump(mode="json") for m in rt.backup.manifests.values()],
        "restores": [r.model_dump(mode="json") for r in rt.backup.restores],
        "backup_quiesce_active": rt.is_backup_quiesce_active(),
        "operational_health": rt.backup.evaluate_backup_health(max_age_hours=max_age),
        "last_tested_restore_at": (
            rt.backup.last_tested_restore_at.isoformat()
            if rt.backup.last_tested_restore_at
            else None
        ),
    }


internal_backup_router = APIRouter(prefix="/internal/backup", tags=["v1-internal-backup"])


def _verify_backup_coord_token(token: Optional[str]) -> None:
    expected = os.environ.get("BACKUP_COORD_TOKEN", "").strip()
    provided = (token or "").strip()
    if not expected or not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=401,
            detail="Token de coordenação de backup inválido ou ausente.",
        )


_T = TypeVar("_T")


def _safe_abort_backend(
    be: Any, *, permanent: bool = True, op_token: Optional[str] = None
) -> None:
    fn = getattr(be, "abort_connection", None)
    if not callable(fn):
        return
    try:
        if permanent:
            fn(permanent=True)
        else:
            fn(permanent=False, expected_op_token=op_token)
    except Exception:
        pass


def _validate_internal_backup_request(request: Request, coord_token: Optional[str]) -> None:
    if request.headers.get("x-bucketows-via-web-proxy") == "1":
        raise HTTPException(
            status_code=403,
            detail="Acesso externo a endpoints internos de coordenação é proibido.",
        )
    if "owner_token" in request.query_params or "fencing_token" in request.query_params:
        raise HTTPException(
            status_code=400,
            detail="Tokens de coordenação não devem ser enviados na query string; utilize cabeçalhos HTTP.",
        )
    _verify_backup_coord_token(coord_token)


def _resolve_backup_coord_timeout() -> float:
    from open_notebook.database.state_store import get_surreal_backup_coord_timeout

    try:
        return get_surreal_backup_coord_timeout()
    except ValueError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Configuração inválida de timeout de coordenação de backup no servidor: {exc}",
        ) from exc


async def _run_isolated_backend_call(
    rt: BucketOWSRuntime,
    fn: Callable[[], _T],
    *,
    timeout_seconds: float,
    op_prefix: str,
    apply_timeout_scope: bool = False,
    outer_timeout: Optional[float] = None,
) -> _T:
    """Executa operação síncrona em thread dedicada com conexão isolada e timeout finito."""
    backend_obj = getattr(rt, "backend", None)
    open_indep_fn = getattr(backend_obj, "open_independent_backend", None)
    scoped_backend_fn = getattr(rt, "_scoped_backend", None)

    dedicated_be: Any = (
        open_indep_fn(connect_timeout=timeout_seconds, rpc_timeout=timeout_seconds)
        if callable(open_indep_fn) and callable(scoped_backend_fn)
        else None
    )
    op_token: Optional[str] = None
    if dedicated_be is None and callable(getattr(backend_obj, "operation_scope", None)):
        op_token = f"{op_prefix}:{os.urandom(8).hex()}"
    timeout_scope_fn = getattr(backend_obj, "timeout_scope", None) if apply_timeout_scope else None

    def _run() -> _T:
        if dedicated_be is not None and callable(scoped_backend_fn):
            try:
                with scoped_backend_fn(dedicated_be):
                    return fn()
            finally:
                _safe_abort_backend(dedicated_be, permanent=True)
        if op_token is not None and backend_obj is not None:
            with backend_obj.operation_scope(op_token):
                if callable(timeout_scope_fn):
                    with timeout_scope_fn(timeout_seconds):
                        return fn()
                return fn()
        if callable(timeout_scope_fn):
            with timeout_scope_fn(timeout_seconds):
                return fn()
        return fn()

    effective_outer_timeout = max(
        0.2,
        outer_timeout if outer_timeout is not None else timeout_seconds + 0.5,
    )
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_run),
            timeout=effective_outer_timeout,
        )
    except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError):
        if dedicated_be is not None:
            _safe_abort_backend(dedicated_be, permanent=True)
        elif op_token is not None and backend_obj is not None:
            _safe_abort_backend(backend_obj, permanent=False, op_token=op_token)
        raise
    finally:
        if dedicated_be is not None:
            _safe_abort_backend(dedicated_be, permanent=True)


async def _isolated_count_inflight_vault_ops(rt: BucketOWSRuntime) -> Dict[str, int]:
    """Conta operações físicas do Vault em execução de forma isolada e limitada por timeout."""
    try:
        raw_timeout = os.environ.get("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "10.0")
        inflight_timeout = float(raw_timeout)
        if not math.isfinite(inflight_timeout) or inflight_timeout <= 0:
            raise ValueError("Timeout inválido para consulta de operações em andamento.")
        counts = await _run_isolated_backend_call(
            rt,
            rt.count_inflight_vault_physical_ops,
            timeout_seconds=inflight_timeout,
            op_prefix="inflight",
            apply_timeout_scope=True,
        )
        pending_fn = getattr(rt, "pending_backup_audit_writes_count", None)
        if (
            isinstance(counts, dict)
            and int(counts.get("total", -1)) >= 0
            and "pending_backup_audit_writes" not in counts
            and callable(pending_fn)
        ):
            pending_audit = int(pending_fn())
            counts = dict(counts)
            counts["pending_backup_audit_writes"] = pending_audit
            counts["total"] = int(counts.get("total") or 0) + pending_audit
        return counts
    except Exception:
        return {"total": -1}


def _settle_audit_guard_on_server(
    audit_backend: Any,
    guard_key: str,
    timeout_seconds: float,
) -> bool:
    """Confirma no servidor que a cerca de auditoria terminou em `committed` ou `aborted`."""
    if audit_backend is None:
        return False
    from open_notebook.database.state_store import to_record_id

    open_indep_fn = getattr(audit_backend, "open_independent_backend", None)
    fence_be = (
        open_indep_fn(connect_timeout=timeout_seconds, rpc_timeout=timeout_seconds)
        if callable(open_indep_fn)
        else audit_backend
    )
    is_dedicated = fence_be is not audit_backend
    try:
        q_fn = getattr(fence_be, "query_with_retry", None) or getattr(fence_be, "query", None)
        if not callable(q_fn):
            return False
        sql = """
UPSERT $guard_rid SET
    key = $gk,
    state = (IF state == 'committed' THEN 'committed' ELSE 'aborted' END),
    updated_at = $now
RETURN AFTER;
"""
        params = {
            "guard_rid": to_record_id("system_state", guard_key),
            "gk": guard_key,
            "now": datetime.now(timezone.utc),
        }
        if callable(getattr(fence_be, "query_with_retry", None)):
            rows = fence_be.query_with_retry(
                sql, params, retry_already_exists=True, idempotent=True
            )
        else:
            rows = fence_be.query(sql, params)
        return bool(
            rows
            and isinstance(rows[0], dict)
            and rows[0].get("state") in ("committed", "aborted")
        )
    except Exception:
        return False
    finally:
        if is_dedicated:
            _safe_abort_backend(fence_be, permanent=True)


async def _record_backup_audit_bounded(
    rt: BucketOWSRuntime,
    *,
    timeout_seconds: float,
    op_prefix: str,
    **audit_kwargs: Any,
) -> None:
    """Registra auditoria de coordenação com isolamento, cerca transacional e rastreamento de drenagem."""
    audit_obj = getattr(rt, "audit", None)
    record_fn = getattr(audit_obj, "record", None)
    if not callable(record_fn):
        return
    eff_fn = getattr(audit_obj, "_effective_backend", None)
    audit_backend = eff_fn() if callable(eff_fn) else getattr(audit_obj, "_backend", None)
    open_indep_fn = getattr(audit_backend, "open_independent_backend", None)
    scoped_audit_fn = getattr(audit_obj, "_scoped_backend", None)
    guard_cm_fn = getattr(audit_obj, "_backup_write_guard", None)
    dedicated_be: Any = (
        open_indep_fn(connect_timeout=timeout_seconds, rpc_timeout=timeout_seconds)
        if callable(open_indep_fn) and callable(scoped_audit_fn)
        else None
    )
    timeout_scope_fn = (
        getattr(audit_backend, "timeout_scope", None) if dedicated_be is None else None
    )
    op_token: Optional[str] = None
    if dedicated_be is None and callable(getattr(audit_backend, "operation_scope", None)):
        op_token = f"{op_prefix}:{os.urandom(8).hex()}"

    use_guard = (
        callable(guard_cm_fn)
        and audit_backend is not None
        and callable(getattr(audit_backend, "run_transaction", None))
    )
    guard_key = f"backup_audit_guard_{os.urandom(12).hex()}" if use_guard else ""
    guard_state: Dict[str, Any] = {"sent": False}

    def _invoke_with_guard() -> None:
        if use_guard and callable(guard_cm_fn):
            with guard_cm_fn(guard_key, guard_state):
                record_fn(**audit_kwargs)
        else:
            record_fn(**audit_kwargs)

    def _run() -> None:
        settled = False
        try:
            if dedicated_be is not None and callable(scoped_audit_fn):
                try:
                    with scoped_audit_fn(dedicated_be):
                        _invoke_with_guard()
                finally:
                    _safe_abort_backend(dedicated_be, permanent=True)
            elif op_token is not None and audit_backend is not None:
                with audit_backend.operation_scope(op_token):
                    if callable(timeout_scope_fn):
                        with timeout_scope_fn(timeout_seconds):
                            _invoke_with_guard()
                    else:
                        _invoke_with_guard()
            elif callable(timeout_scope_fn):
                with timeout_scope_fn(timeout_seconds):
                    _invoke_with_guard()
            else:
                _invoke_with_guard()
            settled = True
        except BaseException:
            if not guard_state.get("sent"):
                settled = True
        finally:
            if not settled and use_guard:
                settled = _settle_audit_guard_on_server(
                    audit_backend, guard_key, timeout_seconds
                )
            if settled:
                end_fn = getattr(rt, "end_backup_audit_write", None)
                if callable(end_fn):
                    end_fn()
            else:
                reg_fn = getattr(rt, "register_unresolved_audit_guard", None)
                if callable(reg_fn):
                    reg_fn(guard_key)

    begin_fn = getattr(rt, "begin_backup_audit_write", None)
    if callable(begin_fn):
        begin_fn()
    loop = asyncio.get_running_loop()
    try:
        fut = loop.run_in_executor(None, _run)
    except BaseException:
        end_fn = getattr(rt, "end_backup_audit_write", None)
        if callable(end_fn):
            end_fn()
        if dedicated_be is not None:
            _safe_abort_backend(dedicated_be, permanent=True)
        return
    try:
        await asyncio.wait_for(asyncio.shield(fut), timeout=max(0.2, timeout_seconds))
    except asyncio.CancelledError:
        if dedicated_be is not None:
            _safe_abort_backend(dedicated_be, permanent=True)
        elif op_token is not None and audit_backend is not None:
            _safe_abort_backend(audit_backend, permanent=False, op_token=op_token)
        raise
    except Exception:
        if dedicated_be is not None:
            _safe_abort_backend(dedicated_be, permanent=True)
        elif op_token is not None and audit_backend is not None:
            _safe_abort_backend(audit_backend, permanent=False, op_token=op_token)


@internal_backup_router.post("/quiesce")
async def backup_quiesce_acquire(
    request: Request,
    x_backup_coord_token: Optional[str] = Header(default=None, alias="X-Backup-Coord-Token"),
    x_backup_owner_token: Optional[str] = Header(default=None, alias="X-Backup-Owner-Token"),
    ttl_seconds: int = Query(default=180, ge=15, le=900),
    holder: str = Query(default="bucketows-backup"),
    include_inflight: bool = Query(default=True),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _validate_internal_backup_request(request, x_backup_coord_token)
    coord_timeout = _resolve_backup_coord_timeout()
    # Aquisição em conexão dedicada executa handshake WS + signin + use + _ensure_exists +
    # get_by_id + fases 1/2 + releitura (connect + 7+ RPCs) e settling/verify.
    acquire_outer_timeout = max(0.2, coord_timeout * 8.0 + 0.5)
    audit_timeout = max(0.2, min(coord_timeout + 0.5, 2.0))
    try:
        lease = await _run_isolated_backend_call(
            rt,
            lambda: rt.acquire_backup_quiesce_lease(
                holder=holder, ttl_seconds=ttl_seconds, owner_token=x_backup_owner_token
            ),
            timeout_seconds=coord_timeout,
            op_prefix="acquire",
            apply_timeout_scope=True,
            outer_timeout=acquire_outer_timeout,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except BackupLockConflictError as exc:
        await _record_backup_audit_bounded(
            rt,
            timeout_seconds=audit_timeout,
            op_prefix="audit-quiesce-conflict",
            action="backup.quiesce.conflict",
            resource_type="backup_lock",
            resource_id="backup_lock:singleton",
            outcome="denied",
            actor_id=holder,
            reason=str(exc),
        )
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Falha/timeout de transporte ao adquirir trava de quiesce de backup no banco: {exc}",
        ) from exc

    # Aquisição já concluída: falha na auditoria ou na contagem não pode descartar tokens nem a trava;
    # qualquer escrita de auditoria ainda pendente continua bloqueando a confirmação de drenagem em /renew.
    await _record_backup_audit_bounded(
        rt,
        timeout_seconds=audit_timeout,
        op_prefix="audit-quiesce-acquire",
        action="backup.quiesce.acquire",
        resource_type="backup_lock",
        resource_id="backup_lock:singleton",
        outcome="success",
        actor_id=holder,
        details={"ttl_seconds": ttl_seconds, "fencing_token": lease.fencing_token},
    )
    payload: Dict[str, Any] = {
        "quiesce_active": True,
        "holder": lease.holder,
        "owner_token": lease.owner_token,
        "fencing_token": lease.fencing_token,
        "version": lease.version,
        "until": lease.expires_at.isoformat(),
    }
    if include_inflight:
        payload["inflight_vault_ops"] = await _isolated_count_inflight_vault_ops(rt)
    return payload


@internal_backup_router.post("/renew")
async def backup_quiesce_renew(
    request: Request,
    x_backup_coord_token: Optional[str] = Header(default=None, alias="X-Backup-Coord-Token"),
    x_backup_owner_token: Optional[str] = Header(default=None, alias="X-Backup-Owner-Token"),
    x_backup_fencing_token: Optional[int] = Header(default=None, alias="X-Backup-Fencing-Token"),
    ttl_seconds: int = Query(default=180, ge=15, le=900),
    holder: str = Query(default="bucketows-backup"),
    include_inflight: bool = Query(default=True),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _validate_internal_backup_request(request, x_backup_coord_token)
    coord_timeout = _resolve_backup_coord_timeout()
    # Renovação em conexão fria executa connect + authenticate/signin + use + get_by_id +
    # UPDATE + releitura de confirmação (6 etapas + margem CAS dentro de cas_deadline).
    renew_outer_timeout = max(0.2, coord_timeout * 6.0 + 0.5)
    try:
        lease = await _run_isolated_backend_call(
            rt,
            lambda: rt.renew_backup_quiesce_lease(
                holder=holder,
                ttl_seconds=ttl_seconds,
                owner_token=x_backup_owner_token,
                fencing_token=x_backup_fencing_token,
            ),
            timeout_seconds=coord_timeout,
            op_prefix="renew",
            apply_timeout_scope=False,
            outer_timeout=renew_outer_timeout,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except BackupLockConflictError as exc:
        # Renovação é heartbeat de coordenação durante o snapshot: não gravar eventos
        # de negócio/auditoria no banco enquanto a fronteira de backup está congelada.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Falha/timeout de transporte ao renovar trava de quiesce de backup no banco: {exc}",
        ) from exc
    payload: Dict[str, Any] = {
        "quiesce_active": True,
        "holder": lease.holder,
        "owner_token": lease.owner_token,
        "fencing_token": lease.fencing_token,
        "version": lease.version,
        "until": lease.expires_at.isoformat(),
    }
    if include_inflight:
        payload["inflight_vault_ops"] = await _isolated_count_inflight_vault_ops(rt)
    return payload


@internal_backup_router.post("/resume")
async def backup_quiesce_release(
    request: Request,
    x_backup_coord_token: Optional[str] = Header(default=None, alias="X-Backup-Coord-Token"),
    x_backup_owner_token: Optional[str] = Header(default=None, alias="X-Backup-Owner-Token"),
    x_backup_fencing_token: Optional[int] = Header(default=None, alias="X-Backup-Fencing-Token"),
    holder: str = Query(default="bucketows-backup"),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _validate_internal_backup_request(request, x_backup_coord_token)
    coord_timeout = _resolve_backup_coord_timeout()
    audit_timeout = max(0.2, min(coord_timeout + 0.5, 1.0))
    # Liberação em conexão dedicada executa connect + signin + use + get_by_id + UPDATE (5 etapas).
    release_outer_timeout = max(0.2, coord_timeout * 5.0 + 0.5)
    try:
        released = await _run_isolated_backend_call(
            rt,
            lambda: rt.release_backup_quiesce(
                holder=holder,
                owner_token=x_backup_owner_token,
                fencing_token=x_backup_fencing_token,
            ),
            timeout_seconds=coord_timeout,
            op_prefix="release",
            apply_timeout_scope=True,
            outer_timeout=release_outer_timeout,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except BackupLockOwnershipError as exc:
        await _record_backup_audit_bounded(
            rt,
            timeout_seconds=audit_timeout,
            op_prefix="audit-quiesce-release-denied",
            action="backup.quiesce.release_denied",
            resource_type="backup_lock",
            resource_id="backup_lock:singleton",
            outcome="denied",
            actor_id=holder,
            reason=str(exc),
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (asyncio.TimeoutError, TimeoutError, ConnectionError, OSError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Falha/timeout de transporte ao liberar trava de quiesce de backup no banco: {exc}",
        ) from exc
    await _record_backup_audit_bounded(
        rt,
        timeout_seconds=audit_timeout,
        op_prefix="audit-quiesce-release",
        action="backup.quiesce.release",
        resource_type="backup_lock",
        resource_id="backup_lock:singleton",
        outcome="success",
        actor_id=holder,
        details={"released": released, "fencing_token": x_backup_fencing_token},
    )
    return {"quiesce_active": False, "released": released, "holder": holder}
