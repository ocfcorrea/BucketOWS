"""Modelos de domínio para Identidade, Autenticação, Sessões, Papéis e Permissões."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Literal, Optional, Set
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class UserStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    BLOCKED = "blocked"
    PENDING_ACTIVATION = "pending_activation"
    PENDING_PASSWORD_RESET = "pending_password_reset"
    ARCHIVED = "archived"


class AuthProviderType(str, Enum):
    LOCAL = "local"
    GOOGLE_OIDC = "google_oidc"


class GoogleAuthMode(str, Enum):
    LOCAL_ONLY = "local_only"
    LOCAL_AND_GOOGLE = "local_and_google"
    GOOGLE_PREFERRED = "google_preferred"
    GOOGLE_REQUIRED_SELECTED = "google_required_selected"
    EMERGENCY_LOCAL_ADMIN = "emergency_local_admin"


class ScopeType(str, Enum):
    SYSTEM = "system"
    LIBRARY = "library"
    FOLDER = "folder"
    DOCUMENT = "document"


class PermissionCatalog:
    """Catálogo centralizado de permissões do BucketOWS (Seção 21)."""

    SYSTEM_SETTINGS_READ = "system.settings.read"
    SYSTEM_SETTINGS_UPDATE = "system.settings.update"
    SYSTEM_HEALTH_READ = "system.health.read"
    SYSTEM_SECURITY_READ = "system.security.read"
    SYSTEM_SECURITY_UPDATE = "system.security.update"
    SYSTEM_MAINTENANCE_EXECUTE = "system.maintenance.execute"

    USERS_READ = "users.read"
    USERS_CREATE = "users.create"
    USERS_UPDATE = "users.update"
    USERS_DISABLE = "users.disable"
    USERS_DELETE = "users.delete"
    USERS_RESET_PASSWORD = "users.reset_password"
    USERS_REVOKE_SESSIONS = "users.revoke_sessions"
    USERS_ASSIGN_ROLES = "users.assign_roles"

    ROLES_READ = "roles.read"
    ROLES_CREATE = "roles.create"
    ROLES_UPDATE = "roles.update"
    ROLES_DELETE = "roles.delete"
    ROLES_ASSIGN = "roles.assign"
    PERMISSIONS_MANAGE = "permissions.manage"

    LIBRARIES_READ = "libraries.read"
    LIBRARIES_CREATE = "libraries.create"
    LIBRARIES_UPDATE = "libraries.update"
    LIBRARIES_DELETE = "libraries.delete"
    LIBRARIES_MANAGE_ACCESS = "libraries.manage_access"
    LIBRARIES_TRANSFER_OWNERSHIP = "libraries.transfer_ownership"
    LIBRARIES_EMERGENCY_READ = "libraries.emergency_read"

    FOLDERS_READ = "folders.read"
    FOLDERS_CREATE = "folders.create"
    FOLDERS_UPDATE = "folders.update"
    FOLDERS_MOVE = "folders.move"
    FOLDERS_DELETE = "folders.delete"
    FOLDERS_MANAGE_ACCESS = "folders.manage_access"

    DOCUMENTS_READ_METADATA = "documents.read_metadata"
    DOCUMENTS_PREVIEW = "documents.preview"
    DOCUMENTS_READ = "documents.read"
    DOCUMENTS_UPLOAD = "documents.upload"
    DOCUMENTS_UPDATE = "documents.update"
    DOCUMENTS_MOVE = "documents.move"
    DOCUMENTS_DOWNLOAD = "documents.download"
    DOCUMENTS_EXPORT = "documents.export"
    DOCUMENTS_DELETE = "documents.delete"
    DOCUMENTS_RESTORE = "documents.restore"
    DOCUMENTS_PURGE = "documents.purge"
    DOCUMENTS_REPROCESS = "documents.reprocess"
    DOCUMENTS_MANAGE_VERSIONS = "documents.manage_versions"
    DOCUMENTS_MANAGE_ACCESS = "documents.manage_access"

    AI_CHAT_LOCAL = "ai.chat.local"
    AI_CHAT_EXTERNAL = "ai.chat.external"
    AI_SEARCH = "ai.search"
    AI_MODELS_READ = "ai.models.read"
    AI_MODELS_MANAGE = "ai.models.manage"
    AI_PROVIDERS_READ = "ai.providers.read"
    AI_PROVIDERS_MANAGE = "ai.providers.manage"
    AI_CREDENTIALS_MANAGE = "ai.credentials.manage"
    AI_COSTS_READ = "ai.costs.read"
    AI_EXTERNAL_TRANSFER_APPROVE = "ai.external_transfer.approve"

    CHATS_CREATE = "chats.create"
    CHATS_READ_OWN = "chats.read_own"
    CHATS_UPDATE_OWN = "chats.update_own"
    CHATS_DELETE_OWN = "chats.delete_own"
    CHATS_EXPORT_OWN = "chats.export_own"
    CHATS_SHARE = "chats.share"
    CHATS_READ_SHARED = "chats.read_shared"

    JOBS_READ = "jobs.read"
    JOBS_CREATE = "jobs.create"
    JOBS_CANCEL = "jobs.cancel"
    JOBS_RETRY = "jobs.retry"
    JOBS_MANAGE = "jobs.manage"

    AUDIT_READ = "audit.read"
    AUDIT_EXPORT = "audit.export"
    AUDIT_CONFIGURE = "audit.configure"

    BACKUP_READ = "backup.read"
    BACKUP_CREATE = "backup.create"
    BACKUP_CONFIGURE = "backup.configure"
    BACKUP_DOWNLOAD = "backup.download"
    BACKUP_RESTORE = "backup.restore"
    BACKUP_DELETE = "backup.delete"

    INTEGRATIONS_READ = "integrations.read"
    INTEGRATIONS_MANAGE = "integrations.manage"
    API_TOKENS_READ = "api.tokens.read"
    API_TOKENS_CREATE = "api.tokens.create"
    API_TOKENS_REVOKE = "api.tokens.revoke"
    MCP_ACCESS = "mcp.access"

    @classmethod
    def all_permissions(cls) -> Set[str]:
        return {
            val
            for key, val in vars(cls).items()
            if key.isupper() and isinstance(val, str)
        }


SERVICE_ACCOUNT_FORBIDDEN_SCOPES: Set[str] = frozenset(  # type: ignore[assignment]
    {
        PermissionCatalog.SYSTEM_SETTINGS_UPDATE,
        PermissionCatalog.SYSTEM_SECURITY_UPDATE,
        PermissionCatalog.SYSTEM_MAINTENANCE_EXECUTE,
        PermissionCatalog.USERS_CREATE,
        PermissionCatalog.USERS_UPDATE,
        PermissionCatalog.USERS_DISABLE,
        PermissionCatalog.USERS_DELETE,
        PermissionCatalog.USERS_RESET_PASSWORD,
        PermissionCatalog.USERS_REVOKE_SESSIONS,
        PermissionCatalog.USERS_ASSIGN_ROLES,
        PermissionCatalog.ROLES_CREATE,
        PermissionCatalog.ROLES_UPDATE,
        PermissionCatalog.ROLES_DELETE,
        PermissionCatalog.ROLES_ASSIGN,
        PermissionCatalog.PERMISSIONS_MANAGE,
        PermissionCatalog.LIBRARIES_TRANSFER_OWNERSHIP,
        PermissionCatalog.LIBRARIES_EMERGENCY_READ,
        PermissionCatalog.AI_CREDENTIALS_MANAGE,
        PermissionCatalog.AI_PROVIDERS_MANAGE,
        PermissionCatalog.AI_MODELS_MANAGE,
        PermissionCatalog.AI_EXTERNAL_TRANSFER_APPROVE,
        PermissionCatalog.AUDIT_CONFIGURE,
        PermissionCatalog.BACKUP_CONFIGURE,
        PermissionCatalog.BACKUP_DOWNLOAD,
        PermissionCatalog.BACKUP_RESTORE,
        PermissionCatalog.BACKUP_DELETE,
        PermissionCatalog.INTEGRATIONS_MANAGE,
        PermissionCatalog.API_TOKENS_CREATE,
        PermissionCatalog.API_TOKENS_REVOKE,
    }
)

SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES: Set[str] = frozenset(  # type: ignore[assignment]
    {
        PermissionCatalog.MCP_ACCESS,
        PermissionCatalog.SYSTEM_HEALTH_READ,
        PermissionCatalog.AI_SEARCH,
        PermissionCatalog.AI_CHAT_LOCAL,
        PermissionCatalog.JOBS_READ,
    }
)


class User(BaseModel):
    """Entidade principal e imutável do usuário no BucketOWS."""

    id: str = Field(default_factory=lambda: f"user:{uuid4().hex}")
    username: str
    full_name: str
    email: Optional[str] = None
    email_verified: bool = False
    status: UserStatus = UserStatus.ACTIVE
    is_emergency_admin: bool = False
    mfa_enabled: bool = False
    totp_secret_encrypted: Optional[str] = None
    recovery_code_hashes: List[str] = Field(default_factory=list)
    preferences: Dict[str, str] = Field(default_factory=lambda: {"locale": "pt-BR", "theme": "system"})
    created_at: datetime = Field(default_factory=utc_now)
    last_login_at: Optional[datetime] = None
    password_changed_at: Optional[datetime] = None
    permission_epoch: int = 1


class UserIdentity(BaseModel):
    """Vínculo entre usuário interno e provedor de autenticação (Local ou Google OIDC)."""

    id: str = Field(default_factory=lambda: f"user_identity:{uuid4().hex}")
    user_id: str
    provider: AuthProviderType
    subject: str  # Para local: username; para Google: `sub` imutável
    email_at_link: Optional[str] = None
    verified: bool = False
    active: bool = True
    created_at: datetime = Field(default_factory=utc_now)
    last_used_at: Optional[datetime] = None


class UserCredential(BaseModel):
    """Credencial local armazenada apenas com hash Argon2id."""

    id: str = Field(default_factory=lambda: f"user_credential:{uuid4().hex}")
    user_id: str
    password_hash: str
    algorithm: str = "argon2id"
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class UserSession(BaseModel):
    """Sessão revogável controlada pelo servidor (token opaco armazenado por hash)."""

    id: str = Field(default_factory=lambda: f"user_session:{uuid4().hex}")
    user_id: str
    token_hash: str
    csrf_token: str
    created_at: datetime = Field(default_factory=utc_now)
    last_activity_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    idle_timeout_minutes: int = 60
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    revoked: bool = False
    revoked_reason: Optional[str] = None
    last_step_up_at: Optional[datetime] = None


class RecoveryToken(BaseModel):
    """Token de uso único e validade curta para recuperação de conta."""

    id: str = Field(default_factory=lambda: f"recovery_token:{uuid4().hex}")
    user_id: str
    token_hash: str
    expires_at: datetime
    used: bool = False
    created_by: Optional[str] = None
    created_at: datetime = Field(default_factory=utc_now)


class Role(BaseModel):
    """Papel padrão ou personalizado com versionamento."""

    id: str
    name: str
    description: str
    is_system_role: bool = False
    is_protected: bool = False
    active: bool = True
    permissions: Set[str] = Field(default_factory=set)
    applicable_scopes: Set[ScopeType] = Field(
        default_factory=lambda: {
            ScopeType.SYSTEM,
            ScopeType.LIBRARY,
            ScopeType.FOLDER,
            ScopeType.DOCUMENT,
        }
    )
    version: int = 1
    created_by: Optional[str] = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class RoleAssignment(BaseModel):
    """Atribuição de papel a um usuário ou grupo em um escopo específico."""

    id: str = Field(default_factory=lambda: f"role_assignment:{uuid4().hex}")
    subject_type: Literal["user", "group"] = "user"
    subject_id: str
    role_id: str
    scope_type: ScopeType = ScopeType.SYSTEM
    scope_id: str = "system"
    granted_by: Optional[str] = None
    created_at: datetime = Field(default_factory=utc_now)


class ResourcePermissionRule(BaseModel):
    """Regra explícita de permissão (allow ou deny) sobre um recurso."""

    id: str = Field(default_factory=lambda: f"permission_rule:{uuid4().hex}")
    subject_type: Literal["user", "group"] = "user"
    subject_id: str
    scope_type: ScopeType
    scope_id: str
    permission: str
    effect: Literal["allow", "deny"]
    granted_by: Optional[str] = None
    created_at: datetime = Field(default_factory=utc_now)


class Group(BaseModel):
    id: str = Field(default_factory=lambda: f"user_group:{uuid4().hex}")
    name: str
    description: str = ""
    member_user_ids: Set[str] = Field(default_factory=set)
    version: int = 1
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ServiceAccount(BaseModel):
    id: str = Field(default_factory=lambda: f"service_account:{uuid4().hex}")
    name: str
    description: str = ""
    scopes: Set[str] = Field(default_factory=set)
    library_ids: Set[str] = Field(default_factory=set)
    active: bool = True
    created_by: str
    created_at: datetime = Field(default_factory=utc_now)


class ApiToken(BaseModel):
    id: str = Field(default_factory=lambda: f"api_token:{uuid4().hex}")
    service_account_id: str
    name: str
    token_hash: str
    prefix: str
    scopes: Set[str] = Field(default_factory=set)
    expires_at: Optional[datetime] = None
    revoked: bool = False
    last_used_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utc_now)


class GoogleAuthSettings(BaseModel):
    """Configuração administrativa de autenticação (Administração → Segurança → Autenticação)."""

    local_auth_enabled: bool = True
    google_auth_enabled: bool = False
    mode: GoogleAuthMode = GoogleAuthMode.LOCAL_ONLY
    client_id: Optional[str] = None
    client_secret_encrypted: Optional[str] = None
    allowed_domains: List[str] = Field(default_factory=list)
    allowed_emails: List[str] = Field(default_factory=list)
    require_admin_approval_for_new_links: bool = True
    allow_auto_link_by_email: bool = False  # Proibido por padrão (Seção 15)
    mfa_required_for_admins: bool = False
