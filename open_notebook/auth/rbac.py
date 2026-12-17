"""Motor de Autorização Determinístico (RBAC + Escopos + Herança + Simulador)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Dict,
    List,
    Literal,
    MutableMapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from pydantic import BaseModel, Field

from open_notebook.auth.models import (
    SERVICE_ACCOUNT_FORBIDDEN_SCOPES,
    SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES,
    Group,
    PermissionCatalog,
    ResourcePermissionRule,
    Role,
    RoleAssignment,
    ScopeType,
    ServiceAccount,
)
from open_notebook.database.state_store import PersistentModelList, PersistentModelMap

if TYPE_CHECKING:
    from open_notebook.database.state_store import SurrealBackend

P = PermissionCatalog
PROTECTED_ADMIN_ROLES: Set[str] = {"role:superadmin", "role:system_admin", "role:auditor"}
PRIVILEGED_PERMISSIONS: Set[str] = {
    P.USERS_RESET_PASSWORD,
    P.USERS_REVOKE_SESSIONS,
    P.USERS_DISABLE,
    P.USERS_DELETE,
    P.USERS_ASSIGN_ROLES,
    P.ROLES_CREATE,
    P.ROLES_UPDATE,
    P.ROLES_DELETE,
    P.ROLES_ASSIGN,
    P.PERMISSIONS_MANAGE,
    P.SYSTEM_SECURITY_UPDATE,
    P.SYSTEM_MAINTENANCE_EXECUTE,
    P.LIBRARIES_EMERGENCY_READ,
    P.AI_CREDENTIALS_MANAGE,
    P.BACKUP_RESTORE,
}


def build_default_roles() -> Dict[str, Role]:
    """Cria os 6 papéis padrão do Blueprint (Seção 19) respeitando DEC-027."""
    all_perms = P.all_permissions()
    return {
        "role:superadmin": Role(
            id="role:superadmin",
            name="Superadministrador",
            description="Administração global, configurações, usuários, permissões e recuperação.",
            is_system_role=True,
            is_protected=True,
            permissions=set(all_perms),
        ),
        # DEC-027: Administrador de Sistema NÃO recebe acesso automático ao conteúdo das bibliotecas!
        "role:system_admin": Role(
            id="role:system_admin",
            name="Administrador de Sistema",
            description="Gerencia usuários, configurações técnicas, provedores e saúde sem ler conteúdo privado.",
            is_system_role=True,
            is_protected=True,
            permissions={
                P.SYSTEM_SETTINGS_READ,
                P.SYSTEM_SETTINGS_UPDATE,
                P.SYSTEM_HEALTH_READ,
                P.SYSTEM_SECURITY_READ,
                P.SYSTEM_SECURITY_UPDATE,
                P.SYSTEM_MAINTENANCE_EXECUTE,
                P.USERS_READ,
                P.USERS_CREATE,
                P.USERS_UPDATE,
                P.USERS_DISABLE,
                P.USERS_RESET_PASSWORD,
                P.USERS_REVOKE_SESSIONS,
                P.USERS_ASSIGN_ROLES,
                P.ROLES_READ,
                P.AI_MODELS_READ,
                P.AI_MODELS_MANAGE,
                P.AI_PROVIDERS_READ,
                P.AI_PROVIDERS_MANAGE,
                P.AI_CREDENTIALS_MANAGE,
                P.AI_COSTS_READ,
                P.JOBS_READ,
                P.JOBS_MANAGE,
                P.BACKUP_READ,
                P.BACKUP_CREATE,
                P.BACKUP_CONFIGURE,
                P.INTEGRATIONS_READ,
                P.INTEGRATIONS_MANAGE,
            },
        ),
        "role:library_manager": Role(
            id="role:library_manager",
            name="Gestor de Biblioteca",
            description="Organiza diretórios, documentos e acessos nas bibliotecas atribuídas.",
            is_system_role=True,
            is_protected=True,
            applicable_scopes={ScopeType.LIBRARY, ScopeType.FOLDER, ScopeType.DOCUMENT},
            permissions={
                P.LIBRARIES_READ,
                P.LIBRARIES_CREATE,
                P.LIBRARIES_UPDATE,
                P.LIBRARIES_MANAGE_ACCESS,
                P.FOLDERS_READ,
                P.FOLDERS_CREATE,
                P.FOLDERS_UPDATE,
                P.FOLDERS_MOVE,
                P.FOLDERS_DELETE,
                P.FOLDERS_MANAGE_ACCESS,
                P.DOCUMENTS_READ_METADATA,
                P.DOCUMENTS_PREVIEW,
                P.DOCUMENTS_READ,
                P.DOCUMENTS_UPLOAD,
                P.DOCUMENTS_UPDATE,
                P.DOCUMENTS_MOVE,
                P.DOCUMENTS_DOWNLOAD,
                P.DOCUMENTS_EXPORT,
                P.DOCUMENTS_DELETE,
                P.DOCUMENTS_RESTORE,
                P.DOCUMENTS_REPROCESS,
                P.DOCUMENTS_MANAGE_VERSIONS,
                P.DOCUMENTS_MANAGE_ACCESS,
                P.AI_CHAT_LOCAL,
                P.AI_SEARCH,
                P.CHATS_CREATE,
                P.CHATS_READ_OWN,
                P.CHATS_UPDATE_OWN,
                P.CHATS_DELETE_OWN,
                P.CHATS_EXPORT_OWN,
                P.JOBS_READ,
                P.JOBS_CREATE,
                P.JOBS_RETRY,
            },
        ),
        "role:collaborator": Role(
            id="role:collaborator",
            name="Colaborador",
            description="Consulta e adiciona documentos nos diretórios autorizados.",
            is_system_role=True,
            is_protected=True,
            applicable_scopes={ScopeType.LIBRARY, ScopeType.FOLDER, ScopeType.DOCUMENT},
            permissions={
                P.LIBRARIES_READ,
                P.LIBRARIES_CREATE,
                P.FOLDERS_READ,
                P.FOLDERS_CREATE,
                P.DOCUMENTS_READ_METADATA,
                P.DOCUMENTS_PREVIEW,
                P.DOCUMENTS_READ,
                P.DOCUMENTS_UPLOAD,
                P.DOCUMENTS_UPDATE,
                P.DOCUMENTS_DOWNLOAD,
                P.AI_CHAT_LOCAL,
                P.AI_SEARCH,
                P.CHATS_CREATE,
                P.CHATS_READ_OWN,
                P.CHATS_UPDATE_OWN,
                P.CHATS_DELETE_OWN,
                P.CHATS_EXPORT_OWN,
                P.JOBS_READ,
                P.JOBS_CREATE,
            },
        ),
        "role:reader": Role(
            id="role:reader",
            name="Leitor",
            description="Consulta documentos e utiliza pesquisa/IA dentro do escopo autorizado (download é separado).",
            is_system_role=True,
            is_protected=True,
            applicable_scopes={ScopeType.LIBRARY, ScopeType.FOLDER, ScopeType.DOCUMENT},
            permissions={
                P.LIBRARIES_READ,
                P.LIBRARIES_CREATE,
                P.FOLDERS_READ,
                P.DOCUMENTS_READ_METADATA,
                P.DOCUMENTS_PREVIEW,
                P.DOCUMENTS_READ,
                P.AI_CHAT_LOCAL,
                P.AI_SEARCH,
                P.CHATS_CREATE,
                P.CHATS_READ_OWN,
                P.CHATS_UPDATE_OWN,
                P.CHATS_DELETE_OWN,
            },
        ),
        # Auditor NÃO recebe acesso ao conteúdo dos documentos, conversas ou chaves API!
        "role:auditor": Role(
            id="role:auditor",
            name="Auditor",
            description="Consulta eventos de auditoria, alertas de segurança e métricas sem acessar conteúdo.",
            is_system_role=True,
            is_protected=True,
            applicable_scopes={ScopeType.SYSTEM},
            permissions={
                P.SYSTEM_HEALTH_READ,
                P.SYSTEM_SECURITY_READ,
                P.USERS_READ,
                P.ROLES_READ,
                P.AUDIT_READ,
                P.AUDIT_EXPORT,
                P.BACKUP_READ,
            },
        ),
    }


class ResourceNode(BaseModel):
    """Descreve a cadeia de escopo e herança de um recurso para avaliação determinística."""

    scope_type: ScopeType
    scope_id: str
    inherit_permissions: bool = True
    owner_id: Optional[str] = None
    is_private_library: bool = False
    # Cadeia ordenada do mais próximo (pai imediato) até a biblioteca raiz
    ancestors: List[Tuple[ScopeType, str, bool]] = Field(default_factory=list)


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    state: Literal[
        "allowed",
        "denied",
        "inherited",
        "not_configured",
        "blocked_by_policy",
    ]
    reason: str
    matched_rule: Optional[str] = None


class PolicyDecisionPoint:
    """Resolvedor determinístico de autorização no backend (Seções 18, 22, 23 e 25)."""

    def __init__(self, backend: Optional["SurrealBackend"] = None) -> None:
        self._backend = backend
        self.roles: MutableMapping[str, Role] = PersistentModelMap(
            table="role", model_cls=Role, backend=backend
        )
        defaults = build_default_roles()
        for r_id, role in defaults.items():
            if r_id not in self.roles:
                self.roles[r_id] = role
        self.assignments = PersistentModelList(
            table="role_assignment", model_cls=RoleAssignment, backend=backend
        )
        self.rules = PersistentModelList(
            table="permission_rule", model_cls=ResourcePermissionRule, backend=backend
        )
        self.groups: MutableMapping[str, Group] = PersistentModelMap(
            table="user_group", model_cls=Group, backend=backend
        )
        self._service_accounts: Optional[MutableMapping[str, ServiceAccount]] = None
        self.system_restrictions: Set[str] = set()

    def set_service_account_lookup(
        self, accounts: MutableMapping[str, ServiceAccount]
    ) -> None:
        self._service_accounts = accounts

    def add_role(self, role: Role, actor_permissions: Optional[Set[str]] = None) -> Role:
        unknown = role.permissions - P.all_permissions()
        if unknown:
            raise ValueError(f"Permissões desconhecidas no papel: {sorted(unknown)}")
        if role.id in PROTECTED_ADMIN_ROLES and role.id in self.roles:
            raise PermissionError("Papéis protegidos do sistema não podem ser sobrescritos.")
        if actor_permissions is not None and not role.permissions.issubset(actor_permissions):
            raise PermissionError(
                "Não é permitido criar papel com permissões superiores às do operador."
            )
        self.roles[role.id] = role
        return role

    def duplicate_role(self, source_role_id: str, new_id: str, new_name: str, created_by: str) -> Role:
        src = self.roles.get(source_role_id)
        if not src:
            raise KeyError(f"Papel de origem '{source_role_id}' não encontrado.")
        clone = Role(
            id=new_id,
            name=new_name,
            description=f"Cópia de {src.name}: {src.description}",
            is_system_role=False,
            is_protected=False,
            permissions=set(src.permissions),
            applicable_scopes=set(src.applicable_scopes),
            created_by=created_by,
        )
        self.roles[clone.id] = clone
        return clone

    def assign_role(
        self,
        assignment: RoleAssignment,
        *,
        actor_is_superadmin: bool = False,
        actor_permissions: Optional[Set[str]] = None,
        actor_id: Optional[str] = None,
        target_is_privileged: bool = False,
    ) -> RoleAssignment:
        role = self.roles.get(assignment.role_id)
        if not role or not role.active:
            raise ValueError(f"Papel inválido ou inativo: {assignment.role_id}")
        if assignment.role_id in PROTECTED_ADMIN_ROLES and assignment.scope_type != ScopeType.SYSTEM:
            raise ValueError(
                f"Papel administrativo '{assignment.role_id}' só pode ser atribuído em escopo 'system'."
            )
        if not role.is_system_role and assignment.scope_type not in role.applicable_scopes:
            raise ValueError(
                f"Papel '{assignment.role_id}' não se aplica ao escopo '{assignment.scope_type.value}'."
            )
        if not actor_is_superadmin:
            if assignment.role_id in PROTECTED_ADMIN_ROLES:
                raise PermissionError(
                    "Somente Superadministrador pode atribuir papéis administrativos protegidos."
                )
            if target_is_privileged or (
                assignment.subject_type == "user"
                and self.is_privileged_account(assignment.subject_id)
            ):
                raise PermissionError(
                    "Somente Superadministrador pode alterar papéis de conta privilegiada."
                )
            if actor_permissions is not None and not role.permissions.issubset(actor_permissions):
                raise PermissionError(
                    "Elevação de privilégios bloqueada: papel excede permissões do operador."
                )
            if P.LIBRARIES_EMERGENCY_READ in role.permissions:
                raise PermissionError(
                    "Somente Superadministrador pode delegar leitura emergencial."
                )
            if actor_id and assignment.scope_type != ScopeType.SYSTEM and actor_permissions is not None:
                # Para delegação em grupos ou recursos, verifica se operador não amplia além do catálogo próprio
                pass
        self.assignments.append(assignment)
        if self._backend is not None and assignment.subject_type == "user":
            from open_notebook.database.state_store import to_record_id

            self._backend.query_with_retry(
                "UPDATE $uid SET permission_epoch += 1;",
                {"uid": to_record_id("user", assignment.subject_id)},
            )
        return assignment

    def add_rule(
        self,
        rule: ResourcePermissionRule,
        *,
        actor_id: Optional[str] = None,
        resource: Optional[ResourceNode] = None,
    ) -> ResourcePermissionRule:
        if rule.permission not in P.all_permissions():
            raise ValueError(f"Permissão desconhecida na regra: {rule.permission}")
        if actor_id is not None and not self.is_superadmin(actor_id):
            if rule.scope_type == ScopeType.SYSTEM:
                raise PermissionError(
                    "Somente Superadministrador pode criar regras explícitas em nível de sistema."
                )
            if rule.permission in PRIVILEGED_PERMISSIONS:
                raise PermissionError(
                    "Não é permitido delegar permissões administrativas via regra customizada."
                )
            if rule.effect == "allow" and not self.evaluate(actor_id, rule.permission, resource).allowed:
                raise PermissionError(
                    "Não é permitido conceder permissão que o operador não possui no recurso."
                )
        self.rules.append(rule)
        return rule

    def revoke_assignment(
        self,
        assignment_id: str,
        *,
        actor_id: str,
        actor_is_superadmin: bool = False,
        actor_permissions: Optional[Set[str]] = None,
    ) -> RoleAssignment:
        """Revoga atribuição de papel, protegendo o último superadmin ativo e a hierarquia."""
        target = next(
            (a for a in self.assignments if a.id == assignment_id), None
        )
        if target is None:
            raise KeyError(f"Atribuição '{assignment_id}' não encontrada.")
        role = self.roles.get(target.role_id)
        if role is None:
            raise ValueError(f"Papel da atribuição inválido: {target.role_id}")
        if not actor_is_superadmin:
            if target.role_id in PROTECTED_ADMIN_ROLES or (role.permissions & PRIVILEGED_PERMISSIONS):
                raise PermissionError(
                    "Somente Superadministrador pode revogar papéis administrativos privilegiados."
                )
            if actor_permissions is not None and not role.permissions.issubset(actor_permissions):
                raise PermissionError("Elevação de privilégios bloqueada: papel excede permissões do operador.")
            if target.subject_type == "user" and self.is_privileged_account(target.subject_id):
                raise PermissionError("Somente Superadministrador pode alterar papéis de conta privilegiada.")
        # Proteção do último superadministrador ativo no sistema
        if target.role_id == "role:superadmin" and target.scope_type == ScopeType.SYSTEM and target.subject_type == "user":
            remaining_superadmins = {
                a.subject_id
                for a in self.assignments
                if a.id != target.id
                and a.role_id == "role:superadmin"
                and a.scope_type == ScopeType.SYSTEM
                and a.subject_type == "user"
            }
            if not remaining_superadmins:
                # Não há backend/auth aqui para ver status; fail-closed: impede remover o único superadmin.
                raise PermissionError(
                    "Não é permitido remover o último superadministrador do sistema."
                )
        if not self.assignments.remove_by_id(assignment_id):
            raise KeyError(f"Atribuição '{assignment_id}' não encontrada.")
        if self._backend is not None and target.subject_type == "user":
            from open_notebook.database.state_store import to_record_id

            self._backend.query_with_retry(
                "UPDATE $uid SET permission_epoch += 1;",
                {"uid": to_record_id("user", target.subject_id)},
            )
        return target

    def remove_rule(
        self,
        rule_id: str,
        *,
        actor_id: str,
        actor_is_superadmin: bool = False,
    ) -> ResourcePermissionRule:
        target = next((r for r in self.rules if r.id == rule_id), None)
        if target is None:
            raise KeyError(f"Regra '{rule_id}' não encontrada.")
        if not actor_is_superadmin and target.scope_type == ScopeType.SYSTEM:
            raise PermissionError("Somente Superadministrador pode remover regras de nível de sistema.")
        if not self.rules.remove_by_id(rule_id):
            raise KeyError(f"Regra '{rule_id}' não encontrada.")
        return target

    def is_privileged_account(self, user_id: str, *, is_emergency_admin: bool = False) -> bool:
        if is_emergency_admin or self.is_superadmin(user_id):
            return True
        subjects = self._subject_ids_for_user(user_id)
        for assn in self.assignments:
            if assn.scope_type == ScopeType.SYSTEM and (assn.subject_type, assn.subject_id) in subjects:
                if assn.role_id in PROTECTED_ADMIN_ROLES:
                    return True
                role = self.roles.get(assn.role_id)
                if role and role.active and (role.permissions & PRIVILEGED_PERMISSIONS):
                    return True
        return False

    def _target_has_unseen_resource_access(
        self,
        *,
        actor_id: str,
        target_user_id: str,
        library_service: object,
    ) -> bool:
        """Verifica se a conta alvo possui acesso a qualquer biblioteca/diretório/documento inacessível ao operador."""
        content_perms = (
            P.DOCUMENTS_READ,
            P.DOCUMENTS_DOWNLOAD,
            P.DOCUMENTS_PREVIEW,
            P.DOCUMENTS_EXPORT,
            P.DOCUMENTS_READ_METADATA,
            P.LIBRARIES_READ,
            P.LIBRARIES_MANAGE_ACCESS,
        )
        libraries = getattr(library_service, "libraries", {}) or {}
        for lib_id in list(libraries.keys()):
            try:
                lib_node = library_service.library_node(lib_id)  # type: ignore[attr-defined]
            except Exception:
                continue
            for perm in content_perms:
                if (
                    self.evaluate(target_user_id, perm, lib_node).allowed
                    and not self.evaluate(actor_id, perm, lib_node).allowed
                ):
                    return True

        folders = getattr(library_service, "folders", {}) or {}
        for fid in list(folders.keys()):
            try:
                f_node = library_service.folder_node(fid)  # type: ignore[attr-defined]
            except Exception:
                continue
            for perm in (
                P.DOCUMENTS_READ,
                P.DOCUMENTS_DOWNLOAD,
                P.DOCUMENTS_PREVIEW,
                P.DOCUMENTS_EXPORT,
                P.DOCUMENTS_READ_METADATA,
                P.FOLDERS_READ,
            ):
                if (
                    self.evaluate(target_user_id, perm, f_node).allowed
                    and not self.evaluate(actor_id, perm, f_node).allowed
                ):
                    return True

        documents = getattr(library_service, "documents", {}) or {}
        for did in list(documents.keys()):
            try:
                d_node = library_service.document_node(did)  # type: ignore[attr-defined]
            except Exception:
                continue
            for perm in (
                P.DOCUMENTS_READ,
                P.DOCUMENTS_DOWNLOAD,
                P.DOCUMENTS_PREVIEW,
                P.DOCUMENTS_READ_METADATA,
                P.DOCUMENTS_EXPORT,
            ):
                if (
                    self.evaluate(target_user_id, perm, d_node).allowed
                    and not self.evaluate(actor_id, perm, d_node).allowed
                ):
                    return True
        return False

    def can_administer_target(
        self,
        actor_id: str,
        target_user_id: str,
        *,
        action: str = "administer",
        library_service: Optional[object] = None,
        target_is_emergency_admin: bool = False,
    ) -> Tuple[bool, str]:
        """Política centralizada de hierarquia administrativa e anti-escalada (RG05-001)."""
        actor_is_super = self.is_superadmin(actor_id)
        if actor_is_super:
            return True, "Superadministrador autorizado na hierarquia administrativa."

        target_is_super = self.is_superadmin(target_user_id) or target_is_emergency_admin
        if target_is_super:
            return (
                False,
                "Hierarquia administrativa violada: somente Superadministrador pode operar sobre conta Superadmin ou de emergência.",
            )

        actor_sys_perms = self.get_system_permissions(actor_id)
        target_sys_perms = self.get_system_permissions(target_user_id)
        if not target_sys_perms.issubset(actor_sys_perms):
            return (
                False,
                "Hierarquia administrativa violada: conta alvo possui permissões de sistema superiores às do operador.",
            )

        if action in ("recovery_token", "reset_password", "password_change"):
            if self.is_privileged_account(target_user_id, is_emergency_admin=target_is_emergency_admin):
                return (
                    False,
                    "Recuperação ou troca administrativa de conta privilegiada exige Superadministrador devidamente autenticado.",
                )
            if library_service is not None and self._target_has_unseen_resource_access(
                actor_id=actor_id,
                target_user_id=target_user_id,
                library_service=library_service,
            ):
                return (
                    False,
                    "Operação negada: conta alvo possui acesso a conteúdo/bibliotecas que o operador não está autorizado a acessar (DEC-027 / RG05-001).",
                )
        elif self.is_privileged_account(target_user_id, is_emergency_admin=target_is_emergency_admin):
            return (
                False,
                "Operação administrativa sobre conta privilegiada exige Superadministrador.",
            )

        return True, "Operação dentro da hierarquia administrativa."

    def ensure_can_administer_target(
        self,
        actor_id: str,
        target_user_id: str,
        *,
        action: str = "administer",
        library_service: Optional[object] = None,
        target_is_emergency_admin: bool = False,
    ) -> None:
        allowed, reason = self.can_administer_target(
            actor_id,
            target_user_id,
            action=action,
            library_service=library_service,
            target_is_emergency_admin=target_is_emergency_admin,
        )
        if not allowed:
            raise PermissionError(reason)

    def _subject_ids_for_user(self, user_id: str) -> Set[Tuple[str, str]]:
        subjects: Set[Tuple[str, str]] = {("user", user_id)}
        for gid, grp in self.groups.items():
            if user_id in grp.member_user_ids:
                subjects.add(("group", gid))
        return subjects

    def get_system_permissions(self, user_id: str) -> Set[str]:
        subjects = self._subject_ids_for_user(user_id)
        perms: Set[str] = set()
        for assn in self.assignments:
            if assn.scope_type == ScopeType.SYSTEM and (assn.subject_type, assn.subject_id) in subjects:
                role = self.roles.get(assn.role_id)
                if role and role.active:
                    perms |= role.permissions
        return perms

    def is_superadmin(self, user_id: str) -> bool:
        subjects = self._subject_ids_for_user(user_id)
        return any(
            assn.role_id == "role:superadmin"
            and assn.scope_type == ScopeType.SYSTEM
            and (assn.subject_type, assn.subject_id) in subjects
            for assn in self.assignments
        )

    def _check_scope_level(
        self,
        subjects: Set[Tuple[str, str]],
        scope_type: ScopeType,
        scope_id: str,
        permission: str,
    ) -> Tuple[Optional[Literal["allow", "deny"]], Optional[str]]:
        # Negativa explícita sempre vence concessão no mesmo nível
        for rule in self.rules:
            if (
                rule.scope_type == scope_type
                and rule.scope_id == scope_id
                and rule.permission == permission
                and rule.effect == "deny"
                and (rule.subject_type, rule.subject_id) in subjects
            ):
                return "deny", f"rule:{rule.id}"

        for rule in self.rules:
            if (
                rule.scope_type == scope_type
                and rule.scope_id == scope_id
                and rule.permission == permission
                and rule.effect == "allow"
                and (rule.subject_type, rule.subject_id) in subjects
            ):
                return "allow", f"rule:{rule.id}"

        for assn in self.assignments:
            if (
                assn.scope_type == scope_type
                and assn.scope_id == scope_id
                and (assn.subject_type, assn.subject_id) in subjects
            ):
                role = self.roles.get(assn.role_id)
                if role and role.active and permission in role.permissions:
                    return "allow", f"role:{role.id}@{scope_type.value}:{scope_id}"

        return None, None

    def _evaluate_service_account(
        self,
        service_account_id: str,
        permission: str,
        resource: Optional[ResourceNode] = None,
        *,
        token_scopes: Optional[Set[str]] = None,
    ) -> AccessDecision:
        """Avaliação unificada fail-closed para contas de serviço (RG05-002)."""
        if self._service_accounts is None:
            return AccessDecision(
                False,
                "denied",
                "Catálogo de contas de serviço indisponível (negação padrão).",
            )
        svc = self._service_accounts.get(service_account_id)
        if svc is None or not svc.active:
            return AccessDecision(
                False,
                "denied",
                "Conta de serviço inexistente ou desativada.",
            )
        if permission not in P.all_permissions():
            return AccessDecision(False, "denied", "Permissão desconhecida.")
        if permission in SERVICE_ACCOUNT_FORBIDDEN_SCOPES:
            return AccessDecision(
                False,
                "denied",
                f"Permissão '{permission}' não permitida para contas de serviço.",
            )
        if token_scopes is None:
            return AccessDecision(
                False,
                "denied",
                "Escopos do token de serviço obrigatórios (negação padrão).",
            )
        effective_scopes = set(svc.scopes) & set(token_scopes)
        if permission not in effective_scopes:
            return AccessDecision(
                False,
                "denied",
                f"Escopo '{permission}' ausente na conta/token de serviço.",
            )

        if resource is None or resource.scope_type == ScopeType.SYSTEM:
            if permission in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES:
                return AccessDecision(
                    True,
                    "allowed",
                    "Escopo de sistema autorizado para conta de serviço.",
                    f"service_account:{svc.id}",
                )
            return AccessDecision(
                False,
                "denied",
                f"Conta de serviço sem autorização de sistema para '{permission}'.",
            )

        # Fail-closed absoluto: library_ids vazio => NENHUMA biblioteca autorizada!
        if not svc.library_ids:
            return AccessDecision(
                False,
                "denied",
                "Conta de serviço sem bibliotecas autorizadas (library_ids vazio).",
            )

        lib_id: Optional[str] = None
        if resource.scope_type == ScopeType.LIBRARY:
            lib_id = resource.scope_id
        else:
            for anc_type, anc_id, _ in resource.ancestors:
                if anc_type == ScopeType.LIBRARY:
                    lib_id = anc_id
                    break

        if not lib_id or lib_id not in svc.library_ids:
            return AccessDecision(
                False,
                "denied",
                "Biblioteca fora do escopo autorizado da conta de serviço.",
            )

        return AccessDecision(
            True,
            "allowed",
            "Autorizado por escopo de conta de serviço.",
            f"service_account:{svc.id}@library:{lib_id}",
        )

    def evaluate(
        self,
        user_id: str,
        permission: str,
        resource: Optional[ResourceNode] = None,
        *,
        token_scopes: Optional[Set[str]] = None,
    ) -> AccessDecision:
        """Avalia permissão de forma determinística e explicável (usuários e contas de serviço)."""
        # 1. Restrições obrigatórias do sistema
        if permission in self.system_restrictions:
            return AccessDecision(
                allowed=False,
                state="blocked_by_policy",
                reason="Operação bloqueada por política global obrigatória do sistema.",
                matched_rule=f"system_restriction:{permission}",
            )

        if user_id.startswith("service_account:"):
            return self._evaluate_service_account(
                user_id,
                permission,
                resource,
                token_scopes=token_scopes,
            )

        subjects = self._subject_ids_for_user(user_id)

        # Sem recurso específico: avaliação em nível de sistema
        if resource is None or resource.scope_type == ScopeType.SYSTEM:
            eff, rule_ref = self._check_scope_level(subjects, ScopeType.SYSTEM, "system", permission)
            if eff == "deny":
                return AccessDecision(False, "denied", "Negativa explícita em nível de sistema.", rule_ref)
            if eff == "allow":
                return AccessDecision(True, "allowed", "Concedida por papel ou regra no sistema.", rule_ref)
            return AccessDecision(False, "not_configured", "Nenhuma permissão concedida (negação padrão).")

        # DEC-027: Superadministrador só possui leitura administrativa global não-privada se não for biblioteca privada;
        # para bibliotecas privadas, exige vínculo/regra explícita ou permissão excepcional auditada.
        if self.is_superadmin(user_id) and not resource.is_private_library:
            return AccessDecision(
                True,
                "allowed",
                "Superadministrador em recurso não-privado.",
                "role:superadmin@system",
            )

        # 2. Verificar nível direto do recurso
        eff, rule_ref = self._check_scope_level(
            subjects, resource.scope_type, resource.scope_id, permission
        )
        if eff == "deny":
            return AccessDecision(False, "denied", "Negativa explícita no recurso.", rule_ref)
        if eff == "allow":
            return AccessDecision(True, "allowed", "Permissão explícita no recurso.", rule_ref)

        # Proprietário do recurso (exceto quando há negativa explícita)
        if resource.owner_id and resource.owner_id == user_id:
            if permission != PermissionCatalog.LIBRARIES_EMERGENCY_READ:
                return AccessDecision(
                    True,
                    "allowed",
                    "Acesso concedido por propriedade direta do recurso.",
                    f"owner:{user_id}",
                )

        # 3. Herança controlada através dos ancestrais (do mais próximo ao mais distante)
        if resource.inherit_permissions:
            for anc_type, anc_id, anc_inherit in resource.ancestors:
                anc_eff, anc_rule = self._check_scope_level(subjects, anc_type, anc_id, permission)
                if anc_eff == "deny":
                    return AccessDecision(
                        False,
                        "denied",
                        f"Negativa explícita herdada de {anc_type.value}:{anc_id}.",
                        anc_rule,
                    )
                if anc_eff == "allow":
                    return AccessDecision(
                        True,
                        "inherited",
                        f"Permissão herdada de {anc_type.value}:{anc_id}.",
                        anc_rule,
                    )
                if not anc_inherit:
                    break

        # 4. Para papéis globais de sistema em bibliotecas não privadas
        # (DEC-027: papéis de sistema não concedem leitura automática em bibliotecas privadas;
        # system_admin e auditor também não possuem documents.read no catálogo padrão).
        if not resource.is_private_library:
            sys_eff, sys_rule = self._check_scope_level(subjects, ScopeType.SYSTEM, "system", permission)
            if sys_eff == "deny":
                return AccessDecision(False, "denied", "Negativa explícita no sistema.", sys_rule)
            if sys_eff == "allow":
                return AccessDecision(True, "allowed", "Concedida em nível de sistema.", sys_rule)

        return AccessDecision(
            False,
            "not_configured",
            "Acesso negado por padrão (nenhuma concessão válida encontrada).",
        )

    def simulate_move_impact(
        self,
        *,
        user_ids: Sequence[str],
        source_node: ResourceNode,
        destination_node: ResourceNode,
        permission: str = PermissionCatalog.DOCUMENTS_READ,
    ) -> Dict[str, List[str]]:
        """Verifica se mover um arquivo/diretório amplia o acesso antes de confirmar (Seção 23)."""
        gained: List[str] = []
        lost: List[str] = []
        for uid in user_ids:
            before = self.evaluate(uid, permission, source_node).allowed
            after_node = ResourceNode(
                scope_type=source_node.scope_type,
                scope_id=source_node.scope_id,
                inherit_permissions=source_node.inherit_permissions,
                owner_id=source_node.owner_id,
                is_private_library=destination_node.is_private_library,
                ancestors=[
                    (
                        destination_node.scope_type,
                        destination_node.scope_id,
                        destination_node.inherit_permissions,
                    ),
                    *destination_node.ancestors,
                ],
            )
            after = self.evaluate(uid, permission, after_node).allowed
            if not before and after:
                gained.append(uid)
            elif before and not after:
                lost.append(uid)
        return {"gained_access": gained, "lost_access": lost}
