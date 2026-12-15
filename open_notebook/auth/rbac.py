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
    Group,
    PermissionCatalog,
    ResourcePermissionRule,
    Role,
    RoleAssignment,
    ScopeType,
)
from open_notebook.database.state_store import PersistentModelList, PersistentModelMap

if TYPE_CHECKING:
    from open_notebook.database.state_store import SurrealBackend

P = PermissionCatalog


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
        self.system_restrictions: Set[str] = set()

    def add_role(self, role: Role, actor_permissions: Optional[Set[str]] = None) -> Role:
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
    ) -> RoleAssignment:
        role = self.roles.get(assignment.role_id)
        if not role or not role.active:
            raise ValueError(f"Papel inválido ou inativo: {assignment.role_id}")
        if not actor_is_superadmin and actor_permissions is not None:
            if not role.permissions.issubset(actor_permissions):
                raise PermissionError(
                    "Elevação de privilégios bloqueada: papel excede permissões do operador."
                )
        self.assignments.append(assignment)
        if self._backend is not None and assignment.subject_type == "user":
            from open_notebook.database.state_store import to_record_id

            self._backend.query_with_retry(
                "UPDATE $uid SET permission_epoch += 1;",
                {"uid": to_record_id("user", assignment.subject_id)},
            )
        return assignment

    def add_rule(self, rule: ResourcePermissionRule) -> ResourcePermissionRule:
        self.rules.append(rule)
        return rule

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

    def evaluate(
        self,
        user_id: str,
        permission: str,
        resource: Optional[ResourceNode] = None,
    ) -> AccessDecision:
        """Avalia permissão de forma determinística e explicável (para backend e simulador)."""
        # 1. Restrições obrigatórias do sistema
        if permission in self.system_restrictions:
            return AccessDecision(
                allowed=False,
                state="blocked_by_policy",
                reason="Operação bloqueada por política global obrigatória do sistema.",
                matched_rule=f"system_restriction:{permission}",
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
