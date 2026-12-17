"""Motor de Autorização Determinístico (RBAC + Escopos + Herança + Simulador)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Any,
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
            existing = self.roles.get(r_id)
            if existing is None:
                self.roles[r_id] = role
                continue
            # Migração idempotente e versionada dos papéis nativos já persistidos:
            # garante que recebam permissões previstas no catálogo oficial (ex.: api.tokens.read)
            # sem tocar em papéis personalizados.
            self._migrate_native_role(existing, role)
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
        self._users_lookup: Optional[MutableMapping[str, Any]] = None
        self.system_restrictions: Set[str] = set()

    def _migrate_native_role(self, existing: Role, canonical: Role) -> None:
        """Adiciona permissões canônicas ausentes em papel nativo persistido (versionado)."""
        if not existing.is_system_role:
            return
        missing = set(canonical.permissions) - set(existing.permissions)
        if not missing:
            return
        existing.permissions = set(existing.permissions) | missing
        existing.version = int(existing.version) + 1
        self.roles[existing.id] = existing

    def set_service_account_lookup(
        self, accounts: MutableMapping[str, ServiceAccount]
    ) -> None:
        self._service_accounts = accounts

    def set_user_lookup(self, users: MutableMapping[str, Any]) -> None:
        """Permite ao PDP avaliar status real dos usuários (invariante do último superadmin)."""
        self._users_lookup = users

    def _is_active_user(self, user_id: str) -> bool:
        """True apenas quando o usuário é conhecido e está ACTIVE (fail-closed se lookup presente)."""
        if self._users_lookup is None:
            return True
        u = self._users_lookup.get(user_id)
        if u is None:
            return False
        status = getattr(u, "status", None)
        return getattr(status, "value", status) == "active"

    def active_superadmin_user_ids(self, *, exclude_assignment_id: Optional[str] = None, exclude_user_id: Optional[str] = None) -> Set[str]:
        """Usuários superadmin ativos e efetivamente capazes de autenticar.

        Considera papéis diretos e herdados via grupo (``_subject_ids_for_user`` já expande
        grupos) e ignora contas inativas, bloqueadas, pendentes ou arquivadas.
        """
        candidates: Set[str] = set()
        for assn in self.assignments:
            if exclude_assignment_id and assn.id == exclude_assignment_id:
                continue
            if assn.role_id != "role:superadmin" or assn.scope_type != ScopeType.SYSTEM:
                continue
            if assn.subject_type == "user":
                candidates.add(assn.subject_id)
            elif assn.subject_type == "group":
                grp = self.groups.get(assn.subject_id)
                if grp:
                    candidates.update(grp.member_user_ids)
        if exclude_user_id is not None:
            candidates.discard(exclude_user_id)
        if self._users_lookup is None:
            # Sem lookup de status (testes isolados), assume contas existentes como ativas.
            return candidates
        return {uid for uid in candidates if self._is_active_user(uid)}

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
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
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
        # Proteção unificada do último superadministrador ATIVO (direto ou herdado de grupo)
        if target.role_id == "role:superadmin" and target.scope_type == ScopeType.SYSTEM:
            if target.subject_type == "user":
                remaining = self.active_superadmin_user_ids(exclude_assignment_id=target.id)
                if target.subject_id in self.active_superadmin_user_ids() and not remaining:
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    )
            elif target.subject_type == "group":
                grp = self.groups.get(target.subject_id)
                members = set(grp.member_user_ids) if grp else set()
                active_members = {
                    uid for uid in members
                    if self._users_lookup is None or self._is_active_user(uid)
                }
                remaining_after = self.active_superadmin_user_ids(exclude_assignment_id=target.id)
                current = self.active_superadmin_user_ids()
                # Bloqueia se esta remoção zeraria todos os superadmins ativos
                if active_members & current and not remaining_after:
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    )

        # Remoção atômica: atribuição + permission_epoch + bump global na mesma transação
        if self._backend is not None:
            from open_notebook.database.state_store import to_record_id

            stmts = [
                "BEGIN TRANSACTION;",
            ]
            params: Dict[str, Any] = {
                "rid": to_record_id("role_assignment", assignment_id),
            }
            if target.role_id == "role:superadmin" and target.scope_type == ScopeType.SYSTEM:
                # Guarda atômica contra concorrência: relê dentro da transação se sobra ao menos
                # um superadmin ATIVO após remover esta atribuição; aborta caso contrário.
                stmts.append(
                    "LET $remaining_super = (SELECT VALUE subject_id FROM role_assignment "
                    "WHERE role_id = 'role:superadmin' AND scope_type = 'system' "
                    "AND subject_type = 'user' AND id != $rid);"
                )
                stmts.append(
                    "LET $active_remaining = (SELECT count() AS c FROM user "
                    "WHERE status = 'active' AND id IN $remaining_super AND id != $rid GROUP ALL);"
                )
                stmts.append(
                    "IF (($active_remaining[0].c ?? 0) == 0) { THROW \"LAST_SUPERADMIN\"; };"
                )
            stmts.extend(
                [
                    "LET $removed = (DELETE $rid RETURN BEFORE);",
                    'IF array::len($removed) != 1 { THROW "ASSIGNMENT_NOT_FOUND"; };',
                    "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
                    "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();",
                ]
            )
            if target.subject_type == "user":
                stmts.append("UPDATE $uid SET permission_epoch += 1;")
                params["uid"] = to_record_id("user", target.subject_id)
            if audit_outbox is not None:
                from open_notebook.security.audit import AuditLogger

                outbox_id, outbox_kwargs = audit_outbox
                sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
                stmts.append(sql)
                params.update(extra)
            stmts.append("COMMIT TRANSACTION;")
            try:
                self._backend.query_with_retry("\n".join(stmts), params)
            except Exception as exc:
                if "LAST_SUPERADMIN" in str(exc):
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    ) from exc
                if "ASSIGNMENT_NOT_FOUND" in str(exc):
                    raise KeyError(f"Atribuição '{assignment_id}' não encontrada.") from exc
                raise
        else:
            if not self.assignments.remove_by_id(assignment_id):
                raise KeyError(f"Atribuição '{assignment_id}' não encontrada.")
        return target

    def remove_rule(
        self,
        rule_id: str,
        *,
        actor_id: str,
        actor_is_superadmin: bool = False,
        resource: Optional[ResourceNode] = None,
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
    ) -> ResourcePermissionRule:
        target = next((r for r in self.rules if r.id == rule_id), None)
        if target is None:
            raise KeyError(f"Regra '{rule_id}' não encontrada.")
        if not actor_is_superadmin:
            if target.scope_type == ScopeType.SYSTEM:
                raise PermissionError("Somente Superadministrador pode remover regras de nível de sistema.")
            if target.effect == "deny":
                # Remover negativa é potencialmente concessivo: aplicar o mesmo controle do add_rule.
                if target.permission in PRIVILEGED_PERMISSIONS:
                    raise PermissionError(
                        "Não é permitido restaurar permissão administrativa removendo regra customizada."
                    )
                if resource is not None and resource.scope_type != target.scope_type:
                    raise PermissionError("Recurso informado é incompatível com o escopo da regra.")
                # Mesmo predicado do add_rule (avaliação atual, com a negativa ainda vigente):
                # se o operador não pode conceder essa permissão no recurso, também não pode remover a negativa.
                decision_now = self.evaluate(actor_id, target.permission, resource)
                if not decision_now.allowed:
                    raise PermissionError(
                        "Não é permitido remover negativa que restauraria permissão que o operador não possui no recurso."
                    )
        if self._backend is not None:
            from open_notebook.database.state_store import to_record_id

            stmts = [
                "BEGIN TRANSACTION;",
                "LET $removed = (DELETE $rid RETURN BEFORE);",
                'IF array::len($removed) != 1 { THROW "RULE_NOT_FOUND"; };',
                "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
                "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();",
            ]
            params: Dict[str, Any] = {"rid": to_record_id("permission_rule", rule_id)}
            if audit_outbox is not None:
                from open_notebook.security.audit import AuditLogger

                outbox_id, outbox_kwargs = audit_outbox
                sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
                stmts.append(sql)
                params.update(extra)
            stmts.append("COMMIT TRANSACTION;")
            try:
                self._backend.query_with_retry("\n".join(stmts), params)
            except Exception as exc:
                if "RULE_NOT_FOUND" in str(exc):
                    raise KeyError(f"Regra '{rule_id}' não encontrada.") from exc
                raise
        else:
            if not self.rules.remove_by_id(rule_id):
                raise KeyError(f"Regra '{rule_id}' não encontrada.")
        return target

    # ------------------------------------------------------------------
    # Administração de grupos (regras centralizadas no domínio)
    # ------------------------------------------------------------------
    def group_assignments(self, group_id: str) -> List[RoleAssignment]:
        return [a for a in self.assignments if a.subject_type == "group" and a.subject_id == group_id]

    def group_granted_permissions(self, group_id: str) -> Set[str]:
        """União das permissões concedidas ao grupo (global e por escopo de recurso)."""
        perms: Set[str] = set()
        for assn in self.group_assignments(group_id):
            role = self.roles.get(assn.role_id)
            if role and role.active:
                perms |= set(role.permissions)
        return perms

    def group_is_privileged(self, group_id: str) -> bool:
        if any(a.role_id in PROTECTED_ADMIN_ROLES for a in self.group_assignments(group_id)):
            return True
        return bool(self.group_granted_permissions(group_id) & PRIVILEGED_PERMISSIONS)

    def authorize_group_change(
        self,
        actor_id: str,
        *,
        group_id: Optional[str],
        before_members: Optional[Set[str]],
        after_members: Optional[Set[str]],
        is_create: bool = False,
        is_delete: bool = False,
    ) -> None:
        """Valida hierarquia administrativa para criar/editar/excluir grupos.

        - Grupo privilegiado (papel protegido ou permissões privilegiadas): só Superadmin.
        - Operador delegado não pode incluir conta privilegiada nem membro que ganharia
          privilégios superiores aos seus (avaliados por permissões resultantes).
        - Operador não pode gerenciar grupo que conceda permissões que ele não possui.
        - Invariante do último superadmin ativo é preservada ao remover membros/excluir grupo.
        """
        is_super = self.is_superadmin(actor_id)
        before = set(before_members or set())
        after = set(after_members or set())
        added = after - before
        removed = before - after
        existing_group_id = None if is_create else group_id
        if existing_group_id is not None:
            if self.group_is_privileged(existing_group_id):
                if not is_super:
                    raise PermissionError(
                        "Somente Superadministrador pode alterar ou excluir grupo com privilégios administrativos."
                    )
            if not is_super:
                granted = self.group_granted_permissions(existing_group_id)
                for perm in granted:
                    if perm in PRIVILEGED_PERMISSIONS or perm in PROTECTED_ADMIN_ROLES:
                        raise PermissionError(
                            "Somente Superadministrador pode gerenciar grupo com privilégios administrativos."
                        )
                    if not self.evaluate(actor_id, perm).allowed:
                        raise PermissionError(
                            f"Operador não pode gerenciar grupo que concede permissão que não possui ({perm})."
                        )
            if is_super:
                pass
        if not is_super:
            for uid in added:
                if self._users_lookup is not None:
                    u = self._users_lookup.get(uid)
                    if u is not None and getattr(u, "is_emergency_admin", False):
                        raise PermissionError(
                            "Somente Superadministrador pode incluir conta privilegiada em grupo."
                        )
                if self.is_privileged_account(uid):
                    raise PermissionError(
                        "Somente Superadministrador pode incluir conta privilegiada em grupo."
                    )
            for uid in removed:
                if self.is_privileged_account(uid):
                    raise PermissionError(
                        "Somente Superadministrador pode remover conta privilegiada de grupo."
                    )
        # Invariante unificada: a alteração não pode zerar superadmins ativos
        if existing_group_id is not None and (is_delete or removed):
            if any(a.role_id == "role:superadmin" for a in self.group_assignments(existing_group_id)):
                after_members_final = set() if is_delete else (before - removed)
                after = self._active_superadmins_after_group_change(
                    existing_group_id, before, after_members=after_members_final
                )
                if not after:
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    )

    def _active_superadmins_after_group_change(
        self, group_id: str, before_members: Set[str], *, after_members: Set[str]
    ) -> Set[str]:
        """Superadmins ativos restantes simulando a mudança de membros/exclusão do grupo."""
        if self._users_lookup is not None:
            candidate_users = set(self._users_lookup.keys())
        else:
            candidate_users = {a.subject_id for a in self.assignments if a.subject_type == "user"} | set(
                before_members
            )
        result: Set[str] = set()
        for uid in candidate_users:
            if self._users_lookup is not None and not self._is_active_user(uid):
                continue
            if self._is_superadmin_excluding_group(uid, group_id):
                result.add(uid)
                continue
            has_group_assignment = any(
                a.role_id == "role:superadmin"
                and a.scope_type == ScopeType.SYSTEM
                and a.subject_type == "group"
                and a.subject_id == group_id
                for a in self.assignments
            )
            if has_group_assignment and uid in after_members:
                result.add(uid)
        return result

    def bump_user_permission_epochs(self, user_ids: Sequence[str]) -> None:
        """Incrementa permission_epoch dos usuários afetados (revoga caches/sessões de authz)."""
        if self._backend is None:
            return
        from open_notebook.database.state_store import to_record_id

        for uid in sorted(set(user_ids)):
            self._backend.query_with_retry(
                "UPDATE $uid SET permission_epoch += 1;", {"uid": to_record_id("user", uid)}
            )

    def persist_group_change(
        self,
        group: Group,
        *,
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
        remove_group: bool = False,
        remove_group_id: Optional[str] = None,
    ) -> List[str]:
        """Persiste alteração de grupo (criar/editar/excluir) atomicamente com outbox de auditoria.

        Para exclusão, remove grupo e atribuições vinculadas e incrementa ``permission_epoch``
        na mesma transação. Retorna a lista de ids de usuários afetados (para bump de epoch).
        """
        affected_users: Set[str] = set()
        if remove_group and remove_group_id:
            grp = self.groups.get(remove_group_id)
            if grp:
                affected_users |= set(grp.member_user_ids)
            group_assignments = self.group_assignments(remove_group_id)
            for assn in group_assignments:
                role = self.roles.get(assn.role_id)
                if role and role.permissions & PRIVILEGED_PERMISSIONS:
                    affected_users |= set(grp.member_user_ids if grp else set())
        if self._backend is not None:
            from open_notebook.database.state_store import (
                _prepare_payload,
                to_record_id,
            )

            stmts: List[str] = ["BEGIN TRANSACTION;"]
            params: Dict[str, Any] = {}
            if remove_group and remove_group_id:
                grp = self.groups.get(remove_group_id)
                members = set(grp.member_user_ids) if grp else set()
                params["gid"] = to_record_id("user_group", remove_group_id)
                params["members"] = list(members)
                stmts.append(
                    "DELETE FROM role_assignment WHERE subject_type = 'group' AND subject_id = $gid;"
                )
                stmts.append('LET $removed_group = (DELETE $gid RETURN BEFORE);')
                stmts.append('IF array::len($removed_group) != 1 { THROW "GROUP_NOT_FOUND"; };')
                stmts.append(
                    "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
                    "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();"
                )
            else:
                data = _prepare_payload("user_group", group.model_dump(mode="python"))
                params["gid"] = to_record_id("user_group", group.id)
                params["data"] = data
                stmts.append("UPSERT $gid CONTENT $data;")
                stmts.append(
                    "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
                    "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();"
                )
            if audit_outbox is not None:
                from open_notebook.security.audit import AuditLogger

                outbox_id, outbox_kwargs = audit_outbox
                sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
                stmts.append(sql)
                params.update(extra)
            stmts.append("COMMIT TRANSACTION;")
            try:
                self._backend.query_with_retry("\n".join(stmts), params)
            except Exception as exc:
                if "GROUP_NOT_FOUND" in str(exc):
                    raise KeyError("Grupo não encontrado.") from exc
                raise
        elif remove_group and remove_group_id:
            for assn in self.group_assignments(remove_group_id):
                self.assignments.remove_by_id(assn.id)
            self.groups.pop(remove_group_id, None)
        else:
            self.groups[group.id] = group
        return sorted(affected_users)

    def _is_superadmin_excluding_group(self, user_id: str, group_id: str) -> bool:
        """True se o usuário ainda é superadmin sem contar a atribuição superadmin deste grupo."""
        subjects = self._subject_ids_for_user(user_id)
        for assn in self.assignments:
            if assn.role_id != "role:superadmin" or assn.scope_type != ScopeType.SYSTEM:
                continue
            if (assn.subject_type, assn.subject_id) not in subjects:
                continue
            if assn.subject_type == "group" and assn.subject_id == group_id:
                continue
            return True
        return False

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
