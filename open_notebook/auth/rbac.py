"""Motor de Autorização Determinístico (RBAC + Escopos + Herança + Simulador)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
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


class GroupConflictError(RuntimeError):
    """Conflito de concorrência otimista em grupo (mapeado para HTTP 409)."""


class GroupVersionConflictError(GroupConflictError):
    """Versão persistida do grupo diverge da versão esperada."""


class GroupMembersConflictError(GroupConflictError):
    """Membros persistidos do grupo divergem do conjunto esperado."""


class PolicyRevisionConflictError(RuntimeError):
    """Revisão de política mudou entre a autorização e o commit (reautorização obrigatória)."""


class MaintenanceModeError(RuntimeError):
    """Mutações bloqueadas pelo estado operacional persistido (manutenção/migração)."""


def _canonical_group_id(value: str) -> str:
    return value if ":" in value else f"user_group:{value}"


def _canonical_user_id(value: str) -> str:
    return value if ":" in value else f"user:{value}"


@dataclass
class GroupChangeResult:
    """Resultado efetivo de persist_group_change (usuários afetados e contagens reais)."""

    affected_user_ids: List[str]
    removed_assignments: int = 0
    removed_rules: int = 0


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
        pending_role_updates: List[Role] = []
        for r_id, role in defaults.items():
            existing = self.roles.get(r_id)
            if existing is None:
                if backend is None:
                    self.roles[r_id] = role
                else:
                    pending_role_updates.append(role)
                continue
            # Migração idempotente e versionada dos papéis nativos já persistidos:
            # garante que recebam permissões previstas no catálogo oficial (ex.: api.tokens.read)
            # sem tocar em papéis personalizados.
            migrated = self._migrate_native_role(existing, role)
            if migrated is None:
                continue
            if backend is None:
                self.roles[r_id] = migrated
            else:
                pending_role_updates.append(migrated)
        if backend is not None and pending_role_updates:
            # Sementeira/migração de papéis nativos altera decisões de autorização: persiste na
            # MESMA transação com guarda de manutenção + bump de revisão de política/epoch.
            self._persist_role_bootstrap_or_migration(pending_role_updates)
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
        self._resource_resolver: Optional[Callable[[ScopeType, str], Optional[ResourceNode]]] = None
        self.system_restrictions: Set[str] = set()

    def _migrate_native_role(self, existing: Role, canonical: Role) -> Optional[Role]:
        """Calcula migração idempotente de papel nativo (sem escrever fora de transação)."""
        if not existing.is_system_role:
            return None
        missing = set(canonical.permissions) - set(existing.permissions)
        if not missing:
            return None
        updated = existing.model_copy(deep=True)
        updated.permissions = set(existing.permissions) | missing
        updated.version = int(existing.version) + 1
        return updated

    def _persist_role_bootstrap_or_migration(self, roles: Sequence[Role]) -> None:
        """Persiste sementeira/migração de papéis nativos sob guarda transacional de política."""
        if self._backend is None:
            return
        from open_notebook.database.state_store import _prepare_payload, to_record_id

        stmts: List[str] = ["BEGIN TRANSACTION;"]
        params: Dict[str, Any] = {}
        self._append_role_bootstrap_guard(stmts)
        for idx, role in enumerate(roles):
            rid_key = f"rid_{idx}"
            data_key = f"data_{idx}"
            params[rid_key] = to_record_id("role", role.id)
            params[data_key] = _prepare_payload("role", role.model_dump(mode="python"))
            stmts.append(f"UPSERT ${rid_key} CONTENT ${data_key};")
        stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
        self._execute_policy_transaction("\n".join(stmts), params)

    def _append_role_bootstrap_guard(self, stmts: List[str]) -> None:
        """Guarda transacional para sementeira/migração de papéis nativos no startup.

        Diferentemente das mutações administrativas, a compatibilização de papéis nativos
        precisa poder ocorrer durante uma janela de manutenção controlada (draining/maintenance)
        para que a nova imagem suba read-only e possa ser validada antes de `leave`; estados
        `migrating`/`recovery_required` e controles ausentes continuam bloqueados (fail-closed).
        A revisão de política e o permission_epoch são incrementados na mesma transação.
        """
        stmts.append("LET $policy_state = (SELECT version FROM system_state:policy);")
        stmts.append(
            'IF array::len($policy_state) != 1 '
            '{ THROW "POLICY_STATE_INVALID"; };'
        )
        stmts.append("LET $maintenance_state = (SELECT state FROM system_state:maintenance);")
        stmts.append(
            'IF array::len($maintenance_state) != 1 '
            '{ THROW "MAINTENANCE_MODE"; };'
        )
        stmts.append(
            'LET $maint_state = ($maintenance_state[0].state ?? "missing");'
        )
        stmts.append(
            'IF $maint_state != "normal" AND $maint_state != "draining" AND $maint_state != "maintenance" '
            '{ THROW "MAINTENANCE_MODE"; };'
        )
        stmts.append(
            "UPSERT system_state:policy SET key = 'policy', state = 'normal', "
            "version = (version ?? 0) + 1, updated_at = time::now();"
        )
        stmts.append(
            "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
            "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();"
        )

    def set_service_account_lookup(
        self, accounts: MutableMapping[str, ServiceAccount]
    ) -> None:
        self._service_accounts = accounts

    def set_user_lookup(self, users: MutableMapping[str, Any]) -> None:
        """Permite ao PDP avaliar status real dos usuários (invariante do último superadmin)."""
        self._users_lookup = users

    def set_resource_resolver(
        self, resolver: Callable[[ScopeType, str], Optional[ResourceNode]]
    ) -> None:
        """Injeta resolução de nós reais (bibliotecas/diretórios/documentos) para autorização por escopo."""
        self._resource_resolver = resolver

    def _resource_for_scope(self, scope_type: ScopeType, scope_id: str) -> ResourceNode:
        if scope_type == ScopeType.SYSTEM:
            return ResourceNode(scope_type=ScopeType.SYSTEM, scope_id="system", inherit_permissions=False)
        if self._resource_resolver is not None:
            try:
                node = self._resource_resolver(scope_type, scope_id)
            except Exception:
                node = None
            if node is not None:
                return node
            # Recurso inexistente/não resolvido: fail-closed (somente concessão explícita no escopo).
            return ResourceNode(
                scope_type=scope_type,
                scope_id=scope_id,
                inherit_permissions=False,
                is_private_library=True,
            )
        return ResourceNode(
            scope_type=scope_type,
            scope_id=scope_id,
            inherit_permissions=False if scope_type == ScopeType.SYSTEM else True,
        )

    def _is_active_user(self, user_id: str) -> bool:
        """True apenas quando o usuário é conhecido e está ACTIVE (fail-closed se lookup presente).

        Compara pelo conjunto canônico de IDs ativos (normalizados como ``user:<id>``) para
        cobrir também IDs numéricos escapados pelo SDK/SurrealDB sem depender do tipo do
        identificador na consulta pontual. Em erro de leitura do lookup com backend presente,
        falha fechado (não presuma usuário ativo).
        """
        if self._users_lookup is None:
            return True
        active = self._active_user_ids()
        return active is not None and user_id in active

    def _active_user_ids(self) -> Optional[Set[str]]:
        """Carrega uma única vez os IDs de usuários ativos (None apenas sem lookup).

        Se o lookup existir mas falhar na leitura, retorna conjunto vazio (fail-closed) em vez
        de None para não tratar contas bloqueadas/inexistentes como ativas.
        """
        if self._users_lookup is None:
            return None
        try:
            users = self._users_lookup.values()
        except Exception:
            return set()
        active: Set[str] = set()
        for user in users:
            status = getattr(user, "status", None)
            if getattr(status, "value", status) == "active":
                active.add(str(getattr(user, "id", "")))
        return active

    def active_superadmin_user_ids(
        self,
        *,
        exclude_assignment_id: Optional[str] = None,
        exclude_user_id: Optional[str] = None,
        exclude_group_id: Optional[str] = None,
    ) -> Set[str]:
        """Usuários superadmin ativos e efetivamente capazes de autenticar.

        Considera papéis diretos e herdados via grupo (expandindo os grupos uma única vez) e
        ignora contas inativas, bloqueadas, pendentes ou arquivadas.
        """
        candidates: Set[str] = set()
        group_ids: Set[str] = set()
        for assn in list(self.assignments):
            if exclude_assignment_id and assn.id == exclude_assignment_id:
                continue
            if assn.role_id != "role:superadmin" or assn.scope_type != ScopeType.SYSTEM:
                continue
            if assn.subject_type == "user":
                candidates.add(assn.subject_id)
            elif assn.subject_type == "group":
                gid = _canonical_group_id(str(assn.subject_id))
                if exclude_group_id and gid == _canonical_group_id(exclude_group_id):
                    continue
                group_ids.add(gid)
        if group_ids:
            groups_by_id = {
                _canonical_group_id(str(g.id)): g for g in self.groups.values()
            }
            for gid in group_ids:
                grp = groups_by_id.get(gid)
                if grp:
                    candidates.update(grp.member_user_ids or set())
        if exclude_user_id is not None:
            candidates.discard(exclude_user_id)
        active_ids = self._active_user_ids()
        if active_ids is None:
            # Sem lookup de status (testes isolados), assume contas existentes como ativas.
            return candidates
        return candidates & active_ids

    def current_policy_revision(self) -> int:
        """Lê a revisão persistente de política (incrementada em toda mutação de autorização)."""
        if self._backend is None:
            return 0
        rows = self._backend.query("SELECT version FROM system_state:policy LIMIT 1;")
        if rows and isinstance(rows[0], dict):
            try:
                return int(rows[0].get("version") or 0)
            except (TypeError, ValueError):
                return 0
        return 0

    def _append_policy_guard(
        self,
        stmts: List[str],
        params: Dict[str, Any],
        expected_policy_revision: Optional[int],
    ) -> None:
        """Inclui na transação a checagem de revisão de política e de manutenção + bump."""
        stmts.append("LET $policy_state = (SELECT version FROM system_state:policy);")
        if expected_policy_revision is not None:
            stmts.append(
                'IF array::len($policy_state) != 1 OR (($policy_state[0].version ?? -1) != $expected_policy_revision) '
                '{ THROW "POLICY_REVISION_CONFLICT"; };'
            )
            params["expected_policy_revision"] = int(expected_policy_revision)
        else:
            stmts.append(
                'IF array::len($policy_state) != 1 '
                '{ THROW "POLICY_STATE_INVALID"; };'
            )
        stmts.append("LET $maintenance_state = (SELECT state FROM system_state:maintenance);")
        stmts.append(
            'IF array::len($maintenance_state) != 1 OR (($maintenance_state[0].state ?? "missing") != "normal") '
            '{ THROW "MAINTENANCE_MODE"; };'
        )
        stmts.append(
            "UPSERT system_state:policy SET key = 'policy', state = 'normal', "
            "version = (version ?? 0) + 1, updated_at = time::now();"
        )
        stmts.append(
            "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
            "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();"
        )

    def _execute_policy_transaction(
        self, sql: str, params: Dict[str, Any], *, max_attempts: int = 4
    ) -> List[Any]:
        from open_notebook.database.state_store import SurrealTransactionError

        try:
            return self._run_conditional_transaction(sql, params, max_attempts=max_attempts)
        except SurrealTransactionError as exc:
            if exc.has_marker("POLICY_REVISION_CONFLICT"):
                raise PolicyRevisionConflictError(
                    "A política de autorização mudou durante a operação; reavalie as permissões."
                ) from exc
            if exc.has_marker("MAINTENANCE_MODE"):
                raise MaintenanceModeError(
                    "Sistema em manutenção/migração: mutações administrativas bloqueadas."
                ) from exc
            if exc.has_marker("POLICY_STATE_INVALID"):
                raise MaintenanceModeError(
                    "Estado persistente de política ausente ou inválido: mutações bloqueadas (fail-closed)."
                ) from exc
            raise

    def _run_conditional_transaction(
        self, sql: str, params: Dict[str, Any], *, max_attempts: int = 4
    ) -> List[Any]:
        """Executa transação condicional com retentativa apenas em conflito otimista do banco.

        Todo o predicado (versão, membros, invariante de superadmin, revisão de política) é
        reavaliado pelo SurrealDB dentro de cada tentativa; nenhuma decisão Python obsoleta é
        reaproveitada para gravar.
        """
        from open_notebook.database.state_store import SurrealTransactionError

        if self._backend is None:
            raise RuntimeError("Backend ausente para transação condicional.")
        for attempt in range(max(1, int(max_attempts))):
            try:
                return self._backend.run_transaction(sql, params)
            except SurrealTransactionError as exc:
                conflict = exc.has_marker("read or write conflict") or exc.has_marker("can be retried")
                if not conflict:
                    raise
                if attempt + 1 >= max_attempts:
                    raise GroupConflictError(
                        "Conflito concorrente ao gravar no banco de dados. Tente novamente."
                    ) from exc
                import time

                time.sleep(0.01 * (attempt + 1))
        raise GroupConflictError("Conflito concorrente ao gravar no banco de dados. Tente novamente.")

    def add_role(
        self,
        role: Role,
        actor_permissions: Optional[Set[str]] = None,
        *,
        expected_policy_revision: Optional[int] = None,
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
    ) -> Role:
        unknown = role.permissions - P.all_permissions()
        if unknown:
            raise ValueError(f"Permissões desconhecidas no papel: {sorted(unknown)}")
        if role.id in PROTECTED_ADMIN_ROLES and role.id in self.roles:
            raise PermissionError("Papéis protegidos do sistema não podem ser sobrescritos.")
        if actor_permissions is not None and not role.permissions.issubset(actor_permissions):
            raise PermissionError(
                "Não é permitido criar papel com permissões superiores às do operador."
            )
        if self._backend is None:
            self.roles[role.id] = role
            return role
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _prepare_payload,
            to_record_id,
        )

        stmts = ["BEGIN TRANSACTION;"]
        params: Dict[str, Any] = {
            "rid": to_record_id("role", role.id),
            "data": _prepare_payload("role", role.model_dump(mode="python")),
        }
        self._append_policy_guard(stmts, params, expected_policy_revision)
        stmts.append("UPSERT $rid CONTENT $data;")
        if audit_outbox is not None:
            from open_notebook.security.audit import AuditLogger

            outbox_id, outbox_kwargs = audit_outbox
            sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
            stmts.append(sql)
            params.update(extra)
        stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
        try:
            self._execute_policy_transaction("\n".join(stmts), params)
        except SurrealTransactionError:
            raise
        return role

    def duplicate_role(
        self,
        source_role_id: str,
        new_id: str,
        new_name: str,
        created_by: str,
        *,
        expected_policy_revision: Optional[int] = None,
    ) -> Role:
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
        if self._backend is None:
            self.roles[clone.id] = clone
            return clone
        from open_notebook.database.state_store import _prepare_payload, to_record_id

        stmts = ["BEGIN TRANSACTION;"]
        params: Dict[str, Any] = {
            "rid": to_record_id("role", clone.id),
            "data": _prepare_payload("role", clone.model_dump(mode="python")),
        }
        self._append_policy_guard(stmts, params, expected_policy_revision)
        stmts.extend(["UPSERT $rid CONTENT $data;", "COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
        self._execute_policy_transaction("\n".join(stmts), params)
        return clone

    def validate_role_assignment(
        self,
        assignment: RoleAssignment,
        *,
        actor_is_superadmin: bool = False,
        actor_permissions: Optional[Set[str]] = None,
        target_is_privileged: bool = False,
    ) -> Role:
        """Valida regras de domínio de atribuição de papel sem persistir (reutilizável em transações)."""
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
        return role

    def assign_role(
        self,
        assignment: RoleAssignment,
        *,
        actor_is_superadmin: bool = False,
        actor_permissions: Optional[Set[str]] = None,
        actor_id: Optional[str] = None,
        target_is_privileged: bool = False,
        expected_policy_revision: Optional[int] = None,
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
    ) -> RoleAssignment:
        self.validate_role_assignment(
            assignment,
            actor_is_superadmin=actor_is_superadmin,
            actor_permissions=actor_permissions,
            target_is_privileged=target_is_privileged,
        )
        if self._backend is None:
            self.assignments.append(assignment)
            return assignment
        from open_notebook.database.state_store import _prepare_payload, to_record_id

        stmts = ["BEGIN TRANSACTION;"]
        params: Dict[str, Any] = {
            "rid": to_record_id("role_assignment", assignment.id),
            "data": _prepare_payload("role_assignment", assignment.model_dump(mode="python")),
        }
        self._append_policy_guard(stmts, params, expected_policy_revision)
        stmts.append("UPSERT $rid CONTENT $data;")
        if assignment.subject_type == "user":
            stmts.append("UPDATE $uid SET permission_epoch += 1;")
            params["uid"] = to_record_id("user", assignment.subject_id)
        if audit_outbox is not None:
            from open_notebook.security.audit import AuditLogger

            outbox_id, outbox_kwargs = audit_outbox
            sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
            stmts.append(sql)
            params.update(extra)
        stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
        self._execute_policy_transaction("\n".join(stmts), params)
        return assignment

    def add_rule(
        self,
        rule: ResourcePermissionRule,
        *,
        actor_id: Optional[str] = None,
        resource: Optional[ResourceNode] = None,
        expected_policy_revision: Optional[int] = None,
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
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
        if self._backend is None:
            self.rules.append(rule)
            return rule
        from open_notebook.database.state_store import _prepare_payload, to_record_id

        stmts = ["BEGIN TRANSACTION;"]
        params: Dict[str, Any] = {
            "rid": to_record_id("permission_rule", rule.id),
            "data": _prepare_payload("permission_rule", rule.model_dump(mode="python")),
        }
        self._append_policy_guard(stmts, params, expected_policy_revision)
        stmts.append("UPSERT $rid CONTENT $data;")
        if audit_outbox is not None:
            from open_notebook.security.audit import AuditLogger

            outbox_id, outbox_kwargs = audit_outbox
            sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
            stmts.append(sql)
            params.update(extra)
        stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
        self._execute_policy_transaction("\n".join(stmts), params)
        return rule

    def revoke_assignment(
        self,
        assignment_id: str,
        *,
        actor_id: str,
        actor_is_superadmin: bool = False,
        actor_permissions: Optional[Set[str]] = None,
        audit_outbox: Optional[Tuple[str, Dict[str, Any]]] = None,
        expected_policy_revision: Optional[int] = None,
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

        # Remoção atômica: atribuição + permission_epoch + guarda de superadmin + outbox
        if self._backend is not None:
            from open_notebook.database.state_store import (
                SurrealTransactionError,
                to_record_id,
            )

            stmts = ["BEGIN TRANSACTION;"]
            params: Dict[str, Any] = {
                "rid": to_record_id("role_assignment", assignment_id),
            }
            self._append_policy_guard(stmts, params, expected_policy_revision)
            is_super_assignment = (
                target.role_id == "role:superadmin" and target.scope_type == ScopeType.SYSTEM
            )
            if is_super_assignment:
                # Mesma definição do PDP (usuários ativos, diretos ou herdados de grupo),
                # avaliada dentro da transação com IDs normalizados e RecordID excluído.
                stmts.append(
                    "LET $before_super = fn::bucketows_active_superadmin_ids(NONE, NONE);"
                )
                stmts.append(
                    "LET $after_super = fn::bucketows_active_superadmin_ids($rid, NONE);"
                )
                stmts.append(
                    'IF array::len($before_super) > 0 AND array::len($after_super) == 0 '
                    '{ THROW "LAST_SUPERADMIN"; };'
                )
                stmts.append(
                    "UPSERT system_setting:superadmin_guard SET key = 'superadmin_guard', "
                    "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();"
                )
            stmts.extend(
                [
                    "LET $removed = (DELETE $rid RETURN BEFORE);",
                    'IF array::len($removed) != 1 { THROW "ASSIGNMENT_NOT_FOUND"; };',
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
            stmts.append('RETURN {status: "revoked"};')
            try:
                self._execute_policy_transaction("\n".join(stmts), params)
            except SurrealTransactionError as exc:
                if exc.has_marker("LAST_SUPERADMIN"):
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    ) from exc
                if exc.has_marker("ASSIGNMENT_NOT_FOUND"):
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
        expected_policy_revision: Optional[int] = None,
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
            from open_notebook.database.state_store import (
                SurrealTransactionError,
                to_record_id,
            )

            stmts = ["BEGIN TRANSACTION;"]
            params: Dict[str, Any] = {"rid": to_record_id("permission_rule", rule_id)}
            self._append_policy_guard(stmts, params, expected_policy_revision)
            stmts.extend(
                [
                    "LET $removed = (DELETE $rid RETURN BEFORE);",
                    'IF array::len($removed) != 1 { THROW "RULE_NOT_FOUND"; };',
                ]
            )
            if audit_outbox is not None:
                from open_notebook.security.audit import AuditLogger

                outbox_id, outbox_kwargs = audit_outbox
                sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
                stmts.append(sql)
                params.update(extra)
            stmts.append("COMMIT TRANSACTION;")
            stmts.append('RETURN {status: "rule_removed"};')
            try:
                self._execute_policy_transaction("\n".join(stmts), params)
            except SurrealTransactionError as exc:
                if exc.has_marker("RULE_NOT_FOUND"):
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
        canonical = _canonical_group_id(group_id)
        return [
            a
            for a in self.assignments
            if a.subject_type == "group"
            and _canonical_group_id(str(a.subject_id)) == canonical
        ]

    def group_rules(self, group_id: str) -> List[ResourcePermissionRule]:
        canonical = _canonical_group_id(group_id)
        return [
            r
            for r in self.rules
            if r.subject_type == "group"
            and _canonical_group_id(str(r.subject_id)) == canonical
        ]

    def group_permission_grants(self, group_id: str) -> List[Tuple[str, ScopeType, str]]:
        """Concessões efetivas do grupo: papéis (no escopo da atribuição) e regras allow explícitas."""
        grants: List[Tuple[str, ScopeType, str]] = []
        seen: Set[Tuple[str, ScopeType, str]] = set()
        for assn in self.group_assignments(group_id):
            role = self.roles.get(assn.role_id)
            if not role or not role.active:
                continue
            scope_id = "system" if assn.scope_type == ScopeType.SYSTEM else str(assn.scope_id)
            for perm in role.permissions:
                key = (perm, assn.scope_type, scope_id)
                if key not in seen:
                    seen.add(key)
                    grants.append(key)
        for rule in self.group_rules(group_id):
            if rule.effect != "allow":
                continue
            scope_id = "system" if rule.scope_type == ScopeType.SYSTEM else str(rule.scope_id)
            key = (rule.permission, rule.scope_type, scope_id)
            if key not in seen:
                seen.add(key)
                grants.append(key)
        return grants

    def group_granted_permissions(self, group_id: str) -> Set[str]:
        """União das permissões concedidas ao grupo (papéis e regras explícitas allow)."""
        return {perm for perm, _, _ in self.group_permission_grants(group_id)}

    def group_is_privileged(self, group_id: str) -> bool:
        if any(a.role_id in PROTECTED_ADMIN_ROLES for a in self.group_assignments(group_id)):
            return True
        if any(perm in PRIVILEGED_PERMISSIONS for perm in self.group_granted_permissions(group_id)):
            return True
        # Regras (allow ou deny) que tocam permissões privilegiadas também exigem Superadmin.
        return any(
            rule.permission in PRIVILEGED_PERMISSIONS for rule in self.group_rules(group_id)
        )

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

        - Grupo privilegiado (papel protegido ou permissão privilegiada em papel/regra): só Superadmin.
        - Para grupo comum, cada concessão (papel no escopo da atribuição e regra allow explícita
          no escopo da regra) é validada contra a autorização real do operador no recurso.
        - Remover membro/excluir grupo com regra deny exige autoridade do operador para conceder
          a permissão que a negativa restaurava no recurso correspondente.
        - Operador delegado não pode incluir/remover conta privilegiada.
        - Invariante do último superadmin ativo é preservada ao remover membros/excluir grupo.
        """
        is_super = self.is_superadmin(actor_id)
        before = {_canonical_user_id(u) for u in (before_members or set())}
        after = {_canonical_user_id(u) for u in (after_members or set())}
        added = after - before
        removed = before - after
        existing_group_id = None if is_create else group_id
        effective_gid = _canonical_group_id(existing_group_id) if existing_group_id else None
        if effective_gid is not None:
            if self.group_is_privileged(effective_gid):
                if not is_super:
                    raise PermissionError(
                        "Somente Superadministrador pode alterar ou excluir grupo com privilégios administrativos."
                    )
            if not is_super:
                for perm, scope_type, scope_id in self.group_permission_grants(effective_gid):
                    if perm in PRIVILEGED_PERMISSIONS:
                        raise PermissionError(
                            "Somente Superadministrador pode gerenciar grupo com privilégios administrativos."
                        )
                    node = self._resource_for_scope(scope_type, scope_id)
                    if not self.evaluate(actor_id, perm, node).allowed:
                        raise PermissionError(
                            "Operador não pode gerenciar grupo que concede permissão que não possui "
                            f"no recurso ({perm} em {scope_type.value}:{scope_id})."
                        )
                if is_delete or removed:
                    for rule in self.group_rules(effective_gid):
                        if rule.effect != "deny":
                            continue
                        if rule.permission in PRIVILEGED_PERMISSIONS:
                            raise PermissionError(
                                "Somente Superadministrador pode alterar grupo com negativa sobre privilégio administrativo."
                            )
                        node = self._resource_for_scope(rule.scope_type, rule.scope_id)
                        if not self.evaluate(actor_id, rule.permission, node).allowed:
                            raise PermissionError(
                                "Operador não pode restaurar permissão negada pelo grupo que não possui "
                                f"no recurso ({rule.permission} em {rule.scope_type.value}:{rule.scope_id})."
                            )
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
        # Invariante unificada: bloqueia apenas quando havia superadmin ativo e a mudança zera o conjunto.
        if effective_gid is not None and (is_delete or removed):
            has_group_super = any(
                a.role_id == "role:superadmin" and a.scope_type == ScopeType.SYSTEM
                for a in self.group_assignments(effective_gid)
            )
            if has_group_super:
                before_active = self.active_superadmin_user_ids()
                # PATCH simula o conjunto `after` completo; DELETE exclui apenas o grupo alvo,
                # preservando superadmins diretos e de outros grupos.
                after_set = self._active_superadmins_after_group_change(
                    effective_gid, after_members=(set() if is_delete else after)
                )
                if before_active and not after_set:
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    )

    def _active_superadmins_after_group_change(
        self, group_id: str, *, after_members: Set[str]
    ) -> Set[str]:
        """Superadmins ativos restantes simulando a mudança de membros/exclusão do grupo.

        Expande os grupos superadmin uma única vez (sem recarregar tabelas por usuário).
        """
        canonical_gid = _canonical_group_id(group_id)
        has_group_super = any(
            a.role_id == "role:superadmin"
            and a.scope_type == ScopeType.SYSTEM
            and a.subject_type == "group"
            and _canonical_group_id(str(a.subject_id)) == canonical_gid
            for a in list(self.assignments)
        )
        survivors = self.active_superadmin_user_ids(exclude_group_id=canonical_gid)
        if has_group_super and after_members:
            active_ids = self._active_user_ids()
            if active_ids is None:
                survivors |= set(after_members)
            else:
                survivors |= set(after_members) & active_ids
        return survivors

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
        expected_version: Optional[int] = None,
        expected_member_user_ids: Optional[Set[str]] = None,
        epoch_user_ids: Optional[Sequence[str]] = None,
        expected_policy_revision: Optional[int] = None,
    ) -> GroupChangeResult:
        """Persiste alteração de grupo atomicamente com política/versão/membros/epochs/outbox.

        - A autorização é vinculada à revisão persistida de política e ao estado de manutenção
          dentro da mesma transação SQL; qualquer mutação concorrente de política invalida a
          decisão e retorna ``POLICY_REVISION_CONFLICT`` (reautorização obrigatória).
        - PATCH/DELETE validam versão e membros no snapshot transacional.
        - ``has_links`` (papéis/regras do grupo) é consultado dentro da transação para decidir
          se os epochs individuais dos candidatos afetados avançam no mesmo commit.
        - DELETE remove grupo, atribuições e regras vinculadas e deriva as contagens e
          ``assignment_ids`` da outbox diretamente das linhas removidas na transação.
        """
        canonical_gid = _canonical_group_id(remove_group_id if (remove_group and remove_group_id) else group.id)
        epoch_users: List[str] = []
        existing_user_ids: Optional[Set[str]] = None
        if self._users_lookup is not None:
            try:
                existing_user_ids = {
                    _canonical_user_id(str(k)) for k in self._users_lookup.keys()
                }
            except Exception:
                existing_user_ids = None
        for raw_uid in sorted({_canonical_user_id(str(u)) for u in (epoch_user_ids or []) if u}):
            if existing_user_ids is not None and raw_uid not in existing_user_ids:
                continue
            epoch_users.append(raw_uid)

        if self._backend is None:
            if remove_group and remove_group_id:
                existing = self.groups.get(canonical_gid)
                if existing is None:
                    raise KeyError("Grupo não encontrado.")
                if expected_version is not None:
                    if int(getattr(existing, "version", 1) or 1) != int(expected_version):
                        raise GroupVersionConflictError(
                            "Grupo foi alterado por outro administrador (versão desatualizada). Recarregue a lista."
                        )
                    if expected_member_user_ids is not None and {
                        _canonical_user_id(u) for u in existing.member_user_ids
                    } != {_canonical_user_id(u) for u in expected_member_user_ids}:
                        raise GroupMembersConflictError(
                            "Os membros do grupo foram alterados por outro administrador. Recarregue a lista."
                        )
                assignments = self.group_assignments(canonical_gid)
                rules = self.group_rules(canonical_gid)
                for assn in assignments:
                    self.assignments.remove_by_id(assn.id)
                for rule in rules:
                    self.rules.remove_by_id(rule.id)
                self.groups.pop(canonical_gid, None)
                return GroupChangeResult(
                    affected_user_ids=epoch_users,
                    removed_assignments=len(assignments),
                    removed_rules=len(rules),
                )
            existing = self.groups.get(canonical_gid)
            if existing is not None and expected_version is not None:
                if int(getattr(existing, "version", 1) or 1) != int(expected_version):
                    raise GroupVersionConflictError(
                        "Grupo foi alterado por outro administrador (versão desatualizada). Recarregue a lista."
                    )
                if expected_member_user_ids is not None and {
                    _canonical_user_id(u) for u in existing.member_user_ids
                } != {_canonical_user_id(u) for u in expected_member_user_ids}:
                    raise GroupMembersConflictError(
                        "Os membros do grupo foram alterados por outro administrador. Recarregue a lista."
                    )
            self.groups[canonical_gid] = group
            return GroupChangeResult(affected_user_ids=epoch_users)

        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _prepare_payload,
            to_record_id,
        )

        stmts: List[str] = ["BEGIN TRANSACTION;"]
        params: Dict[str, Any] = {
            "gid": to_record_id("user_group", canonical_gid),
            "gid_text": canonical_gid,
        }
        self._append_policy_guard(stmts, params, expected_policy_revision)
        if remove_group and remove_group_id:
            stmts.append("LET $current = (SELECT version, member_user_ids FROM $gid);")
            stmts.append('IF array::len($current) != 1 { THROW "GROUP_NOT_FOUND"; };')
            if expected_version is not None:
                stmts.append(
                    'IF ($current[0].version ?? 1) != $expected_version '
                    '{ THROW "GROUP_VERSION_CONFLICT"; };'
                )
                params["expected_version"] = int(expected_version)
            if expected_member_user_ids is not None:
                params["expected_members"] = sorted(
                    {_canonical_user_id(u) for u in expected_member_user_ids}
                )
                stmts.append(
                    "IF array::sort(array::map($current[0].member_user_ids ?? [], "
                    '|$v| string::concat("user:", type::string(record::id($v))))) != $expected_members '
                    '{ THROW "GROUP_MEMBERS_CONFLICT"; };'
                )
            stmts.append(
                "LET $has_super = array::len((SELECT id FROM role_assignment WHERE "
                "role_id = 'role:superadmin' AND scope_type = 'system' AND "
                "subject_type = 'group' AND subject_id = $gid_text)) > 0;"
            )
            stmts.append("LET $before_super = fn::bucketows_active_superadmin_ids(NONE, NONE);")
            stmts.append(
                "LET $after_super = fn::bucketows_active_superadmin_ids_after_group("
                "$gid_text, [], true);"
            )
            stmts.append(
                'IF $has_super == true AND array::len($before_super) > 0 '
                'AND array::len($after_super) == 0 { THROW "LAST_SUPERADMIN"; };'
            )
            stmts.append(
                "IF $has_super == true { UPSERT system_setting:superadmin_guard SET "
                "key = 'superadmin_guard', int_value = (int_value ?? 0) + 1, "
                "version = (version ?? 0) + 1, updated_at = time::now(); };"
            )
            stmts.append(
                "LET $removed_assignments = (DELETE FROM role_assignment WHERE "
                "subject_type = 'group' AND subject_id = $gid_text RETURN BEFORE);"
            )
            stmts.append(
                "LET $removed_rules = (DELETE FROM permission_rule WHERE "
                "subject_type = 'group' AND subject_id = $gid_text RETURN BEFORE);"
            )
            stmts.append("LET $removed_group = (DELETE $gid RETURN BEFORE);")
            stmts.append('IF array::len($removed_group) != 1 { THROW "GROUP_NOT_FOUND"; };')
            stmts.append(
                "LET $has_links = (array::len($removed_assignments) + array::len($removed_rules)) > 0;"
            )
            for idx, uid in enumerate(epoch_users):
                params[f"uid_{idx}"] = to_record_id("user", uid)
                stmts.append(
                    f"IF $has_links == true {{ UPDATE $uid_{idx} SET permission_epoch += 1; }};"
                )
            if audit_outbox is not None:
                from open_notebook.security.audit import AuditLogger

                outbox_id, outbox_kwargs = audit_outbox
                sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
                stmts.append(sql)
                params.update(extra)
                stmts.append(
                    "UPDATE $outbox_rid SET "
                    "details.removed_assignments = array::len($removed_assignments), "
                    "details.removed_rules = array::len($removed_rules), "
                    "details.assignment_ids = array::map($removed_assignments, "
                    "|$a| string::concat('role_assignment:', type::string(record::id($a.id))));"
                )
            stmts.extend(
                [
                    "COMMIT TRANSACTION;",
                    "RETURN {removed_assignments: array::len($removed_assignments), "
                    "removed_rules: array::len($removed_rules)};",
                ]
            )
            try:
                rows = self._execute_policy_transaction("\n".join(stmts), params)
            except SurrealTransactionError as exc:
                if exc.has_marker("GROUP_NOT_FOUND"):
                    raise KeyError("Grupo não encontrado.") from exc
                if exc.has_marker("GROUP_VERSION_CONFLICT"):
                    raise GroupVersionConflictError(
                        "Grupo foi alterado por outro administrador (versão desatualizada). Recarregue a lista."
                    ) from exc
                if exc.has_marker("GROUP_MEMBERS_CONFLICT"):
                    raise GroupMembersConflictError(
                        "Os membros do grupo foram alterados por outro administrador. Recarregue a lista."
                    ) from exc
                if exc.has_marker("LAST_SUPERADMIN"):
                    raise PermissionError(
                        "Não é permitido remover o último superadministrador ativo do sistema."
                    ) from exc
                raise
            summary = rows[0] if rows and isinstance(rows[0], dict) else {}
            return GroupChangeResult(
                affected_user_ids=epoch_users,
                removed_assignments=int(summary.get("removed_assignments") or 0),
                removed_rules=int(summary.get("removed_rules") or 0),
            )

        data = _prepare_payload("user_group", group.model_dump(mode="python"))
        params["data"] = data
        normalized_members = sorted({_canonical_user_id(u) for u in group.member_user_ids})
        params["after_member_rids"] = [to_record_id("user", u) for u in normalized_members]
        if expected_version is not None:
            params["expected_version"] = int(expected_version)
            stmts.append("LET $current = (SELECT version, member_user_ids FROM $gid);")
            stmts.append('IF array::len($current) != 1 { THROW "GROUP_NOT_FOUND"; };')
            stmts.append(
                'IF ($current[0].version ?? 1) != $expected_version '
                '{ THROW "GROUP_VERSION_CONFLICT"; };'
            )
            if expected_member_user_ids is not None:
                params["expected_members"] = sorted(
                    {_canonical_user_id(u) for u in expected_member_user_ids}
                )
                stmts.append(
                    "IF array::sort(array::map($current[0].member_user_ids ?? [], "
                    '|$v| string::concat("user:", type::string(record::id($v))))) != $expected_members '
                    '{ THROW "GROUP_MEMBERS_CONFLICT"; };'
                )
            stmts.append(
                "LET $has_super = array::len((SELECT id FROM role_assignment WHERE "
                "role_id = 'role:superadmin' AND scope_type = 'system' AND "
                "subject_type = 'group' AND subject_id = $gid_text)) > 0;"
            )
            stmts.append("LET $before_super = fn::bucketows_active_superadmin_ids(NONE, NONE);")
            stmts.append(
                "LET $after_super = fn::bucketows_active_superadmin_ids_after_group("
                "$gid_text, $after_member_rids, false);"
            )
            stmts.append(
                'IF $has_super == true AND array::len($before_super) > 0 '
                'AND array::len($after_super) == 0 { THROW "LAST_SUPERADMIN"; };'
            )
            stmts.append(
                "IF $has_super == true { UPSERT system_setting:superadmin_guard SET "
                "key = 'superadmin_guard', int_value = (int_value ?? 0) + 1, "
                "version = (version ?? 0) + 1, updated_at = time::now(); };"
            )
        # Vínculos consultados no snapshot da transação: alterações concorrentes de política
        # incrementam a revisão e forçam POLICY_REVISION_CONFLICT antes deste ponto.
        stmts.append(
            "LET $has_links = (array::len((SELECT id FROM role_assignment WHERE "
            "subject_type = 'group' AND subject_id = $gid_text)) + "
            "array::len((SELECT id FROM permission_rule WHERE "
            "subject_type = 'group' AND subject_id = $gid_text))) > 0;"
        )
        stmts.append("UPSERT $gid CONTENT $data;")
        for idx, uid in enumerate(epoch_users):
            params[f"uid_{idx}"] = to_record_id("user", uid)
            stmts.append(
                f"IF $has_links == true {{ UPDATE $uid_{idx} SET permission_epoch += 1; }};"
            )
        if audit_outbox is not None:
            from open_notebook.security.audit import AuditLogger

            outbox_id, outbox_kwargs = audit_outbox
            sql, extra = AuditLogger.build_outbox_upsert(outbox_id=outbox_id, **outbox_kwargs)
            stmts.append(sql)
            params.update(extra)
        stmts.append("COMMIT TRANSACTION;")
        stmts.append('RETURN {status: "ok"};')
        try:
            self._execute_policy_transaction("\n".join(stmts), params)
        except SurrealTransactionError as exc:
            if exc.has_marker("GROUP_NOT_FOUND"):
                raise KeyError("Grupo não encontrado.") from exc
            if exc.has_marker("GROUP_VERSION_CONFLICT"):
                raise GroupVersionConflictError(
                    "Grupo foi alterado por outro administrador (versão desatualizada). Recarregue a lista."
                ) from exc
            if exc.has_marker("GROUP_MEMBERS_CONFLICT"):
                raise GroupMembersConflictError(
                    "Os membros do grupo foram alterados por outro administrador. Recarregue a lista."
                ) from exc
            if exc.has_marker("LAST_SUPERADMIN"):
                raise PermissionError(
                    "Não é permitido remover o último superadministrador ativo do sistema."
                ) from exc
            raise
        return GroupChangeResult(affected_user_ids=epoch_users)

    def _is_superadmin_excluding_group(self, user_id: str, group_id: str) -> bool:
        """True se o usuário ainda é superadmin sem contar a atribuição superadmin deste grupo."""
        subjects = self._subject_ids_for_user(user_id)
        canonical_gid = _canonical_group_id(group_id)
        for assn in self.assignments:
            if assn.role_id != "role:superadmin" or assn.scope_type != ScopeType.SYSTEM:
                continue
            if (assn.subject_type, assn.subject_id) not in subjects:
                continue
            if (
                assn.subject_type == "group"
                and _canonical_group_id(str(assn.subject_id)) == canonical_gid
            ):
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
        # Regras permitidas no sistema também tornam a conta privilegiada.
        return bool(self.get_system_permissions(user_id) & PRIVILEGED_PERMISSIONS)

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
        """Projeção efetiva das permissões de sistema (papéis + regras allow/deny do PDP)."""
        subjects = self._subject_ids_for_user(user_id)
        candidates: Set[str] = set(P.all_permissions())
        for assn in self.assignments:
            if assn.scope_type == ScopeType.SYSTEM and (
                assn.subject_type,
                assn.subject_id,
            ) in subjects:
                role = self.roles.get(assn.role_id)
                if role and role.active:
                    candidates.update(role.permissions)
        for rule in self.rules:
            if rule.scope_type == ScopeType.SYSTEM and (
                rule.subject_type,
                rule.subject_id,
            ) in subjects:
                candidates.add(rule.permission)
        return {
            permission
            for permission in candidates
            if self.evaluate(user_id, permission).allowed
        }

    def is_superadmin(self, user_id: str) -> bool:
        """Semântica canônica: superadmin ATIVO (direto ou herdado de grupo ativo).

        Contas inativas/bloqueadas/pendentes/arquivadas ou inexistentes no lookup nunca são
        tratadas como superadmin (paridade com ``fn::bucketows_active_superadmin_ids``).
        Verifica primeiro a atribuição (rápido para não-superadmins) e só então o status.
        """
        subjects = self._subject_ids_for_user(user_id)
        has_superadmin_assignment = any(
            assn.role_id == "role:superadmin"
            and assn.scope_type == ScopeType.SYSTEM
            and (assn.subject_type, assn.subject_id) in subjects
            for assn in self.assignments
        )
        if not has_superadmin_assignment:
            return False
        return self._is_active_user(user_id)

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
