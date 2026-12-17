"""Catálogo oficial de permissões com categorias e descrições (pt-BR).

Única fonte de verdade para a interface administrativa: deriva diretamente de
``PermissionCatalog.all_permissions()`` e garante que nenhuma permissão fique
sem categoria/descrição (coberto por teste).
"""

from __future__ import annotations

from typing import Any, Dict, List

from open_notebook.auth.models import PermissionCatalog as P

CATEGORY_ORDER = [
    "system",
    "users",
    "roles",
    "libraries",
    "folders",
    "documents",
    "ai",
    "chats",
    "jobs",
    "audit",
    "backup",
    "integrations",
    "tokens",
]

CATEGORY_LABELS: Dict[str, str] = {
    "system": "Sistema e Segurança",
    "users": "Usuários",
    "roles": "Papéis e Permissões",
    "libraries": "Bibliotecas",
    "folders": "Pastas",
    "documents": "Documentos",
    "ai": "Inteligência Artificial",
    "chats": "Chat",
    "jobs": "Fila e Processamento",
    "audit": "Auditoria",
    "backup": "Backup e Restauração",
    "integrations": "Integrações e MCP",
    "tokens": "Contas de Serviço e Tokens",
}

# Mapa explícito para permissões cujo prefixo não é a categoria de domínio.
_DOMAIN_OVERRIDES: Dict[str, str] = {
    "permissions.manage": "roles",
    "api.tokens.read": "tokens",
    "api.tokens.create": "tokens",
    "api.tokens.revoke": "tokens",
    "mcp.access": "integrations",
}

# Descrições legíveis por permissão (fallback genérico pelo domínio quando ausente).
DESCRIPTIONS: Dict[str, str] = {
    "system.settings.read": "Consultar configurações efetivas do sistema.",
    "system.settings.update": "Alterar configurações dinâmicas do sistema.",
    "system.health.read": "Consultar saúde dos serviços, fila e armazenamento.",
    "system.security.read": "Consultar Central de Segurança e políticas de egress.",
    "system.security.update": "Alterar políticas de segurança e comunicação externa.",
    "system.maintenance.execute": "Acionar controles emergenciais (manutenção, bloqueio de uploads, kill switch).",
    "users.read": "Listar usuários e simular permissões efetivas.",
    "users.create": "Criar usuários.",
    "users.update": "Editar usuários e grupos.",
    "users.disable": "Ativar ou desativar usuários.",
    "users.delete": "Excluir usuários.",
    "users.reset_password": "Gerar token de recuperação de conta.",
    "users.revoke_sessions": "Revogar sessões de usuários.",
    "users.assign_roles": "Atribuir papéis a usuários.",
    "roles.read": "Consultar papéis e permissões.",
    "roles.create": "Criar papéis personalizados.",
    "roles.update": "Editar papéis personalizados.",
    "roles.delete": "Excluir papéis personalizados.",
    "roles.assign": "Atribuir papéis em escopos.",
    "permissions.manage": "Gerenciar regras explícitas de permissão (allow/deny).",
    "libraries.read": "Listar bibliotecas autorizadas.",
    "libraries.create": "Criar bibliotecas.",
    "libraries.update": "Editar bibliotecas.",
    "libraries.delete": "Excluir bibliotecas.",
    "libraries.manage_access": "Gerenciar usuários autorizados em bibliotecas.",
    "libraries.transfer_ownership": "Transferir propriedade de bibliotecas.",
    "libraries.emergency_read": "Acesso emergencial de leitura (somente Superadmin).",
    "folders.read": "Listar pastas.",
    "folders.create": "Criar pastas.",
    "folders.update": "Renomear ou editar pastas.",
    "folders.move": "Mover pastas na hierarquia.",
    "folders.delete": "Excluir pastas.",
    "folders.manage_access": "Gerenciar acesso a pastas.",
    "documents.read_metadata": "Ver metadados do documento.",
    "documents.preview": "Pré-visualizar conteúdo do documento.",
    "documents.read": "Ler conteúdo extraído do documento.",
    "documents.upload": "Enviar documentos.",
    "documents.update": "Editar metadados e classificação do documento.",
    "documents.move": "Mover documentos entre pastas/bibliotecas.",
    "documents.download": "Baixar o arquivo original.",
    "documents.export": "Exportar conteúdo/transcrição.",
    "documents.delete": "Mover documento para a lixeira.",
    "documents.restore": "Restaurar documento da lixeira.",
    "documents.purge": "Excluir definitivamente documento da lixeira.",
    "documents.reprocess": "Reprocessar documento autorizado.",
    "documents.manage_versions": "Gerenciar versões do documento.",
    "documents.manage_access": "Gerenciar permissões do documento.",
    "ai.chat.local": "Conversar via modelo local (Ollama).",
    "ai.chat.external": "Conversar via provedor externo autorizado.",
    "ai.search": "Executar pesquisa semântica/híbrida.",
    "ai.models.read": "Consultar modelos de IA.",
    "ai.models.manage": "Administrar modelos de IA.",
    "ai.providers.read": "Consultar provedores e credenciais (sem segredo).",
    "ai.providers.manage": "Administrar provedores.",
    "ai.credentials.manage": "Criar/rotacionar credenciais de provedores.",
    "ai.costs.read": "Consultar custos de IA.",
    "ai.external_transfer.approve": "Aprovar transferência externa de conteúdo.",
    "chats.create": "Criar conversas.",
    "chats.read_own": "Ver conversas próprias.",
    "chats.update_own": "Renomear/arquivar conversas próprias.",
    "chats.delete_own": "Excluir conversas próprias.",
    "chats.export_own": "Exportar conversas próprias.",
    "chats.share": "Compartilhar conversas.",
    "chats.read_shared": "Ver conversas compartilhadas.",
    "jobs.read": "Consultar fila de processamento.",
    "jobs.create": "Criar jobs.",
    "jobs.cancel": "Cancelar jobs.",
    "jobs.retry": "Reprocessar jobs.",
    "jobs.manage": "Administrar fila de processamento.",
    "audit.read": "Consultar trilha de auditoria.",
    "audit.export": "Exportar trilha de auditoria.",
    "audit.configure": "Configurar auditoria.",
    "backup.read": "Consultar estado de backup.",
    "backup.create": "Executar backup autorizado.",
    "backup.configure": "Configurar política de backup.",
    "backup.download": "Baixar arquivos de backup.",
    "backup.restore": "Restaurar backup (ambiente isolado).",
    "backup.delete": "Excluir backups.",
    "integrations.read": "Consultar integrações.",
    "integrations.manage": "Administrar integrações.",
    "api.tokens.read": "Listar contas de serviço sem expor tokens.",
    "api.tokens.create": "Criar contas de serviço e tokens.",
    "api.tokens.revoke": "Revogar contas de serviço e tokens.",
    "mcp.access": "Acessar endpoint MCP somente leitura.",
}


def _category_of(permission: str) -> str:
    if permission in _DOMAIN_OVERRIDES:
        return _DOMAIN_OVERRIDES[permission]
    prefix = permission.split(".", 1)[0]
    return prefix if prefix in CATEGORY_LABELS else "system"


def catalog_payload() -> Dict[str, Any]:
    perms = sorted(P.all_permissions())
    items: List[Dict[str, str]] = []
    by_category: Dict[str, List[Dict[str, str]]] = {}
    for perm in perms:
        category = _category_of(perm)
        item = {
            "permission": perm,
            "category": category,
            "category_label": CATEGORY_LABELS.get(category, category),
            "description": DESCRIPTIONS.get(perm, f"Permissão {perm}."),
        }
        items.append(item)
        by_category.setdefault(category, []).append(item)
    categories = [
        {
            "key": cat,
            "label": CATEGORY_LABELS[cat],
            "permissions": by_category.get(cat, []),
        }
        for cat in CATEGORY_ORDER
        if by_category.get(cat)
    ]
    return {"total": len(items), "permissions": items, "categories": categories}
