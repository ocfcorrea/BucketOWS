# Autorização e Controle de Acesso — BucketOWS

## Modelo

- **Negação por padrão:** Ausência de permissão explícita ou herdada resulta sempre em negação (`403 Forbidden`).
- **Papéis padrão:** `Superadministrador`, `Administrador de Sistema` (sem acesso automático a conteúdo de bibliotecas privadas/restritas), `Gestor de Biblioteca`, `Colaborador`, `Leitor`, `Auditor` (sem acesso automático a conteúdo/chaves).
- **Papéis personalizados:** Criáveis, duplicáveis e versionáveis via administração.

## Escopos e Precedência

Níveis: `system` → `library` → `folder` (com herança controlada para subdiretórios, podendo ser interrompida) → `document`.

Ordem determinística de resolução no Policy Decision Point (`PDP`):
1. Restrições globais de sistema e classificação (`Restrita` bloqueia envio externo).
2. Negativas explícitas (`deny`) prevalecem sobre concessões (`allow`).
3. Permissões explícitas no recurso-alvo.
4. Permissões herdadas da hierarquia superior (se `inherit_permissions = true`).
5. Negação padrão.

## Segurança de Autorização

- Aplicada obrigatoriamente no backend em endpoints REST, WebSockets/SSE, consultas SurrealDB, pesquisa textual/semântica, download, preview, workers e futura camada MCP.
- Identificadores UUID nunca são tratados como segredo de autorização.
- Simulador administrativo permite inspecionar permissões efetivas e a regra determinante sem impersonar o usuário.
- **Administração de grupos (P0.2/P0.3):** grupo privilegiado (papel protegido ou permissão privilegiada em papel/regra) só é alterado/excluído por Superadmin; cada concessão do grupo (papéis no escopo da atribuição e regras explícitas `allow` no escopo da regra) é validada contra a autorização do operador no nó real do recurso; remover membro/excluir grupo com regra `deny` exige autoridade do operador para conceder a permissão restaurada no recurso; PATCH usa o conjunto `after` completo na simulação do último superadmin; conflitos de versão/membros retornam `409` dentro da transação (sem retry com decisão obsoleta).
- **Último superadministrador ativo:** mesma definição no PDP e no banco (usuários `status='active'`, atribuições diretas ou herdadas de grupo, IDs normalizados), aplicada em `revoke_assignment`, alteração de status (`set_user_status`) e PATCH/DELETE de grupo, com serialização transacional por linha de guarda; sob concorrência, apenas uma operação remove o penúltimo superadmin e a outra é bloqueada.
- **Contas de serviço:** escopos de sistema classificados exclusivamente por `SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES` (`mcp.access`, `system.health.read`, `ai.search`, `ai.chat.local`, `jobs.read`); `library_ids=[]` é aceito pela API e permanece fail-closed no PDP (RG05-002); a UI exige ao menos uma biblioteca para escopos documentais.
