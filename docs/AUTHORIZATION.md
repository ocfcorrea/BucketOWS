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
