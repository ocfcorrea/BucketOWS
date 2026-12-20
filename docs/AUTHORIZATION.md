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
- **Contas de serviço:** escopos de sistema classificados exclusivamente por `SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES` (`mcp.access`, `system.health.read`, `ai.search`, `ai.chat.local`, `jobs.read`); `library_ids=[]` é aceito pela API e permanece fail-closed no PDP (RG05-002); a UI exige ao menos uma biblioteca para escopos documentais. Na atualização de conta de serviço, a autorização global do operador é exigida apenas para escopos de sistema; escopos documentais são autorizados no bloco por biblioteca. A classificação de conta privilegiada considera a decisão efetiva (papéis e regras `allow`/`deny` de sistema), e não apenas papéis.

## Autorização Transacional P0.4 (`DEC-060`/`DEC-059`)

- **Revisão persistente de política:** toda mutação de autorização (criação/edição/exclusão de grupos e membros, papéis, atribuições, regras `allow`/`deny`, status de usuários e criação/atualização/revogação de contas de serviço/tokens) verifica na MESMA transação SurrealDB `system_state:policy.version == expected_policy_revision` e `system_state:maintenance.state == 'normal'`, incrementa a revisão e grava a auditoria na outbox durável. Decisões Python obsoletas nunca são reaplicadas em retentativas: conflitos de revisão retornam `409`/`PolicyRevisionConflictError` e manutenção retorna `503`/`MaintenanceModeError`; as rotas administrativas reautorizam com revisão fresca (até 3 tentativas) e rejeitam efeitos/auditoria parciais.
- **Superadmin canônico e eficiente:** `PDP.is_superadmin` exige usuário **ativo** (direto ou herdado de grupo) e primeiro verifica a atribuição para evitar varredura de usuários em não-superadmins; `active_superadmin_user_ids` usa o conjunto canônico normalizado (`user:<id>`) com paridade com as funções SQL (`fn::bucketows_active_superadmin_ids*`), inclusive IDs numéricos/all-digit; o DELETE de grupo usa `after_set` próprio (`_active_superadmins_after_group_change(..., after_members=set())`) preservando superadmins diretos/outros grupos sobreviventes.
- **Bloqueio global em manutenção e quiesce (`FINAL-02` / `RELEASE-01-FIX`):** middleware da API bloqueia mutações `/api/` em `draining`/`maintenance`/`migrating`/`validating`/`recovery_required` com `503` + `Retry-After: 5`, exceto login/logout e a verificação administrativa autorizada `POST /api/v1/admin/audit/chain-verify` (sujeita a autenticação, CSRF e permissão `audit.export`, sem reabrir mutações gerais). Durante `backup_lock` ativa (quiesce de snapshot), **toda** `/api/` é pausada, inclusive GET, login, logout e `chain-verify`, com `503` + `Retry-After: 5`; somente as três rotas internas de backup (`/api/v1/internal/backup/quiesce`, `renew`, `resume`) passam com `X-Backup-Coord-Token` válido (e health/liveness/readiness fora de `/api/`). Workers/transcriber recusam novos jobs quando `mutations_allowed=false` (fail-closed), claims/admissões validam `restore_epoch`/`operation_revision` e backup quiesce no mesmo commit, e o startup do runtime/workers valida schema/manutenção/linha runtime antes de qualquer escrita. A reconciliação explícita pós-restore exige estado `normal`, valida `backup_lock` dentro da própria transação e preserva claims em execução ao avançar a revisão.
- **Cobertura transversal (`P0.4 FINAL-VALIDATION`, `DEC-067`):** além das rotas administrativas, a guarda transacional cobre a sementeira/migração idempotente de papéis nativos no `PolicyDecisionPoint.__init__` (antes escrita direta fora de transação), a revogação individual de `api_token` (`revoke_api_token`) e a atribuição indireta de papéis no `POST /admin/users` (revisão fresca + reavaliação do operador por tentativa + outbox). Toda transação guardada incrementa `system_state:policy.version` e `system_setting:permission_epoch` no mesmo commit; retries condicionais reavaliam SQL no banco e nunca reaplicam decisão obsoleta; escritas de workers/restauração não contornam a revisão (workers validam schema/manutenção antes do PDP e restauração é snapshot completo consistente com reinício de caches).
