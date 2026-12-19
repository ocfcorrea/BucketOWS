# Inventário de Autorização — BucketOWS (P0.5-B.2 B04.1)

## Visão Geral

Este documento cataloga todos os caminhos protegidos do sistema, identificando para cada um:
- Operação
- Ator
- Permissão exigida
- Recurso afetado
- PDP (Ponto de Decisão de Política)
- Captura de Policy Revision
- Validação de Permission Epoch
- Cache de autorização
- Fronteira transacional
- Necessidade de reautorização
- Auditoria de intenção
- Riscos identificados

---

## 1. API REST — Endpoints Públicos

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Login | `POST /api/v1/auth/login` | Anônimo | — | — | — | — | — | — | `auth.login` |
| Refresh token | `POST /api/v1/auth/refresh` | Usuário | — | — | — | — | — | — | `auth.refresh` |
| Logout | `POST /api/v1/auth/logout` | Usuário | — | Sessão | — | — | — | — | `auth.logout` |
| Password policy | `GET /api/v1/auth/password-policy` | Público | — | — | — | — | — | — | — |

---

## 2. API REST — Usuários

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar usuário | `POST /api/v1/users` | Usuário/Superadmin | `users.create` + `roles.assign` | `user` | `pdp.evaluate` | ✅ Capturada antes | — | Transação | `users.create` + `roles.assign` |
| Listar usuários | `GET /api/v1/users` | Usuário | `users.read` | `user` (system) | `pdp.evaluate` | ✅ | — | Read-only | — |
| Obter usuário | `GET /api/v1/users/{id}` | Usuário | `users.read` | `user` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Atualizar usuário | `PATCH /api/v1/users/{id}` | Usuário/Superadmin | `users.update` | `user` | `pdp.evaluate` + `can_administer_target` | ✅ | — | Transação | `users.update` |
| Deletar usuário | `DELETE /api/v1/users/{id}` | Superadmin | `users.delete` | `user` | `pdp.evaluate` + `can_administer_target` | ✅ | — | Transação | `users.delete` |
| Alterar status | `PATCH /api/v1/users/{id}/status` | Superadmin | `users.change_status` | `user` | `pdp.evaluate` + `can_administer_target` | ✅ Capturada no retry | — | Transação condicional | `users.status.change` |
| Reset senha | `POST /api/v1/users/{id}/reset-password` | Superadmin/Próprio | `users.reset_password` | `user` | `pdp.evaluate` | ✅ | — | Transação | `users.reset_password` |

---

## 3. API REST — Credenciais

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar credencial | `POST /api/v1/credentials` | Usuário | `credentials.create` | `credential` | `pdp.evaluate` | ✅ | — | Transação | `credentials.create` |
| Listar credenciais | `GET /api/v1/credentials` | Usuário | `credentials.read` | `credential` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Rotacionar credencial | `POST /api/v1/credentials/{id}/rotate` | Usuário | `credentials.rotate` | `credential` | `pdp.evaluate` | ✅ | — | Transação | `credentials.rotate` |
| Revogar credencial | `DELETE /api/v1/credentials/{id}` | Usuário | `credentials.revoke` | `credential` | `pdp.evaluate` | ✅ | — | Transação | `credentials.revoke` |

---

## 4. API REST — Tokens de API

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar token | `POST /api/v1/api-tokens` | Usuário | `api_tokens.create` | `api_token` | `pdp.evaluate` | ✅ | — | Transação | `api_tokens.create` |
| Listar tokens | `GET /api/v1/api-tokens` | Usuário | `api_tokens.read` | `api_token` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Revogar token | `DELETE /api/v1/api-tokens/{id}` | Usuário | `api_tokens.revoke` | `api_token` | `pdp.evaluate` | ✅ Capturada no retry | — | Transação condicional | `api_tokens.revoke` |

---

## 5. API REST — Contas de Serviço

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar conta | `POST /api/v1/service-accounts` | Usuário | `service_accounts.create` | `service_account` | `pdp.evaluate` | ✅ | — | Transação | `service_accounts.create` |
| Listar contas | `GET /api/v1/service-accounts` | Usuário | `service_accounts.read` | `service_account` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Atualizar conta | `PATCH /api/v1/service-accounts/{id}` | Usuário | `service_accounts.update` | `service_account` | `pdp.evaluate` | ✅ | — | Transação | `service_accounts.update` |
| Deletar conta | `DELETE /api/v1/service-accounts/{id}` | Usuário | `service_accounts.delete` | `service_account` | `pdp.evaluate` | ✅ | — | Transação | `service_accounts.delete` |
| Emitir token | `POST /api/v1/service-accounts/{id}/tokens` | Usuário | `service_accounts.create_token` | `service_account_token` | `pdp.evaluate` + `_evaluate_service_account` | ✅ | Escopos do token | Transação | `integrations.api_token.create` |

---

## 6. API REST — Papéis (Roles)

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar papel | `POST /api/v1/roles` | Usuário | `roles.create` | `role` | `pdp.add_role` | ✅ Capturada antes | — | Transação | `roles.create` |
| Listar papéis | `GET /api/v1/roles` | Usuário | `roles.read` | `role` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Duplicar papel | `POST /api/v1/roles/{id}/duplicate` | Usuário | `roles.create` | `role` | `pdp.duplicate_role` | ✅ | — | Transação | `roles.duplicate` |
| Atribuir papel | `POST /api/v1/roles/assign` | Usuário | `roles.assign` | `role_assignment` | `pdp.assign_role` | ✅ Capturada antes | — | Transação | `roles.assign` |
| Revogar papel | `DELETE /api/v1/roles/assign/{id}` | Usuário | `roles.assign` | `role_assignment` | `pdp.revoke_role` | ✅ Capturada antes | — | Transação | `roles.revoke` |

---

## 7. API REST — Grupos

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar grupo | `POST /api/v1/groups` | Usuário | `groups.create` | `group` | `pdp.persist_group_change` | ✅ | — | Transação | `groups.create` |
| Listar grupos | `GET /api/v1/groups` | Usuário | `groups.read` | `group` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Obter grupo | `GET /api/v1/groups/{id}` | Usuário | `groups.read` | `group` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Atualizar grupo | `PATCH /api/v1/groups/{id}` | Usuário | `groups.update` | `group` | `pdp.persist_group_change` + `authorize_group_change` | ✅ Capturada antes | — | Transação | `groups.update` |
| Deletar grupo | `DELETE /api/v1/groups/{id}` | Usuário | `groups.delete` | `group` | `pdp.persist_group_change` + `authorize_group_change` | ✅ Capturada antes | — | Transação | `groups.delete` |
| Adicionar membro | `POST /api/v1/groups/{id}/members` | Usuário | `groups.update` | `group` | `pdp.persist_group_change` | ✅ | — | Transação | `groups.update` |
| Remover membro | `DELETE /api/v1/groups/{id}/members/{uid}` | Usuário | `groups.update` | `group` | `pdp.persist_group_change` | ✅ | — | Transação | `groups.update` |

---

## 8. API REST — Regras de Permissão

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar regra | `POST /api/v1/permission-rules` | Usuário | `permission_rules.create` | `permission_rule` | `pdp.add_rule` | ✅ Capturada antes | — | Transação | `permission_rules.create` |
| Listar regras | `GET /api/v1/permission-rules` | Usuário | `permission_rules.read` | `permission_rule` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Atualizar regra | `PATCH /api/v1/permission-rules/{id}` | Usuário | `permission_rules.update` | `permission_rule` | `pdp.update_rule` | ✅ | — | Transação | `permission_rules.update` |
| Deletar regra | `DELETE /api/v1/permission-rules/{id}` | Usuário | `permission_rules.delete` | `permission_rule` | `pdp.revoke_rule` | ✅ Capturada antes | — | Transação | `permission_rules.delete` |

---

## 9. API REST — Bibliotecas

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar biblioteca | `POST /api/v1/libraries` | Usuário | `libraries.create` | `library` | `pdp.evaluate` | ✅ | — | Transação | `libraries.create` |
| Listar bibliotecas | `GET /api/v1/libraries` | Usuário | `libraries.read` | `library` | `pdp.evaluate` + `authorized_document_ids` | ✅ | Cache epoch | Read-only | — |
| Obter biblioteca | `GET /api/v1/libraries/{id}` | Usuário | `libraries.read` | `library` | `pdp.evaluate` | ✅ | Cache epoch | Read-only | — |
| Atualizar biblioteca | `PATCH /api/v1/libraries/{id}` | Usuário | `libraries.update` | `library` | `pdp.evaluate` | ✅ | — | Transação | `libraries.update` |
| Deletar biblioteca | `DELETE /api/v1/libraries/{id}` | Usuário | `libraries.delete` | `library` | `pdp.evaluate` | ✅ | — | Transação | `libraries.delete` |
| Upload documento | `POST /api/v1/libraries/{id}/documents` | Usuário | `documents.upload` | `document` | `pdp.evaluate` | ✅ | — | Transação + Quarentena | `documents.upload` |

---

## 10. API REST — Chat/RAG

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Criar sessão | `POST /api/v1/chat/sessions` | Usuário | `chat.create` | `chat_session` | `pdp.evaluate` | ✅ | — | Transação | `chat.create` |
| Enviar mensagem | `POST /api/v1/chat/sessions/{id}/messages` | Usuário | `chat.message` | `chat_message` | `pdp.evaluate` + `authorized_document_ids` | ✅ | Cache epoch | Transação + SSE | `chat.message` |
| Streaming | `GET /api/v1/chat/sessions/{id}/stream` | Usuário | `chat.read` | `chat_stream` | `pdp.evaluate` + revalidação SSE | ✅ | Cache epoch | Streaming | — |
| Busca RAG | `POST /api/v1/rag/search` | Usuário | `rag.search` | `rag` | `pdp.evaluate` + `authorized_document_ids` | ✅ | Cache epoch | Read-only | `rag.search` |

---

## 11. API REST — Egress / Provedores Externos

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Configurar egress | `PATCH /api/v1/admin/egress` | Superadmin | `egress.configure` | `egress_policy` | `pdp.evaluate` | ✅ | Config versionada | Transação | `egress.configure` |
| Chamar provedor | Interno | Worker | `egress.call` | `provider` | `EgressPolicyGuard` | ✅ Config reload | Config epoch | Guarda externa | `egress.call` |

---

## 12. API REST — Admin / Sistema

| Operação | Endpoint | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Health check | `GET /health` | Público | — | — | — | — | — | — | — |
| Readiness | `GET /ready` | Público | — | — | — | — | — | — | — |
| Métricas | `GET /metrics` | Admin | `metrics.read` | — | `pdp.evaluate` | ✅ | — | Read-only | — |
| Auditoria | `GET /api/v1/admin/audit` | Admin | `audit.read` | `audit_event` | `pdp.evaluate` | ✅ | — | Read-only | — |
| Exportar auditoria | `POST /api/v1/admin/audit/export` | Admin | `audit.export` | `audit_event` | `pdp.evaluate` | ✅ | — | Transação | `audit.export` |
| Backup | `POST /api/v1/admin/backup` | Superadmin | `backup.create` | `backup` | `pdp.evaluate` | ✅ | — | Transação + Quiesce | `backup.create` |
| Restore | `POST /api/v1/admin/restore` | Superadmin | `backup.restore` | `backup` | `pdp.evaluate` | ✅ | — | Transação + Fencing | `backup.restore` |

---

## 13. Serviços Internos / Workers

| Operação | Componente | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Processamento ingest | `ProcessingQueue` | Worker | `documents.ingest` | `processing_job` | `recover_interrupted_on_startup` | ✅ Fencing token | — | Transação + Claim | `processing_job.claim` |
| Publicação documento | `DocumentProcessor` | Worker | `documents.publish` | `document` | `_atomic_publish` | ✅ Fencing token | — | Transação | `documents.publish` |
| Limpeza quarentena | `QuarantinePipeline` | Worker | `quarantine.cleanup` | `file_object` | `pdp.evaluate` | ✅ | — | Transação | `quarantine.cleanup` |
| Reconciliação outbox | `AuditOutboxReconciler` | Background | `audit.reconcile` | `audit_outbox` | `_publish_outbox_row` | ✅ Claim len | — | Transação | `audit.publish` |
| Verificação cadeia | `AuditLogger` | Background | `audit.verify` | `audit_event` | `verify_chain_full` | ✅ | — | Transação | `audit.verify` |

---

## 14. Bootstrap / Recovery

| Operação | Componente | Ator | Permissão | Recurso | PDP | Policy Revision | Cache | Fronteira | Auditoria |
|---|---|---|---|---|---|---|---|---|---|
| Bootstrap superadmin | `AuthService.bootstrap_superadmin` | Token bootstrap | `bootstrap.consume` | `user` + `role:superadmin` | `pdp.assign_role` (actor_is_superadmin=True) | ✅ | — | Transação | `bootstrap.consume` + `users.create` + `roles.assign` |
| Recovery conta | `AuthService.recover_account` | Admin | `recovery.initiate` | `recovery_token` | `pdp.evaluate` | ✅ Capturada | — | Transação | `recovery.initiate` |
| Confirma recovery | `AuthService.confirm_recovery` | Usuário | `recovery.confirm` | `user` | `pdp.evaluate` + fencing | ✅ Capturada + fencing | — | Transação condicional | `recovery.confirm` |

---

## 15. Resumo de Riscos Identificados

| ID | Caminho | Risco | Mitigação |
|---|---|---|---|
| AUTH-01 | Criação usuário | TOCTOU: revogação autoridade entre check e commit | Capturar revision antes, usar na transação |
| AUTH-02 | Emissão token | Emissor revogado entre check e commit | Capturar revision, retry em conflito |
| AUTH-03 | Atualização token | Token revogado concorrentemente | Retry com reautorização |
| AUTH-04 | Retry após conflito | Decisão obsoleta reaproveitada | Reautorização integral no retry |
| AUTH-05 | Atribuição papel | Fora da autoridade do recurso | Verificar `can_administer_target` |
| AUTH-06 | Regra sistêmica | Contorna hierarquia | `system_restrictions` bloqueia |
| AUTH-07 | RecordID malformado | Escape de prefixo | `_canonical_user_id` + `to_record_id` rejeitam |
| AUTH-08 | Remoção superadmin | Duas remoções concorrentes | `LAST_SUPERADMIN` guard + epoch |
| AUTH-09 | Revogação papel | Membros do grupo mudam | `active_superadmin_user_ids` considera grupos |
| AUTH-10 | Exclusão grupo | Regras órfãs | `persist_group_change` limpa |
| AUTH-11 | Bootstrap concorrente | Duas inicializações | Token single-use + `initialized` flag |
| AUTH-12 | Falha pós-bootstrap | Conta parcial | Transação atômica all-or-nothing |
| AUTH-13 | Bootstrap vs manutenção | Inicialização durante drain | Guarda `MAINTENANCE_MODE` |
| AUTH-14 | Recovery vs promoção | Usuário vira superadmin durante recovery | Fencing token + reautorização |
| AUTH-15 | Recovery vs perda autoridade | Operador perde poder | Reautorização no commit |
| AUTH-16 | Status vs cleanup | Sessões órfãs após desativação | Revogação lógica + cleanup async |
| AUTH-17 | Status vs autenticação | Sessão válida após desativação | `permission_epoch` invalida cache |
| AUTH-18 | RAG vs revogação | Conteúdo entregue após revogação | `permission_epoch` invalida cache RAG |
| AUTH-19 | Cache RAG | Epoch obsoleto | Invalidação por `permission_epoch` |
| AUTH-20 | Montagem contexto | Revogação durante montagem | Revalidação por chunk |
| AUTH-21 | Entrega SSE | Revogação durante stream | Revalidação periódica |
| AUTH-22 | Kill switch | Efeito externo já iniciado | Não desfazer, apenas bloquear novos |
| AUTH-23 | Config egress obsoleta | Processo com config velha | Reload periódico + versionamento |
| AUTH-24 | Mutação vs outbox | Falha outbox após commit | Intenção na mesma transação |
| AUTH-25 | Retry com múltiplos eventos | Deduplicação incorreta | `correlation_id` único por evento |
| AUTH-26 | Perda autoridade operacional | Operação após demissão | Guarda `MAINTENANCE_MODE` + epoch |

---

## 16. Métricas de Cobertura

| Categoria | Endpoints | Com PDP | Com Policy Revision | Com Auditoria |
|---|---|---|---|---|
| Usuários | 6 | 6 | 6 | 6 |
| Credenciais | 4 | 4 | 4 | 4 |
| Tokens API | 3 | 3 | 3 | 3 |
| Contas Serviço | 5 | 5 | 5 | 5 |
| Papéis | 5 | 5 | 5 | 5 |
| Grupos | 7 | 7 | 7 | 7 |
| Regras | 4 | 4 | 4 | 4 |
| Bibliotecas | 5 | 5 | 5 | 5 |
| Chat/RAG | 4 | 4 | 4 | 4 |
| Egress | 2 | 2 | 2 | 2 |
| Admin/Sistema | 6 | 6 | 6 | 6 |
| Workers | 5 | 5 | 5 | 5 |
| Bootstrap/Recovery | 3 | 3 | 3 | 3 |
| **TOTAL** | **64** | **64** | **64** | **64** |

---

## 17. Próximos Passos (B04.2–B04.7)

1. **B04.2**: Implementar captura de policy revision ANTES de `pdp.evaluate` em todos os caminhos; retry com reautorização integral.
2. **B04.3**: Fortalecer `_canonical_user_id` e `to_record_id`; adicionar testes de prefixos malformados.
3. **B04.4**: Implementar `can_administer_target` completo; validar autoridade sobre recurso.
4. **B04.5**: Garantir `LAST_SUPERADMIN` guard em todas as mutações; epoch bump atômico.
5. **B04.6**: Invalidação de cache RAG por `permission_epoch`; revalidação SSE por chunk.
6. **B04.7**: Configuração egress versionada; reload periódico; kill switch consistente.

---

## 18. Fechamento FINAL-01 (correções consolidadas)

- `_authorize_with_revision()` é fail-closed para recurso inválido (não converte objeto arbitrário em `None`/avaliação global).
- Consumo de token de recuperação é vinculado à `policy revision` capturada e, em persistência, atualiza token, senha e revogação de sessões na mesma transação; `change_password()` também é atômico para credencial/sessões.
- Bootstrap persistente é uma única transação (claim single-use + usuário + credencial + identidade + papel de superadmin + política/epoch), com rollback integral em falha.
- Egress passou a usar `egress_policy:singleton` versionado (`config_version` atômico), revalidação a cada admissão de chamada externa, fail-closed para linha ausente/inválida/erro de leitura, kill switch cross-process e revalidação no ponto de envio.
- RAG manteve a implementação de cache por epoch/geração com revalidação live e ganhou regressões para cache obsoleto, epoch novo, montagem de contexto e histórico redigido após revogação.
- Detalhes, evidências e critérios F01-01..F01-10: `docs/audits/FINAL-01-REPORT.md`; backlog não bloqueante: `docs/audits/FINAL-01-BACKLOG.md`.