# Banco de Dados — BucketOWS

- **Engine:** SurrealDB v2 (`surrealdb/surrealdb:v2.7.0`, storage RocksDB em `/mydata`).
- **Namespace / Database:** `bucketows` / `bucketows`.
- **Endpoint interno:** `ws://bucketows-db:8000/rpc`.

## Segregação de Identidades

1. **Infraestrutura / Root:** Usado apenas no bootstrap inicial (`scripts/bootstrap-db`). Nunca usado em runtime pela API.
2. **Migrations (`bucketows_migrator`):** Identidade dedicada à execução controlada de migrations versionadas (`scripts/migrate-db`).
3. **Aplicação (`bucketows_app`):** Identidade de runtime com privilégios restritos às tabelas do namespace/database `bucketows`.

## Entidades Principais (Fase 02–03)

- **Identidade & Acesso:** `user`, `user_identity`, `user_credential`, `user_session`, `recovery_token`, `role`, `permission`, `role_assignment`, `group`, `group_membership`, `service_account`, `api_token`.
- **Biblioteca & Dados:** `library`, `folder`, `access_policy`, `document`, `document_version`, `file_object`, `extracted_content`, `extracted_chunk`, `transcript`, `transcript_segment`.
- **IA & Conversação:** `chat`, `chat_message`, `chat_citation`, `ai_provider`, `ai_model`, `provider_credential`, `egress_policy`, `ai_usage_log`.
- **Operação & Segurança:** `processing_job`, `job_execution`, `audit_event`, `audit_outbox`, `security_event`, `backup_record`, `restore_execution`, `deletion_tombstone`, `application_setting`.
- **Migration 37 (`37.surrealql`):** `user_group.version`/`updated_at` com backfill de linhas v36; `audit_outbox` `SCHEMAFULL` (campos tipados, `event_id record<audit_event>`, `payload` legado opcional, índices de pendência e `correlation_id` único); `audit_event.published_at` e índice de `timestamp_utc`; funções SQL `fn::bucketows_active_superadmin_ids` e `fn::bucketows_active_superadmin_ids_after_group`. Rollback `37_down.surrealql` bloqueia com outbox pendente e não remove trilha de auditoria.
- **Concorrência:** mutações condicionais de grupos usam `SurrealBackend.run_transaction` (`query_raw`, sem retry automático no state store) e validam versão/membros/guarda de superadmin dentro da transação; retentativas apenas em conflito otimista do banco reavaliam o SQL.

## Critério de Reavaliação (DEC-005 / DEC-039)

Caso testes de carga revelem degradação severa de latência vetorial ou conflitos de transação insolúveis no SurrealDB v2, avaliar migração controlada para PostgreSQL + `pgvector` antes da liberação em produção.

## Migrations P0.4 — Atomicidade, Recuperabilidade e Estado Operacional

- **Migration 38 (`38.surrealql`/`38_down.surrealql`):** cria `system_state` (`SCHEMAFULL`: `policy`, `maintenance`, `migration`, `audit_verification`) com `key` único; repara idempotentemente `user_group.version`/`updated_at` (compatibilidade com v37 parcial); sobrescreve `fn::bucketows_active_superadmin_ids` e `fn::bucketows_active_superadmin_ids_after_group` para normalizar IDs numéricos/all-digit via `record::id` + `string::concat`. A migration 37 publicada permanece intacta (inclusive `ROLLBACK_37_BLOCKED_PENDING_AUDIT_OUTBOX`).
- **Fronteira transacional (`async_migrate.py`):** migrations `>= 37` executam DDL + backfills + índices + funções + `UPSERT _sbl_migrations:<v>` + estados `normal`/`completed` na mesma `BEGIN/COMMIT TRANSACTION`; pré-marca persistente `migrating` antes da transação principal; falha marca `recovery_required` sem efeitos DDL parciais; `run_migration_up` detecta estado pendente e repara/reverifica (roll-forward determinístico); `MIN_SUPPORTED_SCHEMA_VERSION = MAX_SUPPORTED_SCHEMA_VERSION = 38` e o runtime falha fechado fora dessa faixa.
- **Downgrade guardado:** `perform_guarded_schema_downgrade` suporta apenas `38 -> 37` (manutenção/drenagem da outbox, verificação integral da cadeia, transação atômica com remoção de `system_state` e `_sbl_migrations:38`, verificação v37); bloqueado com pendências (`ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`), falha marca `recovery_required`. Versões abaixo de 37 são bloqueadas (roll-forward ou restauração explícita). O runtime v38 recusa schema 37, mas uma imagem v37 antiga não conhece `system_state`; portanto nunca suba imagem v37 diretamente sobre schema 38 — pare a v38, execute o downgrade guardado (`docs/RUNBOOK-UPDATE.md`).
- **Migrations P0.5/FINAL-02 (schema 39):** `39.surrealql` adiciona `system_state:runtime` (`operation_revision`/`restore_epoch`), campos de fencing/epoch/revisão em `processing_job` e `audit_outbox`, `hash_version` em `audit_event` e evidência de restore (`restore_epoch`/`previous_restore_epoch`/`maintenance_state` em `restore_execution`). A linha runtime é criada/validada de forma fail-closed; `MIN_SUPPORTED_SCHEMA_VERSION=38`, `MAX_SUPPORTED_SCHEMA_VERSION=39`; downgrade `39 -> 38` não é automático (roll-forward ou restauração de backup compatível em nova linha temporal). A migration 39 faz backfill das linhas legadas de `audit_outbox`/`processing_job`/`audit_event` antes de criar índices sobre os campos novos, e `_ensure_control_schema` recupera campos `int` ausentes em `system_state` de schema 38; migrations coordenam owner/lease/fence em `system_state:migration.details` com recusa de takeover ativo e fencing monotônico em recuperação. Detalhes de consistência e restore em `docs/BACKUP-RESTORE.md` e `docs/RUNBOOK-UPDATE.md`.
