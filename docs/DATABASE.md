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
- **Operação & Segurança:** `processing_job`, `job_execution`, `audit_event`, `security_event`, `backup_record`, `restore_execution`, `deletion_tombstone`, `application_setting`.

## Critério de Reavaliação (DEC-005 / DEC-039)

Caso testes de carga revelem degradação severa de latência vetorial ou conflitos de transação insolúveis no SurrealDB v2, avaliar migração controlada para PostgreSQL + `pgvector` antes da liberação em produção.
