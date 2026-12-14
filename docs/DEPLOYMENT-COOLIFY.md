# Implantação no Coolify — BucketOWS

## Pré-requisitos no Servidor

1. Diretórios criados sob `/mnt/storage-dockers/SISTEMAS/bucketows` com permissões restritas (sem `chmod 777`).
2. Redes Docker externas criadas (`bucketows-db-net`, `bucketows-ai-net`, `bucketows-scan-net` como `--internal`).
3. Recursos de infraestrutura implantados via `deploy/compose.infrastructure.yml` (SurrealDB v2.7.0, Ollama com NVIDIA Container Toolkit, ClamAV).

## Passos de Implantação

1. Configurar segredos obrigatórios no Coolify (`SURREAL_USER`, `SURREAL_PASSWORD`, `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `RESTIC_PASSWORD`).
2. Implantar a aplicação usando `deploy/compose.coolify.yml`, publicando **exclusivamente** `bucketows-web` (porta interna `3000`) com HTTPS via Traefik/Caddy do Coolify.
3. Executar `scripts/bootstrap-db`, `scripts/migrate-db` e `scripts/create-superadmin` (uso único).
4. Validar armazenamento, segurança e redes com `scripts/validate-storage`, `scripts/validate-network` e `scripts/validate-security`.
5. Executar `scripts/benchmark-ai` para calibrar `DEFAULT_CHAT_MODEL` e `num_ctx` na NVIDIA T1000.
