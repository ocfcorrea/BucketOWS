# Implantação Integrada no Coolify — BucketOWS

> [!IMPORTANT]
> O arquivo oficial [`deploy/compose.coolify.yml`](../deploy/compose.coolify.yml) é **autossuficiente**: ele provisiona automaticamente redes internas, inicialização segura de armazenamento, SurrealDB v2.7.0 (`RocksDB`), migrations (`1..36`), preparação automática e atômica dos modelos Ollama e Whisper (sem profile manual), ClamAV (scanner + updater separados), worker de documentos, worker de transcrição, gateway `egress`, rotina agendada `backup` (`scripts/backup-loop`) e interface `web`. **Não** exige criação prévia de bancos ou redes externas manuais.

## Preparação Única Obrigatória no Servidor Alvo

Antes do **primeiro** deploy em produção (nunca executada automaticamente pelos containers):

1. **Disco dedicado montado em `/mnt/storage-dockers/SISTEMAS/bucketows` (`DEC-043`):**
   - Verifique que o ponto de montagem pertence ao volume de dados dedicado (nunca ao `/` do sistema operacional).
   - Garanta no mínimo `2048 MB` livres (`MIN_FREE_SPACE_MB=2048`).
2. **Arquivo sentinela de identidade física do armazenamento (`RELEASE-003`):**
   Crie o arquivo `.bucketows-storage-identity` na raiz do armazenamento montado com um identificador único:
   ```bash
   sudo mkdir -p /mnt/storage-dockers/SISTEMAS/bucketows
   STORAGE_ID="bucketows-prod-$(openssl rand -hex 8)"
   printf 'BUCKETOWS_STORAGE_ID=%s\nCREATED_AT=%s\n' "$STORAGE_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
     | sudo tee /mnt/storage-dockers/SISTEMAS/bucketows/.bucketows-storage-identity >/dev/null
   sudo chmod 640 /mnt/storage-dockers/SISTEMAS/bucketows/.bucketows-storage-identity
   echo "Configure no Coolify: EXPECTED_STORAGE_ID=$STORAGE_ID"
   ```
   O serviço `bucketows-init` utiliza bind mount com `create_host_path: false`, valida em `/proc/self/mountinfo` que `/storage-root` é um dispositivo distinto de `/`, confirma a existência de `.bucketows-storage-identity` e exige correspondência exata com `EXPECTED_STORAGE_ID` (falha segura caso o disco esteja desmontado).
3. **Driver NVIDIA e NVIDIA Container Toolkit:** instalados no host para reserva da GPU NVIDIA T1000 (`4 GB VRAM`).
4. **Isolamento de rede no Coolify:** **não** habilitar *Connect to Predefined Network* nos serviços internos (`api`, `db`, `ollama`, `clamav`, `worker`, `transcriber`, `egress`, `backup`); publicar no proxy reverso HTTPS **exclusivamente** `bucketows-web` encaminhando para a porta interna `3010` (configurável via `WEB_PORT`).

## Segredos Obrigatórios e Independentes (`RELEASE-009`)

Configure no Coolify valores **independentes e únicos** (mínimo 16 caracteres, gerados com `openssl rand -hex 32`) em [`.env.example`](../.env.example). A API e os utilitários de banco recusam inicialização caso haja fallbacks ou reutilização de senhas entre funções:

- `APP_BASE_URL`, `COOKIE_SECURE=true`
- `SURREAL_ROOT_PASSWORD`, `SURREAL_MIGRATION_PASSWORD` (`bucketows_migrator`), `SURREAL_PASSWORD` (`bucketows_app`), `SURREAL_BACKUP_PASSWORD` (`bucketows_backup`)
- `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `BOOTSTRAP_TOKEN`
- `EGRESS_SHARED_TOKEN`, `BACKUP_COORD_TOKEN`, `RESTIC_PASSWORD`
- `EXPECTED_STORAGE_ID` (igual ao valor gravado em `.bucketows-storage-identity`)
- `TRUSTED_PROXY_IPS` (IP/CIDR exato do Traefik/Coolify na borda; nunca `*` nem faixas RFC1918 amplas) e `TRUSTED_PROXY_HOSTS=bucketows-web` (padrão interno da cadeia `Coolify/Traefik -> Next.js -> FastAPI`)
- `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` (opcional durante rotação; preferir formato JSON `{"k0":"segredo exato"}` para preservar espaços e caracteres especiais)

## Fluxo Automático da Stack

1. **`bucketows-init`:** Valida montagem física, identidade `.bucketows-storage-identity`, espaço mínimo e prepara diretórios com `UID 10001:10001` (`clamav` em `1000:1000`), sem `chmod 777`.
2. **`bucketows-db` + `bucketows-db-migrate`:** Inicializa SurrealDB v2.7.0 (`SURREAL_STORAGE_ENGINE=rocksdb`), cria os usuários separados (`migrator [DB:OWNER]`, `app [DB:EDITOR]`, `backup [ROOT:VIEWER]`, com suporte a rotação via `open_notebook.cli.db rotate-users`) e aplica as migrations até a versão `36` (`fencing_token`, `last_step_up_at` e coordenação distribuída `delete_claim_token` em `file_object`; rollback automático da v35 bloqueado — retorno à v34 requer restauração de backup pré-v35).
3. **`bucketows-model-init` & `bucketows-whisper-init` (`RELEASE-008`, `FIX-06`):** Executam automaticamente antes da liberação da API/workers em containers isolados (montam apenas os volumes `/root/.ollama` e `/models/whisper`, sem acesso ao cofre de documentos, SurrealDB ou segredos da aplicação). O utilitário opcional `deploy/compose.model-preload.yml` utiliza o mesmo fluxo `scripts/prepare-whisper-model`.
   - Verificam se `DEFAULT_CHAT_MODEL` (`gemma4:e2b-it-qat`), `DEFAULT_EMBEDDING_MODEL` (`embeddinggemma`) e `WHISPER_MODEL` (`small` em revisão HuggingFace fixada) já existem e passam na validação offline (`config.json`, `model.bin`, `tokenizer.json`, `vocabulary.txt`, `.model_meta.json`, `SHA256SUMS`); em redeploys subsequentes pulam o download.
   - Atualizações de modelo Whisper ocorrem em diretório temporário `.staging-*` com validação integral e troca atômica, preservando o modelo ativo anterior em caso de falha ou interrupção. O arquivo `SHA256SUMS` valida apenas integridade local pós-download (`local_post_download_only`, não equivale a assinatura upstream).
   - Aceitam modelos alternativos via variáveis de ambiente antes do deploy e aplicam retries configuráveis (`MODEL_PREP_RETRIES=3`, `PREPARE_MODELS_STRICT=false` por padrão para permitir modo degradado controlado se um registry estiver temporariamente indisponível).
4. **`bucketows-clamav-updater` & `bucketows-clamav`:** Updater recebe atualizações em rede controlada; scanner permanece em `bucketows-scan-net` (`internal: true`).
5. **`bucketows-api`, `bucketows-worker`, `bucketows-transcriber`:** Operam exclusivamente em redes `internal: true`, mantendo `ENABLE_LEGACY_UNSCOPED_ROUTERS=false` (proibido em `production`), cadeia de proxies controlada por `TRUSTED_PROXY_IPS` + `TRUSTED_PROXY_HOSTS=bucketows-web` e transcrição em CPU por padrão (`WHISPER_DEVICE=cpu`; GPU requer opt-in `WHISPER_ALLOW_EXPERIMENTAL_GPU=true`), sem `RESTIC_PASSWORD` na API.
6. **`bucketows-backup`:** Executa `scripts/backup-loop` (`BACKUP_ENABLED`, `BACKUP_INTERVAL_HOURS`, `BACKUP_MAX_AGE_HOURS`) com trava coordenada por headers (`X-Backup-Owner-Token`, `X-Backup-Fencing-Token`), reconciliação SHA-256 dos `file_object` ativos, `surreal export`, confirmação real do snapshot no Restic (`restic_snapshot_confirmed: true` + `restic_snapshot_id`) antes da publicação do manifesto e liberação (`resume`), com reconciliação de manifestos legados via `scripts/verify-backup` e saúde fail-closed em `GET /api/v1/admin/backup/status`.
7. **Primeiro acesso e validação final no servidor-alvo:** Autenticar em `/login` com `BOOTSTRAP_TOKEN`, configurar destino Restic 3-2-1 off-site (`RESTIC_REPOSITORY`), executar teste manual de backup/restore e rodar `scripts/benchmark-ai` na NVIDIA T1000.
