# Implantação Integrada no Coolify — BucketOWS

> [!IMPORTANT]
> O arquivo oficial [`deploy/compose.coolify.yml`](../deploy/compose.coolify.yml) é **autossuficiente**: ele provisiona automaticamente redes internas, inicialização segura de armazenamento, SurrealDB v2.7.0, migrations, ClamAV (scanner + updater separados), Ollama (`0.40.22`), worker de documentos, worker de transcrição, gateway `egress`, rotina `backup` Restic e interface `web`. **Não** exige criação prévia de bancos ou redes externas manuais.

## Pré-requisitos no Servidor Alvo

1. Volume persistente dedicado montado em `/mnt/storage-dockers/SISTEMAS/bucketows` (`DEC-043`). O serviço `bucketows-init` valida em `/proc/self/mountinfo` (ou sentinela `.bucketows-storage-verified`) que o armazenamento está montado, impedindo gravação silenciosa no disco do sistema operacional (`REQUIRE_DEDICATED_MOUNT=true`).
2. Driver NVIDIA e **NVIDIA Container Toolkit** instalados no host para reserva da GPU NVIDIA T1000 (4 GB VRAM).
3. Não habilitar **Connect to Predefined Network** nos serviços internos (`api`, `db`, `ollama`, `clamav`, `worker`, `transcriber`); publicar no proxy reverso **exclusivamente** `bucketows-web` (porta interna `3000`).

## Passos de Implantação

1. Configurar os segredos obrigatórios no Coolify (consulte [`.env.example`](../.env.example)):
   - `APP_BASE_URL`, `BOOTSTRAP_TOKEN` (token único obrigatório para o 1º Superadministrador)
   - `SURREAL_ROOT_USER`, `SURREAL_ROOT_PASSWORD`, `SURREAL_PASSWORD` (`bucketows_app` com papel `DB:EDITOR`) e `SURREAL_MIGRATION_PASSWORD` (`bucketows_migrator` com papel `DB:OWNER`)
   - `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `RESTIC_PASSWORD`
2. Implantar a stack utilizando [`deploy/compose.coolify.yml`](../deploy/compose.coolify.yml):
   - `bucketows-init` cria os subdiretórios com `UID 10001:10001` (`clamav` em `1000:1000`), sem `chmod 777`.
   - `bucketows-db-migrate` cria os usuários separados (`migrator`, `app`, `backup`) e aplica até a migration `31`.
   - `bucketows-clamav-updater` atualiza assinaturas na rede de saída controlada; `bucketows-clamav` permanece em `bucketows-scan-net` (`internal: true`).
   - `bucketows-api`, `bucketows-worker` e `bucketows-transcriber` operam somente em redes `internal: true`, mantendo `ENABLE_LEGACY_UNSCOPED_ROUTERS=false`.
3. Pré-carregar modelos locais no volume compartilhado antes de ativar o uso (profile pontual `init-models`, sem acesso ao banco ou ao vault):
   ```bash
   docker compose -f deploy/compose.coolify.yml --profile init-models run --rm bucketows-model-init
   docker compose -f deploy/compose.coolify.yml --profile init-models run --rm bucketows-whisper-init
   ```
4. Realizar o primeiro acesso autenticando com o `BOOTSTRAP_TOKEN` na tela `/login` (ou via `python -m open_notebook.cli.auth create-superadmin`), configurar destino Restic 3-2-1 off-site e validar com `scripts/benchmark-ai` na GPU NVIDIA T1000.
