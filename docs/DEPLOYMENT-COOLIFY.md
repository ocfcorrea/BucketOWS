# Implantação Integrada no Coolify — BucketOWS

> [!IMPORTANT]
> O arquivo oficial [`deploy/compose.coolify.yml`](../deploy/compose.coolify.yml) é **100% autocontido**: todos os inicializadores (`bucketows-init` via [`docker/init.Dockerfile`](../docker/init.Dockerfile), `bucketows-model-init` via [`docker/model-init.Dockerfile`](../docker/model-init.Dockerfile) e `bucketows-whisper-init` via [`docker/transcriber.Dockerfile`](../docker/transcriber.Dockerfile)) embutem seus scripts via `COPY` durante o build. **Não** existem bind mounts de scripts em `/data/coolify/applications`, **não** exige *Preserve repository during deployment*, **não** exige criação prévia de subdiretórios internos nem de redes/bancos manuais.

## Preparação Única Obrigatória no Servidor Alvo

Antes do **primeiro** deploy em produção (nunca executada automaticamente pelos containers):

1. **Disco dedicado montado em `/mnt/storage-dockers/SISTEMAS/bucketows` (`DEC-043`):**
   - Verifique que o ponto de montagem pertence ao volume de dados dedicado (nunca ao `/` do sistema operacional).
   - Garanta no mínimo `2048 MB` livres (`MIN_FREE_SPACE_MB=2048` recomendado; mínimo padrão `1024 MB`).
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
4. **Isolamento de rede no Coolify:** **não** habilitar *Connect to Predefined Network* nos serviços internos (`api`, `db`, `ollama`, `clamav`, `worker`, `transcriber`, `egress`, `backup`); publicar no proxy reverso HTTPS **exclusivamente** `bucketows-web` encaminhando para a porta interna `3010` (configurável via `WEB_PORT`). **Nunca** publicar portas do banco (`8000`) ou da API (`5055`) no host.

## Segredos Obrigatórios e Independentes (`RELEASE-009`, Runtime Only)

Configure no Coolify como variáveis **exclusivamente de runtime** (*nunca* marque *Build Variable* / *Is Build-time* para segredos, evitando vazamento em camadas Docker ou argumentos de build). Todos os valores devem ser **independentes e únicos** (mínimo 16 caracteres, gerados com `openssl rand -hex 32`) com base em [`.env.example`](../.env.example). A API e os utilitários de banco recusam inicialização caso haja fallbacks ou reutilização de senhas entre funções:

- `APP_BASE_URL`, `COOKIE_SECURE=true`, `WEB_PORT=3010`
- `SURREAL_ROOT_USER=root`, `SURREAL_ROOT_PASSWORD`, `SURREAL_MIGRATION_PASSWORD` (`bucketows_migrator`), `SURREAL_PASSWORD` (`bucketows_app`), `SURREAL_BACKUP_PASSWORD` (`bucketows_backup`)
- `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `BOOTSTRAP_TOKEN`
- `EGRESS_SHARED_TOKEN`, `BACKUP_COORD_TOKEN`, `RESTIC_PASSWORD`
- `EXPECTED_STORAGE_ID` (igual ao valor gravado em `.bucketows-storage-identity`)
- `TRUSTED_PROXY_IPS` (IP/CIDR exato do Traefik/Coolify na borda; nunca `*` nem faixas RFC1918 amplas) e `TRUSTED_PROXY_HOSTS=bucketows-web` (padrão interno da cadeia `Coolify/Traefik -> Next.js -> FastAPI`)
- `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` (opcional durante rotação; preferir formato JSON `{"k0":"segredo exato"}` para preservar espaços e caracteres especiais)

## Primeiro Deploy

1. Confirme a preparação única do storage físico e a criação de `.bucketows-storage-identity`.
2. Cadastre o recurso Docker Compose apontando para `deploy/compose.coolify.yml` com todas as variáveis **Runtime only**.
3. Publique **apenas** o domínio HTTPS apontando para `bucketows-web` na porta interna `3010`.
4. Recomenda-se na primeira implantação definir `PREPARE_MODELS_STRICT=true` caso queira garantir que a stack só suba após baixar e validar todos os modelos locais (`gemma4:e2b-it-qat`, `embeddinggemma` e Faster Whisper `small`).
5. Execute o deploy e acompanhe a transição dos `4` inicializadores (`Exited 0`) e dos `10` serviços permanentes (`healthy`).
6. Conclua o primeiro acesso em `https://<seu-dominio>/login` utilizando `BOOTSTRAP_TOKEN`.

## Redeploy

- Cada redeploy reconstrói/reaproveita as imagens e executa novamente `bucketows-init`, `bucketows-model-init`, `bucketows-whisper-init` e `bucketows-db-migrate` de forma **idempotente**.
- Dados em `database/`, `vault/`, `backups/`, `models/` e `clamav/` não são apagados nem sobrescritos; modelos já válidos são reutilizados sem novo download.

## Recuperação de Deploy Interrompido

Se uma tentativa anterior tiver falhado e deixado subdiretórios vazios ou parcialmente criados como `root:root` (por exemplo `database/`, `clamav/`, `vault/` ou `models/whisper/`):

1. **Não apague** `/mnt/storage-dockers/SISTEMAS/bucketows` nem use `chmod 777` manualmente.
2. Corrija a configuração ausente (por exemplo `EXPECTED_STORAGE_ID` ou atualização para o Compose com inicializadores autocontidos) e dispare um novo deploy no Coolify.
3. O container `bucketows-init` executará `mkdir -p`, `chown -R 10001:10001` (dados/aplicação/Whisper/OCR), `chown -R 1000:1000` (`clamav/`), `chmod 750` nos diretórios e validará escrita efetiva como UID `10001` e UID `1000` antes de liberar o `bucketows-db` (que roda como `10001:10001`), preservando integralmente eventuais dados já gravados.

## Fluxo Automático da Stack e Estados Esperados dos Containers

### Inicializadores (`4` serviços one-shot — estado final esperado: `Exited (0)`)

| Serviço | Imagem / Dockerfile | Responsabilidade e Pós-condições Verificadas |
|---|---|---|
| `bucketows-init` | [`docker/init.Dockerfile`](../docker/init.Dockerfile) | Valida montagem física, `.bucketows-storage-identity`, `EXPECTED_STORAGE_ID`, espaço livre; cria diretórios; aplica `10001:10001` / `1000:1000` + `750`; testa leitura/escrita efetiva como UID `10001` (`database`, `vault/originals`, `models/whisper`, `backups/manifests`, `logs`) e UID `1000` (`clamav`). |
| `bucketows-model-init` | [`docker/model-init.Dockerfile`](../docker/model-init.Dockerfile) | Inicia `ollama serve` temporário isolado (`OLLAMA_NO_CLOUD=1`), baixa/reutiliza `DEFAULT_CHAT_MODEL`, `DEFAULT_EMBEDDING_MODEL` e `OLLAMA_EXTRA_MODELS`, e valida presença com `ollama list` + `ollama show` (falha com código `1` se `PREPARE_MODELS_STRICT=true`). |
| `bucketows-whisper-init` | [`docker/transcriber.Dockerfile`](../docker/transcriber.Dockerfile) | Executa como não-root (`10001:10001`), verifica escrita efetiva em `/models/whisper`, prepara modelo em `.staging-*` com troca atômica e valida `config.json`, `model.bin`, `tokenizer.json`, `vocabulary.txt`, `.model_meta.json`, `.revision`, `SHA256SUMS` e carregamento offline em `faster_whisper.WhisperModel`. |
| `bucketows-db-migrate` | [`docker/api.Dockerfile`](../docker/api.Dockerfile) | Executa `open_notebook.cli.db bootstrap` (usuários separados `DB:OWNER`, `DB:EDITOR`, `ROOT:VIEWER`) e aplica migrations até a versão `36`. |

### Serviços Permanentes (`10` serviços — estado final esperado: `Up (healthy)`)

1. `bucketows-db` (`10001:10001`, RocksDB em `database:/mydata`)
2. `bucketows-clamav-updater` (rede controlada `bucketows-outbound-net`)
3. `bucketows-clamav` (`1000:1000`, `bucketows-scan-net`)
4. `bucketows-ollama` (`OLLAMA_NO_CLOUD=1`, GPU T1000, `bucketows-ai-net`)
5. `bucketows-egress` (`10001:10001`, read-only, anti-SSRF/DLP)
6. `bucketows-api` (`10001:10001`, `:5055` interna, `ENABLE_LEGACY_UNSCOPED_ROUTERS=false`, `TRUSTED_PROXY_IPS` + `TRUSTED_PROXY_HOSTS=bucketows-web`)
7. `bucketows-web` (`10001:10001`, read-only, porta interna `3010` / `WEB_PORT`, única exposta ao Traefik)
8. `bucketows-worker` (`10001:10001`, fila persistente + embeddings + OCR/MOBI)
9. `bucketows-transcriber` (`10001:10001`, FFmpeg + Faster Whisper CPU padrão; GPU requer `WHISPER_ALLOW_EXPERIMENTAL_GPU=true`)
10. `bucketows-backup` (`10001:10001`, Restic + `surreal export` coordenado por `X-Backup-*`)

## Verificação Pós-Deploy

### Verificação de Permissões no Storage Persistente

```bash
ls -ld /mnt/storage-dockers/SISTEMAS/bucketows/{database,vault,vault/originals,backups,clamav,models/whisper,models/ollama,logs}
stat -c '%U:%G (%u:%g) %a %n' /mnt/storage-dockers/SISTEMAS/bucketows/{database,vault,clamav,models/whisper}
# Esperado:
#   database, vault, backups, logs, models/whisper -> 10001:10001 modo 750
#   clamav                                         -> 1000:1000   modo 750
```

### Verificação dos Modelos Locais

```bash
# Ollama (substitua <projeto> pelo prefixo do stack no Coolify se necessário)
docker exec "$(docker ps -qf 'name=bucketows-ollama')" ollama list

# Whisper
ls -la /mnt/storage-dockers/SISTEMAS/bucketows/models/whisper/local-*
cat /mnt/storage-dockers/SISTEMAS/bucketows/models/whisper/local-*/SHA256SUMS
cat /mnt/storage-dockers/SISTEMAS/bucketows/models/whisper/local-*/.model_meta.json
```

### Critérios Objetivos de Prontidão

Antes de liberar o ambiente para usuários finais, confirme:

- Os `4` containers inicializadores concluíram com `ExitCode=0` **e logs positivos** de pós-condição.
- Os `10` serviços permanentes encontram-se em estado `healthy` sem restart loop.
- `https://<seu-dominio>/api/config` retorna HTTP `200` com `dbStatus: "online"`.
- Bootstrap realizado via `/login` (e tentativa subsequente de bootstrap rejeitada com `403`).
- Upload, varredura ClamAV, indexação no `worker`, busca semântica e streaming SSE validados com conta não privilegiada.
- Destino Restic off-site (3-2-1) configurado e teste de backup (`scripts/verify-backup`) + restore validados.

## Troubleshooting

- **`bucketows-db` com `Permission denied` em `/mydata/bucketows.db`:** confirme os logs de `bucketows-init`. Caso esteja em versão antiga do Compose usando bind mount `../scripts/init-stack`, atualize para a imagem autocontida (`docker/init.Dockerfile`). Verifique também rótulos SELinux em sistemas Rocky Linux caso o bind mount raiz tenha bloqueio MAC no host.
- **Inicializador encerrando em ~130 ms sem logs e código `0`:** sintoma clássico de arquivo de script ausente substituído por diretório vazio no daemon Docker. Garanta que não haja bind mounts externos de scripts e que as imagens `bucketows-init`, `bucketows-model-init` e `bucketows-whisper-init` tenham sido reconstruídas sem cache (`docker compose build --no-cache`).
- **`bucketows-init` falha com identidade ausente/divergente:** crie `.bucketows-storage-identity` no disco dedicado e alinhe `EXPECTED_STORAGE_ID`.
- **Modelos Ollama/Whisper ausentes após subida com `PREPARE_MODELS_STRICT=false`:** verifique conectividade da rede `bucketows-outbound-net` ao registry ou configure `PREPARE_MODELS_STRICT=true` para exigir falha explícita caso algum download falhe.
- **Erro `403` ou IP incorreto no rate limit:** configure `TRUSTED_PROXY_IPS` com o IP/CIDR exato do Traefik/Coolify na rede `bucketows-public-net`.
