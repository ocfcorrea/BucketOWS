# Integração Opcional com Coolify — BucketOWS

> [!NOTE]
> O método oficial e independente de implantação em produção é **Docker Engine + Docker Compose** ([`docs/installation/docker-compose.md`](installation/docker-compose.md), `DEC-058`), sem exigência do Coolify. Este documento descreve o adaptador **opcional** para ambientes gerenciados pelo Coolify.

> [!IMPORTANT]
> O arquivo [`deploy/compose.coolify.yml`](../deploy/compose.coolify.yml) é **100% autocontido** (derivado e verificado em equivalência estrutural 1:1 com [`deploy/compose.production.yml`](../deploy/compose.production.yml) + perfil NVIDIA): todos os inicializadores (`bucketows-init` via [`docker/init.Dockerfile`](../docker/init.Dockerfile), `bucketows-model-init` via [`docker/model-init.Dockerfile`](../docker/model-init.Dockerfile) e `bucketows-whisper-init` via [`docker/transcriber.Dockerfile`](../docker/transcriber.Dockerfile)) embutem seus scripts via `COPY` durante o build. **Não** existem bind mounts de scripts em `/data/coolify/applications`, **não** exige *Preserve repository during deployment*, **não** exige criação prévia de subdiretórios internos nem de redes/bancos manuais.

> [!NOTE]
> **Compatibilidade com o parser de volumes do Coolify (`HOTFIX-COOLIFY-03` / `03.1`, referências `coollabsio/coolify#7127`, `#8854` e `#12135`):**
> O validador de segurança do Coolify rejeita expressões com mensagem (`${STORAGE_HOST_ROOT:?...}`) dentro de `volumes:` (`contains forbidden character '${'`), além de converter volumes em sintaxe curta `${VAR}/subcaminho:/alvo` para volumes nomeados quando a variável ainda não foi preenchida no cadastro inicial. Por isso, [`deploy/compose.coolify.yml`](../deploy/compose.coolify.yml) e [`deploy/compose.coolify.cpu.yml`](../deploy/compose.coolify.cpu.yml) utilizam exclusivamente **sintaxe longa explícita (`type: bind`)** com `${STORAGE_HOST_ROOT}` / `${STORAGE_HOST_ROOT}/<subcaminho>`, aplicando `bind.create_host_path: false` no bind principal `/storage-root` de `bucketows-init` e declarando `STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}` na seção `environment` do inicializador (os binds de subdiretórios dos demais serviços não definem `create_host_path: false`, permitindo que instalações limpas contendo apenas a raiz e `.bucketows-storage-identity` iniciem sem erro prévio de criação enquanto `bucketows-init` prepara estrutura e permissões antes dos consumidores). Assim, o Compose continua recusando `STORAGE_HOST_ROOT` ausente ou vazio já em `docker compose config`, e `scripts/init-stack` valida caminho absoluto, ausência de `/` direto, `..` e metacaracteres. **Requisito mínimo:** Coolify **v4.5.0 ou posterior**, que inclui a correção [`coollabsio/coolify#12135`](https://github.com/coollabsio/coolify/pull/12135) (preservação de `read_only` e `bind.create_host_path` em binds longos) além do suporte a `${VAR}` e `${VAR}/subcaminho` em `volumes` (`#7127`). Como limitação conhecida dos binds sem `create_host_path: false`, o parser do Coolify pode registrar `LocalFileVolume` para os subdiretórios em segundo plano, sem impedir a análise ou implantação Compose.

## Preparação Única Obrigatória no Servidor Alvo

Antes do **primeiro** deploy em produção (nunca executada automaticamente pelos containers):

1. **Disco dedicado configurado em `STORAGE_HOST_ROOT` (ex.: `/srv/bucketows/storage`, `DEC-043`, `DEC-058`):**
   - Defina `STORAGE_HOST_ROOT` para um diretório em volume de dados dedicado no host (nunca no `/` do sistema operacional e nunca dentro do diretório temporário de build). Veja [`docs/installation/storage.md`](installation/storage.md).
   - Garanta no mínimo `2048 MB` livres (`MIN_FREE_SPACE_MB=2048` recomendado; mínimo padrão `1024 MB`).
2. **Arquivo sentinela de identidade física do armazenamento (`RELEASE-003`):**
   Crie o arquivo `.bucketows-storage-identity` na raiz definida em `STORAGE_HOST_ROOT` com um identificador único:
   ```bash
   export STORAGE_HOST_ROOT="/srv/bucketows/storage"
   sudo mkdir -p "$STORAGE_HOST_ROOT"
   STORAGE_ID="bucketows-prod-$(openssl rand -hex 8)"
   printf 'BUCKETOWS_STORAGE_ID=%s\nCREATED_AT=%s\n' "$STORAGE_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
     | sudo tee "$STORAGE_HOST_ROOT/.bucketows-storage-identity" >/dev/null
   sudo chmod 640 "$STORAGE_HOST_ROOT/.bucketows-storage-identity"
   echo "Configure no Coolify: STORAGE_HOST_ROOT=$STORAGE_HOST_ROOT e EXPECTED_STORAGE_ID=$STORAGE_ID"
   ```
   O serviço `bucketows-init` utiliza bind mount com `create_host_path: false`, valida em `/proc/self/mountinfo` que `/storage-root` é um dispositivo distinto de `/`, confirma a existência de `.bucketows-storage-identity` e exige correspondência exata com `EXPECTED_STORAGE_ID` (falha segura caso o disco esteja desmontado).
3. **Driver NVIDIA e NVIDIA Container Toolkit (opcional para perfil GPU):** instalados no host quando utilizar a configuração padrão com GPU NVIDIA (`compose.coolify.yml`). Caso o servidor opere apenas em CPU, utilize [`deploy/compose.production.yml`](../deploy/compose.production.yml) ou remova a reserva GPU conforme [`docs/installation/cpu.md`](installation/cpu.md).
4. **Isolamento de rede no Coolify:** **não** habilitar *Connect to Predefined Network* nos serviços internos (`api`, `db`, `ollama`, `clamav`, `worker`, `transcriber`, `egress`, `backup`); publicar no proxy reverso HTTPS **exclusivamente** `bucketows-web` encaminhando para a porta interna `3010` (configurável via `WEB_PORT`). **Nunca** publicar portas do banco (`8000`) ou da API (`5055`) no host.

## Segredos Obrigatórios e Independentes (`RELEASE-009`, Runtime Only)

Configure no Coolify como variáveis **exclusivamente de runtime** (*nunca* marque *Build Variable* / *Is Build-time* para segredos, evitando vazamento em camadas Docker ou argumentos de build; detalhes completos em [`docs/installation/secrets.md`](installation/secrets.md)). Todos os valores devem ser **independentes e únicos** (mínimo 16 caracteres, gerados com `openssl rand -hex 32`) com base em [`.env.example`](../.env.example). A API e os utilitários de banco recusam inicialização caso haja fallbacks ou reutilização de senhas entre funções:

- `APP_BASE_URL`, `COOKIE_SECURE=true`, `WEB_PORT=3010`, `STORAGE_HOST_ROOT`
- `SURREAL_ROOT_USER=root`, `SURREAL_ROOT_PASSWORD`, `SURREAL_MIGRATION_PASSWORD` (`bucketows_migrator`), `SURREAL_PASSWORD` (`bucketows_app`), `SURREAL_BACKUP_PASSWORD` (`bucketows_backup`)
- `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `BOOTSTRAP_TOKEN`
- `EGRESS_SHARED_TOKEN`, `BACKUP_COORD_TOKEN`, `RESTIC_PASSWORD`
- `EXPECTED_STORAGE_ID` (igual ao valor gravado em `.bucketows-storage-identity`)
- `TRUSTED_PROXY_IPS` (IP/CIDR exato do Traefik/Coolify na borda; nunca `*` nem faixas RFC1918 amplas) e `TRUSTED_PROXY_HOSTS=bucketows-web` (padrão interno da cadeia `Coolify/Traefik -> Next.js -> FastAPI`)
- `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` (opcional durante rotação; preferir formato JSON `{"k0":"segredo exato"}` para preservar espaços e caracteres especiais)

## Primeiro Deploy (Provisionamento Declarativo e Automatizado)

Para evitar o cadastro manual repetitivo das dezenas de variáveis de ambiente, utilize o assistente oficial (`uv run python scripts/setup/cli.py --adapter coolify` ou `uv run python scripts/coolify/configure.py`, descritos em [`deploy/coolify/README.md`](../deploy/coolify/README.md), apoiados pelo schema único [`deploy/variables.schema.json`](../deploy/variables.schema.json) e [`deploy/coolify/application.defaults.json`](../deploy/coolify/application.defaults.json)):

1. Confirme a preparação única do storage físico e a criação de `.bucketows-storage-identity`.
2. Cadastre o recurso **Docker Compose** no Coolify apontando `Base directory` = `/deploy`, `Docker Compose location` = `/compose.coolify.yml`, `Branch` = `main`.
3. Escolha o modo de provisionamento:
   - **Modo API oficial (recomendado, HTTPS obrigatório):** gere/importe variáveis, revise com `plan`, aplique com `apply` e audite com `verify` (o token Bearer é lido sem eco via prompt ou `--token-file` `chmod 600`; aceita `--ca-bundle` para CA privada; nenhum segredo recebe `is_buildtime=true` e nenhum deploy é disparado automaticamente):
     ```bash
     export APP_UUID="substitua-pelo-uuid-da-aplicacao"
     uv run python scripts/coolify/configure.py plan --coolify-url https://coolify.example.com --app-uuid "$APP_UUID" --mode new
     uv run python scripts/coolify/configure.py apply --coolify-url https://coolify.example.com --app-uuid "$APP_UUID" --mode new --save-generated-secrets .coolify.generated.env
     uv run python scripts/coolify/configure.py verify --coolify-url https://coolify.example.com --app-uuid "$APP_UUID"
     ```
     > **Segurança e limitações da API Coolify (`INC-04`, `INC-10`, `INC-16`, `INC-21`, `INC-22`):**
     > - **HTTPS obrigatório:** a API nunca envia `Authorization: Bearer` por `http://`. Para painel Coolify apenas HTTP, utilize exclusivamente o modo offline **Developer View**.
     > - **Sem transações atômicas na API:** se ocorrer falha parcial ou timeout em `apply`, o assistente consulta novamente `GET /applications/{uuid}` e `GET /envs` e reconcilia o estado (`CONFIRMED`, `NOT_APPLIED`, `UNKNOWN`, `REJECTED`), exigindo novo `plan` se houver alteração concorrente no servidor; alterações de repo não são revertidas por `git revert`.
     > - **Vereditos objetivos do preflight:** `NOT READY` (`exit 1`, há `[FAIL]`), `MANUAL ACTION REQUIRED` (`exit 2`, controle obrigatório como `Auto Deploy` ou `Preview` retornou `UNSUPPORTED` ou `NOT VERIFIED` e exige ação manual no painel), `HOST VALIDATION REQUIRED` (`exit 0`, configuração válida aguardando validação física/TLS/backup no servidor) e `READY FOR CONTROLLED DEPLOYMENT` (`exit 0`, tudo confirmado).
     > - **Build vs Runtime (`INC-21`):** os 11 segredos ficam `is_buildtime=false, is_runtime=true`. Versões do Coolify v4 que não suportam interpolação de `${VAR:?}` durante `docker compose build` sem marcá-las como *Build Variable* exigem upgrade do Coolify ou deploy via Docker Compose nativo ([docker-compose.md](installation/docker-compose.md)); **nunca** marque segredos como `Build Variable` (`is_buildtime=true`).
   - **Modo Developer View (manual assistido ou painel HTTP):** gere o bloco completo com diretivas `# coolify: literal buildtime=false runtime=true` (nunca inserir linhas em branco/comentários entre `# coolify:` e `KEY=value`) em arquivo pré-protegido (`0600` POSIX / ACL de proprietário no Windows) e cole no editor **Developer View** da aba *Environment Variables*:
     ```bash
     uv run python scripts/coolify/configure.py generate --mode new --output .coolify.local.env
     ```
     > **Limites do Developer View:** colar o bloco no editor preenche valores e flags `literal`/`buildtime=false`/`runtime=true` de **Production**; as propriedades da aplicação no painel (*Build strategy*, *Base directory*, *Compose location*, *Hide all env values in logs*, *Auto Deploy = false*, *Preview Deployments = false*, *Connect to Predefined Network = false*, domínio exclusivo em `bucketows-web` com porta `WEB_PORT` padrão `3010` e lock `is_shown_once` dos segredos) devem ser conferidas no painel do Coolify.
4. Publique **apenas** o domínio HTTPS apontando para `bucketows-web` na porta configurada em `WEB_PORT` (padrão `3010`).
5. Recomenda-se na primeira implantação definir `PREPARE_MODELS_STRICT=true` caso queira garantir que a stack só suba após baixar e validar todos os modelos locais (`gemma4:e2b-it-qat`, `embeddinggemma` e Faster Whisper `small`).
6. Execute o **Deploy** manualmente no Coolify e acompanhe a transição dos `4` inicializadores (`Exited 0`) e dos `10` serviços permanentes (`healthy`).
7. Conclua o primeiro acesso em `https://<seu-dominio>/login` utilizando `BOOTSTRAP_TOKEN`.

## Atualização de Instalação Existente e Redeploy

- Cada redeploy reconstrói/reaproveita as imagens e executa novamente `bucketows-init`, `bucketows-model-init`, `bucketows-whisper-init` e `bucketows-db-migrate` de forma **idempotente**.
- Antes de atualizar uma instalação existente via automação, execute sempre `configure.py plan --mode update` e `configure.py apply --mode update` para incorporar novas variáveis sem regenerar credenciais, chaves AES-256-GCM ou `RESTIC_PASSWORD`.
- Dados em `database/`, `vault/`, `backups/`, `models/` e `clamav/` não são apagados nem sobrescritos; modelos já válidos são reutilizados sem novo download. Diretórios Whisper legados sem `SHA256SUMS` são revalidados e recuperados automaticamente em `.staging-*` preservando a cópia anterior até confirmação offline (`FIX-10`).
- **Atualização para uploads de até 2000 MiB (`UPLOAD-LARGE-FILES-01`) via Coolify, sem reinstalação, exclusão do banco ou regeneração de credenciais:**
  1. Atualize o código para o commit desta entrega mantendo `STORAGE_HOST_ROOT` e `.bucketows-storage-identity` inalterados e o disco dedicado montado no host.
  2. Em **Environment Variables**, revise `MAX_UPLOAD_SIZE_MB=2000` (faixa permitida `1..2000`) e mantenha `CLAMAV_REQUIRED=true`, `CLAMAV_MAX_STREAM_BYTES=2097152000` e `STORAGE_HOST_ROOT`/`EXPECTED_STORAGE_ID` existentes; não regenere segredos (`APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `SURREAL_*`, `RESTIC_PASSWORD`).
  3. Rode `configure.py plan --mode update --config-file <env>`, confira o relatório e aplique com `configure.py apply --mode update` (ou cole o bloco Developer View atualizado sem alterar segredos `is_shown_once`).
  4. Execute **Redeploy** manual no Coolify. O `bucketows-init` reaplica a estrutura de diretórios e permissões (`10001:10001`/`1000:1000`, modo `750`, incluindo `vault/tmp` já existente) e recria os containers com os novos limites de ClamAV (`MaxFileSize`/`MaxScanSize`/`StreamMaxLength=2097152000`, `AlertExceedsMax=yes`, `TemporaryDirectory=/var/lib/clamav`), `TMPDIR=/data/vault/tmp` e `MAX_UPLOAD_SIZE_MB=2000`.
  5. No proxy reverso do Coolify/Traefik, mantenha o limite de corpo em pelo menos `2004 MiB` e sem buffering para `/api/v1/documents/upload`; valide `/api/config` (`maxUploadMb: 2000`) e um upload de teste antes de liberar aos usuários.

## Recuperação de Deploy Interrompido

Se uma tentativa anterior tiver falhado e deixado subdiretórios vazios ou parcialmente criados como `root:root` (por exemplo `database/`, `clamav/`, `vault/` ou `models/whisper/`) ou flags incorretas de ambiente:

1. **Não apague** o diretório configurado em `STORAGE_HOST_ROOT`, não rotacione `OPEN_NOTEBOOK_ENCRYPTION_KEY`/`RESTIC_PASSWORD` e não use `chmod 777` manualmente.
2. Execute o fluxo de recuperação no assistente (`uv run python scripts/coolify/configure.py` → opção **2. Recuperar implantação interrompida**, ou `configure.py plan/apply --mode recover --config-file .coolify.local.env --recover-empty-secrets`): ele preserva segredos válidos e trancados existentes, preenche eventual segredo remoto vazio apenas mediante autorização explícita (`--recover-empty-secrets`), corrige flags (`is_buildtime=false`, `is_runtime=true`, `is_literal=true`, `is_shown_once=true`) e propriedades do recurso.
3. Confirme os pré-requisitos ausentes (ex.: `EXPECTED_STORAGE_ID`) com `configure.py verify` e dispare um novo **Redeploy** autorizado no Coolify.
4. O container `bucketows-init` executará `mkdir -p`, `chown -R 10001:10001` (dados/aplicação/Whisper/OCR), `chown -R 1000:1000` (`clamav/`), `chmod 750` nos diretórios e validará escrita efetiva como UID `10001` e UID `1000` dentro dos diretórios-alvo (`FIX-09`) antes de liberar o `bucketows-db` (que roda como `10001:10001`), preservando integralmente eventuais dados já gravados.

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
export STORAGE_HOST_ROOT="/srv/bucketows/storage" # use o mesmo caminho configurado no Coolify
ls -ld "$STORAGE_HOST_ROOT"/{database,vault,vault/originals,backups,clamav,models/whisper,models/ollama,logs}
stat -c '%U:%G (%u:%g) %a %n' "$STORAGE_HOST_ROOT"/{database,vault,clamav,models/whisper}
# Esperado:
#   database, vault, backups, logs, models/whisper -> 10001:10001 modo 750
#   clamav                                         -> 1000:1000   modo 750
```

### Verificação dos Modelos Locais

```bash
# Ollama (substitua <projeto> pelo prefixo do stack no Coolify se necessário)
docker exec "$(docker ps -qf 'name=bucketows-ollama')" ollama list

# Whisper
ls -la "$STORAGE_HOST_ROOT"/models/whisper/local-*
cat "$STORAGE_HOST_ROOT"/models/whisper/local-*/SHA256SUMS
cat "$STORAGE_HOST_ROOT"/models/whisper/local-*/.model_meta.json
```

### Critérios Objetivos de Prontidão

Antes de liberar o ambiente para usuários finais, confirme:

- Os `4` containers inicializadores concluíram com `ExitCode=0` **e logs positivos** de pós-condição.
- Os `10` serviços permanentes encontram-se em estado `healthy` sem restart loop.
- `https://<seu-dominio>/api/config` retorna HTTP `200` com `dbStatus: "online"`.
- Bootstrap realizado via `/login` (e tentativa subsequente de bootstrap rejeitada com `403`).
- Upload, varredura ClamAV, indexação no `worker`, busca semântica e streaming SSE validados com conta não privilegiada.
- **Homologação explícita de backup (5 níveis distintos — `FIX-12`):**
  1. `bucketows-backup` `healthy`: indica apenas heartbeat do processo `scripts/backup-loop` (com padrão `BACKUP_ENABLED=false`, o loop permanece ocioso e **não** gera snapshots).
  2. Backup manual validado: execução bem-sucedida de `scripts/backup` seguida de `scripts/verify-backup` e verificação de manifesto `restic_snapshot_confirmed=true`.
  3. Backup periódico habilitado: somente **após** aprovar o destino e testar o procedimento manual, configure explicitamente `BACKUP_ENABLED=true` no Coolify e confirme nos logs de `scripts/backup-loop` + `/backup/manifests` a criação periódica efetiva de novos snapshots.
  4. Cópia independente (3-2-1): destino externo/disco separado (`RESTIC_REPOSITORY`, ex.: outro volume montado ou destino S3/SFTP off-site) verificado fora do volume principal.
  5. Restore comprovado: restauração integral e login/SHA-256 testados em ambiente isolado sem sobrescrever produção.

## Troubleshooting

- **`bucketows-db` com `Permission denied` em `/mydata/bucketows.db`:** confirme os logs de `bucketows-init`. Caso esteja em versão antiga do Compose usando bind mount `../scripts/init-stack`, atualize para a imagem autocontida (`docker/init.Dockerfile`). Verifique também rótulos SELinux em sistemas Rocky Linux caso o bind mount raiz tenha bloqueio MAC no host.
- **Inicializador encerrando em ~130 ms sem logs e código `0`:** sintoma clássico de arquivo de script ausente substituído por diretório vazio no daemon Docker. Garanta que não haja bind mounts externos de scripts e que as imagens `bucketows-init`, `bucketows-model-init` e `bucketows-whisper-init` tenham sido reconstruídas sem cache (`docker compose build --no-cache`).
- **`bucketows-init` falha com identidade ausente/divergente:** crie `.bucketows-storage-identity` no disco dedicado e alinhe `EXPECTED_STORAGE_ID`.
- **Modelos Ollama/Whisper ausentes após subida com `PREPARE_MODELS_STRICT=false`:** verifique conectividade da rede `bucketows-outbound-net` ao registry ou configure `PREPARE_MODELS_STRICT=true` para exigir falha explícita caso algum download falhe.
- **Erro `403` ou IP incorreto no rate limit:** configure `TRUSTED_PROXY_IPS` com o IP/CIDR exato do Traefik/Coolify na rede `bucketows-public-net`.

## Atualização P0.4, Isolamento e Downgrade Guardado

- **Procedimento obrigatório:** seguir `docs/RUNBOOK-UPDATE.md` (schema alvo `39`, drenagem com deadline/finish-current, backup consistente com quiesce comprovado, restauração em destino parado/novo com nova `restore_epoch`) e preservar `.env`/segredos, volumes e storage host `/mnt/storage-dockers/SISTEMAS/bucketows`, porta `3010` e domínio `https://bucket.ows`; **nunca** usar o modo `new` do Coolify nem regenerar segredos; validar `/health/ready` (resposta pública mínima), `/api/v1/admin/audit/outbox` e `/api/v1/admin/audit/chain-verify` antes de sair da manutenção.
- **Estratégia isolada de homologação:** validar a nova imagem/commit em projeto/stack Coolify (ou Compose) **separado**, com volumes e banco próprios, antes de tocar a instalação existente; não reutilizar o projeto de produção para testes de downgrade/rollback.
- **Downgrade 38 -> 37:** somente via `uv run python -m open_notebook.cli.maintenance downgrade --from 38 --to 37`, com outbox vazia e cadeia válida; bloqueado com `ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`. **Limitação de imagens históricas:** v37 publicada não pode ser bloqueada retroativamente; pare a v38 antes, execute o downgrade guardado e nunca inicie imagem v37 diretamente sobre schema 38. Abaixo de 37 é bloqueado (roll-forward ou restauração de backup verificado).
- **Observabilidade:** `GET /health/live` (liveness) e `GET /health/ready` (readiness) são separados; `/api/v1/admin/audit` expõe pendências em `outbox.pending_count`, enquanto `/api/v1/admin/audit/outbox` expõe `pending_count` na raiz; estados de integridade canônicos são `intact`/`intact_with_pending`/`verification_required`/`compromised`/`unavailable` (com `legacy_chain_status` para compatibilidade).
