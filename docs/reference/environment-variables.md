# Catálogo de Variáveis de Ambiente

> **Objetivo:** Manter referência única das variáveis configuráveis, sincronizada com [`.env.example`](../../.env.example).

> [!CAUTION]
> Nunca registre segredos reais em repositórios Git. Em produção, injete senhas e chaves pelos segredos do Coolify, Docker Secrets ou OpenBao.

## Aplicação

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `APP_NAME` | string | Não | `BucketOWS` | Pública | Nome exibido na aplicação e logs |
| `APP_ENV` | string | Sim | `production` | Operacional | Ambiente (`development`, `test`, `production`) |
| `APP_LOCALE` | string | Não | `pt-BR` | Pública | Idioma padrão da interface |
| `APP_TIMEZONE` | string | Não | `America/Sao_Paulo` | Operacional | Fuso horário usado em auditoria e agendas |
| `APP_BASE_URL` | URL | Produção | *(vazio)* | Operacional | URL pública da interface web no Coolify |
| `WEB_PORT` | int | Não | `3010` | Operacional | Porta HTTP do `bucketows-web` (`3010` por padrão) |
| `WEB_BIND_HOST` | string | Não | `127.0.0.1` | Operacional | Endereço de bind opcional com `compose.production.localhost.yml` atrás de proxy no host |
| `API_PORT` | int | Não | `5055` | Desenvolvimento | Porta local do `bucketows-api` |

## Banco de Dados (`SurrealDB v2`)

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `SURREAL_URL` | URI | Sim | `ws://bucketows-db:8000/rpc` | Interna | Endpoint WebSocket RPC do SurrealDB |
| `SURREAL_LOG_LEVEL` | enum | Não | `info` | Operacional | Nível de log do servidor SurrealDB (`error`, `warn`, `info`, `debug`, `trace`) |
| `SURREAL_STORAGE_ENGINE` | enum | Não | `rocksdb` | Operacional | Engine de armazenamento (`rocksdb` obrigatório em produção/staging; `memory` permitido apenas em testes) |
| `SURREAL_NAMESPACE` | string | Sim | `bucketows` | Interna | Namespace lógico no banco |
| `SURREAL_DATABASE` | string | Sim | `bucketows` | Interna | Database lógico no banco |
| `SURREAL_ROOT_USER` | string | Setup DB | `root` | Restrita | Usuário administrativo inicial usado apenas por `db` e `db-migrate` |
| `SURREAL_ROOT_PASSWORD` | segredo | Setup DB | *(vazio)* | Confidencial | Senha administrativa inicial do SurrealDB |
| `SURREAL_MIGRATION_USER` | string | Setup DB | `bucketows_migrator` | Restrita | Usuário de migrations (`DB:OWNER`) |
| `SURREAL_MIGRATION_PASSWORD` | segredo | Setup DB | *(vazio)* | Confidencial | Senha dedicada para execução de migrations |
| `SURREAL_USER` | string | Sim | `bucketows_app` | Restrita | Usuário de runtime (`DB:EDITOR`, sem DDL) |
| `SURREAL_PASSWORD` | segredo | Sim | *(vazio)* | Confidencial | Senha do usuário de runtime |
| `SURREAL_BACKUP_USER` | string | Backup | `bucketows_backup` | Restrita | Usuário de exportação (`ROOT:VIEWER`, somente leitura) |
| `SURREAL_BACKUP_PASSWORD` | segredo | Backup | *(vazio)* | Confidencial | Senha do usuário de exportação Restic |
| `SURREAL_PORT` | int | Não | `8000` | Desenvolvimento | Porta local opcional em testes/dev |

## Autenticação, Segredos e Criptografia

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `BOOTSTRAP_TOKEN` | segredo | Produção | *(vazio)* | Confidencial | Token obrigatório de uso único para criar o 1º Superadministrador |
| `BOOTSTRAP_TOKEN_TTL_HOURS` | int | Não | `24` | Segurança | Validade máxima do token de bootstrap em horas |
| `APP_SECRET` | hex 64+ | Sim | *(vazio)* | Confidencial | Segredo mestre de aplicação |
| `SESSION_SECRET` | hex 64+ | Sim | *(vazio)* | Confidencial | Segredo para assinatura/derivação de sessões |
| `OPEN_NOTEBOOK_ENCRYPTION_KEY` | hex/string | Sim | *(vazio)* | Confidencial | Chave para AES-256-GCM de credenciais em repouso (preserva bytes exatos, inclusive espaços iniciais/finais e caracteres especiais) |
| `OPEN_NOTEBOOK_ENCRYPTION_KEY_ID` | string | Não | `k1` | Segurança | Identificador ativo da chave primária no `KeyRing` AES-256-GCM (proibido conter `:`, `=`, `,` ou espaços) |
| `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` | JSON/lista | Não | *(vazio)* | Confidencial | Chaves anteriores apenas para decriptação durante rotação. Formato canônico recomendado: objeto JSON (`{"k0":"segredo exato"}`), preservando espaços e caracteres especiais; também aceita `kid=segredo,...` ou `kid:segredo,...` (rejeita duplicatas, vazios ou IDs inválidos) |
| `BACKUP_COORD_TOKEN` | segredo | Produção | *(vazio)* | Confidencial | Token interno para coordenação de quiesce entre `bucketows-backup` e `bucketows-api` |
| `COOKIE_SECURE` | bool | Sim | `true` | Segurança | Exige TLS (`Secure=true`) no cookie de sessão em produção (`false` apenas em HTTP local de teste) |
| `TRUSTED_PROXY_IPS` | CIDRs | Não | `127.0.0.1/32` | Segurança | Sub-redes/IPs explícitos do proxy reverso externo (Coolify/Traefik) autorizados a informar `X-Forwarded-*` (nunca aceita `*` nem RFC1918 amplo por padrão) |
| `TRUSTED_PROXY_HOSTS` | hosts | Não | `bucketows-web` | Segurança | Nomes DNS internos na rede `bucketows-edge-net` resolvidos dinamicamente (`/32`/`/128` com cache curto) para a cadeia `Coolify/Traefik -> Next.js -> FastAPI` (nunca aceita `*`) |
| `SECRET_PROVIDER` | enum | Não | `environment` | Operacional | `environment`, `docker_secrets` ou `openbao` |
| `OPENBAO_ADDR` | URL | Se OpenBao | *(vazio)* | Restrita | Endereço do servidor OpenBao |
| `OPENBAO_ROLE_ID` | string | Se OpenBao | *(vazio)* | Confidencial | AppRole ID no OpenBao |
| `OPENBAO_SECRET_ID` | segredo | Se OpenBao | *(vazio)* | Confidencial | AppRole Secret ID no OpenBao |

## Armazenamento, Quarentena e Workers

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `STORAGE_ROOT` | caminho | Sim | `/data/vault` | Interna | Caminho montado dentro dos containers |
| `STORAGE_HOST_ROOT` | caminho | Produção | *(vazio)* | Operacional | Raiz persistente dedicada no servidor host (ex.: `/srv/bucketows/storage`) |
| `BUCKETOWS_STORAGE_WRITABLE_AREAS` | lista separada por vírgula | Opcional (P0.4) | *(padrão por processo)* | Operacional | Sobrescreve as áreas do vault com exigência de `W_OK`; a API usa `originals,quarantine,tmp,exports` por padrão, workers preservam `derivatives/extracted/transcripts/previews` conforme função |
| `REQUIRE_DEDICATED_MOUNT` | bool | Produção | `true` | Segurança | Falha `bucketows-init` se o diretório raiz não for montagem dedicada |
| `EXPECTED_STORAGE_ID` | string | Produção | *(vazio)* | Segurança | ID obrigatório que deve coincidir com `BUCKETOWS_STORAGE_ID` em `.bucketows-storage-identity` |
| `MIN_FREE_SPACE_MB` | int | Não | `2048` | Segurança | Espaço livre mínimo exigido no volume persistente durante `bucketows-init` |
| `CLAMAV_HOST` | host | Sim | `bucketows-clamav` | Interna | Host do daemon ClamAV |
| `CLAMAV_PORT` | int | Sim | `3310` | Interna | Porta TCP do ClamAV (`INSTREAM`) |
| `CLAMAV_REQUIRED` | bool | Sim | `true` | Segurança | Se `true`, falha/indisponibilidade mantém arquivo em quarentena |
| `FRESHCLAM_CHECKS` | int | Não | `4` | Operacional | Frequência diária de atualização de assinaturas pelo `bucketows-clamav-updater` |
| `WORKER_CONCURRENCY` | int | Não | `1` | Operacional | Concorrência do worker de extração |
| `GPU_CONCURRENCY` | int | Não | `1` | Operacional | Concorrência máxima em GPU (`DEC-025`) |
| `MAX_UPLOAD_SIZE_MB` | int | Não | `2000` | Operacional | Limite máximo de upload por arquivo, em MiB (`1`..`2000`); fonte canônica para API, worker, transcriber, frontend e configuração compatível do ClamAV |
| `CLAMAV_MAX_STREAM_BYTES` | int | Não | `2097152000` | Operacional | Limite de transmissão ao `clamd` via `INSTREAM`; nunca excede o teto interno de 2 GiB do ClamAV |
| `CLAMAV_TIMEOUT_SECONDS` | int | Não | `600` | Operacional | Timeout de leitura/transmissão/análise do cliente ClamAV; timeout também é fail-closed |
| `CLAMAV_CONNECT_TIMEOUT_SECONDS` | int | Não | `10` | Operacional | Timeout de conexão TCP com o `clamd` |
| `MAX_CONCURRENT_UPLOADS` | int | Não | `2` | Operacional | Limite por processo de uploads em streaming simultâneos (excedentes recebem `429`) |
| `UPLOAD_QUEUE_TIMEOUT_SECONDS` | int | Não | `30` | Operacional | Tempo máximo de espera por vaga de upload antes de retornar `429` |

## IA Local e Transcrição

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `OLLAMA_BASE_URL` | URL | Sim | `http://bucketows-ollama:11434` | Interna | URL do Ollama local |
| `OLLAMA_API_BASE` | URL | Sim | `http://bucketows-ollama:11434` | Interna | Alias compatível com clientes IA |
| `OLLAMA_CONTEXT_LENGTH` | int | Não | `4096` | Operacional | Janela de contexto padrão dos modelos locais Ollama (`4096` ou `2048` em GPUs compactas) |
| `OLLAMA_FLASH_ATTENTION` | enum | Não | `0` | Operacional | Flash Attention no Ollama (`0` no perfil CPU, `1` recomendado no perfil NVIDIA GPU) |
| `NVIDIA_GPU_COUNT` | int | Não | `1` | Operacional | Quantidade de GPUs NVIDIA reservadas para `bucketows-ollama` no perfil NVIDIA |
| `DEFAULT_CHAT_MODEL` | string | Não | `gemma4:e2b-it-qat` | Operacional | Modelo padrão de chat local |
| `DEFAULT_EMBEDDING_MODEL` | string | Não | `embeddinggemma` | Operacional | Modelo padrão de embeddings |
| `OLLAMA_EXTRA_MODELS` | string | Não | *(vazio)* | Operacional | Modelos Ollama extras para pull automático em `bucketows-model-init` |
| `AUTO_PREPARE_MODELS` | bool | Não | `true` | Operacional | Habilita preparo automático de modelos Ollama e Whisper no startup |
| `OLLAMA_ALLOW_MODEL_DOWNLOAD` | bool | Não | `true` | Operacional | Permite pull automático no `bucketows-model-init` |
| `WHISPER_ALLOW_MODEL_DOWNLOAD` | bool | Não | `true` | Operacional | Permite download em staging de pesos Whisper no `bucketows-whisper-init` |
| `PREPARE_MODELS_STRICT` | bool | Não | `false` | Operacional | Se `true`, aborta startup se download automático falhar após retries |
| `MODEL_PREP_RETRIES` | int | Não | `3` | Operacional | Número de tentativas em `bucketows-model-init` e `bucketows-whisper-init` |
| `WHISPER_MODEL` | string | Não | `small` | Operacional | Modelo Faster Whisper (preparado por staging atômico com `.model_meta.json` e `SHA256SUMS` local pós-download) |
| `WHISPER_MODEL_REVISION` | string | Não | *(fixado por modelo)* | Segurança | Revisão HuggingFace opcional para sobrescrever o commit fixado (`tiny`, `base`, `small`) em `prepare-whisper-model` |
| `WHISPER_DEVICE` | enum | Não | `cpu` | Operacional | `cpu` (padrão homologado) ou `cuda` (experimental — exige `WHISPER_ALLOW_EXPERIMENTAL_GPU=true`) |
| `WHISPER_ALLOW_EXPERIMENTAL_GPU` | bool | Não | `false` | Operacional | Opt-in explícito para transcrição Whisper em GPU (`cuda`); desabilitado por padrão até validação em hardware NVIDIA T1000 |
| `WHISPER_COMPUTE_TYPE` | string | Não | `int8` | Operacional | Precisão numérica do Faster Whisper |
| `WHISPER_MODEL_PATH` | caminho | Não | `/models/whisper` | Interna | Diretório persistente dos pesos Whisper |

## Privacidade, Comunicação Externa e Google OIDC

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `ALLOW_EXTERNAL_AI` | bool | Sim | `false` | Segurança | Provedores externos desligados por padrão |
| `ALLOW_PUBLIC_REGISTRATION` | bool | Sim | `false` | Segurança | Impede autocadastro público |
| `ALLOW_EXTERNAL_TELEMETRY` | bool | Sim | `false` | Segurança | Desativa telemetria e checagens automáticas externas |
| `ENABLE_LEGACY_UNSCOPED_ROUTERS` | bool | Sim | `false` | Segurança | Mantém routers legados do Open Notebook desabilitados em runtime |
| `EGRESS_PROXY_URL` | URL | Sim | `http://bucketows-egress:8080` | Interna | Gateway de saída auditado (alias legado) |
| `EGRESS_GATEWAY_URL` | URL | Sim | `http://bucketows-egress:8080` | Interna | URL oficial do gateway controlado `bucketows-egress` |
| `EGRESS_SHARED_TOKEN` | segredo | Produção | *(vazio)* | Confidencial | Token interno autenticado entre `api` e `bucketows-egress` |
| `EGRESS_ALLOWED_DOMAINS` | string | Não | *(vazio)* | Privacidade | Lista CSV de domínios permitidos no egresso quando `ALLOW_EXTERNAL_AI=true` |
| `GOOGLE_AUTH_ENABLED` | bool | Não | `false` | Segurança | Habilita login OIDC Google |
| `GOOGLE_CLIENT_ID` | string | Se Google | *(vazio)* | Restrita | Client ID OAuth 2.0 |
| `GOOGLE_CLIENT_SECRET` | segredo | Se Google | *(vazio)* | Confidencial | Client Secret OAuth 2.0 |

## Backup (`Restic`)

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `BACKUP_ENABLED` | bool | Não | `false` | Operacional | Ativa rotina automatizada de backup |
| `BACKUP_INTERVAL_HOURS` | int | Não | `24` | Operacional | Intervalo entre execuções agendadas em `bucketows-backup` |
| `BACKUP_MAX_AGE_HOURS` | int | Não | `36` | Segurança | Idade máxima permitida do último snapshot bem-sucedido antes de alerta operacional |
| `BACKUP_REQUIRE_QUIESCE` | bool | Não | `true` | Segurança | Exige trava exclusiva `backup_lock` na API antes de exportar o banco |
| `RESTIC_REPOSITORY` | URI | Se Backup | *(vazio)* | Restrita | Repositório destino criptografado |
| `RESTIC_PASSWORD` | segredo | Se Backup | *(vazio)* | Confidencial | Chave do repositório Restic (armazenar separadamente) |
