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
| `WEB_PORT` | int | Não | `3000` | Desenvolvimento | Porta local do `bucketows-web` |
| `API_PORT` | int | Não | `5055` | Desenvolvimento | Porta local do `bucketows-api` |

## Banco de Dados (`SurrealDB v2`)

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `SURREAL_URL` | URI | Sim | `ws://bucketows-db:8000/rpc` | Interna | Endpoint WebSocket RPC do SurrealDB |
| `SURREAL_NAMESPACE` | string | Sim | `bucketows` | Interna | Namespace lógico no banco |
| `SURREAL_DATABASE` | string | Sim | `bucketows` | Interna | Database lógico no banco |
| `SURREAL_USER` | string | Sim | `bucketows_app` | Restrita | Usuário de runtime com menor privilégio |
| `SURREAL_PASSWORD` | segredo | Sim | *(vazio)* | Confidencial | Senha do usuário de runtime |
| `SURREAL_PORT` | int | Não | `8000` | Desenvolvimento | Porta local opcional em testes/dev |

## Autenticação, Segredos e Criptografia

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `APP_SECRET` | hex 64+ | Sim | *(vazio)* | Confidencial | Segredo mestre de aplicação |
| `SESSION_SECRET` | hex 64+ | Sim | *(vazio)* | Confidencial | Segredo para assinatura/derivação de sessões |
| `OPEN_NOTEBOOK_ENCRYPTION_KEY` | hex/string | Sim | *(vazio)* | Confidencial | Chave para AES-256-GCM de credenciais em repouso |
| `SECRET_PROVIDER` | enum | Não | `environment` | Operacional | `environment`, `docker_secrets` ou `openbao` |
| `OPENBAO_ADDR` | URL | Se OpenBao | *(vazio)* | Restrita | Endereço do servidor OpenBao |
| `OPENBAO_ROLE_ID` | string | Se OpenBao | *(vazio)* | Confidencial | AppRole ID no OpenBao |
| `OPENBAO_SECRET_ID` | segredo | Se OpenBao | *(vazio)* | Confidencial | AppRole Secret ID no OpenBao |

## Armazenamento, Quarentena e Workers

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `STORAGE_ROOT` | caminho | Sim | `/data/vault` | Interna | Caminho montado dentro dos containers |
| `STORAGE_HOST_ROOT` | caminho | Produção | `/mnt/storage-dockers/SISTEMAS/bucketows` | Operacional | Raiz persistente obrigatória no servidor (`DEC-043`) |
| `CLAMAV_HOST` | host | Sim | `bucketows-clamav` | Interna | Host do daemon ClamAV |
| `CLAMAV_PORT` | int | Sim | `3310` | Interna | Porta TCP do ClamAV (`INSTREAM`) |
| `CLAMAV_REQUIRED` | bool | Sim | `true` | Segurança | Se `true`, falha/indisponibilidade mantém arquivo em quarentena |
| `WORKER_CONCURRENCY` | int | Não | `1` | Operacional | Concorrência do worker de extração |
| `GPU_CONCURRENCY` | int | Não | `1` | Operacional | Concorrência máxima em GPU (`DEC-025`) |
| `MAX_UPLOAD_SIZE_MB` | int | Não | `500` | Operacional | Limite máximo de upload por arquivo |

## IA Local e Transcrição

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `OLLAMA_BASE_URL` | URL | Sim | `http://bucketows-ollama:11434` | Interna | URL do Ollama local |
| `OLLAMA_API_BASE` | URL | Sim | `http://bucketows-ollama:11434` | Interna | Alias compatível com clientes IA |
| `DEFAULT_CHAT_MODEL` | string | Não | `gemma4:e2b-it-qat` | Operacional | Modelo padrão de chat local |
| `DEFAULT_EMBEDDING_MODEL` | string | Não | `embeddinggemma` | Operacional | Modelo padrão de embeddings |
| `WHISPER_MODEL` | string | Não | `small` | Operacional | Modelo Faster Whisper |
| `WHISPER_DEVICE` | enum | Não | `cpu` | Operacional | `cpu` ou `cuda` (CPU por padrão) |
| `WHISPER_COMPUTE_TYPE` | string | Não | `int8` | Operacional | Precisão numérica do Faster Whisper |
| `WHISPER_MODEL_PATH` | caminho | Não | `/models/whisper` | Interna | Diretório persistente dos pesos Whisper |

## Privacidade, Comunicação Externa e Google OIDC

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `ALLOW_EXTERNAL_AI` | bool | Sim | `false` | Segurança | Provedores externos desligados por padrão |
| `ALLOW_PUBLIC_REGISTRATION` | bool | Sim | `false` | Segurança | Impede autocadastro público |
| `ALLOW_EXTERNAL_TELEMETRY` | bool | Sim | `false` | Segurança | Desativa telemetria e checagens automáticas externas |
| `EGRESS_PROXY_URL` | URL | Sim | `http://bucketows-egress:8080` | Interna | Gateway de saída auditado |
| `GOOGLE_AUTH_ENABLED` | bool | Não | `false` | Segurança | Habilita login OIDC Google |
| `GOOGLE_CLIENT_ID` | string | Se Google | *(vazio)* | Restrita | Client ID OAuth 2.0 |
| `GOOGLE_CLIENT_SECRET` | segredo | Se Google | *(vazio)* | Confidencial | Client Secret OAuth 2.0 |

## Backup (`Restic`)

| Variável | Tipo | Obrigatória | Padrão | Classificação | Descrição |
|---|---|---|---|---|---|
| `BACKUP_ENABLED` | bool | Não | `false` | Operacional | Ativa rotina automatizada de backup |
| `RESTIC_REPOSITORY` | URI | Se Backup | *(vazio)* | Restrita | Repositório destino criptografado |
| `RESTIC_PASSWORD` | segredo | Se Backup | *(vazio)* | Confidencial | Chave do repositório Restic (armazenar separadamente) |
