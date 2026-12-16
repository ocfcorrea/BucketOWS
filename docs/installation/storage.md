# Preparação do Armazenamento Persistente

> **Princípio (`RELEASE-003`):** Em produção (`REQUIRE_DEDICATED_MOUNT=true`), o inicializador `bucketows-init` falha de forma segura caso `STORAGE_HOST_ROOT` não esteja montado em volume/partição própria ou caso o identificador físico não coincida com `EXPECTED_STORAGE_ID`.

## 1. Escolha e Verificação da Montagem no Linux

Utilize qualquer diretório dedicado montado em partição/disco separado da raiz `/` do sistema operacional (ex.: `/srv/bucketows/storage`, `/var/lib/bucketows` ou outro volume montado):

```bash
# Confirmar ponto de montagem dedicado (não deve apontar para '/') e espaço livre
findmnt -T /srv/bucketows/storage
df -h /srv/bucketows/storage
```

> **Importante:** Uma montagem distinta de `/` no `mountinfo` ou `findmnt` **não comprova isoladamente** que o disco físico esperado está montado (ex.: uma subpasta tmpfs/overlay ou outro volume montado no mesmo caminho). A validação física completa exige sempre a combinação **mountpoint dedicado + `.bucketows-storage-identity` íntegro + `EXPECTED_STORAGE_ID` correspondente + espaço livre suficiente**, verificáveis no servidor destino via `uv run python scripts/setup/cli.py preflight --env-file .env --validation-scope local-host`.

- **Espaço mínimo configurado por padrão:** `MIN_FREE_SPACE_MB=1024` no Compose (`2048` MB recomendado para 1º boot + modelos).
- **Dimensionamento típico:** reserve ao menos `10–25 GB` livres para imagens/modelos Ollama (`gemma4:e2b-it-qat`, `embeddinggemma`), Faster Whisper (`small`), base ClamAV, RocksDB do SurrealDB e cofre de documentos.

## 2. Criar Identidade Física do Armazenamento (Operação Única)

Crie o arquivo `.bucketows-storage-identity` no disco montado **antes do primeiro `docker compose up`** (o `bucketows-init` nunca cria este arquivo automaticamente para não mascarar disco desmontado):

```bash
sudo mkdir -p /srv/bucketows/storage
STORAGE_ID="bucketows-prod-$(openssl rand -hex 8)"
printf 'BUCKETOWS_STORAGE_ID=%s\nCREATED_AT=%s\n' "$STORAGE_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  | sudo tee /srv/bucketows/storage/.bucketows-storage-identity >/dev/null
sudo chmod 640 /srv/bucketows/storage/.bucketows-storage-identity
echo "Configure no .env: STORAGE_HOST_ROOT=/srv/bucketows/storage e EXPECTED_STORAGE_ID=$STORAGE_ID"
```

Ou via CLI do assistente no host destino (apenas mediante `--authorize` explícito; utiliza criação exclusiva e nunca sobrescreve uma identidade já existente, mesmo vazia ou inválida):

```bash
uv run python scripts/setup/cli.py storage --storage-root /srv/bucketows/storage --init-identity --authorize --min-free-space-mb 2048
```

Estados possíveis auditados por `inspect_storage` e `bucketows-init`:
- `valid`: arquivo regular (sem symlink/hardlink), `BUCKETOWS_STORAGE_ID` único e igual a `EXPECTED_STORAGE_ID`.
- `missing` / `empty` / `invalid` / `divergent` / `duplicate` / `symlink` / `inaccessible`: falham fechado sem criação automática nem substituição silenciosa.

## 3. Permissões, Redeploys e Recuperação

- **Preservação em redeploys:** nunca recrie `.bucketows-storage-identity` nem apague subdiretórios (`database/`, `vault/`, `backups/`, `models/`, `clamav/`) durante atualizações; altere apenas código/imagens.
- **Execução não-root:** `bucketows-init` aplica `10001:10001` e modo `750` nos diretórios de dados/Vault/Whisper/OCR/Backups e `1000:1000` modo `750` em `clamav/`, validando leitura e escrita reais via `su` dentro dos diretórios-alvo (`FIX-09`).
- **Recuperação de deploy interrompido:** se diretórios parciais tiverem sido criados como `root:root`, mantenha os arquivos existentes (sem `chmod 777`) e execute novamente o `bucketows-init` com o comando completo do seu perfil (`docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d`).

## 4. Modalidades de Avaliação Local (Sem Disco Dedicado)

Em estações de teste ou avaliação local que não disponham de segunda partição montada, defina explicitamente `REQUIRE_DEDICATED_MOUNT=false` (ou utilize [`deploy/compose.development.yml`](../../deploy/compose.development.yml)). **Não** utilize `REQUIRE_DEDICATED_MOUNT=false` em produção definitiva com dados reais.
