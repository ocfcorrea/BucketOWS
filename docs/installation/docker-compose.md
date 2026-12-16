# Implantação em Produção com Docker Engine + Docker Compose

> **Método Principal Oficial:** o BucketOWS é implantado diretamente via **Docker Engine + Docker Compose** usando [`deploy/compose.production.yml`](../../deploy/compose.production.yml), sem exigir Coolify, Portainer ou Kubernetes.

## 1. Visão Geral da Stack (`14` Serviços)

- **Inicializadores one-shot (`Exited 0`):** `bucketows-init`, `bucketows-model-init`, `bucketows-whisper-init`, `bucketows-db-migrate`.
- **Serviços permanentes (`healthy`):** `bucketows-db` (SurrealDB `v2.7.0` RocksDB em UID `10001`), `bucketows-clamav-updater`, `bucketows-clamav`, `bucketows-ollama`, `bucketows-api`, `bucketows-web` (Next.js `16` standalone, porta `3010`), `bucketows-worker`, `bucketows-transcriber`, `bucketows-egress` e `bucketows-backup`.

Todos os inicializadores são autocontidos (embutem seus scripts nas imagens via `COPY`), respeitam execução não-root nos containers consumidores e isolam dados por redes Docker `internal: true`.

## 2. Pré-requisitos no Servidor

- Docker Engine `24+` com plugin `docker compose` v2+.
- Diretório dedicado persistente configurado em `STORAGE_HOST_ROOT` (ex.: `/srv/bucketows/storage`).
- Proxy reverso HTTPS externo encaminhando **apenas** para `bucketows-web:3010` ([Reverse Proxy](reverse-proxy.md)).
- Opcional para perfil GPU: NVIDIA Container Toolkit ([Perfil NVIDIA GPU](nvidia.md)).

## 3. Instalação Nova (Passo a Passo)

1. **Preparar armazenamento e identidade física** (veja detalhes em [Armazenamento](storage.md)):
   ```bash
   sudo mkdir -p /srv/bucketows/storage
   STORAGE_ID="bucketows-prod-$(openssl rand -hex 8)"
   printf 'BUCKETOWS_STORAGE_ID=%s\nCREATED_AT=%s\n' "$STORAGE_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
     | sudo tee /srv/bucketows/storage/.bucketows-storage-identity >/dev/null
   sudo chmod 640 /srv/bucketows/storage/.bucketows-storage-identity
   ```
2. **Gerar `.env` e os `11` segredos independentes** (na estação administrativa ou servidor com `uv`/Python, ou manualmente via [Segredos](secrets.md)):
   ```bash
   uv run python scripts/setup/cli.py generate \
     --adapter compose --target production --hardware cpu --mode new \
     --base-url https://bucket.example.com \
     --storage-root /srv/bucketows/storage \
     --expected-storage-id "$STORAGE_ID" \
     --output .env
   ```
3. **Executar preflight antes de subir:**
   ```bash
   uv run python scripts/setup/cli.py preflight --env-file .env --target production --hardware cpu --check-docker-config
   ```
4. **Subir a stack com `--env-file` explícito:**
   ```bash
   # Perfil CPU (padrão sem GPU):
   docker compose --env-file .env -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d --build

   # Perfil NVIDIA GPU:
   docker compose --env-file .env -f deploy/compose.production.yml -f deploy/compose.production.nvidia.yml up -d --build
   ```
5. **Verificar inicializadores e saúde dos serviços:**
   ```bash
   docker compose --env-file .env -f deploy/compose.production.yml ps -a
   ```
   Confirme que os `4` inicializadores terminaram com código `0` e os `10` serviços permanentes estão `healthy`.
6. **Concluir o primeiro acesso:** acesse `https://seu-dominio/login` e crie o 1º Superadministrador informando o `BOOTSTRAP_TOKEN`.

## 4. Atualização e Recuperação

- **Atualização:** utilize `--mode update --config-file .env --output .env` no `scripts/setup/cli.py generate` para incorporar eventuais novas variáveis preservando integralmente os `11` segredos existentes.
- **Recuperação de instalação interrompida:** **nunca** apague `STORAGE_HOST_ROOT` nem use `chmod 777`. Corrija o parâmetro ausente no `.env` (`--mode recover --config-file .env`) e execute novamente `docker compose --env-file .env -f deploy/compose.production.yml ... up -d --build` — `bucketows-init` normalizará permissões (`10001:10001` e `1000:1000`) preservando dados gravados.
