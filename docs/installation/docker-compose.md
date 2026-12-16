# Implantação em Produção com Docker Engine + Docker Compose

> **Método Principal Oficial:** o BucketOWS é implantado diretamente via **Docker Engine + Docker Compose** usando [`deploy/compose.production.yml`](../../deploy/compose.production.yml), sem exigir Coolify, Portainer ou Kubernetes.

## 1. Visão Geral da Stack (`14` Serviços)

- **Inicializadores one-shot (`Exited 0`):** `bucketows-init`, `bucketows-model-init`, `bucketows-whisper-init`, `bucketows-db-migrate`.
- **Serviços permanentes (`healthy`):** `bucketows-db` (SurrealDB `v2.7.0` RocksDB em UID `10001`), `bucketows-clamav-updater`, `bucketows-clamav`, `bucketows-ollama`, `bucketows-api`, `bucketows-web` (Next.js `16` standalone, porta `3010`), `bucketows-worker`, `bucketows-transcriber`, `bucketows-egress` e `bucketows-backup`.

Todos os inicializadores são autocontidos (embutem seus scripts nas imagens via `COPY`), respeitam execução não-root nos containers consumidores e isolam dados por redes Docker `internal: true`.

## 2. Pré-requisitos no Servidor

- Docker Engine `24+` com plugin **`docker compose` `>= 2.24.0`** (obrigatório para suporte a tags YAML `!reset` e `!override`).
- Diretório dedicado persistente configurado em `STORAGE_HOST_ROOT` (ex.: `/srv/bucketows/storage`).
- Proxy reverso HTTPS externo encaminhando **apenas** para `bucketows-web:3010` ([Reverse Proxy](reverse-proxy.md)).
- Opcional para perfil GPU: NVIDIA Container Toolkit ([Perfil NVIDIA GPU](nvidia.md)).

## 3. Instalação Nova (Passo a Passo)

1. **Verificar montagem dedicada e inicializar identidade exclusiva** (nunca sobrescreva identidade existente — veja [Armazenamento](storage.md)):
   ```bash
   sudo mkdir -p /srv/bucketows/storage
   findmnt -T /srv/bucketows/storage
   sudo chown "$(id -u)":"$(id -g)" /srv/bucketows/storage && sudo chmod 750 /srv/bucketows/storage
   uv run python scripts/setup/cli.py storage \
     --storage-root /srv/bucketows/storage --init-identity --require-dedicated-mount --authorize
   STORAGE_ID="$(grep -m1 '^BUCKETOWS_STORAGE_ID=' /srv/bucketows/storage/.bucketows-storage-identity | cut -d= -f2)"
   ```
   *(Após o 1º boot, `bucketows-init` aplica `10001:10001`/`1000:1000` nos subdiretórios; mantenha o operador com leitura em `.bucketows-storage-identity` — ou execute o `preflight --validation-scope local-host` com `sudo` — para que futuras checagens leiam a sentinela sem erro de permissão.)*
2. **Gerar `deploy/private/.env` e os `11` segredos independentes** (ou manualmente via [Segredos](secrets.md)):
   ```bash
   # Perfil CPU:
   uv run python scripts/setup/cli.py generate \
     --adapter compose --target production --hardware cpu --mode new \
     --base-url https://bucket.example.com \
     --storage-root /srv/bucketows/storage \
     --expected-storage-id "$STORAGE_ID" \
     --output deploy/private/.env

   # Ou Perfil NVIDIA GPU:
   uv run python scripts/setup/cli.py generate \
     --adapter compose --target production --hardware nvidia --mode new \
     --base-url https://bucket.example.com \
     --storage-root /srv/bucketows/storage \
     --expected-storage-id "$STORAGE_ID" \
     --output deploy/private/.env
   ```
3. **Executar preflight antes de subir:**
   - Na estação administrativa ou CI (`--validation-scope configuration`): valida schema, regras, segredos e Compose sem tocar o disco local.
   - No servidor de destino (`--validation-scope local-host`): comprova diretório físico, mountpoint, leitura da identidade, permissões, espaço livre, Docker Engine local e (quando NVIDIA) GPU:
   ```bash
   # Na estação administrativa:
   uv run python scripts/setup/cli.py preflight --env-file deploy/private/.env --target production --hardware cpu --validation-scope configuration --check-docker-config

   # No servidor Linux destino (CPU — retorna código 3 se host não estiver pronto):
   uv run python scripts/setup/cli.py preflight --env-file deploy/private/.env --target production --hardware cpu --validation-scope local-host --require-host-ready --check-docker-config

   # No servidor Linux destino (NVIDIA):
   uv run python scripts/setup/cli.py preflight --env-file deploy/private/.env --target production --hardware nvidia --validation-scope local-host --require-host-ready --check-docker-config
   ```
4. **Subir a stack com `--env-file` e `-p bucketows-prod` explícitos (mantendo exatamente o mesmo contexto em `ps`/`logs`/`down`):**
   ```bash
   # Perfil CPU (proxy reverso em rede Docker):
   docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d --build

   # Perfil CPU com proxy reverso no próprio host Linux (publica estritamente 127.0.0.1:3010):
   docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml -f deploy/compose.production.localhost.yml up -d --build

   # Perfil NVIDIA GPU (proxy em rede Docker):
   docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.nvidia.yml up -d --build

   # Perfil NVIDIA GPU com proxy reverso no próprio host Linux (publica estritamente 127.0.0.1:3010):
   docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.nvidia.yml -f deploy/compose.production.localhost.yml up -d --build
   ```
5. **Verificar inicializadores e saúde dos serviços:**
   ```bash
   docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml ps -a
   ```
   Confirme que os `4` inicializadores terminaram com código `0` e os `10` serviços permanentes estão `healthy`.
6. **Concluir o primeiro acesso:** acesse `https://seu-dominio/login` e crie o 1º Superadministrador informando o `BOOTSTRAP_TOKEN`.

## 4. Atualização Segura Entre Versões (`14` Etapas) e Recuperação

1. Identifique a versão atual instalada (`git describe --tags --always` e versão em `/api/config`).
2. Consulte as notas da release em [`CHANGELOG.md`](../../CHANGELOG.md).
3. Verifique compatibilidade de migrations SurrealDB (`open_notebook/database/migrations/`).
4. Execute e confirme um backup Restic íntegro antes de qualquer mudança ([Backup e Restore](../BACKUP-RESTORE.md)).
5. Preserve integralmente `deploy/private/.env`.
6. Preserve os `11` segredos existentes (nunca rotacione `OPEN_NOTEBOOK_ENCRYPTION_KEY` ou `RESTIC_PASSWORD` sem plano de rotação).
7. Preserve `.bucketows-storage-identity` em `STORAGE_HOST_ROOT`.
8. Incorpore eventuais novas variáveis preservando todos os segredos atuais:
   ```bash
   uv run python scripts/setup/cli.py generate --adapter compose --target production --hardware cpu --mode update --config-file deploy/private/.env --output deploy/private/.env --force
   ```
9. Revise o plano de mudanças exibido (segredos preservados vs. variáveis adicionadas).
10. Execute preflight completo no servidor destino (`--validation-scope local-host --require-host-ready --check-docker-config`).
11. Atualize imagens e suba com o mesmo projeto e perfil (`docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d --build`).
12. Confirme execução limpa de `bucketows-db-migrate` (`Exited 0`) e saúde dos `10` serviços permanentes.
13. Verifique login, consulta RAG e upload sintético na interface web.
14. **Rollback:** diferencie rollback de **código/imagem** (reverter checkout + reconstruir imagens, somente quando não houver migration incompatível), rollback de **configuração** (restaurar backup de `.env` sem perder chaves) e restauração de **dados** (restore Restic em stack isolada antes de promover). **Nunca** assuma downgrade simples após migrations destrutivas sem snapshot restaurável.

- **Recuperação de instalação interrompida:** **nunca** apague `STORAGE_HOST_ROOT` nem use `chmod 777`. Corrija o parâmetro ausente com `--mode recover --config-file deploy/private/.env --output deploy/private/.env --force` e execute novamente `docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d --build` — `bucketows-init` normalizará permissões (`10001:10001` e `1000:1000`) preservando os dados existentes.
