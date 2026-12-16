# Troubleshooting de Instalação e Operação — BucketOWS

## 1. `bucketows-db` falha com `Permission denied` em `/mydata/bucketows.db`
- **Causa provável:** inicialização anterior sem executar `bucketows-init` ou bind mount manual incorreto.
- **Correção:** não use `chmod 777`. Garanta imagem reconstruída com `docker compose ... build --no-cache bucketows-init` e execute `up -d` para que `bucketows-init` aplique `10001:10001` e modo `750`. Em hosts Rocky Linux / RHEL com SELinux ativo, confirme que o rótulo do diretório raiz permite montagem pelo container.

## 2. `bucketows-init` falha com `Identidade do armazenamento divergente` ou ausente
- **Causa:** `.bucketows-storage-identity` ausente no diretório montado ou `EXPECTED_STORAGE_ID` diferente no `.env`.
- **Correção:** execute `uv run python scripts/setup/cli.py storage --storage-root <CAMINHO>` para inspecionar e alinhe `EXPECTED_STORAGE_ID`. Se estiver avaliando localmente sem disco dedicado, utilize `REQUIRE_DEDICATED_MOUNT=false`.

## 3. `bucketows-model-init` ou `bucketows-whisper-init` encerra em ~130 ms sem logs
- **Causa:** uso de um Compose antigo com bind mount relativo de script inexistente no host (substituído pelo daemon Docker por diretório vazio `root:root`).
- **Correção:** atualize para [`deploy/compose.production.yml`](../../deploy/compose.production.yml) (ou [`deploy/compose.coolify.yml`](../../deploy/compose.coolify.yml) atualizado) e reconstrua sem cache; `scripts/validate_compose.py` bloqueia bind mounts relativos de scripts.

## 4. `bucketows-whisper-init` falha por modelo legado sem `SHA256SUMS` (`FIX-10`)
- **Comportamento:** desde a correção `FIX-10`, diretórios Whisper sem `SHA256SUMS` não são reutilizados silenciosamente; se `WHISPER_ALLOW_MODEL_DOWNLOAD=true`, o inicializador recupera automaticamente em `.staging-*` preservando o diretório antigo caso haja falha de rede.

## 5. Erro `403` ou IP incorreto no Rate Limit atrás do Proxy Reverso
- Confirme que `TRUSTED_PROXY_IPS` contém o IP/CIDR exato do Traefik/Nginx/Caddy (e `TRUSTED_PROXY_HOSTS=bucketows-web`) e que `APP_BASE_URL` usa o mesmo esquema/host acessado no navegador.
