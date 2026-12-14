# Redes e Isolamento — BucketOWS

## Redes Docker

### Redes Externas Persistentes (Infraestrutura)
- `bucketows-db-net` (`internal: true`): Isola `bucketows-db`, `bucketows-api`, `bucketows-worker`, `bucketows-transcriber`, `bucketows-backup`.
- `bucketows-ai-net` (`internal: true`): Isola `bucketows-ollama`, `bucketows-api`, `bucketows-worker`, `bucketows-transcriber`.
- `bucketows-scan-net` (`internal: true`): Isola `bucketows-clamav`, `bucketows-worker`, `bucketows-api`.

### Redes Definidas no Compose da Aplicação
- `bucketows-edge-net`: Apenas `bucketows-web` (ligado ao proxy reverso do Coolify) e `bucketows-api`.
- `bucketows-egress-net`: Liga `bucketows-api` ao `bucketows-egress`, sendo `bucketows-egress` o único ponto controlado com saída externa (e `bucketows-clamav` / `bucketows-backup` apenas quando atualizações/backups externos forem habilitados).

## Regras Invioláveis

- `bucketows-web` **nunca** entra em `bucketows-db-net`, `bucketows-ai-net` ou `bucketows-scan-net`.
- `bucketows-db`, `bucketows-ollama` e `bucketows-transcriber` **não possuem** rota para a internet.
- Não ativar *Connect to Predefined Network* no Coolify indiscriminadamente nos serviços internos.
