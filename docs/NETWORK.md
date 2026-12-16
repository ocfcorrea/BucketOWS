# Redes e Isolamento — BucketOWS

## Redes Docker

### Redes Externas Persistentes (Infraestrutura)
- `bucketows-db-net` (`internal: true`): Isola `bucketows-db`, `bucketows-api`, `bucketows-worker`, `bucketows-transcriber`, `bucketows-backup`.
- `bucketows-ai-net` (`internal: true`): Isola `bucketows-ollama`, `bucketows-api`, `bucketows-worker`, `bucketows-transcriber`.
- `bucketows-scan-net` (`internal: true`): Isola `bucketows-clamav`, `bucketows-worker`, `bucketows-api`.

### Redes Definidas no Compose da Aplicação
- `bucketows-edge-net`: Apenas `bucketows-web` (publicado atrás do proxy reverso HTTPS externo) e `bucketows-api`.
- `bucketows-egress-net`: Liga `bucketows-api` ao `bucketows-egress`, sendo `bucketows-egress` o único ponto controlado com saída externa (e `bucketows-clamav` / `bucketows-backup` apenas quando atualizações/backups externos forem habilitados).

## Regras Invioláveis

- `bucketows-web` **nunca** entra em `bucketows-db-net`, `bucketows-ai-net` ou `bucketows-scan-net`, e seu proxy HTTP nega com `403` qualquer requisição externa para `/api/*/internal/*`.
- A comunicação interna entre `bucketows-web` e `bucketows-api` ocorre em HTTP sobre a rede Docker isolada `bucketows-edge-net` (`internal: true`) em host único; risco residual documentado como `R-08` em `docs/RISKS.md`.
- Cabeçalhos `X-Forwarded-For` e `X-Forwarded-Host` só são aceitos quando o peer TCP pertence a CIDRs explícitos configurados em `TRUSTED_PROXY_IPS` (ou nomes resolvidos em `TRUSTED_PROXY_HOSTS`; curinga `*` rejeitado).
- `bucketows-db`, `bucketows-ollama` e `bucketows-transcriber` **não possuem** rota para a internet.
- **`SECRET_PROVIDER=openbao` (`FINAL-05`):** como `bucketows-api`, `bucketows-worker` e `bucketows-transcriber` utilizam apenas redes `internal: true` e o cliente OpenBao não roteia via `bucketows-egress`, a integração com OpenBao **externo** é **experimental / pendente de homologação** nesta topologia; não libere acesso irrestrito à internet na API nem habilite *Connect to Predefined Network*.
- `EGRESS_GATEWAY_URL` e validadores SSRF rejeitam IPs decimais/octais/hexadecimais, loopback, RFC1918, ULA e link-local antes da conexão.
- Em gerenciadores opcionais (como o Coolify), nunca ativar *Connect to Predefined Network* nos serviços internos.
