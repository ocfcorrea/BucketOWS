# Exposição da Aplicação, Proxy Reverso e HTTPS

> **Regra de Fronteira (`DEC-035`):** Publique **exclusivamente** `bucketows-web` (porta interna configurável via `WEB_PORT`, padrão `3010`). **Nunca** exponha portas diretas do SurrealDB (`8000`), da API (`5055`), do Ollama (`11434`) ou do ClamAV (`3310`).

## 1. Variáveis de Rede e Proxy

| Variável | Função e Política Segura |
|---|---|
| `APP_BASE_URL` | URL pública HTTPS completa (ex.: `https://bucket.example.com`) |
| `WEB_PORT` | Porta HTTP interna de `bucketows-web` (padrão `3010`) |
| `COOKIE_SECURE` | `true` obrigatório em produção HTTPS (nunca desligar em produção real) |
| `TRUSTED_PROXY_IPS` | CIDR/IP exato do proxy reverso externo (nunca usar `*` nem `0.0.0.0/0`) |
| `TRUSTED_PROXY_HOSTS` | Nomes DNS internos confiáveis na `bucketows-edge-net` (padrão `bucketows-web`) |
| `MAX_UPLOAD_SIZE_MB` | Limite de upload por arquivo em MiB (`1`..`2000`, padrão `2000` MiB); o corpo HTTP máximo inclui `+4 MiB` de overhead, então alinhe o proxy reverso para `2004 MiB` |

## 2. Exemplos por Proxy Reverso Externo

- **Proxy no mesmo host Linux:** utilize [`deploy/compose.production.localhost.yml`](../../deploy/compose.production.localhost.yml) vinculando estritamente `127.0.0.1:3010` com comando completo:
  ```bash
  # CPU:
  docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml -f deploy/compose.production.localhost.yml up -d --build
  # Ou NVIDIA:
  docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.nvidia.yml -f deploy/compose.production.localhost.yml up -d --build
  ```
- **Proxy em outro container Docker:** **não** presuma que o nome lógico no YAML (`bucketows-public-net`) é o nome físico no Docker Engine (o Compose prefixa com o nome do projeto, ex.: `bucketows-prod_bucketows-public-net`). Identifique a rede física exata antes de conectar apenas o container do proxy reverso:
  ```bash
  docker network ls --filter name=bucketows-public-net
  ```
  Nunca conecte o proxy reverso às redes internas (`bucketows-edge-net`, `bucketows-db-net`, `bucketows-ai-net`, `bucketows-scan-net`, `bucketows-egress-net`).

### Caddy (TLS Automático ou Certificado Interno)
```caddyfile
bucket.example.com {
    reverse_proxy 127.0.0.1:3010 {
        flush_interval -1
    }
    request_body {
        max_size 2004MB
    }
}
```

### Nginx (Streaming SSE + Upload 2000 MiB)
```nginx
server {
    listen 443 ssl http2;
    server_name bucket.example.com;
    client_max_body_size 2004m;

    location / {
        proxy_pass http://127.0.0.1:3010;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### Traefik (Labels no Proxy ou Dynamic File Provider)
Encaminhe requisições HTTPS do roteador público para `http://bucketows-web:3010` (ou `http://127.0.0.1:3010`) garantindo headers `X-Forwarded-For` e `X-Forwarded-Proto: https`, sem buffering nas rotas SSE `/api/v1/chats/execute/stream` e no upload em streaming `/api/v1/documents/upload`, com limite de corpo compatível com `2004 MiB` (`MAX_UPLOAD_SIZE_MB` padrão `2000` + `4 MiB` de overhead).

## 3. Coolify vs. Avaliação Local

- **Coolify (opcional):** o proxy Traefik gerenciado pelo Coolify deve publicar apenas `bucketows-web` apontando para a porta `3010`, mantendo *Connect to Predefined Network* desligado nos serviços internos.
- **Avaliação local controlada (`localhost` HTTP):** use `deploy/compose.development.yml` (ou `--allow-http-base-url` em laboratório) com `COOKIE_SECURE=false` estritamente em `127.0.0.1`. Nunca implante em rede compartilhada/produção com `COOKIE_SECURE=false`.
