# Arquitetura do BucketOWS

## Topologia de Serviços (DEC-031)

```mermaid
flowchart TB
    Internet(["Internet / HTTPS"]) --> Proxy["Proxy Reverso HTTPS (Traefik / Nginx / Caddy / Coolify opcional)"]
    Proxy --> Web["bucketows-web (Next.js 16 · :3010)"]
    Web -->|rede web-api| API["bucketows-api (FastAPI /api/v1)"]
    API -->|bucketows-db-net| DB[("bucketows-db (SurrealDB v2)")]
    API -->|bucketows-ai-net| Ollama["bucketows-ollama (Ollama · CPU / NVIDIA GPU)"]
    API -->|bucketows-scan-net| ClamAV["bucketows-clamav (TCP 3310)"]
    API -->|fila persistente| Worker["bucketows-worker (Extração / OCR / Embeddings)"]
    API -->|fila persistente| Transcriber["bucketows-transcriber (FFmpeg + Faster Whisper)"]
    Worker --> DB
    Worker --> Ollama
    Worker --> ClamAV
    Transcriber --> DB
    Backup["bucketows-backup (Restic 3-2-1)"] --> DB
    API -->|somente se EgressPolicyGuard aprovar| Egress["bucketows-egress (Allowlist + DLP + Anti-SSRF)"]
    Egress -.->|desabilitado por padrão| Ext(["Provedores Externos"])
```

## Separação de Responsabilidades

- **`bucketows-web`:** Interface React/Next.js em `pt-BR`. Não acessa banco, disco do vault, Ollama nem segredos de provedores. Autenticação via cookie `HttpOnly` encaminhado à API.
- **`bucketows-api`:** Ponto único de controle de acesso (`AuthN` + `AuthZ`/PDP), CRUD de bibliotecas/diretórios/documentos, upload para quarentena, orquestração RAG isolada, chat persistido no SurrealDB, `EgressPolicyGuard`, auditoria e `/api/v1`.
- **`bucketows-worker`:** Consome fila persistente no SurrealDB; executa verificação pós-quarentena, extração (PDF/EPUB/MOBI/DOCX/HTML/planilhas), OCR, chunking com localização, geração de embeddings e reconciliação.
- **`bucketows-transcriber`:** Consome tarefas de áudio/vídeo, normaliza via FFmpeg, transcreve via Faster Whisper gerando segmentos com timestamps `[HH:MM:SS – HH:MM:SS]`.
- **`bucketows-egress`:** Gateway HTTP controlado para provedores externos e importações autorizadas, aplicando allowlist, verificação TLS, bloqueio de IPs internos/SSRF e registro de auditoria.
- **`bucketows-backup`:** Exportação consistente (`surreal export` + manifesto SHA-256 + vault) e envio criptografado via Restic.

## Fluxo de Dados e Fronteiras de Confiança

1. **Borda (`web` → `api`):** Todo cookie de sessão é validado server-side na API; headers de proxy só são aceitos de proxies confiáveis.
2. **Ingestão de Arquivos:** Upload entra em `vault/quarantine` → validação binária + anti-ZIP bomb → `bucketows-clamav` → movimentação atômica para `vault/originals` com nome UUID/SHA-256.
3. **RAG e IA:** `api` resolve IDs autorizados antes da consulta → recupera trechos → verifica classificação (`Restrita` bloqueia saída externa) → aplica DLP antes de qualquer saída autorizada → valida citações na resposta.
