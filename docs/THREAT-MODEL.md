# Modelagem de Ameaças — BucketOWS

Alinhada ao **OWASP ASVS 5.0 nível 2**, **OWASP Top 10**, **OWASP API Security** e **OWASP RAG/GenAI Security**.

## Ativos Protegidos

1. Conteúdo dos documentos originais, extrações, transcrições e embeddings.
2. Credenciais de usuários (hashes Argon2id), tokens de sessão, segredos TOTP e tokens API.
3. Chaves de criptografia (`APP_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`) e chaves de provedores de IA externos.
4. Logs de auditoria e backups criptografados.
5. Disponibilidade da GPU NVIDIA T1000 (4 GB VRAM) e integridade do SurrealDB/Vault.

## Fronteiras de Confiança

- **F1:** Navegador do usuário ↔ `bucketows-web` (HTTPS via proxy Coolify).
- **F2:** `bucketows-web` ↔ `bucketows-api` (rede interna web-api).
- **F3:** `bucketows-api` / `worker` / `transcriber` ↔ `bucketows-db` (`bucketows-db-net`).
- **F4:** `bucketows-worker` ↔ arquivos não confiáveis em `vault/quarantine` e `bucketows-clamav` (`bucketows-scan-net`).
- **F5:** `bucketows-api` / `worker` ↔ `bucketows-ollama` (`bucketows-ai-net`).
- **F6:** `bucketows-api` ↔ `bucketows-egress` ↔ Internet (bloqueada por padrão).

## Matriz de Ameaças e Controles

| ID | Ameaça / Vetor | Origem | Controle Implementado | Risco Residual |
|---|---|---|---|---|
| T-01 | Bypass de autenticação / acesso anônimo | Externa / Interna | Remoção de fallback sem senha; todas as rotas `/api/v1` exigem sessão ou token válido (exceto `/health` e login). | Baixo |
| T-02 | Roubo de sessão ou XSS via SVG Mermaid / scripts inline | Externa | Sessões em cookie `HttpOnly`, `SameSite=Lax`, `Secure`, CSP com **nonce criptográfico por requisição** (sem `unsafe-inline` em scripts), CSRF vinculado ao `csrf_token` da sessão no servidor e sanitização SVG (`sanitizeMermaidSvg`). | Baixo |
| T-03 | BOLA / IDOR / Escalação administrativa (`system_admin` → `superadmin` ou `service_account`) | Usuário autenticado | PDP obrigatório em todo endpoint; hierarquia administrativa impede recuperação de superiores + *step-up*; `service_account` inicia com zero bibliotecas. | Baixo |
| T-04 | Vazamento cross-tenant via busca vetorial/textual, cache ou `indexing_allowed` | Usuário autenticado | Pré-filtragem obrigatória de `allowed_document_ids`; revalidação ao vivo no cache HIT (`RESTRICTED` / `indexing_allowed`); chave de cache inclui `user_id` e `permission_epoch`. | Baixo |
| T-05 | Vazamento de credenciais de IA entre usuários/requisições | Concorrência | Eliminação de `os.environ` em runtime (`DEC-033`); credenciais passadas por instância isolada. | Baixo |
| T-06 | Envio acidental de documento `Restrito` para nuvem | Usuário / Fallback | `EgressPolicyGuard` determinístico (6 validações simultâneas), proibição de fallback silencioso, rede `internal: true`. | Baixo |
| T-07 | Prompt injection via documento malicioso | Conteúdo externo | Delimitação XML com escape dos metadados/trechos como dados não confiáveis, ausência de tools destrutivas/shell/admin no chat, validação de citações. | Médio (inerente a LLMs) |
| T-08 | Malware, ZIP bomb, path traversal ou download inline XSS | Usuário malicioso | Quarentena streaming isolada (`MAX_UPLOAD_SIZE_MB`), validação de magic bytes, limites ZIP, ClamAV obrigatório, caminhos UUID opacos, download `application/octet-stream`, `purge` fail-closed. | Baixo |
| T-09 | SSRF (decimal/octal/hex) ou bypass via `/api/*/internal/*` e proxy headers | Usuário / Rede | Bloqueio de loopback, RFC1918/ULA/link-local, IPs ofuscados e DNS pinning; `TRUSTED_PROXY_IPS` explícito (sem `*`); proxy web bloqueia `/api/*/internal/*` com `403`. | Baixo |
| T-10 | Adulteração de auditoria, exposição de token em URL/log ou falha/restore destrutivo | Admin / Falha | Encadeamento SHA-256 em `audit_event`, tokens de backup apenas em headers `X-Backup-*`, redação em logs, `scripts/restore` sem `rm -rf` e invalidação de sessões. | Médio (admin de host tem acesso técnico) |
| T-11 | Condição de corrida em worker zumbi / GPU / trava distribuída | Concorrência / Rede | `processing_job.fencing_token` monotônico + heartbeat assíncrono + barreira `verify_ownership` pré-publicação (`RG05-008`), `DistributedLeaseLock` em `RocksDB` obrigatório em produção (`RG05-009`). | Baixo |
