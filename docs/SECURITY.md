# Controles de Segurança e Matriz OWASP ASVS 5.0 Nível 2

## Controles Web e Aplicação

- **Headers obrigatórios:** `Content-Security-Policy` com **nonce criptográfico por requisição** em `bucketows-web` (`script-src 'self' 'nonce-...'`, sem `'unsafe-inline'`/`'unsafe-eval'` em scripts de produção), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `X-Frame-Options: DENY`, `Strict-Transport-Security` (em HTTPS/produção), `Cache-Control: no-store` em respostas `/api/*`.
- **CSRF e Borda de Proxy:** Token CSRF vinculado server-side à sessão (`UserSession.csrf_token`), validação de `Origin`/`Referer`/`Sec-Fetch-Site: cross-site`, confiança em `X-Forwarded-For`/`X-Forwarded-Host` restrita a CIDRs explícitos em `TRUSTED_PROXY_IPS` (rejeita `*`) e bloqueio `403` no proxy público para `/api/*/internal/*`.
- **Governança Administrativa e Contas de Serviço (`RG05-001`, `RG05-002`):** Hierarquia administrativa centralizada impedindo recuperação/redefinição de contas superiores (ex.: `system_admin` não acessa `superadmin`), *step-up* recente obrigatório (`last_step_up_at`), consumo atômico de token de recuperação após validação de política de senha, e `service_account` iniciando com acesso a zero bibliotecas por padrão.
- **Sanitização de Conteúdo e Chat SSE:** Sanitização de diagramas SVG gerados pelo Mermaid (`sanitizeMermaidSvg`), delimitação XML de contexto RAG com escape e streaming SSE autenticado (`POST /api/v1/chats/execute/stream`).
- **SSRF e Egresso:** Rejeição de URLs com IPs decimais/octais/hexadecimais, loopback, RFC1918/ULA/link-local e DNS pinning antes da conexão; `bucketows-egress` centraliza saídas autorizadas com scanner DLP e `EGRESS_SHARED_TOKEN`.
- **Criptografia em repouso (aplicação):** `AES-256-GCM` com `KeyRing` versionado (`OPEN_NOTEBOOK_ENCRYPTION_KEY_ID` + `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS`), mantendo leitor compatível para tokens legados; `SecretProvider` com falha fechada (`OPENBAO_ALLOW_ENV_FALLBACK=false`).
- **Auditoria e Sanitização de Logs:** Registros `audit_event` append-only em UTC com encadeamento SHA-256 e redação automática de tokens/segredos (`redact_sensitive_text`).

## Matriz Resumida OWASP ASVS 5.0 (Nível 2)

| Capítulo ASVS | Controle no BucketOWS | Evidência / Teste |
|---|---|---|
| V2 Autenticação | Argon2id, mín. 15 chars, rate limit com mapas limitados, hierarquia admin + *step-up*, sem enumeração | `tests/security/test_bucketows_security.py`, `tests/security/test_rg05_hardening.py` |
| V3 Gerenciamento de Sessão | Cookie `HttpOnly`/`Secure`/`SameSite=Lax`, CSRF vinculado à sessão, `last_step_up_at`, revogação em lote e por usuário | `tests/security/test_bucketows_security.py`, `tests/security/test_rg05_hardening.py` |
| V4 Controle de Acesso | PDP backend em 100% dos recursos, negação por padrão, `DEC-027`, bloqueio de routers legados e `service_account` zero-escopo | `tests/security/test_bucketows_extended.py`, `tests/security/test_external_providers_and_legacy_audit.py`, `tests/security/test_rg05_hardening.py` |
| V5 Validação e Sanitização | Pydantic estrito, identificadores SurrealDB validados, sanitização SVG Mermaid, streaming upload com limite `413` | `tests/security/test_rg05_hardening.py`, `frontend/src/components/ui/mermaid-block.test.ts` |
| V6 Criptografia | `KeyRing` `AES-256-GCM` com rotação, HKDF/PBKDF2, segredos `*_FILE`, `SecretProvider` fail-closed | `tests/test_encryption.py`, `tests/security/test_bucketows_security.py`, `tests/security/test_rg05_hardening.py` |
| V7 Tratamento de Erros / Logs | Redação de segredos, tokens de backup em headers (`X-Backup-*`), auditoria SHA-256 encadeada | `tests/security/test_release_gate_controls.py`, `tests/security/test_rg05_hardening.py` |
| V12 Arquivos e Recursos | Quarentena streaming + ClamAV (`1.5.5`) + caminhos opacos UUID + `Content-Type: application/octet-stream` e `purge` fail-closed | `tests/security/test_bucketows_security.py`, `tests/security/test_rg05_hardening.py`, `tests/e2e/test_full_stack_persistence.py` |
| V13 API e Web Services | Versionamento `/api/v1`, SSE streaming, bloqueio `/api/*/internal/*`, anti-SSRF decimal/octal/hex/egress, fencing de workers | `tests/security/test_rg05_hardening.py`, `tests/e2e/playwright_rg05_browser.mjs` |
