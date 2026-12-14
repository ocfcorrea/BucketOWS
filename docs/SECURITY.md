# Controles de Segurança e Matriz OWASP ASVS 5.0 Nível 2

## Controles Web e Aplicação

- **Headers obrigatórios:** `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Strict-Transport-Security` (em HTTPS/produção), `Cache-Control: no-store` em respostas privadas/autenticadas.
- **CSRF:** Token CSRF Double-Submit / Header customizado + validação de `Origin`/`Referer` + cookies `SameSite=Lax`.
- **SSRF:** Validação estrita de esquema, bloqueio de loopback, RFC1918/ULA/link-local e DNS pinning para entradas de usuário; `bucketows-egress` centraliza saídas autorizadas.
- **Criptografia em repouso (aplicação):** `AES-256-GCM` com `key_id` versionado para chaves de provedores e segredos TOTP; interface `SecretProvider` preparada para OpenBao.
- **Auditoria:** Registros `audit_event` append-only em UTC com encadeamento SHA-256, sem senhas, tokens ou conteúdo completo de documentos nos logs.

## Matriz Resumida OWASP ASVS 5.0 (Nível 2)

| Capítulo ASVS | Controle no BucketOWS | Evidência / Teste |
|---|---|---|
| V2 Autenticação | Argon2id, min 15 chars, rate limit, sem enumeração, sessões revogáveis | `tests/security/test_auth_security.py` |
| V3 Gerenciamento de Sessão | Cookie HttpOnly/Secure/SameSite, rotação pós-login, expiração inativa/absoluta | `tests/security/test_sessions.py` |
| V4 Controle de Acesso | PDP backend em 100% dos recursos, negação por padrão, anti-IDOR/BOLA | `tests/security/test_isolation_rbac.py` |
| V5 Validação e Sanitização | Pydantic estrito, queries parametrizadas, magic bytes, anti-ZIP bomb | `tests/security/test_upload_security.py` |
| V6 Criptografia | AES-256-GCM versionado, HKDF/PBKDF2, segredos fora do Git | `tests/security/test_crypto_secrets.py` |
| V7 Tratamento de Erros / Logs | Erros genéricos em produção, auditoria sem vazamento de segredos | `tests/security/test_audit_privacy.py` |
| V12 Arquivos e Recursos | Quarentena + ClamAV + caminhos opacos UUID + downloads autorizados | `tests/security/test_quarantine.py` |
| V13 API e Web Services | Versionamento `/api/v1`, escopos de service account, bloqueio SSRF/egress | `tests/security/test_egress_ssrf.py` |
