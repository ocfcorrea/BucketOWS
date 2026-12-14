# Política de Segurança — BucketOWS

## Postura de Segurança

O **BucketOWS** adota **privacidade local por padrão** (`ALLOW_EXTERNAL_AI=false`, `ALLOW_PUBLIC_REGISTRATION=false`) e referência de controles **OWASP ASVS 5.0 nível 2**.

## Controles Obrigatórios

- Autenticação individual com **Argon2id** e sessões revogáveis via cookie `HttpOnly`, `Secure`, `SameSite=Lax`.
- Autorização determinística no backend (RBAC + escopos por sistema, biblioteca, diretório, subdiretório e documento; negação por padrão).
- Isolamento estrito do RAG: pré-filtragem obrigatória de IDs autorizados antes da consulta vetorial/textual + pós-validação.
- Quarentena obrigatória de uploads com verificação de assinatura binária, limites anti-ZIP bomb e análise local via **ClamAV**.
- Criptografia de segredos e credenciais de provedores com **AES-256-GCM** versionado (suporte a rotação de chaves e `SecretProvider` preparado para OpenBao).
- `EgressPolicyGuard` determinístico impedindo comunicação externa não autorizada e fallback silencioso.
- Auditoria append-only encadeada por hash SHA-256.

## Relato de Vulnerabilidades

Não abra issues públicas para falhas de segurança. Documente e trate internamente no fluxo `security/*` e registre na Central de Segurança e em `docs/RISKS.md`.
