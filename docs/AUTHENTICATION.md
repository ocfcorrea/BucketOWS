# Autenticação e Identidades — BucketOWS

## Modelo de Identidade

- Identidade interna única (`user` com UUID imutável), separada dos métodos em `user_identity` (`local`, futuro `google_oidc`) e credenciais em `user_credential`.
- **Sem cadastro público:** `ALLOW_PUBLIC_REGISTRATION=false`. Contas são criadas por administrador autorizado.
- **Bootstrap seguro do Superadministrador:** Uso único via `scripts/create-superadmin` ou segredo temporário de implantação, desativado após criação do primeiro superadmin. Sem credenciais padrão (`admin/admin`).

## Política de Senhas e Sessões

- **Hash:** Argon2id (`argon2-cffi`) com salt individual por senha.
- **Política:** Mínimo de 15 caracteres, suporte a frases-senha até 128+ caracteres, sem exigência artificial de símbolos, colagem permitida.
- **Proteção contra força bruta:** Limite por IP e por conta com atraso progressivo e bloqueio temporário, sem enumerar existência de usuário nas mensagens de erro.
- **Sessões:** Tokens opacos aleatórios armazenados como hash SHA-256 no SurrealDB, entregues via cookie `HttpOnly`, `Secure` (em produção), `SameSite=Lax`.
  - Expiração padrão: 60 min de inatividade / 12h absoluta (revogação imediata em troca de senha, desativação ou alteração crítica de permissões).
  - **Zero `localStorage`** para tokens ou senhas.

## Preparação Google OIDC e MFA

- Tela `Administração → Segurança → Autenticação` preparada para configurar provedor OIDC (Authorization Code + PKCE, `state`, `nonce`, validação JWKS, identificação por `sub` do Google, domínios/usuários permitidos).
- Proibida auto-vinculação apenas por coincidência de e-mail. Conta local de emergência preservada.
- Campos e entidades preparados para TOTP (segredo cifrado) e códigos de recuperação (hash) / Passkeys.

## Fluxo de Autenticação e Sessão Revogável

```mermaid
sequenceDiagram
    participant U as "Usuário (Navegador)"
    participant W as "bucketows-web"
    participant A as "bucketows-api"
    participant D as "SurrealDB (Sessions / Audit)"
    U->>W: "Submete usuário e senha (>= 15 chars)"
    W->>A: "POST /api/v1/auth/login"
    A->>A: "LoginRateLimiter + Argon2id verify (constant-time)"
    alt "Credencial válida e conta ativa"
        A->>D: "Cria sessão (SHA-256) + AuditEvent"
        A-->>W: "200 OK + Cookie HttpOnly/SameSite + CSRF"
    else "Falha ou bloqueio temporário"
        A->>D: "Registra tentativa sem senha"
        A-->>W: "401 / 429 (sem enumerar usuário)"
    end
```
