# ADR-0003 — Autenticação, Sessões e Preparação OIDC

- **Identificador:** ADR-0003 (`DEC-013`, `DEC-014`, `DEC-016`, `DEC-029`, `DEC-044`)
- **Estado:** Aprovada
- **Contexto:** Autenticação original baseada em senha única compartilhada e `localStorage` é incompatível com isolamento multiusuário e OWASP ASVS 5.0 nível 2.
- **Decisão:** Adotar identidades individuais (`User`, `UserIdentity`, `UserCredential`) com hash Argon2id (mínimo 15 caracteres), bootstrap seguro de uso único do primeiro superadministrador, sessões revogáveis armazenadas em hash SHA-256 via cookies `HttpOnly` + proteção CSRF, MFA TOTP preparado e estrutura pronta para Google OIDC (Authorization Code + PKCE + identificador estável `sub`, sem vínculo automático por e-mail).
- **Consequências e Riscos:** Impede vazamento de sessão via XSS/localStorage e protege contra fixação de sessão e força bruta.
