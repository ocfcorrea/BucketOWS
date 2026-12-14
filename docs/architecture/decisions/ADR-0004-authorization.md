# ADR-0004 — Modelo de Autorização RBAC, Escopo e Isolamento Administrativo

- **Identificador:** ADR-0004 (`DEC-015`, `DEC-019`, `DEC-027`, `DEC-028`)
- **Estado:** Aprovada
- **Contexto:** Em ambientes corporativos ou privados, administradores técnicos de infraestrutura não devem ler automaticamente bibliotecas confidenciais dos usuários.
- **Decisão:** Implementar `PolicyDecisionPoint` (*deny-by-default*) combinando papéis padrão (`SuperAdmin`, `SystemAdmin`, `LibraryManager`, `Collaborator`, `Reader`, `Auditor`), papéis personalizados, escopos hierárquicos (Sistema → Biblioteca → Diretório → Documento), herança interrompível, negativas explícitas prevalecentes e simulação de impacto antes de movimentações. `SystemAdmin` não recebe acesso implícito ao conteúdo.
- **Consequências e Riscos:** Toda rota, busca e worker precisa consultar o PDP antes de acessar ou devolver registros.
