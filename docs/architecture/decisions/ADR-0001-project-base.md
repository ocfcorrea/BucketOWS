# ADR-0001 — Projeto Base e Estratégia de Fork

- **Identificador:** ADR-0001 (`DEC-001`, `DEC-002`, `DEC-038`)
- **Estado:** Aprovada
- **Contexto:** Construir uma plataforma privada multiusuário semelhante ao NotebookLM aproveitando funcionalidades maduras sem reescrever o sistema do zero.
- **Alternativas avaliadas:** Desenvolvimento do zero em FastAPI/Next.js; uso direto do Open Notebook sem alterações estruturais; fork endurecido congelado em commit verificado.
- **Decisão:** Utilizar `lfnovo/open-notebook` (licença MIT) congelado no commit `214788ab66734d9e17d30a3a6c851472eaf0b382`, preservando a branch `upstream-sync` para incorporação seletiva de correções.
- **Consequências e Riscos:** Reduz tempo de entrega em UI e pipelines de conteúdo, mas exige remoção completa de pontos legados inseguros (senha única compartilhada, `localStorage`, mutação global de `os.environ` e consultas RAG sem escopo).
