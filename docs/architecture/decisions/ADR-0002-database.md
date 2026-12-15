# ADR-0002 — Banco de Dados e Persistência de Conversas

- **Identificador:** ADR-0002 (`DEC-005`, `DEC-032`, `DEC-039`)
- **Estado:** Aprovada
- **Contexto:** O projeto original utiliza SurrealDB v2 para entidades/vetores e um SQLite local global para checkpoints de chat LangGraph sem isolamento por usuário.
- **Alternativas avaliadas:** Migrar imediatamente para PostgreSQL + pgvector; manter SurrealDB v2 endurecido eliminando SQLite global.
- **Decisão:** Manter SurrealDB v2 (`v2.7.0`) com usuário de runtime dedicado (`bucketows_app`), migrations versionadas (`30..33.surrealql`), inicialização idempotente e mutações atômicas seletivas (`UPSERT ... SET` / `UPDATE ... WHERE`, sem `CONTENT`) em `system_flag:singleton` com retentativas limitadas contra conflitos concorrentes, além de persistência de sessões, mensagens e citações no próprio SurrealDB. Reavaliar PostgreSQL + pgvector apenas se houver incompatibilidade comprovada em produção.
- **Consequências e Riscos:** Preserva compatibilidade com `open_notebook/database/` e adiciona funções dedicadas de busca isolada (`fn::bucketows_vector_search` e `fn::bucketows_text_search`).
