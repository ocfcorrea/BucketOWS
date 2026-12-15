# ADR-0002 — Banco de Dados e Persistência de Conversas

- **Identificador:** ADR-0002 (`DEC-005`, `DEC-032`, `DEC-039`)
- **Estado:** Aprovada
- **Contexto:** O projeto original utiliza SurrealDB v2 para entidades/vetores e um SQLite local global para checkpoints de chat LangGraph sem isolamento por usuário.
- **Alternativas avaliadas:** Migrar imediatamente para PostgreSQL + pgvector; manter SurrealDB v2 endurecido eliminando SQLite global.
- **Decisão:** Manter SurrealDB v2 (`v2.7.0`) com usuário de runtime dedicado (`bucketows_app`), migrations versionadas (`30..34.surrealql`), registro independente por configuração em `system_setting:*` (eliminando contenção e lost updates em `memory` e `rocksdb`), trava distribuída dedicada em `backup_lock:singleton` e `gpu_lease:t1000` com aquisição CAS em duas fases, `owner_token` e `fencing_token` monotônico (`DistributedLeaseLock`), além de persistência de sessões, mensagens e citações no próprio SurrealDB. Reavaliar PostgreSQL + pgvector apenas se houver incompatibilidade comprovada em produção.
- **Consequências e Riscos:** Preserva compatibilidade com `open_notebook/database/` e adiciona funções dedicadas de busca isolada (`fn::bucketows_vector_search` e `fn::bucketows_text_search`).
