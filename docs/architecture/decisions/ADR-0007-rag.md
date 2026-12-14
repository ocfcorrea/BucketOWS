# ADR-0007 — Pesquisa Híbrida e Isolamento RAG

- **Identificador:** ADR-0007 (`DEC-022`, `DEC-028`, `DEC-051`)
- **Estado:** Aprovada
- **Contexto:** Buscas vetoriais sem pré-filtragem ou que tratam lista vazia de IDs como pesquisa global vazam trechos entre usuários e bibliotecas privadas.
- **Decisão:** Resolver `allowed_document_ids` no backend antes da consulta, retornar `[]` imediatamente se o conjunto for vazio, combinar busca lexical `pt-BR` e similaridade cosseno com RRF, aplicar pós-validação de status/permissões/classificação, delimitar contexto com proteção contra prompt injection e validar citações geradas contra os trechos efetivamente recuperados (`page_number`, `chapter`, `section`, `start_ms`, `end_ms`).
- **Consequências e Riscos:** Garante isolamento estrito em pesquisa, chat, cache e exportação.
