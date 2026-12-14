# Mecanismo RAG e Isolamento — BucketOWS

## Pipeline de Indexação

1. Extração preservando estrutura (`page_number`, `chapter`, `section`, `start_ms`, `end_ms`).
2. Chunking respeitando limites semânticos e versionamento (`document_version_id`).
3. Embedding via modelo configurado (`embeddinggemma` local por padrão), registrando modelo, versão e dimensão.

## Busca Híbrida e Isolamento Estrito

1. **Resolução prévia de autorização:** O backend consulta o PDP e obtém o conjunto exato de `allowed_document_ids` dentro do escopo pedido (bibliotecas, diretórios, subdiretórios, arquivos, tags, coleções).
2. **Regra zero-leak:** Se `allowed_document_ids` for vazio, a busca retorna `[]` imediatamente. O sistema **nunca** trata lista vazia como pesquisa global.
3. **Execução:** Combina busca semântica (cosine similarity) + busca textual BM25 com suporte aprimorado para português e múltiplos idiomas, usando RRF (Reciprocal Rank Fusion) e filtros de metadados.
4. **Pós-validação:** Cada trecho retornado passa por revalidação de permissão, status (fora da lixeira) e classificação antes de compor o prompt ou ser exibido.

## Confiabilidade e Proteção contra Prompt Injection

- Separação rígida entre instruções de sistema e trechos recuperados delimitados (`<fonte ...>`).
- LLM sem acesso a shell, filesystem, Docker, credenciais ou comandos administrativos.
- Modos explícitos: **Restrito à biblioteca** (padrão) e **Conhecimento ampliado** (diferenciando claramente evidências de interpretações).
- Todas as citações retornadas pelo modelo são validadas contra os `chunk_id` / `document_id` efetivamente recuperados no turno.

## Fluxo de Isolamento na Pesquisa e Chat

```mermaid
flowchart LR
    Q["Consulta do Usuário"] --> AuthN["Validar Sessão"]
    AuthN --> PDP["PolicyDecisionPoint: resolver allowed_document_ids"]
    PDP -->|vazio| Empty["Retorna [] imediatamente (zero busca global)"]
    PDP -->|não vazio| Hybrid["Busca Híbrida PT-BR + Cosine Vector (RRF)"]
    Hybrid --> Post["Pós-validação de permissão + lixeira + classificação"]
    Post --> Prompt["Delimitador anti-prompt-injection"]
    Prompt -->|IA local ou EgressPolicyGuard + DLP| LLM["Modelo de IA"]
    LLM --> Cite["Validar citações contra chunk_ids recuperados"]
```
