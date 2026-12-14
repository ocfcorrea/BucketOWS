# Estratégia de Testes e Evidências — BucketOWS

## Camadas de Teste Executadas

| Camada | Escopo / Comando | Ambiente | Resultado Observado |
|---|---|---|---|
| **Integridade Documental** | `uv run python scripts/validate_docs.py` e `uv run pytest tests/test_docs_integrity.py -v` | Local | Links internos, assets de branding, blocos Mermaid e paridade `.env.example` verificados |
| **Criptografia e Segurança** | `uv run pytest tests/test_encryption.py tests/security/ -v` | Local (`Python 3.12`) | `23` testes de criptografia + `21` testes de segurança (`test_01` a `test_21`) |
| **Integração Real SurrealDB** | `uv run pytest tests/integration/test_surrealdb_migrations_and_rag.py -v` | Docker Desktop (`surrealdb/surrealdb:v2.7.0`, `bucketows-integration`) | Migrations `1..30`, usuário não-root `bucketows_app`, `bucketows_pt_analyzer`, `fn::bucketows_vector_search` / `fn::bucketows_text_search` (escopo vazio `[]` e isolamento cross-tenant) e persistência após reinício do container |
| **Ponta a Ponta Docker (E2E)** | `uv run pytest tests/e2e/test_e2e_stack.py -v` + Chrome headless CDP | Docker Desktop (`bucketows-e2e`: `web` + `api` + `db`) | Imagens não-root (`UID 10001`), proxy Next.js `/api/*` → FastAPI, bootstrap único, cookies `HttpOnly` + CSRF obrigatório, upload/download e negação de acesso cruzado; UI `pt-BR` verificada (`/login`, `/library`, `/transcripts`, `/admin/security`, desktop `1440×900` e mobile `390×844`) |
| **Build das Imagens Docker** | `docker/web.Dockerfile`, `api.Dockerfile`, `worker.Dockerfile`, `transcriber.Dockerfile`, `egress.Dockerfile`, `backup.Dockerfile` | Docker Desktop (`desktop-linux`) | Todas as 6 imagens compiladas sem erros |
| **Frontend (Lint, Unit, Build)** | `cd frontend && npm run lint && npm run test && npm run build` | Node.js 22 local | ESLint `0` erros, Vitest (`47` arquivos, `601` testes) e build Next.js standalone aprovados |

## Política de Evidências e Limitações

- Nenhum teste é declarado aprovado sem execução observada após a última alteração relevante.
- Todos os dados e capturas de tela (`docs/assets/screenshots/`) são **100% sintéticos**.
- Validações locais no Docker Desktop executam em perfil **CPU** e **não** devem ser interpretadas como benchmarks da GPU **NVIDIA T1000** de produção.
