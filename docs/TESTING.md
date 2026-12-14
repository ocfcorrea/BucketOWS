# Estratégia de Testes e Evidências — BucketOWS

## Camadas Executadas e Escopo Real

| Camada | Escopo / Comando | Ambiente | Resultado Observado |
|---|---|---|---|
| **Segurança, Criptografia e Contratos (Unitário/API)** | `uv run pytest tests/security/ tests/test_docs_integrity.py tests/test_encryption.py -v` | Local (`Python 3.12`) | `48` testes aprovados (`test_01`–`test_21`, contratos simulados `OpenAI`/`Anthropic`/`Gemini`/`OpenRouter`/`DeepSeek`/`OpenCode Zen` via `egress_gateway`, SSRF, `BOOTSTRAP_TOKEN`, routers legados `404`, migração PBKDF2 e integridade documental) |
| **Integração Real SurrealDB v2.7.0** | `docker compose -p bucketows-integration -f deploy/compose.integration.yml up -d bucketows-int-db` + `bootstrap` + `uv run pytest tests/integration/test_surrealdb_migrations_and_rag.py -v` | Docker Desktop (`surrealdb:v2.7.0`) | `2` testes aprovados (`4.50s`): migrations até versão `31`, conexão com usuário restrito `bucketows_app [DB:EDITOR]` e isolamento RAG por biblioteca/escopo sem vazamento |
| **Integridade Documental** | `uv run python scripts/validate_docs.py` | Local | `40` documentos BucketOWS validados sem links quebrados nem desvios de variáveis |
| **Ponta a Ponta Completo & Persistência Pós-Reinício** | `BUCKETOWS_RUN_FULL_E2E=1 uv run pytest tests/e2e/test_full_stack_persistence.py -v` | Docker Desktop (`bucketows-e2e`: `web`, `api`, `db`, `db-migrate`, `worker`, `transcriber`, `clamav`, `clamav-updater`, `whisper-preload`, `egress`, `backup`) | `1` suíte integral aprovada (`28.76s`): bootstrap protegido por `BOOTSTRAP_TOKEN`, bloqueio `404` em endpoints legados, ClamAV EICAR em quarentena, PDF real processado pelo worker + busca pós-recriação de containers, WAV transcrito offline pelo Faster Whisper, auditoria SHA-256 íntegra, bloqueio de saída externa nos containers internos (`1.1.1.1:80`), backup Restic + verificação + restauração completa em `bucketows_restore_verify` |
| **Frontend (Lint, Unit, Build)** | `cd frontend && npm run lint && npm run test && npm run build` | Node.js local | ESLint aprovado (`0` erros, avisos preexistentes), Vitest `47` arquivos / `601` testes aprovados, `next build` aprovado (`19/19` páginas) |
| **Qualidade Python (`Ruff` e `Mypy`)** | `uv run ruff check ...` e `uv run python -m mypy ...` | Local (`Python 3.12`) | `All checks passed!` (`Ruff`) e `Success: no issues found in 42 source files` (`Mypy`) |

## Limitações Explícitas dos Testes Locais

- Os testes de provedores externos (`test_external_providers_and_legacy_audit.py`) usam **servidores HTTP simulados locais** para validar contrato, headers, DLP e gateway sem gerar custos nem enviar credenciais reais.
- Os testes de inferência no Docker Desktop executam em perfil **CPU** (sem NVIDIA T1000 local); a geração vetorial de embeddings com `embeddinggemma` e chat com `gemma4:e2b-it-qat` em `ollama/ollama:0.40.22` na T1000 (`4 GB VRAM`) aguardam execução no servidor de destino.
- O destino de backup Restic nos testes E2E é um volume Docker local isolado; a política 3-2-1 completa depende da configuração de destino remoto independente pelo operador.
