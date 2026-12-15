# Scripts Operacionais e de Automação — BucketOWS

| Script | Finalidade |
|---|---|
| `bucketows.ps1` | Orquestrador local padrão para Windows (`dev-start`, `dev-stop`, `lint`, `typecheck`, `test-security`, `test-unit`, `test-integration`, `test-e2e`, `docs-validate`, `build`, `validate-all`). |
| `bootstrap-db` / `open_notebook.cli.db` | Inicializa namespace/database, cria papéis separados, aplica migrations (`1..35`), rotaciona credenciais (`rotate-users`) e regenera token de bootstrap (`regenerate-bootstrap-token`). |
| `migrate-db` | Aplica migrations pendentes do schema SurrealDB (`1..35`). |
| `create-superadmin` | Bootstrap único e seguro da conta inicial `SuperAdmin`. |
| `validate-storage` / `init-stack` | Verifica montagem física (`.bucketows-storage-identity` + `EXPECTED_STORAGE_ID`), espaço mínimo e permissões do vault. |
| `validate-security` | Executa checagens automatizadas de configuração de segurança. |
| `validate-network` | Inspeciona redes internas e bloqueio de saída externa dos containers. |
| `validate-docs` / `validate_docs.py` / `validate_compose.py` | Valida links internos, assets, blocos Mermaid, paridade `.env.example` e YAML estrito dos arquivos Compose/Workflows. |
| `backup` / `backup-loop` / `restore` / `verify-backup` | Rotinas Restic + SurrealDB agendadas e coordenadas com headers `X-Backup-*`, manifesto SHA-256 (`schema_version`) e restauração segura em destino isolado. |
| `benchmark-ai` | Benchmark empírico de latência/VRAM de modelos locais no Ollama alvo. |
