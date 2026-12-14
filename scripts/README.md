# Scripts Operacionais e de Automação — BucketOWS

| Script | Finalidade |
|---|---|
| `bucketows.ps1` | Orquestrador local padrão para Windows (`dev-start`, `dev-stop`, `lint`, `typecheck`, `test-security`, `test-unit`, `test-integration`, `test-e2e`, `docs-validate`, `build`, `validate-all`). |
| `bootstrap-db` | Inicializa namespace, database e usuário de runtime `bucketows_app` no SurrealDB v2. |
| `migrate-db` | Aplica migrations pendentes do schema SurrealDB (`1..30`). |
| `create-superadmin` | Bootstrap único e seguro da conta inicial `SuperAdmin`. |
| `validate-storage` | Verifica subdiretórios, permissões e limites de disco do vault. |
| `validate-security` | Executa checagens automatizadas de configuração de segurança. |
| `validate-network` | Inspeciona redes internas e bloqueio de saída externa dos containers. |
| `validate-docs` / `validate_docs.py` | Valida links internos, assets, blocos Mermaid e paridade de variáveis com `.env.example`. |
| `backup` / `restore` / `verify-backup` | Rotinas Restic + SurrealDB com manifesto SHA-256 e restauração isolada. |
| `benchmark-ai` | Benchmark empírico de latência/VRAM de modelos locais no Ollama alvo. |
