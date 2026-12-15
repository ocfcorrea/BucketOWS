# Registro de Riscos — BucketOWS

| ID | Risco | Severidade | Mitigação | Status |
|---|---|---|---|---|
| R-01 | Saturação da GPU NVIDIA T1000 (4 GB VRAM) com `Gemma 4 E2B QAT` + contexto longo | Alta | `GPU_CONCURRENCY=1`, `num_ctx=4096/2048`, Whisper em CPU, benchmark empírico em `scripts/benchmark-ai` | Monitorado |
| R-02 | Escalabilidade e conflitos de escrita no SurrealDB v2 (RocksDB) sem índice HNSW ativo | Alta | Retries controlados, índice vetorial/pré-filtragem por escopo, critério de migração para PostgreSQL+pgvector se necessário | Monitorado |
| R-03 | ClamAV indisponível ou assinaturas desatualizadas | Média | Política fail-closed (`CLAMAV_REQUIRED=true` mantém arquivo em quarentena) | Mitigado por design |
| R-04 | Prompt injection em documentos importados | Média | Delimitação de contexto, sem tools privilegiadas no chat, validação de citações | Mitigado parcialmente |
| R-05 | Dependência de infraestrutura externa (Coolify/GPU/OpenBao/Restic off-site) no ambiente dev local | Média | Scripts parametrizados, compose Coolify validado com override de teste CPU, armazenamento isolado e `.bucketows-storage-identity` | Aberto (aguarda deploy alvo) |
| R-06 | Ausência de preparação manual do arquivo sentinela `.bucketows-storage-identity` ou de repositório Restic off-site antes do primeiro deploy | Alta | Falha segura intencional em `scripts/init-stack` + `create_host_path: false` impede gravação silenciosa no disco do SO | Mitigado por falha segura (requer ação do operador) |
