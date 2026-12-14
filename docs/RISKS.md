# Registro de Riscos — BucketOWS

| ID | Risco | Severidade | Mitigação | Status |
|---|---|---|---|---|
| R-01 | Saturação da GPU NVIDIA T1000 (4 GB VRAM) com `Gemma 4 E2B QAT` + contexto longo | Alta | `GPU_CONCURRENCY=1`, `num_ctx=4096/2048`, Whisper em CPU, benchmark empírico em `scripts/benchmark-ai` | Monitorado |
| R-02 | Escalabilidade e conflitos de escrita no SurrealDB v2 (RocksDB) sem índice HNSW ativo | Alta | Retries controlados, índice vetorial/pré-filtragem por escopo, critério de migração para PostgreSQL+pgvector se necessário | Monitorado |
| R-03 | ClamAV indisponível ou assinaturas desatualizadas | Média | Política fail-closed (`CLAMAV_REQUIRED=true` mantém arquivo em quarentena) | Mitigado por design |
| R-04 | Prompt injection em documentos importados | Média | Delimitação de contexto, sem tools privilegiadas no chat, validação de citações | Mitigado parcialmente |
| R-05 | Dependência de infraestrutura externa (Coolify/GPU/OpenBao/Restic off-site) no ambiente dev local | Média | Scripts parametrizados, compose de dev/test isolado e validação local determinística | Aberto (aguarda deploy alvo) |
