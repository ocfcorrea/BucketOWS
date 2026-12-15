# Registro de Riscos — BucketOWS

| ID | Risco | Severidade | Mitigação | Status |
|---|---|---|---|---|
| R-01 | Saturação da GPU NVIDIA T1000 (4 GB VRAM) com `Gemma 4 E2B QAT` + contexto longo | Alta | `GPU_CONCURRENCY=1`, `num_ctx=4096/2048`, Whisper em CPU, benchmark empírico em `scripts/benchmark-ai` | Monitorado |
| R-02 | Escalabilidade e conflitos de escrita no SurrealDB v2 (`memory` vs. `rocksdb`) sem índice HNSW ativo | Média | `system_setting:*` isolado por chave, `RocksDB` obrigatório em `production`/`staging`, trava distribuída `backup_lock:singleton` + `processing_job.fencing_token` (migration `35.surrealql`), matriz CI `rocksdb`+`memory` e validação empírica de `1.000+` rodadas concorrentes | Monitorado |
| R-03 | ClamAV indisponível ou assinaturas desatualizadas | Média | Política fail-closed (`CLAMAV_REQUIRED=true` mantém arquivo em quarentena) | Mitigado por design |
| R-04 | Prompt injection ou XSS via artefatos renderizados | Média | Delimitação XML com escape de contexto, ausência de tools privilegiadas no chat, validação de citações, sanitização SVG Mermaid e CSP com nonce por requisição | Mitigado parcialmente |
| R-05 | Dependência de infraestrutura externa (Coolify/GPU/OpenBao/Restic off-site) no ambiente dev local | Média | Scripts parametrizados, compose Coolify validado com override de teste CPU, armazenamento isolado e `.bucketows-storage-identity` | Aberto (aguarda deploy alvo) |
| R-06 | Ausência de preparação manual do arquivo sentinela `.bucketows-storage-identity` ou de repositório Restic off-site antes do primeiro deploy | Alta | Falha segura intencional em `scripts/init-stack` + `EXPECTED_STORAGE_ID` obrigatório + `create_host_path: false` impede gravação silenciosa no disco do SO | Mitigado por falha segura (requer ação do operador) |
| R-07 | Auditorias de dependências restritas ao ambiente local (`pip-audit` + `npm audit`) vs. pacotes de sistema nas imagens base Debian/Docker | Baixa | `orjson` removido da árvore (`langsmith >= 0.16.12`), revisões HuggingFace Whisper fixadas com SHA-256, `0` CVEs conhecidas em Python/NPM; recomenda-se varredura de imagem no registry antes de promoções | Monitorado |
