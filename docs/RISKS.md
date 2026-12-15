# Registro de Riscos — BucketOWS

| ID | Risco | Severidade | Mitigação | Status |
|---|---|---|---|---|
| R-01 | Saturação da GPU NVIDIA T1000 (4 GB VRAM) com `Gemma 4 E2B QAT` + contexto longo | Alta | `GPU_CONCURRENCY=1`, `num_ctx=4096/2048`, Whisper em CPU, benchmark empírico em `scripts/benchmark-ai` | Monitorado |
| R-02 | Escalabilidade e conflitos de escrita no SurrealDB v2 (`memory` vs. `rocksdb`) sem índice HNSW ativo | Média | `system_setting:*` isolado por chave, trava distribuída `backup_lock:singleton` com 2-phase fenced CAS (`owner_token` + `fencing_token`), retries limitados apenas a conflitos/leituras idempotentes, matriz CI `rocksdb`+`memory` e validação empírica de `1.000+` rodadas concorrentes em ambos os engines | Monitorado |
| R-03 | ClamAV indisponível ou assinaturas desatualizadas | Média | Política fail-closed (`CLAMAV_REQUIRED=true` mantém arquivo em quarentena) | Mitigado por design |
| R-04 | Prompt injection em documentos importados | Média | Delimitação de contexto, sem tools privilegiadas no chat, validação de citações | Mitigado parcialmente |
| R-05 | Dependência de infraestrutura externa (Coolify/GPU/OpenBao/Restic off-site) no ambiente dev local | Média | Scripts parametrizados, compose Coolify validado com override de teste CPU, armazenamento isolado e `.bucketows-storage-identity` | Aberto (aguarda deploy alvo) |
| R-06 | Ausência de preparação manual do arquivo sentinela `.bucketows-storage-identity` ou de repositório Restic off-site antes do primeiro deploy | Alta | Falha segura intencional em `scripts/init-stack` + `create_host_path: false` impede gravação silenciosa no disco do SO | Mitigado por falha segura (requer ação do operador) |
| R-07 | Auditorias de dependências restritas ao ambiente local (`pip-audit` + `npm audit`) vs. pacotes de sistema nas imagens base Debian/Docker | Baixa | Imagens base e pacotes explícitos pinados por digest/versão com zero CVEs conhecidas nas bibliotecas Python/NPM atuais; recomenda-se varredura periódica de imagem no registry antes de promoções | Monitorado |
