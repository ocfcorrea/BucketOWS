# Perfil de Produção CPU (Sem GPU Dedicada)

> **Objetivo:** Permitir implantação completa do BucketOWS em qualquer servidor Linux compatível com Docker, sem exigir placa NVIDIA.

## Composição

Utiliza [`deploy/compose.production.yml`](../../deploy/compose.production.yml) combinada com [`deploy/compose.production.cpu.yml`](../../deploy/compose.production.cpu.yml):

```bash
docker compose --env-file .env \
  -f deploy/compose.production.yml \
  -f deploy/compose.production.cpu.yml \
  up -d --build
```

## Características do Perfil CPU

- **Sem reserva de dispositivo GPU:** não requer NVIDIA Container Toolkit nem drivers proprietários no host.
- **Ollama em CPU (`OLLAMA_FLASH_ATTENTION=0`):** executa inferência e embeddings exclusivamente em CPU (`OLLAMA_NUM_PARALLEL=1`, `OLLAMA_MAX_LOADED_MODELS=1`).
- **Faster Whisper em CPU (`WHISPER_DEVICE=cpu`, `WHISPER_COMPUTE_TYPE=int8`, `WHISPER_ALLOW_EXPERIMENTAL_GPU=false`):** configuração padrão segura.
- **Limitações esperadas de desempenho:** respostas LLM (`gemma4:e2b-it-qat`) e transcrições (`small`) possuem latência significativamente maior em CPU comparadas à execução acelerada por GPU. Em servidores com RAM enxuta (`8–12 GB`), considere `OLLAMA_CONTEXT_LENGTH=2048` e `WORKER_CONCURRENCY=1`.

## Geração Automática de `.env` para CPU

```bash
uv run python scripts/setup/cli.py generate --adapter compose --target production --hardware cpu --mode new --output .env
```
