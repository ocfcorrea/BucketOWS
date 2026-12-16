# Perfil de Produção NVIDIA GPU

> **Objetivo:** Habilitar aceleração de GPU NVIDIA no `bucketows-ollama` mantendo portabilidade sobre [`deploy/compose.production.yml`](../../deploy/compose.production.yml).

## Pré-requisitos Específicos

- Driver NVIDIA proprietário instalado no host Linux.
- **NVIDIA Container Toolkit** configurado no Docker Engine (`docker run --rm --gpus all nvidia/cuda:12.2.0-base-ubuntu22.04 nvidia-smi`).

## Composição

```bash
# Proxy em rede Docker:
docker compose --env-file deploy/private/.env -p bucketows-prod \
  -f deploy/compose.production.yml \
  -f deploy/compose.production.nvidia.yml \
  up -d --build

# Ou com proxy reverso instalado no próprio host Linux (publica estritamente 127.0.0.1:3010):
docker compose --env-file deploy/private/.env -p bucketows-prod \
  -f deploy/compose.production.yml \
  -f deploy/compose.production.nvidia.yml \
  -f deploy/compose.production.localhost.yml \
  up -d --build
```

## Política de Hardware e VRAM

- **Ollama acelerado por GPU:** [`deploy/compose.production.nvidia.yml`](../../deploy/compose.production.nvidia.yml) reserva `NVIDIA_GPU_COUNT` (padrão `1`) GPU exclusivamente para `bucketows-ollama`, com `OLLAMA_FLASH_ATTENTION=1` e `GPU_CONCURRENCY=1`.
- **Hardware de referência do projeto:** a **NVIDIA T1000 (4 GB VRAM)** é utilizada como referência para dimensionamento (`OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_CONTEXT_LENGTH=4096` ou `2048`), mas **não é requisito obrigatório** — qualquer GPU NVIDIA compatível com espaço de VRAM suficiente para os modelos escolhidos pode ser usada, ou opte pelo [Perfil CPU](cpu.md).
- **Whisper em CPU por padrão:** mesmo no perfil NVIDIA, `bucketows-transcriber` mantém `WHISPER_DEVICE=cpu` (`int8`) para não competir com a VRAM do Ollama; ativação em GPU (`cuda`) permanece experimental e exige opt-in explícito (`WHISPER_ALLOW_EXPERIMENTAL_GPU=true`).

## Geração Automática e Preflight para NVIDIA

```bash
uv run python scripts/setup/cli.py generate \
  --adapter compose --target production --hardware nvidia --mode new \
  --base-url https://bucket.example.com \
  --storage-root /srv/bucketows/storage \
  --expected-storage-id "$STORAGE_ID" \
  --output deploy/private/.env
uv run python scripts/setup/cli.py preflight \
  --env-file deploy/private/.env --target production --hardware nvidia \
  --validation-scope local-host --require-host-ready --check-docker-config
```
