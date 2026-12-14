# Requisitos de Hardware e Software

> **Objetivo:** Especificar recursos mínimos, ambiente de produção alvo e modo de operação em CPU vs. GPU.

## Ambiente de Produção Alvo (Referência)

| Componente | Especificação Alvo | Observação |
|---|---|---|
| **Orquestração** | Coolify + Docker Compose | Redes internas `bucketows-db-net`, `bucketows-ai-net`, `bucketows-scan-net` |
| **GPU** | NVIDIA T1000 (4 GB VRAM dedicada) | Execução serializada (`GPU_CONCURRENCY=1`), contexto inicial de 4096 tokens |
| **Processador** | x86_64 multi-core (4+ vCPUs recomendados) | Transcrição via Faster Whisper (`small`, `int8`) em CPU por padrão |
| **Memória RAM** | 16 GB recomendados (mín. 8 GB sem Whisper simultâneo) | ClamAV + SurrealDB + Ollama + Workers exigem reserva estável |
| **Armazenamento** | Volume dedicado em `/mnt/storage-dockers/SISTEMAS/bucketows` | Proteção automática de disco em 75% (alerta), 85% (bloqueio upload) e 90% (somente leitura) |

## Ambiente Local de Desenvolvimento (Docker Desktop)

- **Sistema:** Windows 10/11 com WSL2 (`desktop-linux`) ou Linux com Docker Engine.
- **CPU-only:** Totalmente suportado via [`deploy/compose.cpu.yml`](../../deploy/compose.cpu.yml) e [`deploy/compose.development.yml`](../../deploy/compose.development.yml).
- **Ferramentas:** Python 3.11+ (`uv`), Node.js 22+ (`npm`), FFmpeg (incluso nas imagens Docker de worker/transcriber).

> [!IMPORTANT]
> Resultados de tempo e vazão obtidos em desenvolvimento sem GPU dedicada **não** devem ser reportados como benchmarks da NVIDIA T1000 de produção (`DEC-TEST-012`).

## Referências Relacionadas

- [Provedores de IA e GPU](../AI-PROVIDERS.md)
- [Armazenamento e Quarentena](../STORAGE.md)
- [Catálogo de Variáveis de Ambiente](../reference/environment-variables.md)
