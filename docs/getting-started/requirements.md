# Requisitos de Hardware e Software

> **Objetivo:** Especificar os requisitos mínimos e recomendados para implantação independente com Docker Engine + Docker Compose (perfis CPU e NVIDIA GPU).

## Modalidades de Produção Suportadas

| Componente | Perfil CPU (Padrão Portável) | Perfil NVIDIA GPU (Opcional) |
|---|---|---|
| **Orquestração** | Docker Engine `24+` + Docker Compose `v2+` | Docker Engine `24+` + Docker Compose `v2+` + NVIDIA Container Toolkit |
| **Integração opcional** | Coolify (opcional, via `compose.coolify.yml`) | Coolify (opcional, com runtime NVIDIA no host) |
| **Processador** | x86_64 multi-core (`4+` vCPUs recomendados) | x86_64 multi-core (`4+` vCPUs recomendados) |
| **GPU** | Não exigida (`compose.production.cpu.yml`) | GPU NVIDIA compatível (referência validada pelo projeto: **NVIDIA T1000 4 GB VRAM**, `GPU_CONCURRENCY=1`) |
| **Transcrição** | Faster Whisper (`small`, `int8`) em CPU por padrão | Faster Whisper em CPU por padrão (`WHISPER_DEVICE=cpu`) |
| **Memória RAM** | `8 GB` mínimos · `16 GB` recomendados | `16 GB` recomendados (SurrealDB + Ollama + ClamAV + Whisper + Workers + Web) |
| **Armazenamento** | Volume/partição dedicada configurada via `STORAGE_HOST_ROOT` | Volume/partição dedicada configurada via `STORAGE_HOST_ROOT` |

## Dependências no Servidor vs. Estação Administrativa

- **No servidor de produção:** exigem-se apenas **Docker Engine** e **Docker Compose** (Python, Node.js, Next.js, FFmpeg, Calibre e Tesseract rodam encapsulados dentro dos containers).
- **Para executar o assistente interativo (`scripts/setup/cli.py`):** Python `3.11+` com `uv` (ou alternativa manual usando apenas `openssl rand -hex 32` e `.env.example`, sem instalar Python no servidor).

## Ambiente Local de Desenvolvimento (Docker Desktop)

- **Sistema:** Windows 10/11 com WSL2 (`desktop-linux`) ou Linux com Docker Engine.
- **CPU-only:** Totalmente suportado via [`deploy/compose.development.yml`](../../deploy/compose.development.yml) + [`deploy/compose.cpu.yml`](../../deploy/compose.cpu.yml).

> [!IMPORTANT]
> Resultados de tempo e vazão obtidos em perfil CPU **não** devem ser reportados como benchmarks de GPU dedicada (`DEC-TEST-012`).

## Referências Relacionadas

- [Implantação Oficial com Docker Compose](../installation/docker-compose.md)
- [Perfil CPU](../installation/cpu.md) · [Perfil NVIDIA GPU](../installation/nvidia.md)
- [Matriz de Compatibilidade](../installation/compatibility-matrix.md)
- [Catálogo de Variáveis de Ambiente](../reference/environment-variables.md)
