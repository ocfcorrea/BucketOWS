# Avisos de Terceiros (Third-Party Notices) — BucketOWS

O **BucketOWS** é derivado do projeto **Open Notebook** (`https://github.com/lfnovo/open-notebook`), licenciado sob a licença MIT.

## Projeto Base

- **Nome:** Open Notebook
- **Autor / Copyright:** Copyright (c) 2024 Luis Novo
- **Repositório:** https://github.com/lfnovo/open-notebook
- **Commit base congelado:** `214788ab66734d9e17d30a3a6c851472eaf0b382` (posterior à tag `v1.16.0`)
- **Licença:** MIT License (preservada integralmente em [LICENSE](LICENSE))

## Principais Componentes e Dependências de Terceiros

Os arquivos de manifesto e lock (`pyproject.toml`, `uv.lock`, `frontend/package.json`, `frontend/package-lock.json`) definem as versões exatas das dependências Python e Node.js utilizadas no projeto.

Entre os componentes críticos de infraestrutura e processamento previstos para o BucketOWS destacam-se:

- **FastAPI / Starlette / Pydantic / Uvicorn** — camada API e validação (MIT / BSD)
- **Next.js / React / Tailwind CSS / Radix UI** — interface web (MIT)
- **LangChain / LangGraph / Esperanto** — orquestração de grafos e provedores (MIT)
- **SurrealDB v2** — banco de dados multimodelo (BSL 1.1 / Apache-2.0 conforme distribuição da imagem oficial `surrealdb/surrealdb:v2.7.0`)
- **Ollama** — inferência local de modelos (MIT)
- **Faster Whisper** — transcrição local de áudio/vídeo (MIT)
- **FFmpeg** — processamento multimídia em container isolado (LGPL/GPL conforme binários instalados pela distribuição do container)
- **ClamAV** — antivírus local em container isolado (GPLv2)
- **Restic** — backup criptografado e deduplicado em container isolado (BSD-2-Clause)
- **Calibre / ebook-convert** (quando habilitado no worker/conversor isolado para MOBI) — (GPLv3, executado como binário em container isolado sem vinculação direta de código proprietário)

> **Nota de conformidade:** Um SBOM completo e verificação automatizada de licenças das dependências instaladas fazem parte da Fase 11 (Hardening).
