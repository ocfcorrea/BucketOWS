<div align="center">
  <img src="docs/assets/branding/banner.svg" alt="BucketOWS Banner" width="100%" />

  <br />
  <br />

  <img src="docs/assets/branding/logo-light.svg#gh-light-mode-only" alt="BucketOWS" width="260" />
  <img src="docs/assets/branding/logo-dark.svg#gh-dark-mode-only" alt="BucketOWS" width="260" />

  <h3>Sua biblioteca de conhecimento. Sua inteligência artificial. Seus dados.</h3>

  <p>
    Plataforma privada e self-hosted para organizar, pesquisar e relacionar documentos, livros, áudios e vídeos utilizando inteligência artificial local (Ollama / Faster Whisper) ou provedores externos autorizados.
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/Licen%C3%A7a-MIT-10B981?style=flat-square" alt="Licença MIT" /></a>
    <img src="https://img.shields.io/badge/Status-Alpha-F59E0B?style=flat-square" alt="Status Alpha" />
    <img src="https://img.shields.io/badge/Vers%C3%A3o-0.1.1--alpha-2563EB?style=flat-square" alt="Versão 0.1.1-alpha" />
    <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
    <img src="https://img.shields.io/badge/FastAPI-0.136-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Next.js-16-0F172A?style=flat-square&logo=nextdotjs&logoColor=white" alt="Next.js 16" />
    <img src="https://img.shields.io/badge/TypeScript-5-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" />
    <img src="https://img.shields.io/badge/SurrealDB-v2.7.0-FF00A0?style=flat-square" alt="SurrealDB v2.7.0" />
    <img src="https://img.shields.io/badge/Ollama-Local%20AI-06B6D4?style=flat-square" alt="Ollama Local AI" />
    <img src="https://img.shields.io/badge/Docker%20%26%20Coolify-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker & Coolify" />
    <img src="https://img.shields.io/badge/Privacy-Local--First-10B981?style=flat-square" alt="Privacy First" />
  </p>

  <p>
    <strong>Português (pt-BR)</strong> · <a href="README.en.md">English</a>
    <br />
    <a href="#funcionalidades">Funcionalidades</a> ·
    <a href="#arquitetura">Arquitetura</a> ·
    <a href="#instalacao-rapida-docker-desktop">Instalação Rápida</a> ·
    <a href="#implantacao-no-coolify">Coolify</a> ·
    <a href="docs/README.md">Documentação</a> ·
    <a href="docs/FAQ.md">FAQ</a>
  </p>
</div>

---

## Apresentação do Produto

O **BucketOWS** é uma plataforma privada de gestão de conhecimento assistida por IA (inspirada no Google NotebookLM e derivada do projeto open-source [Open Notebook](https://github.com/lfnovo/open-notebook)), projetada para **ambientes multiusuário**, **soberania de dados**, **isolamento estrito de RAG** e **execução local prioritária**.

Diferente de soluções single-user ou dependentes de nuvem, o BucketOWS separa cada camada em serviços isolados sem privilégios elevados, aplica controle de acesso determinístico no backend (RBAC + escopos por biblioteca, diretório e documento) e bloqueia por padrão qualquer comunicação externa não autorizada.

---

## Funcionalidades

### Biblioteca Inteligente
- **Validada ponta a ponta (Docker Desktop + Playwright):** Bibliotecas privadas, compartilhadas, por grupo e restritas; diretórios e subdiretórios aninhados; upload em streaming com limites configuráveis (`413`) e caminhos físicos opacos (UUID/SHA-256); deduplicação segura; versionamento; classificação da informação (`Pública`, `Interna`, `Confidencial`, `Restrita`); persistência integral em SurrealDB v2 (`migrations 1..35`, `RocksDB` obrigatório em produção), `system_setting:*` e trava distribuída (`backup_lock:singleton` + `processing_job.fencing_token`) validada em `1.000+` rodadas concorrentes e recriação de containers; `purge` fail-closed com tombstones e lixeira com retenção de 30 dias.
- **Em desenvolvimento:** Interface avançada de arrastar/soltar em lote e upload retomável chunked na UI web.

### Inteligência Artificial e RAG Isolado
- **Validada ponta a ponta (perfil CPU) / Testada em integração:** Fila persistente compartilhada (`processing_job` com leases e recuperação); inferência e embeddings reais em CPU no Docker Desktop com Ollama (`all-minilm` + `qwen2.5:0.5b`), recuperação semântica sem termos idênticos, respostas com múltiplas fontes, recusa quando não há evidência e bloqueio após revogação; persistência de chat no SurrealDB (`DEC-032`); cliente sem mutação de `os.environ` (`DEC-033`); trava distribuída de GPU (`gpu_lease:t1000`).
- **Testada em integração (contratos HTTP simulados):** Execução de provedores externos (`OpenAI`, `Anthropic Claude`, `Google Gemini`, `OpenRouter`, `DeepSeek`, `OpenCode Zen`) via `bucketows-egress` com allowlist, DLP e proteção anti-DNS rebinding.
- **Pendente no servidor-alvo (Coolify / NVIDIA T1000):** Benchmarks e validação conjunta com `ollama/ollama:0.40.22` (`OLLAMA_NO_CLOUD=1`), `gemma4:e2b-it-qat` e `embeddinggemma` na GPU T1000 (4 GB VRAM).

### Processamento Multimídia e Transcrição
- **Validada ponta a ponta (perfil CPU) / Testada unitariamente:** Extração estruturada preservando página, capítulo e seção (PDF, EPUB, DOCX, XLSX, ODT, HTML, RTF, CSV, JSON, XML, TXT, Markdown); rejeição de MOBI DRM e conversão isolada via Calibre; transcrição offline via FFmpeg + Faster Whisper (`bucketows-whisper-init` automático em volume compartilhado e `bucketows-transcriber` sem internet) validada com **fala inteligível em português brasileiro** e caso adicional de áudio silencioso, com timestamps `[HH:MM:SS – HH:MM:SS]` e exportação `TXT`/`Markdown`/`SRT`/`VTT`.

### Administração e Governança
- **Validada ponta a ponta / Implementada:** Gestão de usuários, hierarquia administrativa com *step-up* (`system_admin` bloqueado sobre `superadmin`), `service_account` com zero bibliotecas por padrão, papéis (`DEC-027`) e bloqueio padrão/produção de routers legados (`ENABLE_LEGACY_UNSCOPED_ROUTERS=false`).
- **Implementada parcialmente / Planejada:** Ativação em produção do Google OIDC (`UserIdentity`, `sub`, PKCE), WebAuthn e integração operacional com OpenBao (`SecretProvider`).

### Segurança e Continuidade
- **Validada ponta a ponta:** Argon2id (mín. 15 chars), bootstrap único protegido por `BOOTSTRAP_TOKEN`, cookies `HttpOnly` + CSRF vinculado à sessão + CSP com nonce por requisição, sanitização SVG Mermaid, quarentena streaming + ClamAV (`1.5.5-debian13-slim`, teste real EICAR), auditoria SHA-256 encadeada, isolamento `internal: true` + `TRUSTED_PROXY_IPS` explícito e backup agendado/restauração real com Restic + `surreal export`/`import` em 2ª stack isolada (`0` CVEs em `pip-audit` e `npm audit`).
- **Pendente para produção:** Configuração de repositório remoto off-site 3-2-1 pelo operador.

---

## Capturas de Tela

Capturas reais geradas a partir da stack em execução (`bucketows-e2e` no Docker Desktop) utilizando apenas dados sintéticos de demonstração:

| Acesso Privado (`/login`) | Biblioteca de Conhecimento (`/library`) |
|---|---|
| ![Tela de Login](docs/assets/screenshots/login-desktop.png) | ![Biblioteca de Conhecimento](docs/assets/screenshots/library-desktop.png) |

| Central de Segurança (`/admin/security`) | Visualização Responsiva Mobile |
|---|---|
| ![Central de Segurança](docs/assets/screenshots/admin-security-desktop.png) | ![Biblioteca Mobile](docs/assets/screenshots/library-mobile.png) |

---

## Arquitetura

```mermaid
flowchart LR
    U["Navegador (HTTPS)"] --> P["Proxy Reverso Coolify"]
    P --> W["bucketows-web (Next.js 16 · :3000)"]
    W -->|"rede edge-net"| A["bucketows-api (FastAPI · :5055)"]
    A -->|"bucketows-db-net (internal)"| D[("bucketows-db · SurrealDB v2.7.0")]
    A -->|"bucketows-ai-net (internal)"| O["bucketows-ollama (GPU T1000)"]
    A -->|"bucketows-scan-net (internal)"| C["bucketows-clamav (:3310)"]
    A -->|"bucketows-egress-net"| E["bucketows-egress (Allowlist + DLP)"]
    WK["bucketows-worker (Docs/OCR/MOBI)"] --> D
    WK --> O
    WK --> C
    TR["bucketows-transcriber (FFmpeg + Whisper)"] --> D
    BK["bucketows-backup (Restic 3-2-1)"] --> D
```

Consulte detalhes em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) e nos registros ADR em [docs/architecture/decisions/](docs/architecture/decisions/).

---

## Tecnologias e Requisitos de Hardware

- **Frontend:** Next.js 16, React 19, TypeScript, Tailwind CSS v4, Radix UI, Zustand, Vitest.
- **Backend / IA:** Python 3.12, FastAPI, Pydantic v2, Argon2id, Cryptography (AES-256-GCM), LangGraph, Ollama (`0.40.22`, `OLLAMA_NO_CLOUD=1`), Faster Whisper, FFmpeg.
- **Banco / Segurança / Backup:** SurrealDB v2.7.0 (RocksDB, papéis separados `DB:OWNER`/`DB:EDITOR`/`ROOT:VIEWER`), ClamAV (`1.5.5-debian13-slim`, scanner e updater separados), Restic, Calibre (`ebook-convert`), Tesseract OCR (`por`+`eng`).
- **Hardware alvo de referência:** Servidor Linux com Coolify e GPU **NVIDIA T1000 (4 GB VRAM)** (`GPU_CONCURRENCY=1`, contexto inicial `num_ctx=4096`, transcrição Whisper em CPU `int8`). Ambiente de desenvolvimento compatível com **Docker Desktop (Windows/Linux)** sem exigir GPU.

---

## Instalação Rápida (Docker Desktop)

```bash
# 1. Verifique o contexto local do Docker Desktop
docker context show

# 2. Suba o ambiente de desenvolvimento isolado (sem tocar em dados de produção)
docker compose -p bucketows-dev -f deploy/compose.development.yml up -d
```

Guia completo: [docs/installation/docker-desktop.md](docs/installation/docker-desktop.md).

## Implantação no Coolify

1. Provisione e monte o armazenamento persistente dedicado em `/mnt/storage-dockers/SISTEMAS/bucketows` (`DEC-043`) e crie o arquivo sentinela `.bucketows-storage-identity` (consulte [docs/DEPLOYMENT-COOLIFY.md](docs/DEPLOYMENT-COOLIFY.md)).
2. Configure todos os segredos independentes e obrigatórios no Coolify (`.env.example`, sem reutilização de senhas entre root, migrator, app, backup e Restic) e implante [`deploy/compose.coolify.yml`](deploy/compose.coolify.yml), expondo **exclusivamente** `bucketows-web` no proxy HTTPS. A stack provisiona automaticamente `init`, `db`, `db-migrate`, `model-init`, `whisper-init`, `ollama`, `clamav`, `clamav-updater`, `api`, `worker`, `transcriber`, `egress` e `backup` em redes `internal: true`.
3. No primeiro deploy, `bucketows-model-init` e `bucketows-whisper-init` preparam automaticamente os modelos configurados em volumes isolados (sem acesso ao vault ou ao banco) e pulam downloads em redeploys futuros; finalize o primeiro acesso via `/login` usando `BOOTSTRAP_TOKEN`.

Guia completo: [docs/DEPLOYMENT-COOLIFY.md](docs/DEPLOYMENT-COOLIFY.md).

---

## Segurança, IA Local e Provedores Externos

- **IA Local por padrão:** `ALLOW_EXTERNAL_AI=false`, `ALLOW_PUBLIC_REGISTRATION=false`, `ALLOW_EXTERNAL_TELEMETRY=false`.
- **Provedores suportados:** Ollama (local/remoto), OpenAI, Google Gemini, Anthropic Claude, DeepSeek, OpenRouter, Mistral, Groq, xAI, Together AI, Fireworks AI, Azure OpenAI, Vertex AI, LM Studio e APIs compatíveis.
- **Proteção de egresso:** Nenhuma chamada externa ocorre sem aprovação simultânea de provedor, modelo, usuário, biblioteca, classificação (nunca `Restrita`), confirmação e scanner DLP (`open_notebook/security/egress.py`).
- **Backup 3-2-1:** `scripts/backup`, `scripts/verify-backup` e `scripts/restore` com Restic criptografado + manifesto SHA-256 + retenção 14d/8w/12m.

---

## Desenvolvimento Local e Testes

```bash
# Backend: lint, typecheck e suíte de segurança/isolamento
uv sync --frozen
uv run ruff check .
uv run python -m mypy open_notebook/security open_notebook/auth open_notebook/vault open_notebook/processing open_notebook/transcriber open_notebook/rag open_notebook/chat open_notebook/ai open_notebook/backup open_notebook/cli open_notebook/database/state_store.py api/bucketows_app.py api/v1 commands/bucketows_worker.py commands/transcriber_worker.py scripts/validate_docs.py scripts/validate_compose.py
uv run pytest tests/security/ -v

# Frontend: lint, testes unitários e build
cd frontend
npm ci
npm run lint
npm run test
npm run build
```

Consulte [docs/TESTING.md](docs/TESTING.md), [docs/ROADMAP.md](docs/ROADMAP.md) e [CHANGELOG.md](CHANGELOG.md) para os resultados verificados e evolução do projeto.

---

## Documentação Completa

- [Índice Central da Documentação](docs/README.md)
- [Primeiros Passos e Requisitos](docs/getting-started/introduction.md)
- [Referência de Variáveis de Ambiente](docs/reference/environment-variables.md)
- [Formatos Suportados](docs/reference/supported-formats.md)
- [API `/api/v1`](docs/api/overview.md)
- [Modelagem de Ameaças](docs/THREAT-MODEL.md) · [Controles de Segurança](docs/SECURITY.md) · [Riscos Conhecidos](docs/RISKS.md) · [Roadmap](docs/ROADMAP.md) · [FAQ](docs/FAQ.md)

---

## Limitações Conhecidas

- A GPU NVIDIA T1000 (4 GB VRAM) comporta apenas um modelo carregado por vez com janela de contexto limitada (`num_ctx` 2048–4096) e exige execução do Whisper em CPU.
- A validação de persistência e integração em cluster Coolify real com GPU dedicada e OpenBao aguarda execução no servidor-alvo.
- Documentos protegidos por DRM não são convertidos nem indexados.

---

## Licença, Créditos e Projeto Original

- **Licença:** [MIT License](LICENSE)
- **Projeto original:** Derivado de [lfnovo/open-notebook](https://github.com/lfnovo/open-notebook) (MIT License, Copyright (c) 2024 Luis Novo), congelado no commit `214788ab66734d9e17d30a3a6c851472eaf0b382`.
- **Avisos de terceiros:** Consulte [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) e [docs/UPSTREAM.md](docs/UPSTREAM.md).
- **Social Preview no GitHub:** Configure `docs/assets/branding/social-preview.png` (1280×640) em *Settings → Social preview* no repositório.
