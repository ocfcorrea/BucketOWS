<div align="center">
  <img src="docs/assets/branding/banner.svg" alt="BucketOWS Banner" width="100%" />

  <br />
  <br />

  <img src="docs/assets/branding/logo-light.svg#gh-light-mode-only" alt="BucketOWS" width="260" />
  <img src="docs/assets/branding/logo-dark.svg#gh-dark-mode-only" alt="BucketOWS" width="260" />

  <h3>Sua biblioteca de conhecimento. Sua inteligência artificial. Seus dados.</h3>

  <p>
    Plataforma privada, multiusuário e self-hosted para organizar, pesquisar e analisar documentos, livros, áudios e vídeos com inteligência artificial local (Ollama e Faster Whisper) ou provedores externos explicitamente autorizados.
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
    <strong>Português (pt-BR)</strong> · <a href="README.en.md">English</a> · <a href="llms.txt">llms.txt</a>
    <br />
    <a href="#o-que-é-o-bucketows">Sobre</a> ·
    <a href="#principais-funcionalidades">Funcionalidades</a> ·
    <a href="#capturas-de-tela">Capturas</a> ·
    <a href="#arquitetura">Arquitetura</a> ·
    <a href="#início-rápido">Início Rápido</a> ·
    <a href="#documentação">Documentação</a> ·
    <a href="docs/FAQ.md">FAQ</a>
  </p>
</div>

---

## O que é o BucketOWS

O **BucketOWS** é uma plataforma privada de gestão e pesquisa de bases de conhecimento assistida por IA (inspirada no Google NotebookLM e derivada de forma controlada do projeto open-source [Open Notebook](https://github.com/lfnovo/open-notebook)).

Diferente de ferramentas pensadas para uso individual ou dependentes de nuvem pública, o BucketOWS foi projetado para **equipes e ambientes self-hosted** que exigem:

- **Soberania e privacidade por padrão:** execução prioritária de LLMs, embeddings e transcrição em infraestrutura própria, sem envio automático de arquivos para terceiros.
- **Isolamento multiusuário real:** autenticação individual, papéis granulares, escopos por biblioteca/diretório/documento e pesquisa RAG que respeita estritamente as permissões de quem consulta.
- **Operação resiliente e auditável:** separação em containers sem privilégios elevados, varredura antivírus antes da liberação de arquivos, auditoria encadeada e backup criptografado.

---

## Principais Funcionalidades

### Biblioteca Inteligente e Organização
- Bibliotecas privadas, compartilhadas, por grupo e restritas, com diretórios e subdiretórios aninhados.
- Classificação de sensibilidade da informação (`Pública`, `Interna`, `Confidencial`, `Restrita`) com impacto direto em compartilhamento, indexação e saída externa.
- Upload seguro com quarentena prévia, versionamento de arquivos, deduplicação por hash, lixeira com retenção e exclusão definitiva auditada.

### Pesquisa Semântica, RAG e Conversação com Citações
- Pesquisa textual e semântica (híbrida) restrita exclusivamente às fontes autorizadas para o usuário autenticado.
- Chat com IA em tempo real (streaming SSE) fundamentado nos documentos selecionados, com citações verificáveis por página, capítulo, seção ou timestamp.
- Recusa explícita quando não há evidência suficiente nas fontes e bloqueio imediato de recuperação após revogação de acesso.

### Processamento de Documentos e Transcrição Offline
- Extração estruturada e OCR de múltiplos formatos: PDF, DOCX, XLSX, ODT, EPUB, MOBI (sem DRM), HTML, RTF, CSV, JSON, XML, TXT e Markdown.
- Transcrição automática e offline de áudio e vídeo com **FFmpeg + Faster Whisper** (incluindo português brasileiro), timestamps sincronizados e exportação em `TXT`, `Markdown`, `SRT` e `VTT`.

### IA Local Prioritária e Provedores Externos Opcionais
- Modelos locais via **Ollama** sem funcionalidades cloud ativas, com controle de concorrência para GPUs compactas (referência **NVIDIA T1000 · 4 GB VRAM**) e suporte integral a perfil **CPU**.
- Suporte opcional e desabilitado por padrão a provedores externos (`OpenAI`, `Anthropic Claude`, `Google Gemini`, `OpenRouter`, `DeepSeek`, `OpenCode Zen`, entre outros) através de gateway de egresso dedicado com *allowlist*, proteção anti-SSRF e verificação DLP.

### Segurança, Governança e Continuidade
- Política **negar por padrão** (*default-deny*) no backend para APIs, workers, downloads e consultas ao banco.
- Autenticação individual com `Argon2id`, bootstrap inicial protegido por token único, sessões revogáveis, proteção CSRF e headers CSP com nonce por requisição.
- Isolamento administrativo: administradores técnicos gerenciam usuários e serviços sem receber acesso automático ao conteúdo privado das bibliotecas.
- Varredura antivírus com **ClamAV** (scanner isolado do atualizador de assinaturas) e backups criptografados com **Restic** seguindo estratégia 3-2-1.

> Para o status detalhado de maturidade de cada funcionalidade (`Validada ponta a ponta`, `Testada em integração`, `Planejada`), consulte [docs/ROADMAP.md](docs/ROADMAP.md).

---

## Capturas de Tela

Capturas reais da interface (`pt-BR`) obtidas em execução local com dados sintéticos de demonstração:

| Acesso Privado (`/login`) | Biblioteca de Conhecimento (`/library`) |
|---|---|
| ![Tela de Login](docs/assets/screenshots/login-desktop.png) | ![Biblioteca de Conhecimento](docs/assets/screenshots/library-desktop.png) |

| Central de Segurança (`/admin/security`) | Visualização Responsiva Mobile |
|---|---|
| ![Central de Segurança](docs/assets/screenshots/admin-security-desktop.png) | ![Biblioteca Mobile](docs/assets/screenshots/library-mobile.png) |

---

## Arquitetura

O BucketOWS desacopla interface, API, workers de processamento, banco de dados, inferência de IA, antivírus, gateway de saída e backup em serviços isolados por redes Docker internas:

```mermaid
flowchart LR
    U["Navegador (HTTPS)"] --> P["Proxy Reverso Coolify"]
    P --> W["bucketows-web (Next.js 16 · :3010)"]
    W -->|"rede edge-net"| A["bucketows-api (FastAPI · :5055)"]
    A -->|"bucketows-db-net (internal)"| D[("bucketows-db · SurrealDB v2.7.0")]
    A -->|"bucketows-ai-net (internal)"| O["bucketows-ollama (GPU / CPU)"]
    A -->|"bucketows-scan-net (internal)"| C["bucketows-clamav (:3310)"]
    A -->|"bucketows-egress-net"| E["bucketows-egress (Allowlist + DLP)"]
    WK["bucketows-worker (Docs/OCR/MOBI)"] --> D
    WK --> O
    WK --> C
    TR["bucketows-transcriber (FFmpeg + Whisper)"] --> D
    BK["bucketows-backup (Restic 3-2-1)"] --> D
```

**Stack principal:** Next.js 16, React 19, TypeScript, Tailwind CSS v4 · Python 3.12, FastAPI, LangGraph · SurrealDB v2.7.0 (RocksDB) · Ollama, Faster Whisper, FFmpeg · ClamAV, Restic, Calibre, Tesseract OCR.

Consulte a documentação completa em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/NETWORK.md](docs/NETWORK.md) e [docs/DECISIONS.md](docs/DECISIONS.md).

---

## Início Rápido

### Ambiente Local (Docker Desktop — Perfil CPU)

Ideal para avaliação, desenvolvimento e testes isolados sem exigir GPU:

```bash
# 1. Copie o template de variáveis locais e defina seus segredos
cp .env.example .env

# 2. Verifique o contexto local do Docker e suba a stack isolada
docker context show
docker compose -p bucketows-dev -f deploy/compose.development.yml up -d
```

Acesse `http://localhost:3010` (ou a porta configurada em `WEB_PORT`) após concluir o bootstrap inicial. Passo a passo completo em [docs/getting-started/quickstart.md](docs/getting-started/quickstart.md) e [docs/installation/docker-desktop.md](docs/installation/docker-desktop.md).

### Produção Self-Hosted (Coolify)

O arquivo oficial [`deploy/compose.coolify.yml`](deploy/compose.coolify.yml) provisiona toda a stack integrada (`web`, `api`, `worker`, `transcriber`, `db`, `db-migrate`, `init`, `model-init`, `whisper-init`, `ollama`, `clamav`, `clamav-updater`, `egress` e `backup`), expondo exclusivamente `bucketows-web` via proxy HTTPS.

1. Monte o armazenamento persistente dedicado no host e crie o arquivo sentinela de identidade física do disco.
2. Gere ou aplique os segredos e configurações automaticamente via `uv run python scripts/coolify/configure.py` (schema declarativo em [`deploy/coolify/`](deploy/coolify/README.md) sincronizado com [`.env.example`](.env.example)).
3. Implante [`deploy/compose.coolify.yml`](deploy/compose.coolify.yml) e finalize o primeiro acesso via `/login` com `BOOTSTRAP_TOKEN`.

Instruções detalhadas e checklist de produção: [docs/DEPLOYMENT-COOLIFY.md](docs/DEPLOYMENT-COOLIFY.md).

---

## Hardware, Formatos e IA

| Categoria | Detalhes | Referência |
|---|---|---|
| **Hardware de Referência** | Linux + Docker/Coolify + NVIDIA T1000 (`4 GB VRAM`, 1 modelo ativo por vez, Whisper em CPU) ou CPU apenas | [Requisitos](docs/getting-started/requirements.md) |
| **Documentos e Mídia** | PDF, DOCX, XLSX, ODT, EPUB, MOBI (sem DRM), HTML, MD, CSV/JSON/XML, áudio e vídeo | [Formatos Suportados](docs/reference/supported-formats.md) |
| **IA Local e Externa** | Ollama (`OLLAMA_NO_CLOUD=1`) e Faster Whisper locais; provedores cloud bloqueados por padrão | [Provedores de IA](docs/AI-PROVIDERS.md) |
| **Backup e Recuperação** | Restic criptografado + manifesto SHA-256 + trava coordenada de banco e arquivos | [Backup e Restore](docs/BACKUP-RESTORE.md) |

---

## Documentação

Toda a documentação técnica e operacional está organizada em [`docs/`](docs/README.md) (em `pt-BR`):

- **Começando:** [Introdução](docs/getting-started/introduction.md) · [Quickstart](docs/getting-started/quickstart.md) · [Docker Desktop](docs/installation/docker-desktop.md) · [Primeiro Acesso](docs/getting-started/first-access.md)
- **Implantação e Operação:** [Coolify](docs/DEPLOYMENT-COOLIFY.md) · [Variáveis de Ambiente](docs/reference/environment-variables.md) · [Backup e Restauração](docs/BACKUP-RESTORE.md) · [Manual Operacional](docs/OPERATIONS.md)
- **Arquitetura e Segurança:** [Arquitetura](docs/ARCHITECTURE.md) · [Banco de Dados](docs/DATABASE.md) · [RAG Isolado](docs/RAG.md) · [Modelagem de Ameaças](docs/THREAT-MODEL.md) · [Controles de Segurança](docs/SECURITY.md) · [Riscos](docs/RISKS.md)
- **Qualidade e Referência:** [API `/api/v1`](docs/api/overview.md) · [Testes e Evidências](docs/TESTING.md) · [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [FAQ](docs/FAQ.md)

Para agentes e ferramentas compatíveis com `llms.txt`, o índice estruturado está em [llms.txt](llms.txt).

---

## Desenvolvimento e Testes

Comandos básicos para validação local após clonar o repositório:

```bash
# Backend (Python 3.12 + uv)
uv sync --frozen
uv run ruff check .
uv run pytest tests/security/ -v

# Frontend (Node.js 22+ / Next.js)
cd frontend
npm ci
npm run lint && npm run test && npm run build
```

Consulte [docs/TESTING.md](docs/TESTING.md) e [CONTRIBUTING.md](CONTRIBUTING.md) para a suíte completa (integração SurrealDB RocksDB/Memory, estresse concorrente, Playwright Chromium e validação Compose).

---

## Status do Projeto e Limitações Conhecidas

- O BucketOWS encontra-se em estágio **Alpha (`0.1.1-alpha`)**: as suítes de segurança, concorrência SurrealDB, RAG local em CPU, transcrição offline em `pt-BR`, browser E2E e restauração integral em stack Docker isolada foram validadas localmente.
- A homologação conjunta no servidor-alvo Coolify com GPU dedicada **NVIDIA T1000 (4 GB VRAM)** (`gemma4:e2b-it-qat` + `embeddinggemma`), OpenBao operacional, Google OIDC em HTTPS e destino off-site 3-2-1 permanece pendente para o ambiente de destino.
- Arquivos protegidos por DRM não são convertidos nem indexados.

---

## Licença, Créditos e Projeto Original

- **Licença:** [MIT License](LICENSE)
- **Projeto original:** Derivado de [lfnovo/open-notebook](https://github.com/lfnovo/open-notebook) (MIT License, Copyright (c) 2024 Luis Novo), congelado no commit `214788ab66734d9e17d30a3a6c851472eaf0b382`.
- **Avisos de terceiros e sincronização:** [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) · [docs/UPSTREAM.md](docs/UPSTREAM.md) · [Política de Segurança](SECURITY.md)
