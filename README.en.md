<div align="center">
  <img src="docs/assets/branding/banner.svg" alt="BucketOWS Banner" width="100%" />

  <br />
  <br />

  <img src="docs/assets/branding/logo-light.svg#gh-light-mode-only" alt="BucketOWS" width="260" />
  <img src="docs/assets/branding/logo-dark.svg#gh-dark-mode-only" alt="BucketOWS" width="260" />

  <h3>Your knowledge library. Your AI. Your data.</h3>

  <p>
    Private, multi-user, self-hosted knowledge management and AI research platform for organizing, searching, and analyzing documents, ebooks, audio, and video with local AI (Ollama & Faster Whisper) or explicitly authorized external providers.
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Status-Alpha-F59E0B?style=flat-square" alt="Status Alpha" />
    <img src="https://img.shields.io/badge/Version-0.1.1--alpha-2563EB?style=flat-square" alt="Version 0.1.1-alpha" />
    <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
    <img src="https://img.shields.io/badge/FastAPI-0.136-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Next.js-16-0F172A?style=flat-square&logo=nextdotjs&logoColor=white" alt="Next.js 16" />
    <img src="https://img.shields.io/badge/SurrealDB-v2.7.0-FF00A0?style=flat-square" alt="SurrealDB v2.7.0" />
    <img src="https://img.shields.io/badge/Ollama-Local%20AI-06B6D4?style=flat-square" alt="Ollama Local AI" />
    <img src="https://img.shields.io/badge/Docker%20Native-First-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Native First" />
    <img src="https://img.shields.io/badge/Docker%20Compose-Production-1D63ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose Production" />
    <img src="https://img.shields.io/badge/CPU-Supported-10B981?style=flat-square" alt="CPU Supported" />
    <img src="https://img.shields.io/badge/NVIDIA%20GPU-Optional-76B900?style=flat-square&logo=nvidia&logoColor=white" alt="NVIDIA GPU Optional" />
    <img src="https://img.shields.io/badge/Coolify-Compatible-6B4FBB?style=flat-square" alt="Coolify Compatible" />
    <img src="https://img.shields.io/badge/Privacy-Local--First-10B981?style=flat-square" alt="Privacy First" />
  </p>

  <p>
    <a href="README.md">Português (pt-BR)</a> · <strong>English</strong> · <a href="llms.txt">llms.txt</a>
  </p>
</div>

---

## Overview

**BucketOWS** is a hardened, multi-user, self-hosted fork of [Open Notebook](https://github.com/lfnovo/open-notebook) (MIT License, frozen at commit `214788ab66734d9e17d30a3a6c851472eaf0b382`), engineered for platform-independent deployments on **Docker Engine + Docker Compose** (with **Coolify** supported as an optional integration).

While inspired by Google NotebookLM, BucketOWS focuses on **data sovereignty**, **default-deny backend authorization**, and **local-first AI execution**:

- **Local-First AI & Offline Transcription:** Runs LLMs and embeddings via **Ollama** (`OLLAMA_NO_CLOUD=1`) and audio/video transcription via **FFmpeg + Faster Whisper** on your own hardware (GPU or CPU).
- **Default-Deny Multi-User Isolation:** Individual accounts (`Argon2id`), RBAC with hierarchical libraries/folders/documents, scoped hybrid RAG search with verifiable citations, and administrative isolation (technical admins do not automatically gain read access to private libraries).
- **Zero-Trust Container Architecture:** Splits web UI, API, document workers, transcriber, SurrealDB v2.7.0 (RocksDB), ClamAV scanner/updater, egress DLP gateway, and encrypted Restic backups across `internal: true` Docker networks.
- **Controlled External Providers (Disabled by Default):** Optional integration with OpenAI, Anthropic, Google Gemini, DeepSeek, OpenRouter, and compatible APIs is blocked unless explicitly authorized and routed through the `bucketows-egress` DLP/anti-SSRF gateway.

> Full user and operator documentation is maintained in Brazilian Portuguese (`pt-BR`) under [docs/README.md](docs/README.md). See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/TESTING.md](docs/TESTING.md) for current validation status and test evidence.

---

## Screenshots (Synthetic Demo Data)

| Private Login (`pt-BR`) | Knowledge Library |
|---|---|
| ![Login](docs/assets/screenshots/login-desktop.png) | ![Library](docs/assets/screenshots/library-desktop.png) |

| Security Center | Responsive Mobile View |
|---|---|
| ![Security Center](docs/assets/screenshots/admin-security-desktop.png) | ![Mobile Library](docs/assets/screenshots/library-mobile.png) |

---

## Quick Start

### Local Development (Docker Desktop · CPU Profile)

```bash
cp .env.example .env
docker context show
docker compose -p bucketows-dev -f deploy/compose.development.yml up -d
```

Access `http://localhost:3010` (or the port configured via `WEB_PORT`) after bootstrap. See [docs/getting-started/quickstart.md](docs/getting-started/quickstart.md) and [docs/installation/docker-desktop.md](docs/installation/docker-desktop.md) (`pt-BR`).

### Production Self-Hosting (Primary Method — Docker Engine + Docker Compose)

BucketOWS is **Docker-Native First**: any Linux host with Docker Engine + Docker Compose v2 can run the complete 14-container stack **without Coolify, Kubernetes, or external orchestrators**:

```bash
# 1. Verify dedicated mount (TARGET != '/') and grant operator permissions to run setup tools safely
sudo mkdir -p /srv/bucketows/storage
findmnt -T /srv/bucketows/storage
sudo chown "$(id -u)":"$(id -g)" /srv/bucketows/storage && sudo chmod 750 /srv/bucketows/storage

# 2. Create physical storage identity atomically via setup CLI (fails if already exists or not dedicated mount)
uv run python scripts/setup/cli.py storage \
  --storage-root /srv/bucketows/storage --init-identity --require-dedicated-mount --authorize
STORAGE_ID="$(grep -m1 '^BUCKETOWS_STORAGE_ID=' /srv/bucketows/storage/.bucketows-storage-identity | cut -d= -f2)"

# 3A. Generate deploy/private/.env with 11 independent secrets for CPU (use --mode update to preserve existing secrets)
uv run python scripts/setup/cli.py generate --adapter compose --target production --hardware cpu --mode new --base-url https://bucket.example.com --storage-root /srv/bucketows/storage --expected-storage-id "$STORAGE_ID" --output deploy/private/.env

# 3B. Or generate deploy/private/.env for NVIDIA GPU (requires NVIDIA Container Toolkit on the host)
uv run python scripts/setup/cli.py generate --adapter compose --target production --hardware nvidia --mode new --base-url https://bucket.example.com --storage-root /srv/bucketows/storage --expected-storage-id "$STORAGE_ID" --output deploy/private/.env

# 4. Run destination-host preflight (--require-host-ready enforces exit 0 and verifies readable identity)
uv run python scripts/setup/cli.py preflight --env-file deploy/private/.env --target production --hardware cpu --validation-scope local-host --require-host-ready --check-docker-config

# 5A. Start CPU profile (external Docker reverse proxy)
docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d --build

# 5B. Or start CPU profile with host-level reverse proxy (publishes strictly 127.0.0.1:3010)
docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml -f deploy/compose.production.localhost.yml up -d --build

# 5C. Or start NVIDIA GPU profile (add -f deploy/compose.production.localhost.yml for host-level proxy)
docker compose --env-file deploy/private/.env -p bucketows-prod -f deploy/compose.production.yml -f deploy/compose.production.nvidia.yml up -d --build
```

Expose only `bucketows-web` (internal port `3010`, configurable via `WEB_PORT`) behind an HTTPS reverse proxy (Traefik, Nginx, Caddy, or Apache). See [docs/installation/docker-compose.md](docs/installation/docker-compose.md), [CPU / NVIDIA Profiles](docs/installation/cpu.md), [Storage Guide](docs/installation/storage.md), [Secrets Guide](docs/installation/secrets.md), and [Compatibility Matrix](docs/installation/compatibility-matrix.md) (`pt-BR`).

### Optional Integration: Coolify

If you already manage your server with **Coolify**, use [`deploy/compose.coolify.yml`](deploy/compose.coolify.yml) (1:1 equivalence-verified derivative of `compose.production.yml` + `nvidia` profile) with `uv run python scripts/setup/cli.py --adapter coolify` (or the backward-compatible `scripts/coolify/configure.py` wrapper). See [docs/installation/coolify.md](docs/installation/coolify.md) and [docs/DEPLOYMENT-COOLIFY.md](docs/DEPLOYMENT-COOLIFY.md).

---

## Local Tests & Verification

```bash
# Backend checks (Python 3.12 + uv)
uv sync --frozen
uv run ruff check .
uv run pytest tests/security/ -v

# Frontend checks (Node.js 22+)
cd frontend
npm ci
npm run lint && npm run test && npm run build
```

Full integration, SurrealDB concurrency stress, Playwright E2E, and Coolify compose test details are documented in [docs/TESTING.md](docs/TESTING.md).

---

## Current Status (`0.1.1-alpha`)

- Validated locally on Docker Desktop (CPU profile, SurrealDB RocksDB & Memory, Playwright Chromium E2E, and Restic restore into an isolated second stack).
- Dedicated **NVIDIA T1000 (4 GB VRAM)** server benchmarking, optional Coolify live-server verification, operational OpenBao secret backend, Google OIDC over HTTPS, and off-site 3-2-1 backup destination remain pending on the target host.

---

## License & Upstream Attribution

- Licensed under the [MIT License](LICENSE).
- Derived from [lfnovo/open-notebook](https://github.com/lfnovo/open-notebook) (MIT License, Copyright (c) 2024 Luis Novo), frozen at commit `214788ab66734d9e17d30a3a6c851472eaf0b382`.
- See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), [docs/UPSTREAM.md](docs/UPSTREAM.md), and [SECURITY.md](SECURITY.md).
