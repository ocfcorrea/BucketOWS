<div align="center">
  <img src="docs/assets/branding/banner.svg" alt="BucketOWS Banner" width="100%" />

  <br />
  <br />

  <img src="docs/assets/branding/logo-light.svg#gh-light-mode-only" alt="BucketOWS" width="260" />
  <img src="docs/assets/branding/logo-dark.svg#gh-dark-mode-only" alt="BucketOWS" width="260" />

  <h3>Your knowledge library. Your AI. Your data.</h3>

  <p>
    Private, self-hosted knowledge management and research platform for organizing, searching, and analyzing documents, ebooks, audio, and video using local AI (Ollama / Faster Whisper) or explicitly authorized external providers.
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Status-Alpha-F59E0B?style=flat-square" alt="Status Alpha" />
    <img src="https://img.shields.io/badge/Version-0.1.1--alpha-2563EB?style=flat-square" alt="Version 0.1.1-alpha" />
    <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
    <img src="https://img.shields.io/badge/FastAPI-0.136-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Next.js-16-0F172A?style=flat-square&logo=nextdotjs&logoColor=white" alt="Next.js 16" />
    <img src="https://img.shields.io/badge/SurrealDB-v2.7.0-FF00A0?style=flat-square" alt="SurrealDB v2.7.0" />
    <img src="https://img.shields.io/badge/Privacy-Local--First-10B981?style=flat-square" alt="Privacy First" />
  </p>

  <p>
    <a href="README.md">Português (pt-BR)</a> · <strong>English</strong>
  </p>
</div>

---

## Overview

**BucketOWS** is a hardened, multi-user fork of [Open Notebook](https://github.com/lfnovo/open-notebook) (MIT License, frozen at commit `214788ab66734d9e17d30a3a6c851472eaf0b382`), engineered for private self-hosted deployments with Coolify and Docker.

## Maturity & Validated Capabilities (Alpha)

- **End-to-End Validated (Docker Desktop CPU + Playwright Chromium / `compose.coolify.yml` + test override):** Individual AuthN (`Argon2id` 15+ chars), admin hierarchy & step-up (`system_admin` blocked on `superadmin`), zero-library default `service_account`, single-use `BOOTSTRAP_TOKEN`, revocable `HttpOnly` sessions + server-bound CSRF + per-request cryptographic CSP nonce + `sanitizeMermaidSvg`, `TRUSTED_PROXY_IPS` strict CIDRs, default-deny RBAC (`DEC-027`, `ENABLE_LEGACY_UNSCOPED_ROUTERS=false`), full SurrealDB v2.7.0 persistence (`migrations 1..35`, RocksDB required in production, `processing_job.fencing_token`, independent `system_setting:*` keys and 2-phase fenced CAS `backup_lock:singleton` stress-tested across 1,000+ concurrent rounds on SurrealDB Memory and RocksDB), Next.js `16.5.1` standalone UI/SSE chat streaming (`/api/v1/chats/execute/stream`), real Ollama CPU embeddings & multi-source RAG chat (`all-minilm` + `qwen2.5:0.5b`), offline Faster Whisper transcription (`pt-BR` speech WAV + silent WAV), split ClamAV blocking EICAR, strict `internal: true` network isolation, `.bucketows-storage-identity`, scheduled `scripts/backup-loop` + `X-Backup-*` header coordination + full restore into a second isolated Docker stack. Zero known vulnerabilities in `pip-audit` (`orjson` removed) and `npm audit`.
- **Integration / Contract Tested:** External AI provider adapters (`OpenAI`, `Anthropic`, `Gemini`, `OpenRouter`, `DeepSeek`, `OpenCode Zen`) via `bucketows-egress` using simulated HTTP endpoints, anti-DNS rebinding IP pinning, DLP scanning, and isolated per-request credentials (`DEC-033`).
- **Pending Production Host Validation:** Integrated `deploy/compose.coolify.yml` deployment with NVIDIA T1000 (`4 GB VRAM`, `ollama/ollama:0.40.22` + `OLLAMA_NO_CLOUD=1`, `gemma4:e2b-it-qat`, `embeddinggemma`), remote 3-2-1 off-site Restic repository, OpenBao `SecretProvider`, and Google OIDC activation over HTTPS.

> Full user and operator documentation is maintained primarily in Portuguese (`pt-BR`) under [docs/README.md](docs/README.md).

## Real Screenshots (Synthetic Data)

| Login (`pt-BR`) | Knowledge Library | Security Center |
|---|---|---|
| ![Login](docs/assets/screenshots/login-desktop.png) | ![Library](docs/assets/screenshots/library-desktop.png) | ![Security Center](docs/assets/screenshots/admin-security-desktop.png) |

## Quick Local Development & Tests

```bash
# Python backend checks
uv sync --frozen
uv run pytest tests/security/ -v

# Frontend checks
cd frontend && npm ci && npm run lint && npm run test && npm run build
```

## License & Upstream Attribution

- Licensed under the [MIT License](LICENSE).
- Derived from [lfnovo/open-notebook](https://github.com/lfnovo/open-notebook) (`214788ab66734d9e17d30a3a6c851472eaf0b382`). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
