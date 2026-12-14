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
    <img src="https://img.shields.io/badge/Version-0.1.0-2563EB?style=flat-square" alt="Version 0.1.0" />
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

## Implemented Core Capabilities

- **Multi-User AuthN & RBAC:** Argon2id password hashing (15+ chars), revocable `HttpOnly` cookie sessions + CSRF protection, brute-force rate limiting without account enumeration, TOTP MFA & Google OIDC preparation, 6 built-in roles + custom roles, scope inheritance (`system` → `library` → `folder` → `document`), and default-deny enforcement (`DEC-027`).
- **Zero-Leak Hybrid RAG:** Deterministic pre-filtering of authorized document IDs before index lookup (empty scope always returns `[]`), post-retrieval validation, prompt-injection delimiters, citation verification against retrieved chunks, and chat persistence in SurrealDB instead of global SQLite.
- **Secure Vault & Quarantine:** Opaque UUID/SHA-256 file storage, binary magic-byte checks, anti-ZIP bomb validation, fail-closed ClamAV scanning, 30-day soft-delete trash, and versioned AES-256-GCM encryption.
- **Local AI & Transcription:** Decoupled `bucketows-ollama` and `bucketows-transcriber` (FFmpeg + Faster Whisper) services with `GPU_CONCURRENCY=1` orchestration, isolated per-request credentials (no `os.environ` mutation), and `EgressPolicyGuard` + DLP pre-egress scanning.
- **Encrypted 3-2-1 Backup:** Restic + SurrealDB export + SHA-256 manifests + post-restore session revocation and deletion tombstone re-application.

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
