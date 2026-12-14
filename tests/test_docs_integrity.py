"""Testes de integridade documental e de identidade visual do BucketOWS."""

from __future__ import annotations

from pathlib import Path

from scripts.validate_docs import validate_all

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_docs_links_mermaid_and_env_parity() -> None:
    errors = validate_all(REPO_ROOT)
    assert errors == [], f"Falhas de integridade documental: {errors}"


def test_required_branding_assets_exist() -> None:
    required = [
        "docs/assets/branding/logo.svg",
        "docs/assets/branding/logo-light.svg",
        "docs/assets/branding/logo-dark.svg",
        "docs/assets/branding/icon.svg",
        "docs/assets/branding/banner.svg",
        "docs/assets/branding/social-preview.png",
        "frontend/public/icon.svg",
        "frontend/public/favicon.ico",
        "frontend/public/apple-touch-icon.png",
        "frontend/public/manifest.webmanifest",
    ]
    missing = [rel for rel in required if not (REPO_ROOT / rel).exists()]
    assert missing == [], f"Assets de marca ausentes: {missing}"
