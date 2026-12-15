"""Startup fail-closed security configuration checks."""

from unittest.mock import AsyncMock

import pytest

from api import main as api_main
from open_notebook.security.secrets import SecretConfigurationError
from open_notebook.utils.encryption import DEFAULT_ENCRYPTION_KEY


@pytest.mark.asyncio
async def test_lifespan_rejects_default_or_missing_production_secrets(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", DEFAULT_ENCRYPTION_KEY)
    monkeypatch.delenv("APP_SECRET", raising=False)
    monkeypatch.delenv("SESSION_SECRET", raising=False)
    monkeypatch.setattr(api_main, "_run_database_migrations", AsyncMock())

    with pytest.raises(SecretConfigurationError):
        async with api_main.lifespan(None):  # type: ignore[arg-type]
            pass


@pytest.mark.asyncio
async def test_lifespan_accepts_custom_file_loaded_secrets(monkeypatch, tmp_path):
    for env_key, fname, val in (
        ("OPEN_NOTEBOOK_ENCRYPTION_KEY", "encryption-key", "private-test-key-0123456789"),
        ("APP_SECRET", "app-secret", "private-app-secret-0123456789"),
        ("SESSION_SECRET", "session-secret", "private-sess-secret-0123456789"),
        ("SURREAL_PASSWORD", "db-password", "private-db-password-01234567"),
    ):
        monkeypatch.delenv(env_key, raising=False)
        f = tmp_path / fname
        f.write_text(val + "\n", encoding="utf-8")
        monkeypatch.setenv(f"{env_key}_FILE", str(f))

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setattr(api_main, "_run_database_migrations", AsyncMock())
    monkeypatch.setattr(
        "api.v1.runtime.BucketOWSRuntime",
        lambda persist=True: type("R", (), {"queue": type("Q", (), {"recover_interrupted_on_startup": lambda *a, **kw: 0})()})(),
    )

    async with api_main.lifespan(None):  # type: ignore[arg-type]
        pass
