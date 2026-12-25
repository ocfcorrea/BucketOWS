"""Procedência das chaves criptográficas na prova pré-upgrade (CR37-FINAL-07)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest

from open_notebook.security.crypto import KeyRing
from open_notebook.security.secrets import (
    EnvironmentSecretProvider,
    OpenBaoSecretProvider,
)
from scripts import verify_crypto_upgrade as upgrade

MASTER = "OPEN_NOTEBOOK_ENCRYPTION_KEY"
PREVIOUS = "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"
ID = "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID"
ACTIVE = "chave-ativa-sintetica-proveniencia-07"
HISTORICAL = "chave-historica-sintetica-proveniencia-07"
HISTORICAL_RAW = json.dumps({"k0": HISTORICAL})
OBSOLETE_RAW = json.dumps({"k9": "valor-obsoleto-que-nao-pode-prevalecer"})


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (MASTER, PREVIOUS, ID, "SECRET_PROVIDER"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.setenv("SECRET_PROVIDER", "environment")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("OPENBAO_ALLOW_ENV_FALLBACK", raising=False)
    monkeypatch.delenv("OPENBAO_TOKEN", raising=False)
    monkeypatch.delenv("OPENBAO_ADDR", raising=False)


def _openbao(monkeypatch: pytest.MonkeyPatch, values: dict[str, str], *, fallback: bool):
    monkeypatch.setenv("OPENBAO_ALLOW_ENV_FALLBACK", "true" if fallback else "false")
    return OpenBaoSecretProvider(
        addr="https://openbao.invalid",
        token="token-sintetico-proveniencia",
        app_env="test",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={"data": {"data": values}})
        ),
    )


def test_environment_provider_reports_effective_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = EnvironmentSecretProvider()
    assert provider.get_secret_with_source("AUSENTE_PROV") == (None, "ausente")
    assert provider.get_secret_with_source("AUSENTE_PROV", "padrao") == (
        "padrao",
        "padrao",
    )
    monkeypatch.setenv("SINTETICO_PROV", "valor-ambiente")
    assert provider.get_secret_with_source("SINTETICO_PROV") == (
        "valor-ambiente",
        "ambiente",
    )
    secret_file = tmp_path / "secret_file"
    secret_file.write_text("valor-arquivo\n", encoding="utf-8")
    monkeypatch.setenv("SINTETICO_PROV_FILE", str(secret_file))
    assert provider.get_secret_with_source("SINTETICO_PROV") == (
        "valor-arquivo",
        "arquivo",
    )
    assert provider.get_secret("SINTETICO_PROV") == "valor-arquivo"
    secret_file.write_text("\n", encoding="utf-8")
    assert provider.get_secret_with_source("SINTETICO_PROV") == (
        "valor-ambiente",
        "ambiente",
    )


@pytest.mark.parametrize(
    ("kv_values", "fallback", "env_value", "file_value", "expected"),
    [
        (
            {MASTER: ACTIVE, PREVIOUS: HISTORICAL_RAW},
            True,
            OBSOLETE_RAW,
            "valor-obsoleto-arquivo",
            (HISTORICAL_RAW, "openbao_kv"),
        ),
        ({MASTER: ACTIVE}, False, HISTORICAL_RAW, None, (None, "ausente")),
        ({MASTER: ACTIVE}, True, HISTORICAL_RAW, None, (HISTORICAL_RAW, "openbao_fallback_ambiente")),
        ({MASTER: ACTIVE}, True, None, HISTORICAL_RAW, (HISTORICAL_RAW, "openbao_fallback_arquivo")),
        ({MASTER: ACTIVE}, True, None, None, (None, "ausente")),
    ],
)
def test_openbao_provider_reports_kv_or_internal_fallback_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kv_values: dict[str, str],
    fallback: bool,
    env_value: str | None,
    file_value: str | None,
    expected: tuple[str | None, str],
) -> None:
    if env_value is not None:
        monkeypatch.setenv(PREVIOUS, env_value)
    if file_value is not None:
        path = tmp_path / "previous"
        path.write_text(file_value + "\n", encoding="utf-8")
        monkeypatch.setenv(PREVIOUS + "_FILE", str(path))
    provider = _openbao(monkeypatch, kv_values, fallback=fallback)
    assert provider.get_secret_with_source(PREVIOUS) == expected
    assert provider.get_secret(PREVIOUS) == expected[0]
    if expected[0] is None:
        assert provider.get_secret_with_source(PREVIOUS, "padrao") == (
            "padrao",
            "padrao",
        )


def test_resolve_origin_current_image_distinguishes_openbao_kv_and_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ID, "k2")
    monkeypatch.setenv(PREVIOUS, HISTORICAL_RAW)
    provider_kv = _openbao(
        monkeypatch,
        {MASTER: ACTIVE, ID: "k2", PREVIOUS: HISTORICAL_RAW},
        fallback=False,
    )
    ring, source = upgrade.resolve_origin(provider_kv)
    assert source == "openbao_kv"
    assert ring.active_key_id == "k2"
    assert set(ring.keys) == {"k0", "k2"}

    provider_environment = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=True)
    ring, source = upgrade.resolve_origin(provider_environment)
    assert source == "openbao_fallback_ambiente"
    assert ring.active_key_id == "k2"
    assert set(ring.keys) == {"k0", "k2"}

    monkeypatch.delenv(PREVIOUS)
    monkeypatch.delenv(ID)
    id_file = tmp_path / "id"
    id_file.write_text("k2\n", encoding="utf-8")
    previous_file = tmp_path / "previous"
    previous_file.write_text(HISTORICAL_RAW + "\n", encoding="utf-8")
    monkeypatch.setenv(ID + "_FILE", str(id_file))
    monkeypatch.setenv(PREVIOUS + "_FILE", str(previous_file))
    provider_file = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=True)
    ring, source = upgrade.resolve_origin(provider_file)
    assert source == "openbao_fallback_arquivo"
    assert ring.active_key_id == "k2"
    assert set(ring.keys) == {"k0", "k2"}


def test_resolve_origin_legacy_provider_without_source_api_classifies_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class LegacyKeyRing:
        from_env = KeyRing.from_env

    class LegacyOpenBaoProvider:
        def __init__(self, values: dict[str, str], *, fallback: bool) -> None:
            self._cache = dict(values)
            self.allow_env_fallback = fallback

        def get_secret(self, name: str, default: str | None = None) -> str | None:
            if name in self._cache:
                return self._cache[name]
            if self.allow_env_fallback:
                return EnvironmentSecretProvider().get_secret(name, default)
            return default

    class LegacyEnvironmentProvider:
        def get_secret(self, name: str, default: str | None = None) -> str | None:
            return EnvironmentSecretProvider().get_secret(name, default)

    legacy_provider = LegacyOpenBaoProvider({MASTER: ACTIVE}, fallback=False)
    assert not hasattr(legacy_provider, "get_secret_with_source")

    with monkeypatch.context() as legacy:
        legacy.setattr(upgrade, "KeyRing", LegacyKeyRing)
        legacy.setattr(upgrade, "OpenBaoSecretProvider", LegacyOpenBaoProvider)
        monkeypatch.setenv(MASTER, ACTIVE)
        monkeypatch.setenv(ID, "k2")
        monkeypatch.setenv(PREVIOUS, OBSOLETE_RAW)

        provider_kv = LegacyOpenBaoProvider(
            {MASTER: ACTIVE, PREVIOUS: HISTORICAL_RAW}, fallback=False
        )
        ring, source = upgrade.resolve_origin(provider_kv)
        assert source == "openbao_kv"
        assert ring.active_key_id == "k2"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS)
        monkeypatch.setenv(PREVIOUS, HISTORICAL_RAW)
        provider_environment = LegacyOpenBaoProvider(
            {MASTER: ACTIVE}, fallback=True
        )
        ring, source = upgrade.resolve_origin(provider_environment)
        assert source == "openbao_fallback_ambiente"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS)
        previous_file = tmp_path / "legacy_provider_previous"
        previous_file.write_text(HISTORICAL_RAW + "\n", encoding="utf-8")
        monkeypatch.setenv(PREVIOUS + "_FILE", str(previous_file))
        monkeypatch.setenv(PREVIOUS, OBSOLETE_RAW)
        provider_file = LegacyOpenBaoProvider({MASTER: ACTIVE}, fallback=True)
        ring, source = upgrade.resolve_origin(provider_file)
        assert source == "openbao_fallback_arquivo"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS + "_FILE")
        monkeypatch.setenv(PREVIOUS, HISTORICAL_RAW)
        ring, source = upgrade.resolve_origin(LegacyEnvironmentProvider())
        assert source == "ambiente"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.setenv(PREVIOUS + "_FILE", str(previous_file))
        monkeypatch.setenv(PREVIOUS, OBSOLETE_RAW)
        ring, source = upgrade.resolve_origin(LegacyEnvironmentProvider())
        assert source == "arquivo"
        assert set(ring.keys) == {"k0", "k2"}


def test_resolve_origin_legacy_image_distinguishes_sources_without_leaking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class LegacyKeyRing:
        from_env = KeyRing.from_env

    with monkeypatch.context() as legacy:
        legacy.setattr(upgrade, "KeyRing", LegacyKeyRing)
        monkeypatch.setenv(ID, "k2")
        monkeypatch.setenv(PREVIOUS, OBSOLETE_RAW)
        provider_kv = _openbao(
            monkeypatch,
            {MASTER: ACTIVE, PREVIOUS: HISTORICAL_RAW},
            fallback=False,
        )
        ring, source = upgrade.resolve_origin(provider_kv)
        assert source == "openbao_kv"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS)
        monkeypatch.delenv(ID)
        monkeypatch.setenv(ID, "k2")
        monkeypatch.setenv(PREVIOUS, HISTORICAL_RAW)
        provider_environment = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=True)
        ring, source = upgrade.resolve_origin(provider_environment)
        assert source == "openbao_fallback_ambiente"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS)
        previous_file = tmp_path / "legacy_previous"
        previous_file.write_text(HISTORICAL_RAW + "\n", encoding="utf-8")
        monkeypatch.setenv(PREVIOUS + "_FILE", str(previous_file))
        monkeypatch.setenv(PREVIOUS, OBSOLETE_RAW)
        provider_file = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=True)
        ring, source = upgrade.resolve_origin(provider_file)
        assert source == "openbao_fallback_arquivo"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS + "_FILE")
        monkeypatch.setenv(PREVIOUS, HISTORICAL_RAW)
        provider_strict = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=False)
        ring, source = upgrade.resolve_origin(provider_strict)
        assert source == "ambiente legado"
        assert set(ring.keys) == {"k0", "k2"}

        monkeypatch.delenv(PREVIOUS)
        provider_absent = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=False)
        ring, source = upgrade.resolve_origin(provider_absent)
        assert source == "ausente"
        assert set(ring.keys) == {"k2"}


def test_verify_crypto_upgrade_prints_only_categorical_source(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(ID, "k2")
    monkeypatch.setenv(PREVIOUS, HISTORICAL_RAW)
    provider = _openbao(monkeypatch, {MASTER: ACTIVE}, fallback=True)
    written: list[dict] = []
    monkeypatch.setattr(upgrade, "get_secret_provider", lambda: provider)
    monkeypatch.setattr(upgrade, "write_proof", lambda _path, proof: written.append(proof))
    monkeypatch.setattr(sys, "argv", ["verify_crypto_upgrade.py", "origin", "proof.json"])
    assert upgrade.main() == 0
    output = capsys.readouterr().out
    assert "openbao_fallback_ambiente" in output
    assert ACTIVE not in output
    assert HISTORICAL not in output
    assert HISTORICAL_RAW not in output
    assert len(written) == 1
    assert set(written[0]["keys"]) == {"k0", "k2"}

    class _FailingProvider:
        def get_secret(self, name: str, default: str | None = None) -> str | None:
            raise RuntimeError(f"falha com segredo sensivel {ACTIVE} {HISTORICAL}")

    monkeypatch.setattr(upgrade, "get_secret_provider", lambda: _FailingProvider())
    assert upgrade.main() == 1
    error = capsys.readouterr().err
    assert ACTIVE not in error
    assert HISTORICAL not in error
    assert "Verificação criptográfica recusada" in error
