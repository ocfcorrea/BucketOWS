"""Compatibilidade com envelopes AES-GCM produzidos pela main 48ed2e6."""

import json
from pathlib import Path

import httpx
import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.cli.maintenance import _build_operator_auth
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.secrets import (
    OpenBaoSecretProvider,
    SecretConfigurationError,
    get_secret_provider,
)

FIXTURE = json.loads(
    (Path(__file__).parents[1] / "fixtures/cr37_legacy_crypto.json").read_text(
        encoding="utf-8"
    )
)
ID = "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID"
PREVIOUS = "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"
MASTER = "OPEN_NOTEBOOK_ENCRYPTION_KEY"
HISTORICAL = json.dumps({"k0": FIXTURE["historical_secret"]})
CONTEXT = f"totp:{FIXTURE['username']}"


@pytest.fixture(autouse=True)
def clean_crypto_env(monkeypatch):
    for name in (ID, PREVIOUS, MASTER, "SESSION_SECRET", "APP_SECRET"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.setenv("SECRET_PROVIDER", "environment")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    monkeypatch.setenv("OPENBAO_ALLOW_ENV_FALLBACK", "false")


def openbao(monkeypatch, values, *, fallback=False):
    monkeypatch.setenv("SECRET_PROVIDER", "openbao")
    monkeypatch.setenv("OPENBAO_ADDR", "https://openbao.invalid")
    monkeypatch.setenv("OPENBAO_TOKEN", "token-sintetico-testes")
    monkeypatch.setenv("OPENBAO_ALLOW_ENV_FALLBACK", str(fallback).lower())

    def handler(request):
        assert request.url.path == "/v1/secret/data/bucketows"
        return httpx.Response(200, json={"data": {"data": values}})

    monkeypatch.setenv("OPENBAO_KV_MOUNT", "secret")
    monkeypatch.setenv("OPENBAO_KV_PATH", "bucketows")
    monkeypatch.setattr(
        OpenBaoSecretProvider,
        "_make_client",
        lambda self: httpx.Client(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        ),
    )


def assert_legacy_readable(ring, kid, *, historical=False):
    cipher = SecretCipher(ring)
    assert ring.active_key_id == kid
    assert (
        cipher.decrypt(FIXTURE["ciphertexts"][kid], context=CONTEXT)
        == FIXTURE["totp_secret"]
    )
    assert not cipher.needs_rotation(FIXTURE["ciphertexts"][kid])
    assert cipher.encrypt(FIXTURE["totp_secret"], context=CONTEXT).startswith(
        f"aesgcmv1:{kid}:"
    )
    if historical:
        assert (
            cipher.decrypt(FIXTURE["ciphertexts"]["k0"], context=CONTEXT)
            == FIXTURE["totp_secret"]
        )


@pytest.mark.parametrize(
    "source",
    [
        "default",
        "env",
        "file",
        "openbao",
        "openbao_fallback",
        "openbao_fallback_file",
        "openbao_kv_precedence",
    ],
)
def test_keyring_legacy_ciphertext_sources(source, tmp_path, monkeypatch):
    kid = "k1" if source == "default" else "k2"
    monkeypatch.setenv(MASTER, FIXTURE["active_secret"])
    if source in ("env", "openbao_fallback"):
        monkeypatch.setenv(ID, kid)
        monkeypatch.setenv(PREVIOUS, HISTORICAL)
    elif source in ("file", "openbao_fallback_file", "openbao_kv_precedence"):
        for name, value in ((ID, kid), (PREVIOUS, HISTORICAL)):
            path = tmp_path / name
            path.write_text(value + "\n", encoding="utf-8")
            monkeypatch.setenv(name + "_FILE", str(path))
        # Chaves anteriores já priorizavam o arquivo no runtime da main.
        monkeypatch.setenv(PREVIOUS, '{"k9":"chave-sintetica-nao-utilizada"}')
    if source.startswith("openbao"):
        values = {MASTER: FIXTURE["active_secret"]}
        if source in ("openbao", "openbao_kv_precedence"):
            values.update({ID: kid, PREVIOUS: HISTORICAL})
        if source == "openbao_kv_precedence":
            # O KV prevalece mesmo com fallback e arquivo histórico divergente.
            (tmp_path / PREVIOUS).write_text(
                '{"k9":"chave-ficticia"}', encoding="utf-8"
            )
        openbao(monkeypatch, values, fallback=source != "openbao")
    provider = get_secret_provider()
    ring = KeyRing.from_secret_provider(
        active_secret=provider.get_secret(MASTER), provider=provider
    )
    assert_legacy_readable(ring, kid, historical=source != "default")
    assert set(ring.keys) == ({kid, "k0"} if source != "default" else {kid})


@pytest.mark.parametrize("missing", [ID, PREVIOUS])
def test_openbao_strict_upgrade_blocks_before_auth_and_reads_after_kv_migration(
    missing, tmp_path, monkeypatch
):
    monkeypatch.setenv(ID, "k2")
    monkeypatch.setenv(PREVIOUS, HISTORICAL)
    monkeypatch.setenv("APP_SECRET", "segredo-sintetico-fora-kv")
    app_secret_file = tmp_path / "app_secret"
    app_secret_file.write_text("segredo-ficticio-arquivo", encoding="utf-8")
    monkeypatch.setenv("APP_SECRET_FILE", str(app_secret_file))
    values = {
        MASTER: FIXTURE["active_secret"],
        "SESSION_SECRET": "sessao-sintetica-cr37-05",
        ID: "k2",
        PREVIOUS: HISTORICAL,
    }
    values.pop(missing)
    openbao(monkeypatch, values)
    provider = get_secret_provider()
    assert provider.get_secret("APP_SECRET") is None
    assert provider.get_secret(missing) is None
    with pytest.raises(SecretConfigurationError, match=missing) as error:
        BucketOWSRuntime(storage_root=str(tmp_path / "blocked"), persist=False)
    assert FIXTURE["historical_secret"] not in str(error.value)
    with pytest.raises(SecretConfigurationError, match=missing):
        _build_operator_auth(None)

    # Transferência explícita e byte a byte para o KV, sem rotação ou troca do ciphertext.
    values[missing] = "k2" if missing == ID else HISTORICAL
    runtime = BucketOWSRuntime(storage_root=str(tmp_path / "migrated"), persist=False)
    auth = _build_operator_auth(None)
    assert_legacy_readable(runtime.keyring, "k2", historical=True)
    assert_legacy_readable(auth.cipher.keyring, "k2", historical=True)
    assert get_secret_provider().get_secret("APP_SECRET") is None


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("value", ["k1", "", "outro-id", "id:invalido"])
def test_explicit_active_identity_conflict_fails_closed(value, fallback, monkeypatch):
    monkeypatch.setenv(ID, "k2")
    openbao(
        monkeypatch, {MASTER: FIXTURE["active_secret"], ID: value}, fallback=fallback
    )
    provider = get_secret_provider()
    with pytest.raises(SecretConfigurationError, match=ID):
        KeyRing.from_secret_provider(
            active_secret=FIXTURE["active_secret"], provider=provider
        )


def test_file_id_cannot_silently_replace_legacy_environment_identity(
    tmp_path, monkeypatch
):
    path = tmp_path / "key-id"
    path.write_text("k2\n", encoding="utf-8")
    monkeypatch.setenv(ID + "_FILE", str(path))
    monkeypatch.setenv(ID, "k1")
    with pytest.raises(SecretConfigurationError, match=ID):
        KeyRing.from_secret_provider(
            active_secret=FIXTURE["active_secret"], provider=get_secret_provider()
        )
    monkeypatch.setenv(ID, "k2")
    assert_legacy_readable(
        KeyRing.from_secret_provider(
            active_secret=FIXTURE["active_secret"], provider=get_secret_provider()
        ),
        "k2",
    )


@pytest.mark.parametrize(
    "raw", ["", "{}", '{"k0":"outro-segredo"}', '{"k0":7}', '{"k2":"colisao"}']
)
def test_openbao_strict_previous_keys_missing_conflicting_or_invalid(raw, monkeypatch):
    monkeypatch.setenv(ID, "k2")
    monkeypatch.setenv(PREVIOUS, HISTORICAL)
    openbao(monkeypatch, {MASTER: FIXTURE["active_secret"], ID: "k2", PREVIOUS: raw})
    with pytest.raises(SecretConfigurationError, match=PREVIOUS):
        KeyRing.from_secret_provider(
            active_secret=FIXTURE["active_secret"], provider=get_secret_provider()
        )


def test_openbao_strict_matches_legacy_key_bytes_not_json_format(monkeypatch):
    monkeypatch.setenv(ID, "k2")
    monkeypatch.setenv(PREVIOUS, HISTORICAL)
    openbao(
        monkeypatch,
        {
            MASTER: FIXTURE["active_secret"],
            ID: "k2",
            PREVIOUS: json.dumps({"k0": FIXTURE["historical_secret"]}, indent=2),
        },
    )
    assert_legacy_readable(
        KeyRing.from_secret_provider(
            active_secret=FIXTURE["active_secret"], provider=get_secret_provider()
        ),
        "k2",
        historical=True,
    )


def test_empty_optional_configuration_preserves_default_key(monkeypatch):
    monkeypatch.setenv(ID, "")
    monkeypatch.setenv(PREVIOUS, "")
    assert_legacy_readable(
        KeyRing.from_secret_provider(
            active_secret=FIXTURE["active_secret"], provider=get_secret_provider()
        ),
        "k1",
    )
