"""Prova de identidade criptográfica, inclusive configuração OpenBao legada."""

import json
import os
import stat

import httpx
import pytest

from open_notebook.security.crypto import KeyRing
from open_notebook.security.secrets import (
    OpenBaoSecretProvider,
    SecretConfigurationError,
)
from scripts import verify_crypto_upgrade as upgrade

ACTIVE = "chave-ativa-sintetica-cr37-06"
HISTORICAL = "  chave-historica-sintetica-cr37-06  "
ID = "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID"
PREVIOUS = "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"


@pytest.mark.parametrize(
    ("kid", "active", "previous", "accepted"),
    [
        ("k2", ACTIVE, {"k0": HISTORICAL}, True),
        ("k2", "material-ativo-diferente", {"k0": HISTORICAL}, False),
        ("k2", ACTIVE, {}, False),
        ("k2", ACTIVE, {"k0": "material-historico-diferente"}, False),
        ("k2", ACTIVE, {"k0": HISTORICAL, "ignored": "material-obsoleto"}, False),
        ("k3", ACTIVE, {"k0": HISTORICAL}, False),
    ],
)
def test_proof_checks_every_effective_key(kid, active, previous, accepted):
    origin = KeyRing.from_master_secret(ACTIVE, "k2", {"k0": HISTORICAL})
    candidate = KeyRing.from_master_secret(active, kid, previous)
    proof = upgrade.create_proof(origin)
    assert set(proof["keys"]) == {"k0", "k2"}
    assert upgrade.create_proof(origin) != proof
    if accepted:
        upgrade.verify_proof(candidate, proof)
    else:
        with pytest.raises(upgrade.CompatibilityError):
            upgrade.verify_proof(candidate, proof)


def _openbao(monkeypatch, values):
    monkeypatch.setenv("SECRET_PROVIDER", "openbao")
    monkeypatch.setenv("OPENBAO_ALLOW_ENV_FALLBACK", "false")
    return OpenBaoSecretProvider(
        addr="https://openbao.invalid",
        token="token-sintetico",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={"data": {"data": values}})
        ),
    )


@pytest.mark.parametrize("kv_has_history", [False, True])
def test_legacy_origin_precedence_and_candidate_migration(monkeypatch, kv_has_history):
    monkeypatch.setenv(ID, "k2")
    legacy_raw = (
        json.dumps({"k0": "valor-ignorado", "obsolete": "chave-obsoleta"})
        if kv_has_history
        else json.dumps({"k0": HISTORICAL})
    )
    monkeypatch.setenv(PREVIOUS, legacy_raw)
    values = {"OPEN_NOTEBOOK_ENCRYPTION_KEY": ACTIVE, ID: "k2"}
    if kv_has_history:
        values[PREVIOUS] = json.dumps({"k0": HISTORICAL})

    # A interface da imagem anterior não tinha from_secret_provider. O método
    # from_env conserva a implementação da main e é executado, não simulado.
    class LegacyKeyRing:
        from_env = KeyRing.from_env

    with monkeypatch.context() as legacy:
        legacy.setattr(upgrade, "KeyRing", LegacyKeyRing)
        origin, source = upgrade.resolve_origin(_openbao(monkeypatch, values))
    assert source == ("openbao_kv" if kv_has_history else "ambiente legado")
    assert set(origin.keys) == {"k2", "k0"}
    proof = upgrade.create_proof(origin)
    with pytest.raises(SecretConfigurationError, match=PREVIOUS):
        upgrade.resolve_candidate(_openbao(monkeypatch, values))

    if kv_has_history:
        # Só a configuração candidata é saneada; o mapa válido do KV prevalece.
        monkeypatch.delenv(PREVIOUS)
        unchanged = values[PREVIOUS]
        upgrade.verify_proof(
            upgrade.resolve_candidate(_openbao(monkeypatch, values)), proof
        )
        assert values[PREVIOUS] == unchanged
        incorrect = {**values, PREVIOUS: legacy_raw}
        with pytest.raises(upgrade.CompatibilityError):
            upgrade.verify_proof(
                upgrade.resolve_candidate(_openbao(monkeypatch, incorrect)), proof
            )
    else:
        # O histórico da origem vinha do ambiente; precisa ser transferido para o KV.
        transferred = {**values, PREVIOUS: legacy_raw}
        upgrade.verify_proof(
            upgrade.resolve_candidate(_openbao(monkeypatch, transferred)), proof
        )
        assert _openbao(monkeypatch, values).get_secret(PREVIOUS) is None


def test_proof_rejects_ciphertext_for_wrong_key_and_incomplete_challenges():
    ring = KeyRing.from_master_secret(ACTIVE, "k2", {"k0": HISTORICAL})
    proof = upgrade.create_proof(ring)
    proof["keys"]["k0"] = proof["keys"]["k2"]
    with pytest.raises(upgrade.CompatibilityError):
        upgrade.verify_proof(ring, proof)
    del proof["keys"]["k0"]
    with pytest.raises(upgrade.CompatibilityError):
        upgrade.verify_proof(ring, proof)


@pytest.mark.skipif(
    os.name != "posix", reason="Artefato protegido executado nas imagens Linux."
)
def test_proof_file_private_exclusive_and_consumed(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / "proof.json"
    ring = KeyRing.from_master_secret(ACTIVE, "k1")
    proof = upgrade.create_proof(ring)
    upgrade.write_proof(path, proof)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        upgrade.write_proof(path, proof)
    upgrade.verify_proof(ring, upgrade.consume_proof(path))
    assert not path.exists()
    with pytest.raises(FileNotFoundError):
        upgrade.consume_proof(path)
    upgrade.write_proof(path, proof)
    path.chmod(0o644)
    with pytest.raises(upgrade.CompatibilityError):
        upgrade.consume_proof(path)
    assert path.exists()


@pytest.mark.skipif(
    os.name != "posix", reason="Proteção POSIX validada na imagem Linux."
)
def test_proof_rejects_shared_directory_and_link(tmp_path):
    ring = KeyRing.from_master_secret(ACTIVE)
    proof = upgrade.create_proof(ring)
    tmp_path.chmod(0o755)
    with pytest.raises(upgrade.CompatibilityError):
        upgrade.write_proof(tmp_path / "proof.json", proof)
    tmp_path.chmod(0o700)
    target = tmp_path / "proof.json"
    upgrade.write_proof(target, proof)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(OSError):
        upgrade.consume_proof(link)
    assert target.exists()
