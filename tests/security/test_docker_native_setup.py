"""Testes de arquitetura Docker-Native First, perfis CPU/NVIDIA, storage e equivalência Compose."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES
from scripts.setup.adapters.docker_compose import (
    compose_files_for,
    generate_compose_env,
    render_compose_commands,
    run_docker_compose_preflight,
)
from scripts.setup.cli import main as setup_main
from scripts.setup.environment import parse_env_file_vars
from scripts.setup.preflight import format_preflight_report
from scripts.setup.schema import validate_schema_sync
from scripts.setup.secrets import ExistingSecretMissingError, manual_generation_snippet
from scripts.setup.storage import create_storage_identity, read_storage_identity
from scripts.validate_compose import (
    parse_strict_yaml,
    validate_compose_equivalence,
    validate_production_compose,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_production_compose_canonical_and_equivalence_with_coolify(tmp_path: Path) -> None:
    """Garante 14 serviços sem GPU obrigatória na base, zero caminhos OWS fixos e equivalência com Coolify."""
    prod_path = REPO_ROOT / "deploy" / "compose.production.yml"
    cpu_path = REPO_ROOT / "deploy" / "compose.production.cpu.yml"
    nvidia_path = REPO_ROOT / "deploy" / "compose.production.nvidia.yml"
    coolify_path = REPO_ROOT / "deploy" / "compose.coolify.yml"

    assert validate_production_compose(prod_path) == []
    assert validate_production_compose(coolify_path) == []
    assert validate_compose_equivalence(prod_path, coolify_path, nvidia_path) == []
    assert validate_schema_sync(REPO_ROOT) == []

    prod_yaml = parse_strict_yaml(prod_path)
    assert "deploy" not in prod_yaml["services"]["bucketows-ollama"]
    cpu_yaml = parse_strict_yaml(cpu_path)
    assert "nvidia" not in yaml.safe_dump(cpu_yaml).lower()
    nv_yaml = parse_strict_yaml(nvidia_path)
    nv_devs = nv_yaml["services"]["bucketows-ollama"]["deploy"]["resources"]["reservations"]["devices"]
    assert nv_devs[0]["driver"] == "nvidia"

    # Mutação em uma cópia de compose.coolify.yml deve ser detectada pela checagem de equivalência
    bad_coolify = tmp_path / "compose.coolify.bad.yml"
    shutil.copy2(coolify_path, bad_coolify)
    txt = bad_coolify.read_text(encoding="utf-8").replace("ALLOW_PUBLIC_REGISTRATION=false", "ALLOW_PUBLIC_REGISTRATION=true")
    bad_coolify.write_text(txt, encoding="utf-8")
    equiv_errs = validate_compose_equivalence(prod_path, bad_coolify, nvidia_path)
    assert any("bucketows-api" in err for err in equiv_errs)


def test_setup_standalone_docker_compose_cpu_and_nvidia_without_coolify(tmp_path: Path) -> None:
    """Provisiona .env standalone para Docker Compose sem diretivas Coolify nem caminhos do mantenedor."""
    env_cpu = tmp_path / "prod-cpu.env"
    rc = setup_main(
        [
            "generate",
            "--adapter",
            "compose",
            "--target",
            "production",
            "--hardware",
            "cpu",
            "--mode",
            "new",
            "--non-interactive",
            "--base-url",
            "https://kb.thirdparty.example",
            "--storage-root",
            "/srv/thirdparty/bucketows",
            "--expected-storage-id",
            "thirdparty-disk-01",
            "--output",
            str(env_cpu),
        ]
    )
    assert rc == 0
    raw = env_cpu.read_text(encoding="utf-8")
    assert "# coolify:" not in raw
    assert "/mnt/storage-dockers/SISTEMAS/bucketows" not in raw

    parsed = parse_env_file_vars(env_cpu)
    assert parsed["OLLAMA_FLASH_ATTENTION"] == "0"
    assert parsed["WHISPER_DEVICE"] == "cpu"
    assert parsed["WHISPER_ALLOW_EXPERIMENTAL_GPU"] == "false"
    assert parsed["STORAGE_HOST_ROOT"] == "/srv/thirdparty/bucketows"
    assert len({parsed[k] for k in INDEPENDENT_CREDENTIAL_NAMES}) == len(INDEPENDENT_CREDENTIAL_NAMES)

    # Atualização preserva integralmente os 11 segredos existentes!
    rc_upd = setup_main(
        [
            "generate",
            "--adapter",
            "compose",
            "--target",
            "production",
            "--hardware",
            "nvidia",
            "--mode",
            "update",
            "--non-interactive",
            "--config-file",
            str(env_cpu),
            "--output",
            str(env_cpu),
        ]
    )
    assert rc_upd == 0
    parsed_after = parse_env_file_vars(env_cpu)
    for k in INDEPENDENT_CREDENTIAL_NAMES:
        assert parsed_after[k] == parsed[k]

    # Preflight genérico aprova configuração válida e sinaliza apenas verificações de host/TLS/backup
    items = run_docker_compose_preflight(
        values=parsed_after,
        env_file=env_cpu,
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        run_docker_config=False,
    )
    report, code = format_preflight_report(items, title="BUCKETOWS — PREFLIGHT DOCKER COMPOSE")
    assert code == 0
    assert "[PASS]         Perfil de hardware CPU" in report

    # Seleção de arquivos e comandos reproduzíveis com --env-file explícito
    assert compose_files_for(target="production", hardware_profile="cpu") == [
        "deploy/compose.production.yml",
        "deploy/compose.production.cpu.yml",
    ]
    assert compose_files_for(target="production", hardware_profile="nvidia", expose_localhost=True) == [
        "deploy/compose.production.yml",
        "deploy/compose.production.nvidia.yml",
        "deploy/compose.production.localhost.yml",
    ]
    cmds = render_compose_commands(env_file=env_cpu, target="production", hardware_profile="nvidia")
    assert "--env-file" in cmds["up"]
    assert "deploy/compose.production.nvidia.yml" in cmds["up"]

    # Recuperação sem segredos existentes falha fechado sem regenerar chaves
    with pytest.raises(ExistingSecretMissingError):
        generate_compose_env(
            mode="recover",
            hardware_profile="cpu",
            existing_values={},
            overrides={"APP_BASE_URL": "https://kb.example", "STORAGE_HOST_ROOT": "/srv/data", "EXPECTED_STORAGE_ID": "id-1"},
        )


def test_storage_identity_preservation_and_universal_wizard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Garante autorização explícita na criação de identidade, preservação de ID e fluxo PT/EN."""
    storage_dir = tmp_path / "host_vol"
    storage_dir.mkdir()

    # Sem autorização explícita -> recusa criar
    with pytest.raises(PermissionError):
        create_storage_identity(storage_dir, authorize_create=False)

    # Com autorização -> cria e preserva em chamada subsequente sem substituir!
    sid1, created1 = create_storage_identity(storage_dir, storage_id="vol-xyz-01", authorize_create=True)
    assert created1 is True
    assert sid1 == "vol-xyz-01"
    sid2, created2 = create_storage_identity(storage_dir, storage_id="outro-id-indevido", authorize_create=True)
    assert created2 is False
    assert sid2 == "vol-xyz-01"
    assert read_storage_identity(storage_dir) == "vol-xyz-01"

    # Assistente interativo universal (Inglês · Docker Compose · CPU · Nova instalação)
    out_en = tmp_path / "en.env"
    answers = iter(
        [
            "2",  # English
            "1",  # Docker Compose
            "1",  # CPU
            "1",  # New install
            str(out_en),
            "https://en.example.org",
            str(storage_dir),
            "vol-xyz-01",
            "3010",
            "gemma4:e2b-it-qat",
            "embeddinggemma",
            "small",
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _p="": next(answers))
    assert setup_main([]) == 0
    assert "APP_BASE_URL=https://en.example.org" in out_en.read_text(encoding="utf-8")

    # Alternativa manual inclui todos os 11 segredos com openssl rand -hex 32
    snippet = manual_generation_snippet()
    assert "openssl rand -hex 32" in snippet
    for k in INDEPENDENT_CREDENTIAL_NAMES:
        assert k in snippet
