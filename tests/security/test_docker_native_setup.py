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
from scripts.setup.preflight import (
    EXIT_CODE_HOST_VALIDATION_REQUIRED,
    EXIT_CODE_NOT_READY,
    VERDICT_CONFIGURATION_VALIDATED,
    VERDICT_HOST_VALIDATION,
    VERDICT_NOT_READY,
    VERDICT_READY,
    classify_preflight_result,
    format_preflight_report,
)
from scripts.setup.schema import validate_schema_sync
from scripts.setup.secrets import ExistingSecretMissingError, manual_generation_snippet
from scripts.setup.storage import (
    IDENTITY_FILENAME,
    LEGACY_SENTINEL_FILENAME,
    classify_storage_identity,
    create_storage_identity,
    read_storage_identity,
)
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
    """Provisiona .env standalone para Docker Compose e valida escopos e transições CPU/NVIDIA (STAB-01/02)."""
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

    parsed_cpu = parse_env_file_vars(env_cpu)
    assert parsed_cpu["OLLAMA_FLASH_ATTENTION"] == "0"
    assert parsed_cpu["WHISPER_DEVICE"] == "cpu"
    assert parsed_cpu["WHISPER_ALLOW_EXPERIMENTAL_GPU"] == "false"
    assert parsed_cpu["STORAGE_HOST_ROOT"] == "/srv/thirdparty/bucketows"
    assert len({parsed_cpu[k] for k in INDEPENDENT_CREDENTIAL_NAMES}) == len(INDEPENDENT_CREDENTIAL_NAMES)

    # 1) Escopo 'configuration' não toca /srv/thirdparty/bucketows no runner Linux/estação,
    # aprova a configuração administrativa (code 0), mas NUNCA afirma prontidão física do host!
    items_cfg_cpu = run_docker_compose_preflight(
        values=parsed_cpu,
        env_file=env_cpu,
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        run_docker_config=bool(shutil.which("docker")),
        validation_scope="configuration",
    )
    report_cfg_cpu, code_cfg_cpu = format_preflight_report(
        items_cfg_cpu,
        title="BUCKETOWS — PREFLIGHT DOCKER COMPOSE",
        validation_scope="configuration",
    )
    assert code_cfg_cpu == 0, report_cfg_cpu
    assert VERDICT_CONFIGURATION_VALIDATED in report_cfg_cpu
    assert VERDICT_HOST_VALIDATION in report_cfg_cpu
    assert VERDICT_READY not in report_cfg_cpu
    assert "[PASS]         Perfil de hardware CPU" in report_cfg_cpu
    summary_cfg = classify_preflight_result(items_cfg_cpu, validation_scope="configuration")
    assert summary_cfg["configuration_validated"] is True
    assert summary_cfg["host_validated"] is False
    assert summary_cfg["ready_for_controlled_deployment"] is False
    # Automação exigindo host validado recebe código 3 (HOST VALIDATION REQUIRED)
    summary_strict = classify_preflight_result(
        items_cfg_cpu, validation_scope="configuration", require_host_ready=True
    )
    assert summary_strict["exit_code"] == EXIT_CODE_HOST_VALIDATION_REQUIRED

    # 2) Divergência entre perfil solicitado (nvidia) e .env (cpu) deve falhar fechado
    items_mismatch = run_docker_compose_preflight(
        values=parsed_cpu,
        env_file=env_cpu,
        target="production",
        hardware_profile="nvidia",
        repo_root=REPO_ROOT,
        run_docker_config=False,
        validation_scope="configuration",
    )
    rep_mismatch, code_mismatch = format_preflight_report(items_mismatch, validation_scope="configuration")
    assert code_mismatch == EXIT_CODE_NOT_READY, rep_mismatch
    assert "Divergência entre perfil 'nvidia'" in rep_mismatch

    # 3) Atualização CPU -> NVIDIA preserva integralmente os 11 segredos e atualiza perfil efetivo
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
    parsed_nv = parse_env_file_vars(env_cpu)
    assert parsed_nv["OLLAMA_FLASH_ATTENTION"] == "1"
    for k in INDEPENDENT_CREDENTIAL_NAMES:
        assert parsed_nv[k] == parsed_cpu[k]

    items_cfg_nv = run_docker_compose_preflight(
        values=parsed_nv,
        env_file=env_cpu,
        target="production",
        hardware_profile="nvidia",
        repo_root=REPO_ROOT,
        run_docker_config=bool(shutil.which("docker")),
        validation_scope="configuration",
    )
    report_cfg_nv, code_cfg_nv = format_preflight_report(items_cfg_nv, validation_scope="configuration")
    assert code_cfg_nv == 0, report_cfg_nv
    assert "[PASS]         Perfil de hardware NVIDIA" in report_cfg_nv

    # 4) Atualização NVIDIA -> CPU reverte OLLAMA_FLASH_ATTENTION=0 preservando segredos
    rc_back_cpu = setup_main(
        [
            "generate",
            "--adapter",
            "compose",
            "--target",
            "production",
            "--hardware",
            "cpu",
            "--mode",
            "update",
            "--non-interactive",
            "--config-file",
            str(env_cpu),
            "--output",
            str(env_cpu),
        ]
    )
    assert rc_back_cpu == 0
    parsed_back_cpu = parse_env_file_vars(env_cpu)
    assert parsed_back_cpu["OLLAMA_FLASH_ATTENTION"] == "0"
    for k in INDEPENDENT_CREDENTIAL_NAMES:
        assert parsed_back_cpu[k] == parsed_cpu[k]

    # 5) Escopo 'local-host' em caminho inexistente falha como NOT READY (código 1)
    items_local_fail = run_docker_compose_preflight(
        values=parsed_back_cpu,
        env_file=env_cpu,
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        run_docker_config=False,
        validation_scope="local-host",
    )
    rep_local_fail, code_local_fail = format_preflight_report(items_local_fail, validation_scope="local-host")
    assert code_local_fail == EXIT_CODE_NOT_READY, rep_local_fail
    assert VERDICT_NOT_READY in rep_local_fail

    # 6) Escopo 'remote-host' sem sonda autorizada nunca presume acesso local e exige validação remota (código 3)
    items_remote_unverified = run_docker_compose_preflight(
        values=parsed_back_cpu,
        env_file=env_cpu,
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        run_docker_config=False,
        validation_scope="remote-host",
    )
    rep_remote, code_remote = format_preflight_report(items_remote_unverified, validation_scope="remote-host")
    assert code_remote == EXIT_CODE_HOST_VALIDATION_REQUIRED, rep_remote
    assert VERDICT_HOST_VALIDATION in rep_remote

    # 7) Seleção de arquivos e comandos reproduzíveis com --env-file explícito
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

    # 8) Recuperação sem segredos existentes falha fechado sem regenerar chaves
    with pytest.raises(ExistingSecretMissingError):
        generate_compose_env(
            mode="recover",
            hardware_profile="cpu",
            existing_values={},
            overrides={"APP_BASE_URL": "https://kb.example", "STORAGE_HOST_ROOT": "/srv/data", "EXPECTED_STORAGE_ID": "id-1"},
        )


def test_preflight_hardware_profiles_new_install_and_remote_probe(tmp_path: Path) -> None:
    """Separa instalação nova NVIDIA, CPU e validação autorizada remote-host (STAB-01/02)."""
    env_nv = tmp_path / "prod-nvidia.env"
    rc = setup_main(
        [
            "generate",
            "--adapter",
            "compose",
            "--target",
            "production",
            "--hardware",
            "nvidia",
            "--mode",
            "new",
            "--non-interactive",
            "--base-url",
            "https://gpu.thirdparty.example",
            "--storage-root",
            "/srv/gpu/bucketows",
            "--expected-storage-id",
            "gpu-disk-01",
            "--output",
            str(env_nv),
        ]
    )
    assert rc == 0
    parsed_nv = parse_env_file_vars(env_nv)
    assert parsed_nv["OLLAMA_FLASH_ATTENTION"] == "1"
    assert parsed_nv["WHISPER_DEVICE"] == "cpu"

    items_ok = run_docker_compose_preflight(
        values=parsed_nv,
        env_file=env_nv,
        target="production",
        hardware_profile="nvidia",
        repo_root=REPO_ROOT,
        run_docker_config=bool(shutil.which("docker")),
        validation_scope="remote-host",
        remote_host_probe={
            "storage_root": "/srv/gpu/bucketows",
            "storage_exists": True,
            "storage_is_dir": True,
            "storage_is_symlink": False,
            "storage_writable": True,
            "dedicated_mount": True,
            "identity_id": "gpu-disk-01",
            "free_mb": 40960,
            "docker_ok": True,
            "docker_context": "prod-gpu",
            "nvidia_ok": True,
        },
    )
    rep_ok, code_ok = format_preflight_report(items_ok, validation_scope="remote-host")
    assert code_ok == 0, rep_ok
    assert VERDICT_READY in rep_ok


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


def test_storage_identity_edge_states_never_overwrite_invalid_or_divergent(tmp_path: Path) -> None:
    """Garante classificação exata de identidade e proibição de sobrescrita silenciosa (STAB-06..08)."""
    empty_dir = tmp_path / "empty_id"
    empty_dir.mkdir()
    (empty_dir / IDENTITY_FILENAME).write_text("", encoding="utf-8")
    assert classify_storage_identity(empty_dir)[0] == "empty"
    with pytest.raises(FileExistsError):
        create_storage_identity(empty_dir, storage_id="new-id-01", authorize_create=True)
    assert (empty_dir / IDENTITY_FILENAME).read_text(encoding="utf-8") == ""

    dup_dir = tmp_path / "dup_id"
    dup_dir.mkdir()
    (dup_dir / IDENTITY_FILENAME).write_text(
        "BUCKETOWS_STORAGE_ID=id-one\nBUCKETOWS_STORAGE_ID=id-two\n",
        encoding="utf-8",
    )
    assert classify_storage_identity(dup_dir)[0] == "duplicate"
    with pytest.raises(FileExistsError):
        create_storage_identity(dup_dir, storage_id="id-three", authorize_create=True)

    div_dir = tmp_path / "div_id"
    div_dir.mkdir()
    (div_dir / IDENTITY_FILENAME).write_text("BUCKETOWS_STORAGE_ID=actual-id-1\n", encoding="utf-8")
    assert classify_storage_identity(div_dir, expected_id="other-id-2")[0] == "divergent"

    leg_conflict = tmp_path / "legacy_conflict"
    leg_conflict.mkdir()
    (leg_conflict / IDENTITY_FILENAME).write_text("BUCKETOWS_STORAGE_ID=primary-1\n", encoding="utf-8")
    (leg_conflict / LEGACY_SENTINEL_FILENAME).write_text("legacy-2\n", encoding="utf-8")
    assert classify_storage_identity(leg_conflict)[0] == "duplicate"

    # Diretório inexistente ou caminho relativo falha fechado
    with pytest.raises(FileNotFoundError):
        create_storage_identity(tmp_path / "missing_dir", authorize_create=True)
    with pytest.raises(ValueError):
        create_storage_identity(Path("relative/path"), authorize_create=True)
