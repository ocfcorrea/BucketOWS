"""Regressões de fechamento `FINAL-03`..`FINAL-06` e apontamentos CodeRabbit do PR #18."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.security.secrets import (
    SecretConfigurationError,
    validate_openbao_addr,
    validate_startup_secrets,
)
from open_notebook.transcriber.model_store import (
    PINNED_REVISIONS,
    WhisperModelIntegrityError,
    _atomic_swap_directory,
    prepare_whisper_model,
    recover_interrupted_whisper_swap,
    write_model_metadata,
)
from scripts.setup.adapters.coolify import (
    build_plan,
    run_coolify_preflight,
)
from scripts.setup.adapters.docker_compose import (
    generate_compose_env,
    run_docker_compose_preflight,
)
from scripts.setup.environment import (
    format_dotenv_file,
    validate_env_bundle,
    write_protected_env_file,
)
from scripts.setup.schema import (
    load_application_defaults,
    load_variables_schema,
    parse_dotenv_text,
)
from scripts.setup.secrets import manual_generation_snippet
from scripts.setup.storage import create_storage_identity
from scripts.validate_compose import parse_strict_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _base_valid_bundle() -> dict[str, str]:
    bundle, _, _ = generate_compose_env(
        mode="new",
        hardware_profile="nvidia",
        overrides={
            "APP_BASE_URL": "https://final.bucket.example",
            "STORAGE_HOST_ROOT": "/srv/final/storage",
            "EXPECTED_STORAGE_ID": "final-disk-001",
            "WEB_BIND_HOST": "10.10.0.5",
            "NVIDIA_GPU_COUNT": "2",
        },
    )
    return bundle


def test_final03_docker_native_vars_handled_without_coolify_managed_dependency() -> None:
    """FINAL-03: WEB_BIND_HOST e NVIDIA_GPU_COUNT são preservadas, validadas e exportadas sem coolify_managed."""
    schema = load_variables_schema(REPO_ROOT)
    assert schema["variables"]["WEB_BIND_HOST"]["coolify_managed"] is False
    assert schema["variables"]["NVIDIA_GPU_COUNT"]["coolify_managed"] is False

    bundle = _base_valid_bundle()
    assert bundle["WEB_BIND_HOST"] == "10.10.0.5"
    assert bundle["NVIDIA_GPU_COUNT"] == "2"

    exported = format_dotenv_file(bundle, schema=schema)
    parsed = parse_dotenv_text(exported)
    assert parsed["WEB_BIND_HOST"] == "10.10.0.5"
    assert parsed["NVIDIA_GPU_COUNT"] == "2"
    # Variáveis internal_fixed continuam fora do .env exportado
    assert "SURREAL_URL" not in parsed

    # Preservação nos modos recover e update
    _, _, upd_text = generate_compose_env(
        mode="update",
        hardware_profile="nvidia",
        existing_values=parsed,
        schema=schema,
    )
    upd_parsed = parse_dotenv_text(upd_text)
    assert upd_parsed["WEB_BIND_HOST"] == "10.10.0.5"
    assert upd_parsed["NVIDIA_GPU_COUNT"] == "2"

    _, _, rec_text = generate_compose_env(
        mode="recover",
        hardware_profile="nvidia",
        existing_values=parsed,
        schema=schema,
    )
    rec_parsed = parse_dotenv_text(rec_text)
    assert rec_parsed["WEB_BIND_HOST"] == "10.10.0.5"
    assert rec_parsed["NVIDIA_GPU_COUNT"] == "2"

    # Validação de NVIDIA_GPU_COUNT inválido é aplicada no núcleo genérico
    bad_gpu = dict(bundle)
    bad_gpu["NVIDIA_GPU_COUNT"] = "0"
    errs = validate_env_bundle(bad_gpu, schema)
    assert any("NVIDIA_GPU_COUNT" in e for e in errs)


def test_final04_and_final05_production_policy_and_openbao_constraints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FINAL-04/05: APP_ENV=development/test não relaxa Coolify/Compose prod/runtime; OpenBao externo marcado experimental."""
    schema = load_variables_schema(REPO_ROOT)
    app_defaults = load_application_defaults(REPO_ROOT)
    bundle = _base_valid_bundle()

    # 1. Runtime & secrets fail-closed quando BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true mesmo com APP_ENV=development
    monkeypatch.setenv("BUCKETOWS_ENFORCE_PRODUCTION_POLICY", "true")
    monkeypatch.setenv("APP_ENV", "development")
    with pytest.raises(SecretConfigurationError, match="BUCKETOWS_ENFORCE_PRODUCTION_POLICY"):
        validate_openbao_addr("http://openbao.internal:8200", app_env="development")
    with pytest.raises(SecretConfigurationError, match="BUCKETOWS_ENFORCE_PRODUCTION_POLICY"):
        validate_openbao_addr("https://openbao.internal:8200", app_env="development")
    with pytest.raises(SecretConfigurationError, match="BUCKETOWS_ENFORCE_PRODUCTION_POLICY"):
        validate_startup_secrets()
    with pytest.raises(RuntimeError, match="BUCKETOWS_ENFORCE_PRODUCTION_POLICY"):
        BucketOWSRuntime(persist=False, storage_root=tmp_path)

    # 2. Compose oficiais declaram BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true
    for rel in ("deploy/compose.production.yml", "deploy/compose.coolify.yml", "deploy/compose.coolify.cpu.yml"):
        data = parse_strict_yaml(REPO_ROOT / rel)
        for svc in ("bucketows-init", "bucketows-db-migrate", "bucketows-api", "bucketows-worker", "bucketows-transcriber"):
            env_list = [str(x) for x in (data["services"][svc].get("environment") or [])]
            assert "BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true" in env_list, f"{rel}:{svc} sem BUCKETOWS_ENFORCE_PRODUCTION_POLICY"
        api_nets = set(data["services"]["bucketows-api"]["networks"])
        assert "bucketows-public-net" not in api_nets and "bucketows-outbound-net" not in api_nets

    # 3. Coolify build_plan + run_coolify_preflight não relaxam política quando APP_ENV=development/test
    app_obj = {
        "uuid": "app-final04",
        "name": "bucketows-prod",
        "git_repository": "https://github.com/ocfcorrea/BucketOWS",
        "git_branch": "main",
        "build_pack": "dockercompose",
        "base_directory": "/deploy",
        "docker_compose_location": "/compose.coolify.yml",
        "ports_exposes": "3010",
        "fqdn": "https://bucket.example.com",
        "is_preview_deployments_enabled": False,
        "is_auto_deploy_enabled": False,
        "is_raw_compose_deployment_enabled": False,
        "connect_to_docker_network": False,
        "redact_all_env_values_in_logs": True,
    }
    remote_envs = [
        {"uuid": f"e-{i}", "key": k, "value": v, "is_preview": False, "is_shown_once": False, "is_buildtime": False, "is_runtime": True, "is_literal": True, "is_multiline": False}
        for i, (k, v) in enumerate(bundle.items())
        if schema["variables"][k].get("coolify_managed")
    ]
    # Simula tentativa de rebaixamento no Coolify com APP_ENV=development + OPENBAO HTTP + CLAMAV false
    plan_bad = build_plan(
        application=app_obj,
        remote_envs=remote_envs,
        mode="update",
        overrides={
            "APP_ENV": "development",
            "CLAMAV_REQUIRED": "false",
            "COOKIE_SECURE": "false",
            "SECRET_PROVIDER": "openbao",
            "OPENBAO_ADDR": "http://openbao.internal:8200",
            "OPENBAO_ROLE_ID": "role-1",
            "OPENBAO_SECRET_ID": "secret-val-0123456789",
        },
        schema=schema,
        app_defaults=app_defaults,
        hardware_profile="nvidia",
    )
    joined_errs = " | ".join(plan_bad.validation_errors)
    assert "APP_ENV" in joined_errs
    assert "OPENBAO_ADDR" in joined_errs
    assert "CLAMAV_REQUIRED" in joined_errs
    assert "COOKIE_SECURE" in joined_errs

    # 4. Aviso explícito de OpenBao experimental no preflight Coolify e Docker Compose (FINAL-05)
    openbao_envs = [dict(e) for e in remote_envs]
    for item in openbao_envs:
        if item["key"] == "SECRET_PROVIDER":
            item["value"] = "openbao"
        elif item["key"] == "OPENBAO_ADDR":
            item["value"] = "https://openbao.internal:8200"
        elif item["key"] == "OPENBAO_ROLE_ID":
            item["value"] = "role-id-1"
        elif item["key"] == "OPENBAO_SECRET_ID":
            item["value"] = "secret-id-0123456789"
    pf_cool = run_coolify_preflight(
        application=app_obj,
        remote_envs=openbao_envs,
        schema=schema,
        app_defaults=app_defaults,
        repo_root=REPO_ROOT,
        hardware_profile="nvidia",
    )
    assert any("OpenBao" in it.label and it.status == "WARN" and "internal:true" in it.detail for it in pf_cool)

    openbao_bundle = {
        **bundle,
        "SECRET_PROVIDER": "openbao",
        "OPENBAO_ADDR": "https://openbao.internal:8200",
        "OPENBAO_ROLE_ID": "role-id-1",
        "OPENBAO_SECRET_ID": "secret-id-0123456789",
    }
    pf_dc = run_docker_compose_preflight(
        values=openbao_bundle,
        target="production",
        hardware_profile="nvidia",
        repo_root=REPO_ROOT,
        validation_scope="configuration",
    )
    assert any("openbao" in it.label.lower() and "internal:true" in it.detail for it in pf_dc)

    # CodeRabbit [20]: atualização de segredo remoto vazio gera cópia em newly_generated_secrets
    empty_app_sec = [
        {**e, "value": ""} if e["key"] == "APP_SECRET" else e
        for e in remote_envs
    ]
    plan_rec_gen = build_plan(
        application=app_obj,
        remote_envs=empty_app_sec,
        mode="update",
        overrides={},
        schema=schema,
        app_defaults=app_defaults,
        hardware_profile="nvidia",
        allow_generate_missing_secrets_on_update=True,
    )
    assert "APP_SECRET" in plan_rec_gen.newly_generated_secrets
    assert len(plan_rec_gen.newly_generated_secrets["APP_SECRET"]) >= 32


def test_final06_whisper_interrupted_swap_recovery_offline(tmp_path: Path) -> None:
    """FINAL-06: recupera última versão Whisper íntegra offline após queda entre os renomes de promoção."""
    root = tmp_path / "whisper_models"
    root.mkdir()
    rev = PINNED_REVISIONS["tiny"]

    def _populate(target: Path, model_name: str, model_rev: str, marker: bytes = b"v1") -> None:
        (target / "config.json").write_text('{"model":"tiny"}', encoding="utf-8")
        (target / "model.bin").write_bytes(b"weights-" + marker)
        (target / "tokenizer.json").write_text('{"tok":1}', encoding="utf-8")
        (target / "vocabulary.txt").write_text("hola\nmundo\n", encoding="utf-8")

    # Prepara v1 ativa
    active = prepare_whisper_model(
        model_name="tiny",
        model_dir=root,
        revision=rev,
        allow_download=True,
        strict=True,
        downloader=lambda stg, m, r: _populate(stg, m, r, b"valid-v1"),
        verify_load=lambda d: None,
    )
    assert (active / "model.bin").read_bytes() == b"weights-valid-v1"

    # Simula interrupção exatamente entre rename(active -> .previous-...) e rename(staging -> active)
    crashed_backup = root / ".previous-local-tiny-crash01"
    os.replace(active, crashed_backup)
    stale_staging = root / ".staging-tiny-unfinished"
    stale_staging.mkdir()
    (stale_staging / "model.bin").write_bytes(b"partial")
    assert not active.exists()

    # Recuperação offline (sem download) deve restaurar o modelo anterior íntegro e remover staging órfão
    recovered = prepare_whisper_model(
        model_name="tiny",
        model_dir=root,
        revision=rev,
        allow_download=False,
        strict=True,
        verify_load=lambda d: None,
    )
    assert recovered == active
    assert (active / "model.bin").read_bytes() == b"weights-valid-v1"
    assert not crashed_backup.exists()
    assert not stale_staging.exists()

    # Caso ativo esteja corrompido enquanto existir .previous válido, recupera backup válido offline
    (active / "model.bin").write_bytes(b"corrupted-by-crash")
    backup_v2 = root / ".previous-local-tiny-good02"
    backup_v2.mkdir()
    _populate(backup_v2, "tiny", rev, b"valid-backup")
    write_model_metadata(backup_v2, model_name="tiny", revision=rev)
    res_rec = recover_interrupted_whisper_swap(
        model_name="tiny",
        model_dir=root,
        revision=rev,
        verify_load=lambda d: None,
    )
    assert res_rec == active
    assert (active / "model.bin").read_bytes() == b"weights-valid-backup"

    # Falha na pós-verificação durante _atomic_swap_directory faz rollback imediato preservando o modelo anterior
    bad_stg = root / ".staging-tiny-badswap"
    bad_stg.mkdir()
    _populate(bad_stg, "tiny", rev, b"bad-new")
    write_model_metadata(bad_stg, model_name="tiny", revision=rev)

    def _fail_post(d: Path) -> None:
        raise WhisperModelIntegrityError("falha simulada pós-swap")

    with pytest.raises(WhisperModelIntegrityError):
        _atomic_swap_directory(bad_stg, active, post_swap_check=_fail_post)
    assert (active / "model.bin").read_bytes() == b"weights-valid-backup"


def test_coderabbit_hardlink_probe_env_parser_and_remote_docker_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressões CodeRabbit [9], [10], [11], [14], [15], [16] e [17]."""
    bundle = _base_valid_bundle()

    # [9] e [10]: sonda remota rejeita path divergente e booleano como string "false"
    pf_bad_str = run_docker_compose_preflight(
        values=bundle,
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        validation_scope="remote-host",
        remote_host_probe={
            "storage_root": "/srv/final/storage",
            "storage_exists": "false",
            "storage_is_dir": True,
            "storage_is_symlink": False,
            "storage_writable": True,
            "dedicated_mount": True,
            "identity_id": "final-disk-001",
            "free_mb": 4096,
            "docker_ok": "false",
        },
    )
    assert any(it.status == "FAIL" and "Armazenamento" in it.label for it in pf_bad_str)
    assert any(it.status == "FAIL" and "Docker Engine" in it.label for it in pf_bad_str)

    pf_bad_path = run_docker_compose_preflight(
        values=bundle,
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        validation_scope="remote-host",
        remote_host_probe={
            "storage_root": "/srv/OUTRO/storage",
            "storage_exists": True,
            "storage_is_dir": True,
            "storage_is_symlink": False,
            "storage_writable": True,
            "dedicated_mount": True,
            "identity_id": "final-disk-001",
            "free_mb": 4096,
            "docker_ok": True,
        },
    )
    assert any(it.status == "FAIL" and "Armazenamento" in it.label for it in pf_bad_path)

    # [11]: DOCKER_HOST remoto em --validation-scope local-host bloqueia mistura local + remoto
    st_dir = tmp_path / "local_st"
    st_dir.mkdir()
    create_storage_identity(st_dir, storage_id="final-disk-001", require_dedicated_mount=False, authorize_create=True)
    monkeypatch.setenv("DOCKER_HOST", "ssh://admin@remote-host.invalid")
    pf_remote_docker = run_docker_compose_preflight(
        values={**bundle, "STORAGE_HOST_ROOT": st_dir.as_posix(), "REQUIRE_DEDICATED_MOUNT": "false"},
        target="production",
        hardware_profile="cpu",
        repo_root=REPO_ROOT,
        validation_scope="local-host",
    )
    assert any(it.status == "FAIL" and "remoto" in it.detail for it in pf_remote_docker)
    monkeypatch.delenv("DOCKER_HOST", raising=False)

    # [14]: write_protected_env_file sem overwrite jamais chama os.replace se os.link falhar com OSError
    monkeypatch.setattr(os, "replace", lambda *a, **kw: pytest.fail("os.replace chamado indevidamente com overwrite=False"))
    monkeypatch.setattr(os, "link", lambda *a, **kw: (_ for _ in ()).throw(OSError("EXDEV no hardlinks")))
    target_env = tmp_path / "no_replace.env"
    write_protected_env_file(target_env, "APP_NAME=BucketOWS\n", overwrite=False)
    assert "BucketOWS" in target_env.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_protected_env_file(target_env, "APP_NAME=Outro\n", overwrite=False)
    assert "BucketOWS" in target_env.read_text(encoding="utf-8")

    # [15]: comentários sem aspas no .env não contaminam valor
    parsed = parse_dotenv_text(
        'APP_SECRET= # nota vazia\nFOO=bar # comentario inline\nKEEP=abc#123\nQUOTED="a # b"\n'
    )
    assert parsed["APP_SECRET"] == ""
    assert parsed["FOO"] == "bar"
    assert parsed["KEEP"] == "abc#123"
    assert parsed["QUOTED"] == "a # b"

    # [16]: manual_generation_snippet captura falha do openssl antes do printf
    snippet = manual_generation_snippet()
    assert 'val="$(openssl rand -hex 32)"' in snippet
    assert "EXPECTED_STORAGE_ID" in snippet
