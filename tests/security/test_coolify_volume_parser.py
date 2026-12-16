"""Regressão específica para compatibilidade dos volumes Compose no parser oficial do Coolify."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

from scripts.setup.adapters.coolify import run_coolify_preflight
from scripts.setup.environment import build_env_bundle, validate_env_bundle
from scripts.setup.schema import load_variables_schema
from scripts.validate_compose import (
    parse_strict_yaml,
    validate_compose_equivalence,
    validate_coolify_compose_parser_compatibility,
    validate_production_compose,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def _isolated_compose_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Ambiente isolado mínimo sem herdar STORAGE_HOST_ROOT nem variáveis de dotenv externos."""
    base: dict[str, str] = {}
    for key in ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"):
        if key in os.environ:
            base[key] = os.environ[key]
    base.update(
        {
            "APP_BASE_URL": "https://kb.example.org",
            "SURREAL_ROOT_USER": "root",
            "SURREAL_ROOT_PASSWORD": "root-secret-0123456789abcdef",
            "SURREAL_MIGRATION_PASSWORD": "mig-secret-0123456789abcdef",
            "SURREAL_USER": "bucketows_app",
            "SURREAL_PASSWORD": "app-secret-0123456789abcdef",
            "SURREAL_BACKUP_PASSWORD": "bkp-secret-0123456789abcdef",
            "APP_SECRET": "app-token-0123456789abcdef012345",
            "SESSION_SECRET": "ses-token-0123456789abcdef012345",
            "OPEN_NOTEBOOK_ENCRYPTION_KEY": "enc-token-0123456789abcdef012345",
            "BOOTSTRAP_TOKEN": "boot-token-0123456789abcdef0123",
            "RESTIC_PASSWORD": "restic-token-0123456789abcdef01",
            "EGRESS_SHARED_TOKEN": "egress-token-0123456789abcdef01",
            "BACKUP_COORD_TOKEN": "backup-coord-token-0123456789ab",
        }
    )
    if extra:
        base.update(extra)
    return base


def test_coolify_compose_files_pass_official_volume_parser_rules_for_nvidia_and_cpu() -> None:
    """Confirma que compose.coolify.yml e compose.coolify.cpu.yml atendem ao parser Coolify e preservam 14 serviços."""
    coolify_nvidia = REPO_ROOT / "deploy" / "compose.coolify.yml"
    coolify_cpu = REPO_ROOT / "deploy" / "compose.coolify.cpu.yml"
    prod = REPO_ROOT / "deploy" / "compose.production.yml"
    nvidia_override = REPO_ROOT / "deploy" / "compose.production.nvidia.yml"

    assert validate_coolify_compose_parser_compatibility(coolify_nvidia) == []
    assert validate_coolify_compose_parser_compatibility(coolify_cpu) == []
    assert validate_production_compose(coolify_nvidia) == []
    assert validate_production_compose(coolify_cpu) == []
    assert validate_compose_equivalence(prod, coolify_nvidia, nvidia_override) == []

    for cpath in (coolify_nvidia, coolify_cpu):
        parsed = parse_strict_yaml(cpath)
        services = parsed["services"]
        assert len(services) == 14
        init_env = services["bucketows-init"]["environment"]
        assert "STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}" in init_env

        for svc_name, svc_cfg in services.items():
            for vol in (svc_cfg.get("volumes") or []):
                assert isinstance(vol, dict), f"{cpath.name} ({svc_name}): volume deve usar sintaxe longa no Coolify"
                assert vol.get("type") == "bind"
                src = str(vol.get("source") or "")
                assert "${STORAGE_HOST_ROOT}" in src
                assert ":?" not in src
                if vol.get("target") == "/storage-root":
                    assert ((vol.get("bind") or {}).get("create_host_path")) is False
                else:
                    assert ((vol.get("bind") or {}).get("create_host_path")) is not False


def test_coolify_parser_rejects_required_question_mark_and_short_storage_syntax(tmp_path: pathlib.Path) -> None:
    """Reproduz o bloqueio exato de `${VAR:?...}` no Coolify e previne regressão para sintaxe curta."""
    bad_array = tmp_path / "compose.bad-array.yml"
    bad_array.write_text(
        """
services:
  bucketows-init:
    image: busybox
    environment:
      - STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}
    volumes:
      - type: bind
        source: ${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}
        target: /storage-root
        bind:
          create_host_path: false
""".strip()
        + "\n",
        encoding="utf-8",
    )
    errs_array = validate_coolify_compose_parser_compatibility(bad_array)
    assert any(
        "Invalid Docker volume definition (array syntax)" in e and "contains forbidden character '${'" in e
        for e in errs_array
    ), errs_array

    bad_subpath_q = tmp_path / "compose.bad-subpath-q.yml"
    bad_subpath_q.write_text(
        """
services:
  bucketows-init:
    image: busybox
    environment:
      - STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}
  bucketows-db:
    image: surrealdb/surrealdb:v2.7.0
    volumes:
      - ${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}/database:/mydata
""".strip()
        + "\n",
        encoding="utf-8",
    )
    errs_sub = validate_coolify_compose_parser_compatibility(bad_subpath_q)
    assert any("Invalid Docker volume definition" in e and "contains forbidden character '${'" in e for e in errs_sub), (
        errs_sub
    )

    bad_short = tmp_path / "compose.bad-short.yml"
    bad_short.write_text(
        """
services:
  bucketows-init:
    image: busybox
    environment:
      - STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}
  bucketows-db:
    image: surrealdb/surrealdb:v2.7.0
    volumes:
      - ${STORAGE_HOST_ROOT}/database:/mydata
""".strip()
        + "\n",
        encoding="utf-8",
    )
    errs_short = validate_coolify_compose_parser_compatibility(bad_short)
    assert any("volume nomeado" in e for e in errs_short), errs_short

    bad_sub_nocreate = tmp_path / "compose.bad-sub-nocreate.yml"
    bad_sub_nocreate.write_text(
        """
services:
  bucketows-init:
    image: busybox
    environment:
      - STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}
    volumes:
      - type: bind
        source: ${STORAGE_HOST_ROOT}
        target: /storage-root
        bind:
          create_host_path: false
  bucketows-db:
    image: surrealdb/surrealdb:v2.7.0
    volumes:
      - type: bind
        source: ${STORAGE_HOST_ROOT}/database
        target: /mydata
        bind:
          create_host_path: false
""".strip()
        + "\n",
        encoding="utf-8",
    )
    errs_nc = validate_coolify_compose_parser_compatibility(bad_sub_nocreate)
    assert any("não deve definir bind.create_host_path: false" in e for e in errs_nc), errs_nc


def test_compose_equivalence_detects_volume_and_production_regressions(tmp_path: pathlib.Path) -> None:
    """Confirma detecção de regressões de modo, bind.propagation, env do init e Compose nativo."""
    prod = REPO_ROOT / "deploy" / "compose.production.yml"
    coolify = REPO_ROOT / "deploy" / "compose.coolify.yml"
    nvidia = REPO_ROOT / "deploy" / "compose.production.nvidia.yml"

    mut_coolify = tmp_path / "compose.coolify.mut.yml"
    txt = coolify.read_text(encoding="utf-8").replace(
        "target: /data/vault/derivatives\n        read_only: true",
        "target: /data/vault/derivatives",
        1,
    )
    mut_coolify.write_text(txt, encoding="utf-8")
    errs_ro = validate_compose_equivalence(prod, mut_coolify, nvidia)
    assert any("bucketows-api" in e for e in errs_ro), errs_ro

    mut_prop = tmp_path / "compose.coolify.prop.yml"
    prop_txt = coolify.read_text(encoding="utf-8").replace(
        "target: /mydata",
        "target: /mydata\n        bind:\n          propagation: rshared",
        1,
    )
    mut_prop.write_text(prop_txt, encoding="utf-8")
    errs_prop = validate_compose_equivalence(prod, mut_prop, nvidia)
    assert any("Volumes de 'bucketows-db'" in e for e in errs_prop), errs_prop

    mut_selinux = tmp_path / "compose.coolify.selinux.yml"
    selinux_txt = coolify.read_text(encoding="utf-8").replace(
        "target: /mydata",
        "target: /mydata\n        bind:\n          selinux: z",
        1,
    )
    mut_selinux.write_text(selinux_txt, encoding="utf-8")
    errs_selinux = validate_compose_equivalence(prod, mut_selinux, nvidia)
    assert any("Volumes de 'bucketows-db'" in e for e in errs_selinux), errs_selinux

    mut_consistency = tmp_path / "compose.coolify.consistency.yml"
    consistency_txt = coolify.read_text(encoding="utf-8").replace(
        "target: /mydata",
        "target: /mydata\n        consistency: cached",
        1,
    )
    mut_consistency.write_text(consistency_txt, encoding="utf-8")
    errs_consistency = validate_compose_equivalence(prod, mut_consistency, nvidia)
    assert any("Volumes de 'bucketows-db'" in e for e in errs_consistency), errs_consistency

    mut_init_env = tmp_path / "compose.coolify.noinitenv.yml"
    mut_init_env.write_text(
        coolify.read_text(encoding="utf-8").replace(
            "      - STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}\n",
            "",
            1,
        ),
        encoding="utf-8",
    )
    errs_env = validate_compose_equivalence(prod, mut_init_env, nvidia)
    assert any("STORAGE_HOST_ROOT" in e for e in errs_env), errs_env

    mut_prod = tmp_path / "compose.production.mut.yml"
    mut_prod.write_text(
        prod.read_text(encoding="utf-8").replace(
            "source: ${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}",
            "source: ${STORAGE_HOST_ROOT}",
            1,
        ),
        encoding="utf-8",
    )
    errs_prod = validate_production_compose(mut_prod)
    assert any("Docker-Native deve exigir" in e for e in errs_prod), errs_prod


def test_missing_empty_or_invalid_storage_host_root_fails_safely(tmp_path: pathlib.Path) -> None:
    """Impede implantação com STORAGE_HOST_ROOT ausente, vazio, relativo, raiz/disfarce ou metacaracteres."""
    schema = load_variables_schema(REPO_ROOT)
    bundle, _ = build_env_bundle(
        mode="new",
        overrides={
            "APP_BASE_URL": "https://kb.example.org",
            "STORAGE_HOST_ROOT": "/srv/bucketows/storage",
            "EXPECTED_STORAGE_ID": "storage-ok-01",
        },
        schema=schema,
    )

    from tests.security.test_coolify_provisioner import FakeCoolifyServer

    bad_inputs = ("", "   ", "relative/path", "/", "/./", "/././", "///", "/srv/../etc", "${EVIL}/dir")
    for bad_storage in bad_inputs:
        bad_bundle = dict(bundle)
        if bad_storage == "":
            bad_bundle.pop("STORAGE_HOST_ROOT", None)
        else:
            bad_bundle["STORAGE_HOST_ROOT"] = bad_storage

        errs = validate_env_bundle(
            bad_bundle,
            schema=schema,
            strict_https=True,
            enforce_production_policy=True,
        )
        assert any("STORAGE_HOST_ROOT" in e for e in errs), (bad_storage, errs)

        srv = FakeCoolifyServer()
        srv.app["docker_compose_location"] = "/compose.coolify.yml"
        srv.app["base_directory"] = "/deploy"
        srv.app["git_branch"] = "main"
        srv.app["ports_exposes"] = "3010"
        srv.app["connect_to_docker_network"] = False
        srv.app["settings"]["is_auto_deploy_enabled"] = False
        srv.app["settings"]["is_preview_deployments_enabled"] = False
        srv.app["settings"]["redact_all_env_values_in_logs"] = True
        srv.app["settings"]["is_raw_compose_deployment_enabled"] = False
        remote_envs = [
            {
                "key": k,
                "value": v,
                "is_buildtime": False,
                "is_runtime": True,
                "is_literal": True,
                "is_preview": False,
                "is_shown_once": bool(schema["variables"].get(k, {}).get("is_shown_once")),
            }
            for k, v in bad_bundle.items()
        ]
        items = run_coolify_preflight(
            application=srv.app,
            remote_envs=remote_envs,
            schema=schema,
            repo_root=REPO_ROOT,
            hardware_profile="nvidia",
        )
        assert any(i.status == "FAIL" and "STORAGE_HOST_ROOT" in i.detail for i in items), (bad_storage, items)

    if shutil.which("docker") is None:
        pytest.skip("CLI docker indisponível neste ambiente para validar docker compose config negativo.")

    empty_dotenv = tmp_path / "empty.env"
    empty_dotenv.write_text("", encoding="utf-8")

    for fname in ("deploy/compose.coolify.yml", "deploy/compose.coolify.cpu.yml"):
        for mode_label, extra in (("absent", None), ("empty", {"STORAGE_HOST_ROOT": ""})):
            proc = subprocess.run(
                ["docker", "compose", "--env-file", str(empty_dotenv), "-f", fname, "config", "--quiet"],
                cwd=str(REPO_ROOT),
                env=_isolated_compose_env(extra),
                capture_output=True,
                text=True,
            )
            assert proc.returncode != 0, f"{fname} ({mode_label}) aceitou STORAGE_HOST_ROOT inválido"
            assert "required variable STORAGE_HOST_ROOT is missing a value: Defina STORAGE_HOST_ROOT" in proc.stderr, (
                f"Falha incidental em {fname} ({mode_label}): {proc.stderr}"
            )

        ok_proc = subprocess.run(
            ["docker", "compose", "--env-file", str(empty_dotenv), "-f", fname, "config", "--quiet"],
            cwd=str(REPO_ROOT),
            env=_isolated_compose_env({"STORAGE_HOST_ROOT": "/srv/bucketows/storage"}),
            capture_output=True,
            text=True,
        )
        assert ok_proc.returncode == 0, ok_proc.stderr
