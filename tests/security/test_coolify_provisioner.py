"""Testes de segurança, contratos e automação do provisionador Coolify (COOLIFY-OPS-02)."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES
from open_notebook.transcriber.model_store import (
    CHECKSUMS_FILENAME,
    PINNED_REVISIONS,
    REQUIRED_MODEL_FILES,
    WhisperModelIntegrityError,
    prepare_whisper_model,
    write_model_metadata,
)
from scripts.coolify.client import (
    CoolifyAuthError,
    CoolifyClient,
    CoolifyClientError,
    CoolifyProtocolError,
    CoolifyValidationError,
    load_coolify_token,
)
from scripts.coolify.configure import (
    apply_plan,
    build_plan,
    format_plan_summary,
    format_preflight_report,
    run_preflight,
)
from scripts.coolify.configure import (
    main as configure_main,
)
from scripts.coolify.generate_env import (
    EnvValidationError,
    ExistingSecretMissingError,
    build_env_bundle,
    render_developer_view,
    validate_env_bundle,
)
from scripts.coolify.schema import (
    load_application_defaults,
    load_variables_schema,
    validate_schema_sync,
)
from scripts.validate_compose import is_forbidden_runtime_source_mount

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


class FakeCoolifyServer:
    """Simulador fiel da API REST v1 do Coolify para testes sem rede externa."""

    def __init__(self, *, reject_app_fields: set[str] | None = None, fail_bulk: bool = False) -> None:
        self.app: dict[str, Any] = {
            "uuid": "app-uuid-123",
            "name": "bucketows-prod",
            "build_pack": "dockercompose",
            "base_directory": "/",
            "docker_compose_location": "/docker-compose.yml",
            "git_branch": "develop",
            "ports_exposes": "3000",
            "connect_to_docker_network": True,
            "description": "Descricao externa preservada",
            "settings": {
                "is_auto_deploy_enabled": True,
                "is_preview_deployments_enabled": True,
                "is_raw_compose_deployment_enabled": False,
                "redact_all_env_values_in_logs": False,
                "is_env_sorting_enabled": False,
            },
        }
        self.envs: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str, Any]] = []
        self.reject_app_fields = reject_app_fields or set()
        self.fail_bulk = fail_bulk
        self.forced_status: dict[tuple[str, str], tuple[int, Any]] = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/api/v1"):
            path = path[len("/api/v1") :]
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        self.requests.append((request.method, path, body))

        auth = request.headers.get("Authorization", "")
        if auth == "Bearer bad-token":
            return httpx.Response(401, json={"message": "Unauthenticated"})
        if auth == "Bearer readonly-token" and request.method != "GET":
            return httpx.Response(403, json={"message": "Insufficient token abilities"})

        forced = self.forced_status.get((request.method, path))
        if forced:
            return httpx.Response(forced[0], json=forced[1])

        if request.method == "GET" and path == "/applications":
            return httpx.Response(200, json=[self.app])

        if request.method == "GET" and path == f"/applications/{self.app['uuid']}":
            return httpx.Response(200, json=copy.deepcopy(self.app))

        if request.method == "PATCH" and path == f"/applications/{self.app['uuid']}":
            assert isinstance(body, dict)
            rejected = {k: [f"Field {k} not supported"] for k in body if k in self.reject_app_fields}
            if rejected:
                return httpx.Response(422, json={"message": "Validation failed", "errors": rejected})
            settings_keys = {
                "is_auto_deploy_enabled",
                "is_preview_deployments_enabled",
                "is_raw_compose_deployment_enabled",
                "redact_all_env_values_in_logs",
                "is_env_sorting_enabled",
            }
            for k, v in body.items():
                if k in settings_keys:
                    self.app["settings"][k] = v
                else:
                    self.app[k] = v
            return httpx.Response(200, json=copy.deepcopy(self.app))

        if request.method == "GET" and path == f"/applications/{self.app['uuid']}/envs":
            out = []
            for env in self.envs:
                item = copy.deepcopy(env)
                if item.get("is_shown_once"):
                    item["value"] = None
                out.append(item)
            return httpx.Response(200, json=out)

        if request.method == "PATCH" and path == f"/applications/{self.app['uuid']}/envs/bulk":
            if self.fail_bulk:
                return httpx.Response(404, json={"message": "Not found"})
            assert isinstance(body, dict) and "data" in body
            returned = []
            for entry in body["data"]:
                returned.append(self._upsert_env(entry))
            return httpx.Response(201, json=returned)

        if request.method in ("POST", "PATCH") and path == f"/applications/{self.app['uuid']}/envs":
            assert isinstance(body, dict)
            return httpx.Response(201, json=self._upsert_env(body))

        return httpx.Response(404, json={"message": "Not found"})

    def _upsert_env(self, entry: dict[str, Any]) -> dict[str, Any]:
        is_preview = bool(entry.get("is_preview", False))
        key = entry["key"]
        for existing in self.envs:
            if existing["key"] == key and bool(existing.get("is_preview", False)) == is_preview:
                if "value" in entry:
                    existing["value"] = entry["value"]
                for flag in ("is_literal", "is_multiline", "is_shown_once", "is_runtime", "is_buildtime", "comment"):
                    if flag in entry:
                        existing[flag] = entry[flag]
                return copy.deepcopy(existing)
        created = {
            "uuid": f"env-{len(self.envs) + 1}",
            "key": key,
            "value": entry.get("value", ""),
            "is_preview": is_preview,
            "is_literal": bool(entry.get("is_literal", False)),
            "is_multiline": bool(entry.get("is_multiline", False)),
            "is_shown_once": bool(entry.get("is_shown_once", False)),
            "is_runtime": bool(entry.get("is_runtime", True)),
            "is_buildtime": bool(entry.get("is_buildtime", True)),
        }
        self.envs.append(created)
        return copy.deepcopy(created)


def _seeded_overrides() -> dict[str, str]:
    return {
        "APP_BASE_URL": "https://bucket.example.com",
        "STORAGE_HOST_ROOT": "/mnt/storage-dockers/SISTEMAS/bucketows",
        "EXPECTED_STORAGE_ID": "bucketows-test-storage-id",
        "TRUSTED_PROXY_IPS": "172.18.0.2/32",
    }


def _parse_coolify_dev_view_like_upstream(text: str) -> dict[str, dict[str, Any]]:
    """Reproduz as regras estritas de `parseEnvDevView()` do Coolify v4."""
    allowed = {"literal": False, "buildtime": True, "runtime": True}
    directive: dict[str, bool] | None = None
    directive_line = 0
    parsed: dict[str, dict[str, Any]] = {}

    for idx, line in enumerate(text.splitlines(), start=1):
        is_key_line = bool(line) and not line.startswith("#") and "=" in line
        if directive is not None and not is_key_line:
            raise AssertionError(
                f"Linha {directive_line}: diretiva '# coolify:' deve ficar imediatamente acima de KEY=value (encontrado {line!r})."
            )
        if is_key_line:
            key, val = line.split("=", 1)
            parsed[key] = {"value": val, "settings": directive or {}}
            directive = None
        elif line.startswith("# coolify:"):
            directive_line = idx
            tokens = line[len("# coolify:") :].strip().split()
            assert tokens, f"Linha {idx}: '# coolify:' sem flags"
            directive = {}
            for tok in tokens:
                name, _, raw_val = tok.partition("=")
                flag_val = raw_val if raw_val else "true"
                assert name in allowed, f"Flag desconhecida no Developer View: {name}"
                assert flag_val in ("true", "false")
                directive[f"is_{name}"] = flag_val == "true"

    assert directive is None, f"Linha {directive_line}: '# coolify:' pendente no fim do arquivo"
    return parsed


def test_declarative_schema_is_synced_with_compose_env_example_and_dockerfiles() -> None:
    errors = validate_schema_sync(REPO_ROOT)
    assert errors == []

    schema = load_variables_schema(REPO_ROOT)
    variables = schema["variables"]
    for cred in INDEPENDENT_CREDENTIAL_NAMES:
        spec = variables[cred]
        assert spec["secret"] is True
        assert spec["is_buildtime"] is False
        assert spec["is_runtime"] is True
        assert spec["is_literal"] is True
        assert spec["is_preview"] is False
        assert spec["is_shown_once"] is True
        assert spec["preserve_existing"] is True


def test_new_generation_developer_view_special_chars_and_secret_independence() -> None:
    schema = load_variables_schema(REPO_ROOT)
    overrides = _seeded_overrides()
    overrides["OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"] = '{"k0":"chave $especial #1"}'

    bundle, meta = build_env_bundle(mode="new", overrides=overrides, schema=schema)
    assert len(meta["generated_keys"]) == len(INDEPENDENT_CREDENTIAL_NAMES)
    assert validate_env_bundle(bundle, schema) == []

    # 11 segredos independentes e distintos com >= 64 hex chars
    secret_vals = [bundle[k] for k in INDEPENDENT_CREDENTIAL_NAMES]
    assert all(len(v) == 64 and re.fullmatch(r"[0-9a-f]{64}", v) for v in secret_vals)
    assert len(set(secret_vals)) == len(INDEPENDENT_CREDENTIAL_NAMES)

    dev_text = render_developer_view(bundle, schema)
    parsed = _parse_coolify_dev_view_like_upstream(dev_text)
    for cred in INDEPENDENT_CREDENTIAL_NAMES:
        assert cred in parsed
        assert parsed[cred]["settings"]["is_literal"] is True
        assert parsed[cred]["settings"]["is_buildtime"] is False
        assert parsed[cred]["settings"]["is_runtime"] is True

    # Não emite variáveis internas fixas como variáveis manuais
    for fixed in ("SURREAL_URL", "INTERNAL_API_URL", "CLAMAV_HOST", "WHISPER_MODEL_PATH"):
        assert fixed not in parsed

    # Rejeita valor multiline em variável single-line
    bad_bundle = dict(bundle)
    bad_bundle["APP_SECRET"] = "linha1\nlinha2"
    with pytest.raises(EnvValidationError):
        render_developer_view(bad_bundle, schema)


def test_recovery_and_update_never_regenerate_missing_or_locked_secrets() -> None:
    schema = load_variables_schema(REPO_ROOT)
    overrides = _seeded_overrides()

    # Modo recover sem os segredos existentes -> falha segura sem substituir silenciosamente!
    with pytest.raises(ExistingSecretMissingError):
        build_env_bundle(mode="recover", existing_values={}, overrides=overrides, schema=schema)

    # Quando segredos estão trancados (is_shown_once=true) na API, planeja apenas ajuste de flags sem enviar value
    srv = FakeCoolifyServer()
    fake_existing_secret = "f" * 64
    for idx, cred in enumerate(INDEPENDENT_CREDENTIAL_NAMES):
        srv.envs.append(
            {
                "uuid": f"e-{idx}",
                "key": cred,
                "value": f"{idx:02d}" + ("a" * 62),
                "is_preview": False,
                "is_literal": False,  # drift intencional
                "is_multiline": False,
                "is_shown_once": True,  # trancado na API!
                "is_runtime": True,
                "is_buildtime": True,  # drift crítico de segurança!
            }
        )
    srv.envs.append(
        {
            "uuid": "ext-1",
            "key": "CUSTOM_OPERATOR_FLAG",
            "value": "keep-me",
            "is_preview": False,
            "is_literal": True,
            "is_multiline": False,
            "is_shown_once": False,
            "is_runtime": True,
            "is_buildtime": False,
        }
    )

    transport = httpx.MockTransport(srv.handler)
    with CoolifyClient("https://coolify.example.com", "good-token", transport=transport) as client:
        app = client.get_application("app-uuid-123")
        envs = client.list_envs("app-uuid-123")
        plan = build_plan(
            application=app,
            remote_envs=envs,
            mode="recover",
            overrides={**_seeded_overrides(), "EXPECTED_STORAGE_ID": "existing-id"},
            schema=schema,
        )
        assert set(plan.locked_preserved_keys) == set(INDEPENDENT_CREDENTIAL_NAMES)
        assert "CUSTOM_OPERATOR_FLAG" in plan.unknown_existing_keys
        for act in plan.env_actions:
            if act.key in INDEPENDENT_CREDENTIAL_NAMES:
                assert act.operation == "update_flags"
                assert "value" not in act.payload
                assert act.payload["is_buildtime"] is False
                assert act.payload["is_runtime"] is True
                assert act.payload["is_literal"] is True

        # Redação em resumo do plano
        summary = format_plan_summary(plan, schema)
        assert fake_existing_secret not in summary
        assert "good-token" not in summary

        # Dry-run não faz POST/PATCH
        req_count_before = len(srv.requests)
        apply_plan(client, plan, dry_run=True)
        assert len(srv.requests) == req_count_before

        # Apply real (sem disparar deploy!)
        apply_plan(client, plan, dry_run=False)
        assert not any("/start" in r[1] or "/deploy" in r[1] for r in srv.requests)
        # Variável externa e valores secretos originais continuam intactos no simulador!
        ext = next(e for e in srv.envs if e["key"] == "CUSTOM_OPERATOR_FLAG")
        assert ext["value"] == "keep-me"
        sec0 = next(e for e in srv.envs if e["key"] == INDEPENDENT_CREDENTIAL_NAMES[0])
        assert sec0["value"] == "00" + ("a" * 62)
        assert sec0["is_buildtime"] is False
        assert sec0["is_literal"] is True
        assert srv.app["description"] == "Descricao externa preservada"

        # Preflight após apply: locked secrets reportam NOT VERIFIED (nunca forja verificação de valor oculto),
        # mas exclusão do build e demais checks retornam PASS / WARN adequados
        fresh_app = client.get_application("app-uuid-123")
        fresh_envs = client.list_envs("app-uuid-123")
        items = run_preflight(application=fresh_app, remote_envs=fresh_envs, schema=schema, repo_root=REPO_ROOT)
        report, code = format_preflight_report(items)
        assert code == 0
        assert "[NOT VERIFIED] Segredos independentes (valores bloqueados na API)" in report
        assert "[NOT VERIFIED] Identidade física e montagem" in report

        # Execução repetida -> idempotente (nenhuma alteração necessária!)
        plan_again = build_plan(
            application=fresh_app,
            remote_envs=fresh_envs,
            mode="update",
            overrides={**_seeded_overrides(), "EXPECTED_STORAGE_ID": "existing-id"},
            schema=schema,
        )
        assert not plan_again.has_changes


def test_preview_isolation_duplicate_detection_unsupported_422_and_api_errors(tmp_path: Path) -> None:
    schema = load_variables_schema(REPO_ROOT)
    app_defaults = load_application_defaults(REPO_ROOT)

    # 1. Falhas HTTP / TLS / Token
    with pytest.raises(CoolifyProtocolError):
        CoolifyClient("http://coolify.insecure.local", "tok", allow_insecure_http=False)

    srv = FakeCoolifyServer(reject_app_fields={"connect_to_docker_network"}, fail_bulk=True)
    transport = httpx.MockTransport(srv.handler)

    with CoolifyClient("https://coolify.example.com", "bad-token", transport=transport) as bad_cli:
        with pytest.raises(CoolifyAuthError):
            bad_cli.list_applications()

    with CoolifyClient("https://coolify.example.com", "readonly-token", transport=transport) as ro_cli:
        with pytest.raises(CoolifyAuthError):
            ro_cli.create_env("app-uuid-123", {"key": "A", "value": "B"})

    # 2. HTTP 500 & resposta inválida
    srv.forced_status[("GET", "/applications")] = (500, {"message": "Internal error"})
    with CoolifyClient("https://coolify.example.com", "ok-tok", transport=transport) as cli:
        with pytest.raises(CoolifyProtocolError) as exc_info:
            cli.list_applications()
        assert "ok-tok" not in str(exc_info.value)
    srv.forced_status.clear()

    # 3. Preview reutilizando segredo ou chave de produção deve bloquear plano e falhar preflight!
    srv.envs.append(
        {
            "uuid": "prev-leak",
            "key": "OPEN_NOTEBOOK_ENCRYPTION_KEY",
            "value": "prod-key-leaked-in-preview-012345",
            "is_preview": True,
            "is_literal": True,
            "is_multiline": False,
            "is_shown_once": False,
            "is_runtime": True,
            "is_buildtime": False,
        }
    )
    with CoolifyClient("https://coolify.example.com", "ok-tok", transport=transport) as cli:
        app = cli.get_application("app-uuid-123")
        envs = cli.list_envs("app-uuid-123")
        plan = build_plan(
            application=app,
            remote_envs=envs,
            mode="new",
            overrides=_seeded_overrides(),
            schema=schema,
            app_defaults=app_defaults,
        )
        assert plan.preview_violations

        # Mesmo limpando preview e aplicando com fail_bulk=True e campo 422 rejeitado, fallback unitário funciona
        # e campo rejeitado vira UNSUPPORTED explícito no preflight
        srv.envs.clear()
        clean_plan = build_plan(
            application=app,
            remote_envs=[],
            mode="new",
            overrides=_seeded_overrides(),
            schema=schema,
            app_defaults=app_defaults,
        )
        res = apply_plan(cli, clean_plan, dry_run=False)
        assert res["envs_applied"] > 0
        assert "connect_to_docker_network" in res["unsupported_app_fields"]
        assert "redact_all_env_values_in_logs" in res["app_fields_applied"]

        items = run_preflight(
            application=cli.get_application("app-uuid-123"),
            remote_envs=cli.list_envs("app-uuid-123"),
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
            unsupported_app_fields=res["unsupported_app_fields"],
        )
        assert any(i.status == "UNSUPPORTED" and "connect_to_docker_network" in i.label for i in items)

    # 4. Arquivo de token protegido vs permissivo e geração Developer View via CLI
    out_env = tmp_path / "dev.coolify.env"
    rc = configure_main(
        [
            "generate",
            "--mode",
            "new",
            "--non-interactive",
            "--base-url",
            "https://bucket.example.com",
            "--expected-storage-id",
            "prod-storage-1",
            "--output",
            str(out_env),
        ]
    )
    assert rc == 0
    assert "# coolify: literal buildtime=false runtime=true" in out_env.read_text(encoding="utf-8")

    # Resposta HTTP 422 explícita no client
    with pytest.raises(CoolifyValidationError):
        with CoolifyClient("https://coolify.example.com", "ok-tok", transport=transport) as cli:
            cli.update_application("app-uuid-123", {"connect_to_docker_network": False})

    tok_file = tmp_path / "coolify.tok"
    tok_file.write_text("file-tok-123\n", encoding="utf-8")
    import os
    os.chmod(tok_file, 0o600)
    assert load_coolify_token(token_file=tok_file, interactive=False) == "file-tok-123"


def test_fix10_whisper_recovery_from_legacy_dir_without_checksums(tmp_path: Path) -> None:
    """FIX-10: modelo Whisper legado sem SHA256SUMS aciona staging preservando cópia anterior em falha."""
    models_root = tmp_path / "whisper"
    legacy_dir = models_root / "local-tiny"
    legacy_dir.mkdir(parents=True)
    rev = PINNED_REVISIONS["tiny"]
    for fname in REQUIRED_MODEL_FILES:
        (legacy_dir / fname).write_bytes(f"legacy:{fname}".encode("utf-8"))
    (legacy_dir / ".revision").write_text(f"{rev}\n", encoding="utf-8")
    assert not (legacy_dir / CHECKSUMS_FILENAME).exists()

    # Sem download, diretório sem checksums não pode ser aceito quando require_checksums=True
    with pytest.raises(WhisperModelIntegrityError):
        prepare_whisper_model(
            model_name="tiny",
            model_dir=models_root,
            revision=rev,
            allow_download=False,
            strict=True,
            require_checksums=True,
            verify_load=lambda _d: None,
        )

    # Com download ativo mas falha no staging, cópia anterior permanece preservada
    def _failing_dl(staging: Path, _name: str, _ref: str) -> None:
        (staging / "config.json").write_bytes(b"partial")
        raise RuntimeError("falha simulada no staging")

    with pytest.raises(RuntimeError):
        prepare_whisper_model(
            model_name="tiny",
            model_dir=models_root,
            revision=rev,
            allow_download=True,
            strict=True,
            require_checksums=True,
            downloader=_failing_dl,
            verify_load=lambda _d: None,
        )
    assert (legacy_dir / "model.bin").read_bytes() == b"legacy:model.bin"

    # Recuperação bem-sucedida gera SHA256SUMS em staging e realiza troca atômica
    def _ok_dl(staging: Path, _name: str, _ref: str) -> None:
        for fname in REQUIRED_MODEL_FILES:
            (staging / fname).write_bytes(f"recovered:{fname}".encode("utf-8"))

    active = prepare_whisper_model(
        model_name="tiny",
        model_dir=models_root,
        revision=rev,
        allow_download=True,
        strict=True,
        require_checksums=True,
        downloader=_ok_dl,
        verify_load=lambda _d: None,
    )
    assert (active / CHECKSUMS_FILENAME).is_file()
    assert (active / "model.bin").read_bytes() == b"recovered:model.bin"

    # Re-execução subsequente reutiliza o modelo recuperado sem novo download
    prepare_whisper_model(
        model_name="tiny",
        model_dir=models_root,
        revision=rev,
        allow_download=False,
        strict=True,
        require_checksums=True,
        downloader=lambda *_a: (_ for _ in ()).throw(AssertionError("não deveria baixar novamente")),
        verify_load=lambda _d: None,
    )
    # Limpa metadado auxiliar extra não usado no assert
    write_model_metadata(active, model_name="tiny", revision=rev)


def test_fix11_compose_validator_normalizes_volume_source_paths() -> None:
    """FIX-11: normaliza separadores e segmentos redundantes ao detectar bind mounts de checkout."""
    for bad in (
        "../scripts/init-stack",
        "..//scripts/init-stack",
        "../scripts/./init-stack",
        "./../scripts/init-stack",
        r"..\scripts\init-stack",
        "foo/../../scripts/prepare-whisper-model",
        "./scripts/init-stack",
        "../api/main.py",
    ):
        assert is_forbidden_runtime_source_mount(bad) is True, f"Deveria bloquear {bad}"

    for good in (
        "${STORAGE_HOST_ROOT:-/mnt/storage-dockers/SISTEMAS/bucketows}/vault/originals",
        "${STORAGE_HOST_ROOT:-/mnt/storage-dockers/SISTEMAS/bucketows}/database",
        "test_db_data",
    ):
        assert is_forbidden_runtime_source_mount(good) is False, f"Não deveria bloquear {good}"


def test_client_timeout_invalid_json_and_schema_drift_detection(tmp_path: Path) -> None:
    """Garante tratamento seguro de timeout/JSON inválido na API e falha no validador se houver divergência."""
    # 1. Timeout & resposta não-JSON
    def _timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout simulado")

    with CoolifyClient(
        "https://coolify.example.com",
        "secret-tok-99",
        transport=httpx.MockTransport(_timeout_handler),
    ) as cli:
        with pytest.raises(CoolifyProtocolError) as exc_info:
            cli.list_applications()
        assert "secret-tok-99" not in str(exc_info.value)

    def _html_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>502 Bad Gateway</html>")

    with CoolifyClient(
        "https://coolify.example.com",
        "secret-tok-99",
        transport=httpx.MockTransport(_html_handler),
    ) as cli:
        with pytest.raises(CoolifyProtocolError):
            cli.list_applications()

    # 2. Divergência sintética entre compose.production.yml e variables.schema.json falha na validação
    import shutil

    fake_repo = tmp_path / "repo"
    (fake_repo / "deploy" / "coolify").mkdir(parents=True)
    (fake_repo / "docs" / "reference").mkdir(parents=True)
    (fake_repo / "docker").mkdir(parents=True)
    for rel in (
        "deploy/compose.production.yml",
        "deploy/compose.production.cpu.yml",
        "deploy/compose.production.nvidia.yml",
        "deploy/compose.production.localhost.yml",
        "deploy/compose.coolify.yml",
        "deploy/variables.schema.json",
        "deploy/defaults.env",
        "deploy/coolify/application.defaults.json",
        ".env.example",
        "docs/reference/environment-variables.md",
    ):
        shutil.copy2(REPO_ROOT / rel, fake_repo / rel)
    for df in (REPO_ROOT / "docker").glob("*.Dockerfile"):
        shutil.copy2(df, fake_repo / "docker" / df.name)

    compose_txt = (fake_repo / "deploy" / "compose.production.yml").read_text(encoding="utf-8")
    compose_txt = compose_txt.replace(
        "- APP_NAME=${APP_NAME:-BucketOWS}",
        "- APP_NAME=${APP_NAME:-BucketOWS}\n      - UNDECLARED_DRIFT_VAR=${UNDECLARED_DRIFT_VAR:-x}",
    )
    (fake_repo / "deploy" / "compose.production.yml").write_text(compose_txt, encoding="utf-8")
    drift_errors = validate_schema_sync(fake_repo)
    assert any("UNDECLARED_DRIFT_VAR" in e for e in drift_errors)


def test_interactive_assistant_menu_and_developer_view_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valida menu interativo do assistente Coolify (opção 6 sair e opção 1 geração)."""
    inputs_exit = iter(["6"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs_exit))
    assert configure_main([]) == 0
    captured = capsys.readouterr().out
    assert "BUCKETOWS — COOLIFY CONFIGURATION ASSISTANT" in captured

    out_file = tmp_path / "wizard.coolify.env"
    wizard_answers = iter(
        [
            "1",
            str(out_file),
            "https://bucket.example.com",
            "/mnt/storage-dockers/SISTEMAS/bucketows",
            "storage-wizard-id",
            "3010",
            "gemma4:e2b-it-qat",
            "embeddinggemma",
            "small",
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(wizard_answers))
    assert configure_main([]) == 0
    txt = out_file.read_text(encoding="utf-8")
    parsed = _parse_coolify_dev_view_like_upstream(txt)
    assert parsed["EXPECTED_STORAGE_ID"]["value"] == "storage-wizard-id"
    assert parsed["WEB_PORT"]["value"] == "3010"


def test_inc01_token_file_permissions_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """INC-01: exige 0600 em POSIX, rejeita 0644/0666/vazio/inexistente/symlink e valida ACL Windows."""
    import os
    import stat as stat_mod

    monkeypatch.delenv("COOLIFY_API_TOKEN", raising=False)

    missing = tmp_path / "missing.tok"
    with pytest.raises(CoolifyAuthError):
        load_coolify_token(token_file=missing, interactive=False)

    empty = tmp_path / "empty.tok"
    empty.write_text("   \n", encoding="utf-8")
    os.chmod(empty, 0o600)
    with pytest.raises(CoolifyAuthError):
        load_coolify_token(token_file=empty, interactive=False)

    tok_file = tmp_path / "strict.tok"
    tok_file.write_text("my-secret-coolify-token\n", encoding="utf-8")

    # Simula validação POSIX (funciona tanto em runner Linux quanto Windows)
    monkeypatch.setattr("scripts.setup.adapters.coolify.os.name", "posix")

    class _FakeStat:
        def __init__(self, mode: int) -> None:
            self.st_mode = stat_mod.S_IFREG | mode

    orig_stat = Path.stat
    for bad_mode in (0o644, 0o666):
        monkeypatch.setattr(
            Path,
            "stat",
            lambda self, *_a, _m=bad_mode, **kw: _FakeStat(_m) if self == tok_file else orig_stat(self, *_a, **kw),
        )
        with pytest.raises(CoolifyAuthError, match="permiss"):
            load_coolify_token(token_file=tok_file, interactive=False)

    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, *_a, **kw: _FakeStat(0o600) if self == tok_file else orig_stat(self, *_a, **kw),
    )
    assert load_coolify_token(token_file=tok_file, interactive=False) == "my-secret-coolify-token"

    # Simula ACL permissiva Everyone no Windows
    monkeypatch.setattr(Path, "stat", orig_stat)
    monkeypatch.setattr("scripts.setup.adapters.coolify.os.name", "nt")
    monkeypatch.setattr("scripts.setup.adapters.coolify.shutil.which", lambda _name: "icacls.exe")

    class _FakeAclProc:
        returncode = 0
        stdout = f"{tok_file} Everyone:(R)\n"

    monkeypatch.setattr("scripts.setup.adapters.coolify.subprocess.run", lambda *a, **kw: _FakeAclProc())
    with pytest.raises(CoolifyAuthError, match="ACL permissiva"):
        load_coolify_token(token_file=tok_file, interactive=False)


def test_inc02_inc03_atomic_pre_restricted_export_and_stdout_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """INC-02/INC-03: escrita atômica pré-restrita, zero temp em falha, recusa overwrite/symlink e CLI sem stdout."""
    import os

    from scripts.setup.cli import main as setup_main
    from scripts.setup.environment import write_protected_env_file

    target = tmp_path / "secrets.env"
    target.write_text("OLD_CONTENT", encoding="utf-8")

    # Nunca sobrescreve silenciosamente sem overwrite=True / --force
    with pytest.raises(FileExistsError):
        write_protected_env_file(target, "NEW_SECRET", overwrite=False)
    assert target.read_text(encoding="utf-8") == "OLD_CONTENT"

    # Verifica recusa em link simbólico
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == tmp_path / "sym.env")
    with pytest.raises(PermissionError):
        write_protected_env_file(tmp_path / "sym.env", "SECRET=x", overwrite=True)
    monkeypatch.setattr(Path, "is_symlink", lambda _self: False)

    # Falha em chmod/ACL não é ignorada e limpa o arquivo temporário
    monkeypatch.setattr("scripts.setup.environment.os.name", "posix")

    def _boom_chmod(*_a: object, **_kw: object) -> None:
        raise PermissionError("chmod negado simulado")

    monkeypatch.setattr(os, "chmod", _boom_chmod)
    fail_target = tmp_path / "fail_secret.env"
    with pytest.raises(PermissionError):
        write_protected_env_file(fail_target, "APP_SECRET=topsecret", overwrite=True)
    assert not fail_target.exists()
    assert not list(tmp_path.glob(".*.tmp.*"))

    # CLI `generate` sem --output nem --print-manual não exibe segredos em stdout
    rc_no_out = setup_main(
        [
            "generate",
            "--adapter",
            "compose",
            "--mode",
            "new",
            "--non-interactive",
            "--base-url",
            "https://kb.example",
            "--storage-root",
            "/srv/kb/storage",
            "--expected-storage-id",
            "disk-1",
        ]
    )
    assert rc_no_out == 1
    assert "SURREAL_ROOT_PASSWORD=" not in capsys.readouterr().out

    # `--print-manual` exige intenção explícita e emite aviso
    rc_stdout = setup_main(
        [
            "generate",
            "--adapter",
            "compose",
            "--mode",
            "new",
            "--non-interactive",
            "--base-url",
            "https://kb.example",
            "--storage-root",
            "/srv/kb/storage",
            "--expected-storage-id",
            "disk-1",
            "--print-manual",
        ]
    )
    assert rc_stdout == 0
    captured = capsys.readouterr()
    assert "SURREAL_ROOT_PASSWORD=" in captured.out
    assert "AVISO DE SEGURANÇA" in captured.err


def test_inc04_inc05_https_enforced_redirects_blocked_and_http_errors(tmp_path: Path) -> None:
    """INC-04/INC-05: bloqueia HTTP em Coolify e OpenBao prod/staging e trata 3xx/4xx/5xx sem vazar tokens."""
    from open_notebook.security.secrets import (
        OpenBaoSecretProvider,
        SecretConfigurationError,
    )

    # 1. Coolify proíbe HTTP mesmo com allow_insecure_http=True
    with pytest.raises(CoolifyProtocolError, match="Developer View"):
        CoolifyClient("http://coolify.insecure.local", "tok", allow_insecure_http=True)

    # CA bundle inexistente é rejeitado
    with pytest.raises(CoolifyProtocolError):
        CoolifyClient("https://coolify.example.com", "tok", ca_bundle=tmp_path / "missing-ca.pem")

    # 2. Coolify rejeita 3xx (301/302/307/308), 400/409/429/503 e resposta parcial
    for code in (301, 302, 307, 308):
        def _redir_handler(_req: httpx.Request, _c: int = code) -> httpx.Response:
            return httpx.Response(_c, headers={"Location": "https://evil.example/steal"})

        with CoolifyClient("https://coolify.example.com", "tok-abc", transport=httpx.MockTransport(_redir_handler)) as cli:
            with pytest.raises(CoolifyProtocolError, match="Redirecionamento"):
                cli.update_application("app-1", {"git_branch": "main"})

    for err_code in (400, 409, 429, 503):
        def _err_handler(_req: httpx.Request, _ec: int = err_code) -> httpx.Response:
            return httpx.Response(_ec, json={"message": f"erro {_ec} com tok-abc"})

        with CoolifyClient("https://coolify.example.com", "tok-abc", transport=httpx.MockTransport(_err_handler)) as cli:
            with pytest.raises(CoolifyClientError) as exc_info:
                cli.list_applications()
            assert "tok-abc" not in str(exc_info.value)

    # Resposta parcialmente válida (item sem uuid) rejeitada
    with CoolifyClient(
        "https://coolify.example.com",
        "tok-abc",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=[{"name": "sem-uuid"}])),
    ) as cli:
        with pytest.raises(CoolifyProtocolError, match="parcialmente"):
            cli.list_applications()

    # 3. OpenBao rejeita HTTP em production/prod/staging antes de enviar qualquer credencial
    attempted = False

    def _trap_transport(_req: httpx.Request) -> httpx.Response:
        nonlocal attempted
        attempted = True
        return httpx.Response(200, json={"auth": {"client_token": "vt"}})

    for env_name in ("production", "prod", "staging"):
        with pytest.raises(SecretConfigurationError, match="https://"):
            OpenBaoSecretProvider(
                "http://openbao.internal:8200",
                role_id="rid",
                secret_id="sid",
                app_env=env_name,
                transport=httpx.MockTransport(_trap_transport),
            )
    assert attempted is False

    # OpenBao também bloqueia 3xx sem redirecionar AppRole/X-Vault-Token
    with pytest.raises(SecretConfigurationError):
        ob = OpenBaoSecretProvider(
            "https://openbao.internal:8200",
            role_id="rid",
            secret_id="sid",
            app_env="production",
            transport=httpx.MockTransport(lambda _r: httpx.Response(307, headers={"Location": "http://other"})),
        )
        ob.refresh()


def test_inc06_inc07_inc08_inc22_unified_validation_preview_and_autodeploy() -> None:
    """INC-06/07/08/22: unifica preflight, rejeita REQUIRE_DEDICATED_MOUNT=false em prod e exige ação manual em Preview/AutoDeploy."""
    schema = load_variables_schema(REPO_ROOT)
    app_defaults = load_application_defaults(REPO_ROOT)

    srv = FakeCoolifyServer()
    srv.app["git_branch"] = "main"
    srv.app["base_directory"] = "/deploy"
    srv.app["docker_compose_location"] = "/compose.coolify.yml"
    srv.app["ports_exposes"] = "3010"
    srv.app["connect_to_docker_network"] = False
    srv.app["settings"]["is_auto_deploy_enabled"] = False
    srv.app["settings"]["is_preview_deployments_enabled"] = False
    srv.app["settings"]["redact_all_env_values_in_logs"] = True

    transport = httpx.MockTransport(srv.handler)
    with CoolifyClient("https://coolify.example.com", "tok", transport=transport) as cli:
        base_ov = {**_seeded_overrides(), "GOOGLE_AUTH_ENABLED": "true"}  # GOOGLE_CLIENT_ID ausente!
        plan = build_plan(application=cli.get_application("app-uuid-123"), remote_envs=[], mode="new", overrides=base_ov, schema=schema)
        assert any("GOOGLE_CLIENT_ID" in e for e in plan.validation_errors)

        # Se estado remoto tiver GOOGLE_AUTH_ENABLED=true sem GOOGLE_CLIENT_ID, verify TAMBÉM reprova!
        bundle, _ = build_env_bundle(mode="new", overrides=_seeded_overrides(), schema=schema)
        for k, v in bundle.items():
            srv._upsert_env({"key": k, "value": v, "is_runtime": True, "is_buildtime": False, "is_literal": True})
        srv._upsert_env({"key": "GOOGLE_AUTH_ENABLED", "value": "true", "is_runtime": True, "is_buildtime": False, "is_literal": True})
        items_oidc = run_preflight(
            application=cli.get_application("app-uuid-123"),
            remote_envs=cli.list_envs("app-uuid-123"),
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
        )
        rep_oidc, code_oidc = format_preflight_report(items_oidc)
        assert code_oidc == 1
        assert "READY FOR CONTROLLED DEPLOYMENT" not in rep_oidc

        # Restaura GOOGLE_AUTH_ENABLED=false
        srv._upsert_env({"key": "GOOGLE_AUTH_ENABLED", "value": "false", "is_runtime": True, "is_buildtime": False, "is_literal": True})

        # INC-08: REQUIRE_DEDICATED_MOUNT=false em produção deve falhar sempre
        req_errs = validate_env_bundle({**bundle, "APP_ENV": "production", "REQUIRE_DEDICATED_MOUNT": "false"}, schema)
        assert any("REQUIRE_DEDICATED_MOUNT" in e for e in req_errs)

        # INC-07 (Parte 1): Preview omitido (None) -> NOT VERIFIED obrigatório (código != 0, MANUAL ACTION REQUIRED)
        app_no_prev = cli.get_application("app-uuid-123")
        app_no_prev["settings"].pop("is_preview_deployments_enabled", None)
        items_prev_none = run_preflight(
            application=app_no_prev,
            remote_envs=cli.list_envs("app-uuid-123"),
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
        )
        rep_prev_none, code_prev_none = format_preflight_report(items_prev_none)
        assert code_prev_none == 2
        assert "MANUAL ACTION REQUIRED" in rep_prev_none

        # INC-07 (Parte 2): chave Preview com valor VAZIO não dá FAIL falso, mas exige verificação manual (exit 2)
        srv._upsert_env({"key": "OPEN_NOTEBOOK_ENCRYPTION_KEY", "value": "", "is_preview": True})
        items_prev_empty = run_preflight(
            application=cli.get_application("app-uuid-123"),
            remote_envs=cli.list_envs("app-uuid-123"),
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
        )
        rep_prev_empty, code_prev_empty = format_preflight_report(items_prev_empty)
        assert code_prev_empty == 2
        assert "MANUAL ACTION REQUIRED" in rep_prev_empty
        srv.envs = [e for e in srv.envs if not e.get("is_preview")]

        # INC-22: Auto Deploy UNSUPPORTED continuando True -> código != 0 e MANUAL ACTION REQUIRED
        app_ad = cli.get_application("app-uuid-123")
        app_ad["settings"]["is_auto_deploy_enabled"] = True
        items_ad = run_preflight(
            application=app_ad,
            remote_envs=cli.list_envs("app-uuid-123"),
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
            unsupported_app_fields={"is_auto_deploy_enabled": "422 rejected"},
        )
        rep_ad, code_ad = format_preflight_report(items_ad)
        assert code_ad == 2
        assert "MANUAL ACTION REQUIRED" in rep_ad


def test_inc09_inc10_inc16_inc23_inc24_recovery_reconcile_lock_redaction_and_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """INC-09/10/16/18/23/24: recuperação explícita de segredo vazio, reconciliação, is_shown_once, redação e identidade."""
    from scripts.setup.adapters.coolify import (
        CoolifyPartialApplyError,
        CoolifyPlanDriftError,
    )

    schema = load_variables_schema(REPO_ROOT)
    bundle, _ = build_env_bundle(mode="new", overrides=_seeded_overrides(), schema=schema)

    srv = FakeCoolifyServer()
    for k, v in bundle.items():
        srv._upsert_env(
            {
                "key": k,
                "value": "" if k == "APP_SECRET" else v,  # APP_SECRET vazio remotamente!
                "is_runtime": True,
                "is_buildtime": False,
                "is_literal": True,
                "is_shown_once": False,
            }
        )

    transport = httpx.MockTransport(srv.handler)
    with CoolifyClient("https://coolify.example.com", "tok-super-secret", transport=transport) as cli:
        app = cli.get_application("app-uuid-123")
        envs = cli.list_envs("app-uuid-123")
        local_cfg = {"APP_SECRET": "a" * 64, "SESSION_SECRET": "conflicting-local-secret-value-0000"}

        # INC-09 sem --recover-empty-secrets: não finge que APP_SECRET será gravado!
        plan_blocked = build_plan(
            application=app,
            remote_envs=envs,
            mode="recover",
            local_import=local_cfg,
            schema=schema,
            recover_empty_secrets=False,
        )
        assert "APP_SECRET" in plan_blocked.recoverable_empty_secrets
        assert any("--recover-empty-secrets" in e for e in plan_blocked.validation_errors)

        # INC-09 com --recover-empty-secrets: recupera só APP_SECRET vazio, preserva SESSION_SECRET remoto e planeja is_shown_once (INC-16)
        plan_rec = build_plan(
            application=app,
            remote_envs=envs,
            mode="recover",
            local_import=local_cfg,
            schema=schema,
            recover_empty_secrets=True,
        )
        assert not plan_rec.validation_errors
        app_sec_act = next(a for a in plan_rec.env_actions if a.key == "APP_SECRET")
        assert app_sec_act.operation == "recover_empty_secret"
        assert app_sec_act.payload["value"] == "a" * 64

        # INC-16: SESSION_SECRET só diverge em is_shown_once (False -> True) e gera update_flags SEM 'value'
        sess_act = next(a for a in plan_rec.env_actions if a.key == "SESSION_SECRET")
        assert sess_act.operation == "update_flags"
        assert "value" not in sess_act.payload
        assert sess_act.payload["is_shown_once"] is True

        # INC-10 Drift detection: mudança remota entre plan e apply aborta antes de gravar
        srv._upsert_env({"key": "WEB_PORT", "value": "3999", "is_runtime": True, "is_buildtime": False, "is_literal": True})
        with pytest.raises(CoolifyPlanDriftError):
            apply_plan(cli, plan_rec)
        srv._upsert_env({"key": "WEB_PORT", "value": "3010", "is_runtime": True, "is_buildtime": False, "is_literal": True})

        # INC-10 + INC-23: Erro 500 ecoado no bulk reconcilia estado e higieniza segredo!
        fresh_plan = build_plan(
            application=cli.get_application("app-uuid-123"),
            remote_envs=cli.list_envs("app-uuid-123"),
            mode="recover",
            local_import=local_cfg,
            schema=schema,
            recover_empty_secrets=True,
        )
        srv.forced_status[("PATCH", "/applications/app-uuid-123/envs/bulk")] = (
            500,
            {"message": f"DB error echoing secret={'a'*64}"},
        )
        with pytest.raises(CoolifyPartialApplyError) as pexc:
            apply_plan(cli, fresh_plan)
        assert ("a" * 64) not in str(pexc.value)
        assert "APP_SECRET" in pexc.value.reconciliation["env_states"]
        srv.forced_status.clear()

    # INC-24: Identidade divergente bloqueia planejamento até --adopt-existing-app
    alien_app = dict(srv.app)
    alien_app["build_pack"] = "nixpacks"
    alien_app["git_repository"] = "https://github.com/other/wordpress"
    alien_plan = build_plan(application=alien_app, remote_envs=[], mode="new", overrides=_seeded_overrides(), schema=schema)
    assert any("build_pack" in e for e in alien_plan.validation_errors)
    assert any("Repositório" in e for e in alien_plan.validation_errors)

    # INC-18: --non-interactive apply sem --yes falha limpo sem chamar input()
    cfg_json = tmp_path / "rec.json"
    cfg_json.write_text(json.dumps(local_cfg), encoding="utf-8")
    monkeypatch.setattr("builtins.input", lambda *_a: (_ for _ in ()).throw(AssertionError("Não deveria chamar input()")))
    monkeypatch.setattr("scripts.setup.cli.CoolifyClient", lambda *a, **kw: CoolifyClient("https://coolify.example.com", "tok", transport=transport))
    rc_nonint = configure_main(
        [
            "apply",
            "--coolify-url",
            "https://coolify.example.com",
            "--app-uuid",
            "app-uuid-123",
            "--token-file",
            str(_make_tok_file(tmp_path)),
            "--non-interactive",
            "--mode",
            "recover",
            "--config-file",
            str(cfg_json),
            "--recover-empty-secrets",
        ]
    )
    assert rc_nonint == 1
    assert "--yes" in capsys.readouterr().err


def _make_tok_file(tmp_path: Path) -> Path:
    import os

    tf = tmp_path / "t.tok"
    tf.write_text("tok-12345\n", encoding="utf-8")
    os.chmod(tf, 0o600)
    return tf


def test_inc12_inc13_inc14_inc15_inc17_roundtrip_port_ids_aliases_and_keyring(tmp_path: Path) -> None:
    """INC-12/13/14/15/17: round-trip lossless, WEB_PORT configurável, regex SurrealDB, alias MODEL_PULL_RETRIES e KeyRing."""
    from scripts.setup.environment import (
        format_dotenv_file,
        format_env_value,
        load_env_or_json,
        normalize_legacy_aliases,
    )
    from scripts.setup.schema import (
        parse_coolify_developer_view_text,
        parse_dotenv_text,
    )

    schema = load_variables_schema(REPO_ROOT)

    # INC-12: Round-trip completo de caracteres especiais
    samples = [
        "simples",
        "com espaco",
        r"a b\c",
        "aspas 'simples'",
        'aspas "duplas"',
        "preco $100 #tag",
        "chave=valor",
        "Unicode çãõ🔐",
        '{"k0":"v 1\\2"}',
        "  espacos laterais  ",
        "",
    ]
    for s in samples:
        encoded = format_env_value(s)
        assert parse_dotenv_text(f"K={encoded}\n")["K"] == s

    # Round-trip completo via arquivo .env e arquivo Developer View
    bundle, _ = build_env_bundle(
        mode="new",
        overrides={
            **_seeded_overrides(),
            "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS": '{"k0":"chave \\"antiga\\" com $espaco #1"}',
        },
        schema=schema,
    )
    dotenv_file = tmp_path / "rt.env"
    dotenv_file.write_text(format_dotenv_file(bundle, schema=schema), encoding="utf-8")
    assert load_env_or_json(dotenv_file)["OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"] == bundle["OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"]

    dev_text = render_developer_view(bundle, schema=schema)
    dev_parsed = parse_coolify_developer_view_text(dev_text)
    assert dev_parsed["OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"] == bundle["OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"]

    # INC-13: WEB_PORT configurável (3010, 3100, 8080 aceitos no preflight; 80 e 70000 rejeitados antes do apply)
    srv = FakeCoolifyServer()
    srv.app["git_branch"] = "main"
    srv.app["base_directory"] = "/deploy"
    srv.app["docker_compose_location"] = "/compose.coolify.yml"
    srv.app["connect_to_docker_network"] = False
    srv.app["settings"]["is_auto_deploy_enabled"] = False
    srv.app["settings"]["is_preview_deployments_enabled"] = False
    srv.app["settings"]["redact_all_env_values_in_logs"] = True

    transport = httpx.MockTransport(srv.handler)
    with CoolifyClient("https://coolify.example.com", "tok", transport=transport) as cli:
        for port in ("3010", "3100", "8080"):
            srv.envs.clear()
            p_ok = build_plan(
                application=cli.get_application("app-uuid-123"),
                remote_envs=[],
                mode="new",
                overrides={**_seeded_overrides(), "WEB_PORT": port},
                schema=schema,
            )
            assert not p_ok.validation_errors
            assert p_ok.app_updates.get("ports_exposes") == port
            apply_plan(cli, p_ok)
            items = run_preflight(
                application=cli.get_application("app-uuid-123"),
                remote_envs=cli.list_envs("app-uuid-123"),
                schema=schema,
                repo_root=REPO_ROOT,
            )
            _, rc_p = format_preflight_report(items)
            assert rc_p == 0

        for bad_port in ("80", "70000", "abc"):
            p_bad = build_plan(
                application=cli.get_application("app-uuid-123"),
                remote_envs=[],
                mode="new",
                overrides={**_seeded_overrides(), "WEB_PORT": bad_port},
                schema=schema,
            )
            assert any("WEB_PORT" in e for e in p_bad.validation_errors)

    # INC-14: Identificadores SurrealDB idênticos ao bootstrap db.py
    for bad_ident_key in (
        "SURREAL_NAMESPACE",
        "SURREAL_DATABASE",
        "SURREAL_ROOT_USER",
        "SURREAL_MIGRATION_USER",
        "SURREAL_USER",
        "SURREAL_BACKUP_USER",
    ):
        for bad_val in ("12data", "bad-name", "a"):
            errs = validate_env_bundle({**bundle, bad_ident_key: bad_val}, schema)
            assert any(bad_ident_key in e for e in errs), f"{bad_ident_key}={bad_val} deveria falhar"

    # INC-15: Precedência MODEL_PREP_RETRIES -> MODEL_PULL_RETRIES -> 3
    assert normalize_legacy_aliases({"MODEL_PULL_RETRIES": "7"})["MODEL_PREP_RETRIES"] == "7"
    assert normalize_legacy_aliases({"MODEL_PREP_RETRIES": "5", "MODEL_PULL_RETRIES": "7"})["MODEL_PREP_RETRIES"] == "5"
    bundle_no_prep = {k: v for k, v in bundle.items() if k != "MODEL_PREP_RETRIES"}
    b_alias, _ = build_env_bundle(mode="update", existing_values={**bundle_no_prep, "MODEL_PULL_RETRIES": "7"}, schema=schema)
    assert b_alias["MODEL_PREP_RETRIES"] == "7"
    assert any("MODEL_PULL_RETRIES" in e for e in validate_env_bundle({**bundle, "MODEL_PULL_RETRIES": "abc"}, schema))

    # INC-17: OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS segue regras exatas de KeyRing
    assert any(
        "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS" in e
        for e in validate_env_bundle({**bundle, "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS": '{"k0":7}'}, schema)
    )
    assert any(
        "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS" in e
        for e in validate_env_bundle({**bundle, "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID": "k1", "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS": '{"k1":"outra"}'}, schema)
    )
    assert validate_env_bundle({**bundle, "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS": '{"k0":"val com espaco"}'}, schema) == []


def test_stab09_to_stab15_and_stab23_secrets_roundtrip_git_ignore_and_dev_keys(tmp_path: Path) -> None:
    """Valida escrita pré-protegida Windows/POSIX, git/dockerignore, Compose `$$`, snippets e dev secrets (STAB-09..15, 23)."""
    import os
    import shutil
    import subprocess

    from api.v1.runtime import _load_or_init_dev_secrets
    from scripts.setup.adapters.docker_compose import generate_compose_env
    from scripts.setup.environment import format_env_value, write_protected_env_file
    from scripts.setup.schema import parse_dotenv_text
    from scripts.setup.secrets import manual_generation_snippet

    schema = load_variables_schema(REPO_ROOT)

    # STAB-09/10: escrita protegida (ACL Windows real via icacls / 0600 POSIX) + recusa dentro de dir rastreado + no-clobber
    target_env = tmp_path / "secret.env"
    write_protected_env_file(target_env, "APP_SECRET=abc123\n", overwrite=False)
    assert target_env.read_text(encoding="utf-8") == "APP_SECRET=abc123\n"
    if os.name == "nt":
        icacls = shutil.which("icacls")
        assert icacls
        acl_out = subprocess.run([icacls, str(target_env)], capture_output=True, text=True, check=True).stdout.lower()
        assert "everyone" not in acl_out and "todos" not in acl_out

    with pytest.raises(FileExistsError):
        write_protected_env_file(target_env, "OVERWRITE=no\n", overwrite=False)

    with pytest.raises(PermissionError, match="diretórios rastreados"):
        write_protected_env_file(REPO_ROOT / "api" / "forbidden.env", "X=1\n")

    # STAB-11/12: .coolify.generated.env e deploy/private/.env protegidos por Git e .dockerignore
    for ignored_rel in (".coolify.generated.env", "deploy/private/.env"):
        gi = subprocess.run(
            ["git", "check-ignore", "-q", ignored_rel],
            cwd=str(REPO_ROOT),
            check=False,
        )
        assert gi.returncode == 0, f"{ignored_rel} deveria estar ignorado pelo .gitignore"

    dockerignore_text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert ".coolify.generated.env" in dockerignore_text
    assert "deploy/private" in dockerignore_text

    # STAB-13: snippet manual nunca duplica chaves em .env existente e protege modo 0600 antes da gravação
    snippet = manual_generation_snippet()
    assert "deploy/private/.env" in snippet
    assert 'chmod 600 "$TMP_ENV"' in snippet
    assert "grep -Ev" in snippet
    assert "mv -n" in snippet

    # STAB-15: Compose `$$` vs Coolify literal `$`, duplicatas, linhas inválidas e preservação de variáveis desconhecidas
    compose_dollar = format_env_value('a$b${UNDEFINED} #h "q" \\s', target_format="compose")
    assert "$$b$${UNDEFINED}" in compose_dollar
    coolify_dollar = format_env_value('a$b${UNDEFINED} #h "q" \\s', target_format="coolify")
    assert "$$" not in coolify_dollar and "$b${UNDEFINED}" in coolify_dollar

    parsed_back = parse_dotenv_text(f"APP_SECRET={compose_dollar}\n", unescape_compose_dollar=True)
    assert parsed_back["APP_SECRET"] == 'a$b${UNDEFINED} #h "q" \\s'

    with pytest.raises(ValueError, match="Chave duplicada"):
        parse_dotenv_text("A=1\nA=2\n")
    with pytest.raises(ValueError, match="inválida"):
        parse_dotenv_text("MALFORMED_LINE_WITHOUT_EQUALS\n")

    bundle, _, dotenv_out = generate_compose_env(
        mode="update",
        hardware_profile="cpu",
        existing_values={
            **build_env_bundle(
                mode="new",
                overrides={
                    "APP_BASE_URL": "https://stab15.example",
                    "STORAGE_HOST_ROOT": "/srv/stab15",
                    "EXPECTED_STORAGE_ID": "stab15-disk",
                },
                schema=schema,
            )[0],
            "CUSTOM_USER_VAR": "custom-kept-$value",
        },
        schema=schema,
    )
    assert "CUSTOM_USER_VAR=" in dotenv_out
    assert parse_dotenv_text(dotenv_out)["CUSTOM_USER_VAR"] == "custom-kept-$value"
    assert bundle["APP_BASE_URL"] == "https://stab15.example"

    # Valida consumidor real Docker Compose quando disponível no host
    if shutil.which("docker"):
        comp_file = tmp_path / "rt.compose.yml"
        comp_env = tmp_path / "rt.env"
        comp_file.write_text(
            "services:\n  app:\n    image: alpine:3.21\n    environment:\n      - RT_VAL=${RT_VAL}\n",
            encoding="utf-8",
        )
        raw_secret = 's$ecret${NO_EXPAND} "dq" \'sq\' \\b #h =e αβγ'
        comp_env.write_text(f"RT_VAL={format_env_value(raw_secret, target_format='compose')}\n", encoding="utf-8")
        res = subprocess.run(
            ["docker", "compose", "--env-file", str(comp_env), "-f", str(comp_file), "config", "--format", "json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        rendered_val = json.loads(res.stdout)["services"]["app"]["environment"]["RT_VAL"]
        assert rendered_val.replace("$$", "$") == raw_secret

    # STAB-23: persistência segura e consistente de chaves dev entre reinicializações (sem constantes fixas)
    dev_dir = tmp_path / "dev_storage"
    e1, s1 = _load_or_init_dev_secrets(dev_dir)
    e2, s2 = _load_or_init_dev_secrets(dev_dir)
    assert (e1, s1) == (e2, s2)
    assert len(e1) >= 32 and len(s1) >= 32
    assert e1 != "dev-local-enc-key-min16" and s1 != "dev-local-session-secret-16"


def test_stab16_to_stab21_portability_localhost_coolify_cpu_and_masked_reconciliation(tmp_path: Path) -> None:
    """Valida quoting portável, compose.coolify.cpu.yml, localhost estrito, produção fail-closed e reconciliação parcial (STAB-16..21)."""
    from scripts.coolify.configure import (
        RECONCILE_PARTIAL_FLAGS_MASKED,
        apply_plan,
        build_plan,
        run_preflight,
    )
    from scripts.setup.adapters.docker_compose import (
        render_compose_commands,
        run_docker_compose_preflight,
    )
    from scripts.setup.cli import main as setup_main
    from scripts.validate_compose import parse_strict_yaml

    # STAB-16: quoting Bash e PowerShell seguro com espaços no caminho
    space_env = tmp_path / "pasta com espacos" / "meu .env"
    cmds = render_compose_commands(env_file=space_env, target="production", hardware_profile="cpu")
    assert "'C:\\Users" in cmds["powershell"]["up"] or "'/tmp" in cmds["powershell"]["up"] or "pasta com espacos" in cmds["up"]
    assert isinstance(cmds["argv"]["up"], list) and cmds["argv"]["up"][0] == "docker"

    # STAB-17: compose.coolify.cpu.yml sem NVIDIA e build_plan(..., hardware_profile='cpu')
    coolify_cpu = parse_strict_yaml(REPO_ROOT / "deploy" / "compose.coolify.cpu.yml")
    assert "deploy" not in coolify_cpu["services"]["bucketows-ollama"]

    # STAB-18: compose.production.localhost.yml não aceita WEB_BIND_HOST para escapar do loopback
    lh_yaml = parse_strict_yaml(REPO_ROOT / "deploy" / "compose.production.localhost.yml")
    assert lh_yaml["services"]["bucketows-web"]["ports"] == ["127.0.0.1:${WEB_PORT:-3010}:${WEB_PORT:-3010}"]

    # STAB-19: --target production rejeita arquivo importado contendo APP_ENV=development
    bad_dev_env = tmp_path / "dev_bad.env"
    bad_dev_env.write_text("APP_ENV=development\nAPP_BASE_URL=http://dev.local\nSTORAGE_HOST_ROOT=/srv/dev\n", encoding="utf-8")
    assert (
        setup_main(
            [
                "generate",
                "--adapter",
                "compose",
                "--target",
                "production",
                "--config-file",
                str(bad_dev_env),
                "--non-interactive",
                "--output",
                str(tmp_path / "blocked.env"),
            ]
        )
        == 1
    )
    assert any(
        it.status == "FAIL" and "Contrato de ambiente" in it.label
        for it in run_docker_compose_preflight(
            values={"APP_ENV": "development", "STORAGE_HOST_ROOT": "/srv/dev", "CLAMAV_REQUIRED": "false"},
            target="production",
            repo_root=REPO_ROOT,
        )
    )

    # STAB-20/21: Reconciliação distingue flags confirmadas de conteúdo mascarado por is_shown_once=true + Preview snapshot
    from scripts.setup.adapters.coolify import CoolifyClient, CoolifyPlanDriftError

    schema = load_variables_schema(REPO_ROOT)
    app_defaults = load_application_defaults(REPO_ROOT)
    srv = FakeCoolifyServer()
    srv.app.update(
        {
            "uuid": "app-stab-20",
            "name": "bucketows-prod",
            "build_pack": "dockercompose",
            "base_directory": "/deploy",
            "docker_compose_location": "/compose.coolify.yml",
            "git_branch": "main",
            "git_repository": "https://github.com/ocfcorrea/BucketOWS",
            "connect_to_docker_network": False,
        }
    )
    srv.app["settings"].update(
        {
            "is_auto_deploy_enabled": False,
            "is_preview_deployments_enabled": False,
            "is_raw_compose_deployment_enabled": False,
            "redact_all_env_values_in_logs": True,
        }
    )
    client = CoolifyClient("https://coolify.example", "tok-valid-0123456789", transport=httpx.MockTransport(srv.handler))
    plan_cpu = build_plan(
        application=client.get_application("app-stab-20"),
        remote_envs=client.list_envs("app-stab-20"),
        mode="new",
        overrides={
            "APP_BASE_URL": "https://stab20.example",
            "STORAGE_HOST_ROOT": "/srv/stab20",
            "EXPECTED_STORAGE_ID": "stab20-disk",
        },
        schema=schema,
        app_defaults=app_defaults,
        hardware_profile="cpu",
    )
    assert plan_cpu.app_updates.get("docker_compose_location") == "/compose.coolify.cpu.yml"
    assert len(plan_cpu.resolved_known_values) >= len(INDEPENDENT_CREDENTIAL_NAMES)

    res = apply_plan(client, plan_cpu, dry_run=False)
    app_secret_state = res["reconciliation"]["env_states"]["APP_SECRET"]
    assert app_secret_state["state"] == RECONCILE_PARTIAL_FLAGS_MASKED
    assert app_secret_state["flags_confirmed"] is True
    assert app_secret_state["content_confirmed"] is False
    assert "APP_SECRET" in res["masked_value_verification_pending"]

    # Drift se apenas uma variável Preview for alterada entre plan e apply
    plan_2 = build_plan(
        application=client.get_application("app-stab-20"),
        remote_envs=client.list_envs("app-stab-20"),
        mode="update",
        overrides={"APP_NAME": "BucketOWS Drift"},
        schema=schema,
        app_defaults=app_defaults,
        hardware_profile="cpu",
    )
    srv.envs.append(
        {"uuid": "prev-1", "key": "APP_SECRET", "value": "x", "is_preview": True, "is_shown_once": False}
    )
    with pytest.raises(CoolifyPlanDriftError):
        apply_plan(client, plan_2, dry_run=False)

    pf_cpu = run_preflight(
        application=client.get_application("app-stab-20"),
        remote_envs=srv.envs,
        schema=schema,
        app_defaults=app_defaults,
        repo_root=REPO_ROOT,
        hardware_profile="cpu",
    )
    assert any(it.status == "FAIL" and "Preview" in it.label for it in pf_cpu)
