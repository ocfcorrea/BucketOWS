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
