"""Assistente universal de instalação, configuração e validação BucketOWS (Docker-Native First)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.setup.adapters.coolify import (  # noqa: E402
    CoolifyClient,
    CoolifyClientError,
    CoolifyPartialApplyError,
    apply_plan,
    build_plan,
    format_plan_summary,
    load_coolify_token,
    render_developer_view,
    resolve_application,
    run_coolify_preflight,
)
from scripts.setup.adapters.docker_compose import (  # noqa: E402
    generate_compose_env,
    render_compose_commands,
    run_docker_compose_preflight,
)
from scripts.setup.environment import (  # noqa: E402
    EnvValidationError,
    format_dotenv_file,
    load_env_or_json,
    validate_env_bundle,
    write_protected_env_file,
)
from scripts.setup.preflight import (  # noqa: E402
    VALID_VALIDATION_SCOPES,
    classify_preflight_result,
    format_preflight_report,
)
from scripts.setup.schema import (  # noqa: E402
    load_application_defaults,
    load_variables_schema,
    validate_schema_sync,
)
from scripts.setup.secrets import (  # noqa: E402
    ExistingSecretMissingError,
    manual_generation_snippet,
)
from scripts.setup.storage import create_storage_identity, inspect_storage  # noqa: E402

MESSAGES = {
    "pt": {
        "banner": "\n========================================\n BUCKETOWS - SETUP\n========================================\n",
        "choose_type": "Tipo de instalação:\n1. Docker Compose (Produção padrão)\n2. Coolify (Integração opcional)\n3. Desenvolvimento local\nOpção [1-3]: ",
        "choose_hw": "Perfil de hardware:\n1. CPU (sem GPU dedicada)\n2. NVIDIA GPU (requer NVIDIA Container Toolkit)\nOpção [1-2]: ",
        "choose_op": "Operação:\n1. Nova instalação\n2. Recuperação de instalação interrompida\n3. Atualização de instalação existente\n4. Validar configuração existente\nOpção [1-4]: ",
        "ask_domain": "URL pública da aplicação (APP_BASE_URL, ex: https://bucket.example.com)",
        "ask_storage": "Diretório persistente no host (STORAGE_HOST_ROOT, ex: /srv/bucketows/storage)",
        "ask_storage_id": "Identidade física do armazenamento (EXPECTED_STORAGE_ID)",
        "ask_port": "Porta interna do frontend (WEB_PORT)",
        "ask_chat_model": "Modelo Ollama para chat",
        "ask_embed_model": "Modelo Ollama para embeddings",
        "ask_whisper_model": "Modelo Faster Whisper (CPU int8)",
        "ask_output": "Arquivo local de saída protegido",
    },
    "en": {
        "banner": "\n========================================\n BUCKETOWS - SETUP\n========================================\n",
        "choose_type": "Installation type:\n1. Docker Compose (Standard production)\n2. Coolify (Optional integration)\n3. Local development\nOption [1-3]: ",
        "choose_hw": "Hardware profile:\n1. CPU (no dedicated GPU)\n2. NVIDIA GPU (requires NVIDIA Container Toolkit)\nOption [1-2]: ",
        "choose_op": "Operation:\n1. New installation\n2. Recover interrupted installation\n3. Update existing installation\n4. Validate existing configuration\nOption [1-4]: ",
        "ask_domain": "Public application URL (APP_BASE_URL, e.g. https://bucket.example.com)",
        "ask_storage": "Persistent host directory (STORAGE_HOST_ROOT, e.g. /srv/bucketows/storage)",
        "ask_storage_id": "Physical storage identity ID (EXPECTED_STORAGE_ID)",
        "ask_port": "Frontend internal port (WEB_PORT)",
        "ask_chat_model": "Ollama chat model",
        "ask_embed_model": "Ollama embedding model",
        "ask_whisper_model": "Faster Whisper model (CPU int8)",
        "ask_output": "Protected local output file path",
    },
}


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"{label}{suffix}: ").strip()
    return raw if raw else default


def _extract_overrides(args: argparse.Namespace) -> tuple[dict[str, str], dict[str, str]]:
    existing: dict[str, str] = {}
    config_file = getattr(args, "config_file", None)
    if config_file:
        existing = load_env_or_json(Path(config_file))

    overrides: dict[str, str] = {}
    mapping = {
        "base_url": "APP_BASE_URL",
        "storage_root": "STORAGE_HOST_ROOT",
        "expected_storage_id": "EXPECTED_STORAGE_ID",
        "web_port": "WEB_PORT",
        "chat_model": "DEFAULT_CHAT_MODEL",
        "embedding_model": "DEFAULT_EMBEDDING_MODEL",
        "whisper_model": "WHISPER_MODEL",
        "trusted_proxy_ips": "TRUSTED_PROXY_IPS",
        "restic_repository": "RESTIC_REPOSITORY",
    }
    for attr, env_key in mapping.items():
        val = getattr(args, attr, None)
        if val is not None and str(val) != "":
            overrides[env_key] = str(val)
    return existing, overrides


def _cmd_validate(args: argparse.Namespace) -> int:
    errors = validate_schema_sync(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"ERRO SCHEMA: {err}", file=sys.stderr)
        return 1
    schema = load_variables_schema(REPO_ROOT)
    managed = sum(1 for v in (schema.get("variables") or {}).values() if v.get("coolify_managed"))
    fixed = sum(1 for v in (schema.get("variables") or {}).values() if not v.get("coolify_managed"))
    print(f"OK: schema canônico sincronizado ({managed} variáveis configuráveis, {fixed} fixas/alias).")
    return 0


def _cmd_storage(args: argparse.Namespace) -> int:
    root = Path(args.storage_root)
    insp = inspect_storage(root, expected_id=getattr(args, "storage_id", None))
    print(f"Diretório: {insp.path} (existe={insp.exists}, symlink={insp.is_symlink}, gravável={insp.writable}, livre={insp.free_mb} MB)")
    print(f"Montagem: {insp.mount_detail}")
    print(f"Identidade (.bucketows-storage-identity): status={insp.identity_status}, id={insp.identity_id or '<ausente>'} — {insp.identity_detail}")

    if args.init_identity:
        if not args.authorize:
            print("ERRO: passe --authorize para autorizar explicitamente a criação de .bucketows-storage-identity.", file=sys.stderr)
            return 1
        sid, created = create_storage_identity(
            root,
            storage_id=args.storage_id,
            authorize_create=True,
            confirm_target_host=True,
            require_dedicated_mount=bool(getattr(args, "require_dedicated_mount", False)),
            min_free_space_mb=int(getattr(args, "min_free_space_mb", 0) or 0),
        )
        action = "criada" if created else "preservada (já existia)"
        print(f"[OK] Identidade {action}: EXPECTED_STORAGE_ID={sid}")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    schema = load_variables_schema(REPO_ROOT)
    existing, overrides = _extract_overrides(args)
    if not existing and args.output and Path(args.output).is_file() and args.mode in ("recover", "update"):
        existing = load_env_or_json(Path(args.output))

    lang = getattr(args, "lang", "pt")
    t = MESSAGES["en" if lang == "en" else "pt"]
    target = getattr(args, "target", "production")
    hardware = getattr(args, "hardware", "cpu")
    adapter = getattr(args, "adapter", "compose")

    if not getattr(args, "non_interactive", False):
        if "APP_BASE_URL" not in overrides and not existing.get("APP_BASE_URL"):
            default_url = "http://localhost:3010" if target == "development" else "https://bucket.example.com"
            overrides["APP_BASE_URL"] = _prompt(t["ask_domain"], default_url)
        if "STORAGE_HOST_ROOT" not in overrides and not existing.get("STORAGE_HOST_ROOT"):
            overrides["STORAGE_HOST_ROOT"] = _prompt(t["ask_storage"], "/srv/bucketows/storage")
        if "EXPECTED_STORAGE_ID" not in overrides and not existing.get("EXPECTED_STORAGE_ID"):
            overrides["EXPECTED_STORAGE_ID"] = _prompt(t["ask_storage_id"])
        if "WEB_PORT" not in overrides and not existing.get("WEB_PORT"):
            overrides["WEB_PORT"] = _prompt(t["ask_port"], "3010")
        if "DEFAULT_CHAT_MODEL" not in overrides and not existing.get("DEFAULT_CHAT_MODEL"):
            overrides["DEFAULT_CHAT_MODEL"] = _prompt(t["ask_chat_model"], "gemma4:e2b-it-qat")
        if "DEFAULT_EMBEDDING_MODEL" not in overrides and not existing.get("DEFAULT_EMBEDDING_MODEL"):
            overrides["DEFAULT_EMBEDDING_MODEL"] = _prompt(t["ask_embed_model"], "embeddinggemma")
        if "WHISPER_MODEL" not in overrides and not existing.get("WHISPER_MODEL"):
            overrides["WHISPER_MODEL"] = _prompt(t["ask_whisper_model"], "small")

    if target == "development":
        overrides.setdefault("APP_ENV", "development")
        overrides.setdefault("COOKIE_SECURE", "false")
        overrides.setdefault("REQUIRE_DEDICATED_MOUNT", "false")
    else:
        # Invariante STAB-19: --target production nunca pode importar políticas rebaixadas de dev
        imp_env = (existing.get("APP_ENV") or "").strip().lower()
        if imp_env and imp_env not in ("production", "prod", "staging"):
            print(
                f"ERRO: Configuração importada contém APP_ENV={imp_env!r}, incompatível com --target production.",
                file=sys.stderr,
            )
            return 1
        for guard_key, guard_expected in (
            ("COOKIE_SECURE", "true"),
            ("REQUIRE_DEDICATED_MOUNT", "true"),
            ("CLAMAV_REQUIRED", "true"),
        ):
            imp_val = (existing.get(guard_key) or "").strip().lower()
            if imp_val and imp_val != guard_expected:
                print(
                    f"ERRO: Configuração importada contém {guard_key}={imp_val!r} incompatível com --target production (exigido {guard_expected!r}).",
                    file=sys.stderr,
                )
                return 1

    bundle, meta, env_text = generate_compose_env(
        mode=args.mode,
        hardware_profile=hardware,
        existing_values=existing,
        overrides=overrides,
        schema=schema,
        allow_generate_missing_secrets_on_update=bool(getattr(args, "generate_missing", False)),
    )

    strict_https = target == "production" and not getattr(args, "allow_http_base_url", False)
    errors = validate_env_bundle(bundle, schema, strict_https=strict_https)
    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    output_text = render_developer_view(bundle, schema) if adapter == "coolify" else env_text
    print_manual = bool(getattr(args, "print_manual", False))
    if not args.output and not print_manual:
        print(
            "ERRO: Por segurança, `generate` não imprime segredos em stdout por padrão. "
            "Informe --output <arquivo> (recomendado, gravação 0600 atômica) ou --print-manual/--stdout para cópia manual explícita.",
            file=sys.stderr,
        )
        return 1

    if args.output:
        out_path = Path(args.output)
        same_inplace_update = bool(
            args.mode in ("update", "recover")
            and getattr(args, "config_file", None)
            and Path(str(args.config_file)).resolve() == out_path.resolve()
        )
        allow_overwrite = bool(getattr(args, "force", False)) or same_inplace_update
        write_protected_env_file(out_path, output_text, overwrite=allow_overwrite)
        print(
            f"[OK] Configuração ({adapter}/{hardware}/{args.mode}) gravada em '{out_path}' "
            f"(gerados={len(meta['generated_keys'])}, preservados={len(meta['preserved_keys'])})."
        )
        print(
            "AVISO DE SEGURANÇA: o arquivo contém credenciais reais (modo 0600 em POSIX / ACL de proprietário no Windows). Nunca versione no Git.",
            file=sys.stderr,
        )

    if print_manual:
        print(
            "AVISO DE SEGURANÇA: exibição explícita de segredos em stdout solicitada para cópia manual — limpe o histórico do terminal após o uso.",
            file=sys.stderr,
        )
        print(output_text)

    if adapter == "compose":
        env_ref = Path(args.output) if args.output else Path(".env")
        cmds = render_compose_commands(
            env_file=env_ref,
            target=target,
            hardware_profile=hardware,
            expose_localhost=bool(getattr(args, "expose_localhost", False)),
        )
        print("\nComandos Docker Compose recomendados (Bash):")
        print(f"  Validar: {cmds['validate']}")
        print(f"  Subir:   {cmds['up']}")
        print(f"  Status:  {cmds['ps']}")
        print("Comandos PowerShell:")
        print(f"  Validar: {cmds['powershell']['validate']}")
        print(f"  Subir:   {cmds['powershell']['up']}")
    return 0


def _cmd_preflight(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file)
    values = load_env_or_json(env_path)
    scope = getattr(args, "validation_scope", "configuration") or "configuration"
    require_host = bool(getattr(args, "require_host_ready", False))
    remote_probe = None
    probe_file = getattr(args, "remote_probe_file", None)
    if probe_file:
        remote_probe = json.loads(Path(probe_file).read_text(encoding="utf-8"))
    items = run_docker_compose_preflight(
        values=values,
        env_file=env_path,
        target=args.target,
        hardware_profile=args.hardware,
        expose_localhost=bool(args.expose_localhost),
        repo_root=REPO_ROOT,
        run_docker_config=bool(args.check_docker_config),
        validation_scope=scope,
        remote_host_probe=remote_probe,
    )
    if bool(getattr(args, "json_output", False)):
        summary = classify_preflight_result(
            items,
            validation_scope=scope,
            require_host_ready=require_host,
        )
        payload = {
            **summary,
            "items": [
                {
                    "status": it.status,
                    "label": it.label,
                    "detail": it.detail,
                    "mandatory": it.mandatory,
                    "scope": it.scope,
                }
                for it in items
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return int(summary["exit_code"])
    report, code = format_preflight_report(
        items,
        title="BUCKETOWS — PREFLIGHT DOCKER COMPOSE",
        validation_scope=scope,
        require_host_ready=require_host,
    )
    print(report)
    return code


def _cmd_coolify(args: argparse.Namespace) -> int:
    schema = load_variables_schema(REPO_ROOT)
    app_defaults = load_application_defaults(REPO_ROOT)
    local_import, overrides = _extract_overrides(args)
    interactive = not getattr(args, "non_interactive", False)
    token_file = Path(args.token_file) if getattr(args, "token_file", None) else None
    token = load_coolify_token(token_file=token_file, interactive=interactive)

    with CoolifyClient(
        args.coolify_url,
        token,
        allow_insecure_http=bool(getattr(args, "allow_insecure_http", False)),
        ca_bundle=Path(args.ca_bundle) if getattr(args, "ca_bundle", None) else None,
    ) as client:
        app = resolve_application(client, app_uuid=args.app_uuid, app_name=args.app_name)
        envs = client.list_envs(str(app["uuid"]))

        hw_profile = getattr(args, "hardware", "nvidia") or "nvidia"
        if args.coolify_action == "verify":
            items = run_coolify_preflight(
                application=app,
                remote_envs=envs,
                schema=schema,
                app_defaults=app_defaults,
                repo_root=REPO_ROOT,
                hardware_profile=hw_profile,
            )
            report, code = format_preflight_report(items, title="BUCKETOWS — COOLIFY PREFLIGHT")
            print(report)
            return code

        plan = build_plan(
            application=app,
            remote_envs=envs,
            mode=args.mode,
            overrides=overrides,
            local_import=local_import,
            schema=schema,
            app_defaults=app_defaults,
            allow_generate_missing_secrets_on_update=bool(getattr(args, "generate_missing", False)),
            recover_empty_secrets=bool(getattr(args, "recover_empty_secrets", False)),
            adopt_existing=bool(getattr(args, "adopt_existing_app", False)),
            hardware_profile=hw_profile,
        )
        print(format_plan_summary(plan, schema))
        if plan.validation_errors or plan.preview_violations:
            return 1
        if args.coolify_action == "plan":
            return 0
        if args.dry_run:
            print("[DRY-RUN] Nenhuma alteração enviada à API do Coolify.")
            return 0

        if plan.has_changes:
            backup_target: str | None = None
            if plan.newly_generated_secrets:
                backup_target = getattr(args, "save_generated_secrets", None)
                if not backup_target:
                    if not interactive:
                        print(
                            "ERRO: Novos segredos seriam trancados na API Coolify (is_shown_once=true) sem cópia local. "
                            "Passe --save-generated-secrets <arquivo> antes de aplicar em modo --non-interactive.",
                            file=sys.stderr,
                        )
                        return 1
                    backup_target = _prompt(
                        "Arquivo protegido para salvar cópia local dos novos segredos ANTES de aplicar no Coolify",
                        "deploy/private/.coolify.generated.env",
                    )

            if not args.yes:
                if not interactive:
                    print(
                        "ERRO: Alterações pendentes em modo --non-interactive exigem confirmação explícita via --yes (ou simule com --dry-run).",
                        file=sys.stderr,
                    )
                    return 1
                try:
                    confirm = input(
                        "Digite APLICAR para confirmar as alterações no Coolify (sem deploy automático): "
                    ).strip()
                except (EOFError, KeyboardInterrupt):
                    print("\nOperação cancelada pelo operador.", file=sys.stderr)
                    return 1
                if confirm != "APLICAR":
                    print("Operação cancelada.")
                    return 1

            if plan.newly_generated_secrets and backup_target:
                backup_path = Path(backup_target)
                backup_map: dict[str, str] = {}
                if backup_path.is_file() and bool(getattr(args, "force", False)):
                    # Preserva segredos anteriores completos em arquivo existente sem truncar para subconjunto novo
                    backup_map.update(load_env_or_json(backup_path))
                # Prioriza os valores confirmados no plano sobre local_import antigo (`STAB-21` / CR-12)
                backup_map.update(local_import)
                backup_map.update(plan.resolved_known_values)
                backup_map.update(overrides)
                backup_map.update(plan.newly_generated_secrets)
                write_protected_env_file(
                    backup_path,
                    format_dotenv_file(backup_map, schema=schema),
                    overwrite=bool(getattr(args, "force", False)),
                )
                print(f"[OK] Cópia protegida dos novos segredos salva em '{backup_target}' antes do bloqueio is_shown_once.")

            res = apply_plan(client, plan, dry_run=False)
            print(f"[APLICADO] Variáveis confirmadas: {res['envs_applied']}.")

        items = run_coolify_preflight(
            application=client.get_application(plan.app_uuid),
            remote_envs=client.list_envs(plan.app_uuid),
            schema=schema,
            app_defaults=app_defaults,
            repo_root=REPO_ROOT,
            unsupported_app_fields=plan.unsupported_app_fields,
            adopt_existing=bool(getattr(args, "adopt_existing_app", False)),
            hardware_profile=hw_profile,
        )
        report, code = format_preflight_report(items, title="BUCKETOWS — COOLIFY PREFLIGHT")
        print(report)
        return code


def run_interactive_wizard() -> int:
    print("Idioma / Language:\n1. Português (pt-BR)\n2. English")
    lang_choice = input("Opção / Option [1-2]: ").strip() or "1"
    lang = "en" if lang_choice == "2" else "pt"
    t = MESSAGES[lang]
    print(t["banner"])

    inst_choice = input(t["choose_type"]).strip() or "1"
    hw_choice = input(t["choose_hw"]).strip() or "1"
    op_choice = input(t["choose_op"]).strip() or "1"

    target = "development" if inst_choice == "3" else "production"
    adapter = "coolify" if inst_choice == "2" else "compose"
    hardware = "nvidia" if hw_choice == "2" else "cpu"
    op_map = {"1": "new", "2": "recover", "3": "update", "4": "verify"}
    op = op_map.get(op_choice, "new")

    if op == "verify":
        if adapter == "coolify":
            url = _prompt("Coolify URL (HTTPS)")
            app_uuid = _prompt("App UUID (or blank for name)")
            app_name = "" if app_uuid else _prompt("App name", "bucketows-prod")
            return _cmd_coolify(
                argparse.Namespace(
                    coolify_action="verify",
                    coolify_url=url,
                    app_uuid=app_uuid or None,
                    app_name=app_name or None,
                    token_file=None,
                    allow_insecure_http=False,
                    ca_bundle=None,
                    config_file=None,
                    non_interactive=False,
                    recover_empty_secrets=False,
                    adopt_existing_app=False,
                    save_generated_secrets=None,
                    force=False,
                    dry_run=False,
                    yes=False,
                    mode="verify",
                    generate_missing=False,
                    base_url=None,
                    storage_root=None,
                    expected_storage_id=None,
                    web_port=None,
                    chat_model=None,
                    embedding_model=None,
                    whisper_model=None,
                    trusted_proxy_ips=None,
                    restic_repository=None,
                )
            )
        env_path = _prompt("Arquivo .env a validar / .env path", ".env")
        return _cmd_preflight(
            argparse.Namespace(
                env_file=env_path,
                target=target,
                hardware=hardware,
                expose_localhost=False,
                check_docker_config=False,
                validation_scope="configuration",
                require_host_ready=False,
                remote_probe_file=None,
                json_output=False,
            )
        )

    default_out = "deploy/private/.coolify.local.env" if adapter == "coolify" else "deploy/private/.env"
    out_file = _prompt(t["ask_output"], default_out)
    existing_cfg = _prompt("Importar arquivo existente (opcional, Enter para pular)") if op in ("recover", "update") else ""
    return _cmd_generate(
        argparse.Namespace(
            lang=lang,
            target=target,
            hardware=hardware,
            adapter=adapter,
            mode=op,
            output=out_file,
            config_file=existing_cfg or None,
            non_interactive=False,
            allow_http_base_url=(target == "development"),
            expose_localhost=False,
            generate_missing=False,
            base_url=None,
            storage_root=None,
            expected_storage_id=None,
            web_port=None,
            chat_model=None,
            embedding_model=None,
            whisper_model=None,
            trusted_proxy_ips=None,
            restic_repository=None,
        )
    )


def _add_value_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config-file", help="Importa valores existentes de arquivo .env ou .json.")
    p.add_argument("--base-url", help="URL pública da aplicação (APP_BASE_URL).")
    p.add_argument("--storage-root", help="Diretório persistente no host (STORAGE_HOST_ROOT).")
    p.add_argument("--expected-storage-id", help="Identidade esperada (.bucketows-storage-identity).")
    p.add_argument("--web-port", type=int, help="Porta interna do frontend (padrão 3010).")
    p.add_argument("--chat-model", help="Modelo padrão Ollama para chat.")
    p.add_argument("--embedding-model", help="Modelo padrão Ollama para embeddings.")
    p.add_argument("--whisper-model", help="Modelo Faster Whisper.")
    p.add_argument("--trusted-proxy-ips", help="CIDRs/IPs confiáveis do proxy reverso.")
    p.add_argument("--restic-repository", help="Repositório Restic (URI ou caminho).")
    p.add_argument("--non-interactive", action="store_true", help="Não solicita prompts interativos.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="BucketOWS — Assistente Universal de Implantação Docker Compose (e integração opcional Coolify)."
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("validate", help="Valida sincronização do schema declarativo com Compose, .env.example e Dockerfiles.")

    sub.add_parser("manual-secrets", help="Exibe comando seguro para gerar os 11 segredos independentes manualmente.")

    st = sub.add_parser("storage", help="Inspeciona e opcionalmente prepara .bucketows-storage-identity no host.")
    st.add_argument("--storage-root", required=True, help="Caminho raiz absoluto do armazenamento no host.")
    st.add_argument("--init-identity", action="store_true", help="Cria .bucketows-storage-identity se ausente.")
    st.add_argument("--storage-id", help="Valor opcional para BUCKETOWS_STORAGE_ID.")
    st.add_argument("--authorize", action="store_true", help="Autorização explícita para gravar identidade no disco.")
    st.add_argument("--require-dedicated-mount", action="store_true", help="Exige confirmação prévia de mountpoint dedicado em /proc/self/mountinfo.")
    st.add_argument("--min-free-space-mb", type=int, default=0, help="Espaço livre mínimo exigido antes de criar sentinela.")

    gen = sub.add_parser("generate", help="Gera arquivo .env (Docker Compose) ou bloco Developer View (Coolify).")
    gen.add_argument("--adapter", choices=["compose", "coolify"], default="compose")
    gen.add_argument("--target", choices=["production", "development"], default="production")
    gen.add_argument("--hardware", choices=["cpu", "nvidia"], default="cpu")
    gen.add_argument("--mode", choices=["new", "recover", "update"], default="new")
    gen.add_argument("--output", help="Arquivo local protegido de saída (ex.: .env ou .coolify.local.env).")
    gen.add_argument("--force", action="store_true", help="Autoriza sobrescrever arquivo local já existente em --output.")
    gen.add_argument("--print-manual", "--stdout", dest="print_manual", action="store_true", help="Exibe segredos em stdout explicitamente para cópia manual.")
    gen.add_argument("--allow-http-base-url", action="store_true", help="Permite http:// em laboratório/avaliação.")
    gen.add_argument("--expose-localhost", action="store_true", help="Inclui compose.production.localhost.yml nos comandos.")
    gen.add_argument("--generate-missing", action="store_true", help="Gera apenas segredos ausentes em modo update.")
    gen.add_argument("--lang", choices=["pt", "en"], default="pt")
    _add_value_args(gen)

    pf = sub.add_parser("preflight", help="Executa preflight completo para Docker Compose independente.")
    pf.add_argument("--env-file", required=True, help="Arquivo .env preenchido para verificação.")
    pf.add_argument("--target", choices=["production", "development"], default="production")
    pf.add_argument("--hardware", choices=["cpu", "nvidia"], default="cpu")
    pf.add_argument("--expose-localhost", action="store_true")
    pf.add_argument("--check-docker-config", action="store_true", help="Executa `docker compose --env-file ... config`.")
    pf.add_argument(
        "--validation-scope",
        choices=list(VALID_VALIDATION_SCOPES),
        default="configuration",
        help="Escopo: 'configuration' (administrativo/CI), 'local-host' (servidor destino) ou 'remote-host'.",
    )
    pf.add_argument(
        "--require-host-ready",
        action="store_true",
        help="Retorna código 3 se a aprovação física do host não puder ser comprovada neste escopo.",
    )
    pf.add_argument("--remote-probe-file", help="Arquivo JSON autorizado com inspeção do host remoto (para --validation-scope remote-host).")
    pf.add_argument("--json", dest="json_output", action="store_true", help="Emite veredito e itens estruturados em JSON.")

    co = sub.add_parser("coolify", help="Adaptador opcional para API oficial do Coolify.")
    co.add_argument("coolify_action", choices=["plan", "apply", "verify"])
    co.add_argument("--coolify-url", required=True)
    co.add_argument("--app-uuid")
    co.add_argument("--app-name")
    co.add_argument("--token-file")
    co.add_argument("--allow-insecure-http", action="store_true", help="Descontinuado para API autenticada (use HTTPS ou Developer View local).")
    co.add_argument("--ca-bundle")
    co.add_argument("--mode", choices=["new", "recover", "update"], default="recover")
    co.add_argument("--hardware", choices=["cpu", "nvidia"], default="nvidia", help="Perfil no Coolify: 'cpu' (/compose.coolify.cpu.yml) ou 'nvidia' (/compose.coolify.yml).")
    co.add_argument("--dry-run", action="store_true")
    co.add_argument("--yes", action="store_true")
    co.add_argument("--force", action="store_true", help="Autoriza sobrescrever --save-generated-secrets se já existir.")
    co.add_argument("--generate-missing", action="store_true")
    co.add_argument("--recover-empty-secrets", action="store_true", help="Preenche segredos remotos vazios usando valores válidos de --config-file.")
    co.add_argument("--adopt-existing-app", action="store_true", help="Confirma explicitamente adoção de aplicação existente com metadados divergentes.")
    co.add_argument("--save-generated-secrets", help="Caminho protegido onde salvar cópia local de novos segredos antes de aplicar is_shown_once=true.")
    _add_value_args(co)

    args = parser.parse_args(argv)
    try:
        if args.command is None:
            return run_interactive_wizard()
        if args.command == "validate":
            return _cmd_validate(args)
        if args.command == "manual-secrets":
            print(manual_generation_snippet())
            return 0
        if args.command == "storage":
            return _cmd_storage(args)
        if args.command == "generate":
            return _cmd_generate(args)
        if args.command == "preflight":
            return _cmd_preflight(args)
        if args.command == "coolify":
            return _cmd_coolify(args)
    except CoolifyPartialApplyError as exc:
        print(f"ERRO PARCIAL COOLIFY: {exc}", file=sys.stderr)
        print(f"Reconciliação remota (sem segredos): {exc.reconciliation}", file=sys.stderr)
        return 1
    except (
        CoolifyClientError,
        EnvValidationError,
        ExistingSecretMissingError,
        FileNotFoundError,
        FileExistsError,
        PermissionError,
        ValueError,
    ) as exc:
        print(f"ERRO SETUP: {exc}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nExecução interrompida pelo operador.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
