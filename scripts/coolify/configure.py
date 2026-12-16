"""Compatibilidade para CLI Coolify delegando ao núcleo `scripts/setup/adapters/coolify.py`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.setup.adapters.coolify import (  # noqa: E402
    RECONCILE_PARTIAL_FLAGS_MASKED,
    CoolifyClient,
    CoolifyClientError,
    apply_plan,
    build_plan,
    format_plan_summary,
    load_coolify_token,
    render_developer_view,
    resolve_application,
)
from scripts.setup.adapters.coolify import (
    run_coolify_preflight as run_preflight,
)
from scripts.setup.cli import main as setup_main  # noqa: E402
from scripts.setup.environment import (  # noqa: E402
    EnvValidationError,
    build_env_bundle,
    load_env_or_json,
    validate_env_bundle,
    write_protected_env_file,
)
from scripts.setup.preflight import format_preflight_report  # noqa: E402
from scripts.setup.schema import (  # noqa: E402
    load_application_defaults,
    load_variables_schema,
)
from scripts.setup.secrets import ExistingSecretMissingError  # noqa: E402


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"{label}{suffix}: ").strip()
    return raw if raw else default


def _legacy_interactive_menu() -> int:
    print("\nBUCKETOWS — COOLIFY CONFIGURATION ASSISTANT\n")
    print("1. Configurar nova instalação")
    print("2. Recuperar implantação interrompida")
    print("3. Atualizar configuração existente")
    print("4. Gerar bloco para Developer View")
    print("5. Auditar configuração existente")
    print("6. Sair\n")

    choice = input("Escolha uma opção [1-6]: ").strip()
    if choice == "6":
        return 0
    if choice in ("1", "4"):
        mode = "new" if choice == "1" else _prompt("Modo (new|recover|update)", "new")
        out = _prompt("Arquivo protegido de saída (ex: .coolify.local.env)", ".coolify.local.env")
        return setup_main(
            [
                "generate",
                "--adapter",
                "coolify",
                "--mode",
                mode,
                "--output",
                out,
            ]
        )
    if choice in ("2", "3", "5"):
        url = _prompt("URL do Coolify (HTTPS)", "https://coolify.example.com")
        uuid = _prompt("UUID da aplicação no Coolify (ou vazio para buscar por nome)")
        name = "" if uuid else _prompt("Nome da aplicação no Coolify", "bucketows-prod")
        cfg = _prompt("Arquivo local com valores/segredos existentes (opcional)")
        action = "verify" if choice == "5" else "apply"
        mode = "recover" if choice == "2" else "update"
        argv = ["coolify", action, "--coolify-url", url]
        if uuid:
            argv.extend(["--app-uuid", uuid])
        else:
            argv.extend(["--app-name", name])
        if cfg:
            argv.extend(["--config-file", cfg])
        if action == "apply":
            argv.extend(["--mode", mode])
        return setup_main(argv)
    print("Opção inválida.", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        return _legacy_interactive_menu()

    cmd = args_list[0]
    rest = args_list[1:]
    if cmd == "generate":
        return setup_main(["generate", "--adapter", "coolify", *rest])
    if cmd in ("plan", "apply", "verify", "preflight"):
        mapped = "verify" if cmd == "preflight" else cmd
        return setup_main(["coolify", mapped, *rest])

    parser = argparse.ArgumentParser(description="Wrapper legado para scripts/setup/cli.py")
    parser.parse_args(args_list)
    return 1


__all__ = [
    "CoolifyClient",
    "CoolifyClientError",
    "EnvValidationError",
    "ExistingSecretMissingError",
    "RECONCILE_PARTIAL_FLAGS_MASKED",
    "apply_plan",
    "build_env_bundle",
    "build_plan",
    "format_plan_summary",
    "format_preflight_report",
    "load_application_defaults",
    "load_coolify_token",
    "load_env_or_json",
    "load_variables_schema",
    "main",
    "render_developer_view",
    "resolve_application",
    "run_preflight",
    "validate_env_bundle",
    "write_protected_env_file",
]

if __name__ == "__main__":
    raise SystemExit(main())
