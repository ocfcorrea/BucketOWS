"""Validador CLI de sincronização declarativa Coolify <-> Compose <-> .env.example <-> Documentação."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.coolify.schema import (  # noqa: E402
    load_variables_schema,
    validate_schema_sync,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida sincronização entre deploy/coolify/*, deploy/compose.coolify.yml, .env.example e Dockerfiles."
    )
    parser.add_argument("--json", action="store_true", help="Emite saída estruturada em JSON.")
    args = parser.parse_args(argv)

    errors = validate_schema_sync(REPO_ROOT)
    schema = load_variables_schema(REPO_ROOT)
    managed_count = sum(1 for v in (schema.get("variables") or {}).values() if v.get("coolify_managed"))
    fixed_count = sum(1 for v in (schema.get("variables") or {}).values() if not v.get("coolify_managed"))

    if args.json:
        print(
            json.dumps(
                {
                    "ok": not errors,
                    "managed_variables": managed_count,
                    "internal_or_alias_variables": fixed_count,
                    "errors": errors,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif errors:
        for err in errors:
            print(f"ERRO COOLIFY SCHEMA: {err}", file=sys.stderr)
    else:
        print(
            f"OK: schema declarativo Coolify sincronizado ({managed_count} variáveis gerenciáveis, "
            f"{fixed_count} fixas/alias) com Compose, Dockerfiles, .env.example e documentação."
        )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
