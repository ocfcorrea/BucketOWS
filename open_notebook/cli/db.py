"""CLI de bootstrap e migrations do SurrealDB v2 para BucketOWS."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys

from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.repository import repo_query

_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{1,63}$")


def _safe_ident(value: str, label: str) -> str:
    if not _IDENT_RE.match(value):
        raise ValueError(f"Identificador inválido para {label}: {value!r}")
    return value


async def _bootstrap() -> int:
    ns = _safe_ident(os.environ.get("SURREAL_NAMESPACE", "bucketows"), "SURREAL_NAMESPACE")
    db = _safe_ident(os.environ.get("SURREAL_DATABASE", "bucketows"), "SURREAL_DATABASE")
    app_user = _safe_ident(os.environ.get("SURREAL_APP_USER", "bucketows_app"), "SURREAL_APP_USER")
    app_pass = os.environ.get("SURREAL_APP_PASSWORD")
    if not app_pass:
        print("ERRO: Defina SURREAL_APP_PASSWORD antes do bootstrap.", file=sys.stderr)
        return 1

    # SurrealQL v2 DEFINE USER exige string literal para PASSWORD (não aceita $param).
    # json.dumps gera literal escapado com aspas duplas de forma determinística.
    quoted_pass = json.dumps(app_pass)
    await repo_query(f"DEFINE NAMESPACE IF NOT EXISTS {ns};")
    await repo_query(f"USE NS {ns}; DEFINE DATABASE IF NOT EXISTS {db};")
    await repo_query(
        f"DEFINE USER IF NOT EXISTS {app_user} ON DATABASE PASSWORD {quoted_pass} ROLES OWNER;"
    )
    print(f"[BucketOWS DB] Bootstrap concluído para {ns}/{db} (usuário {app_user}).")
    return 0


async def _migrate() -> int:
    mgr = AsyncMigrationManager()
    current = await mgr.get_current_version()
    print(f"[BucketOWS DB] Versão atual do schema: {current}")
    if await mgr.needs_migration():
        await mgr.run_migration_up()
        new_ver = await mgr.get_current_version()
        print(f"[BucketOWS DB] Migrations aplicadas. Nova versão: {new_ver}")
    else:
        print("[BucketOWS DB] Banco já está atualizado.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="bucketows-db")
    parser.add_argument("action", choices=["bootstrap", "migrate"])
    args = parser.parse_args()
    if args.action == "bootstrap":
        return asyncio.run(_bootstrap())
    return asyncio.run(_migrate())


if __name__ == "__main__":
    raise SystemExit(main())
