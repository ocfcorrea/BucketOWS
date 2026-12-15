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

    mig_user = _safe_ident(
        os.environ.get("SURREAL_MIGRATION_USER", "bucketows_migrator"), "SURREAL_MIGRATION_USER"
    )
    mig_pass = (os.environ.get("SURREAL_MIGRATION_PASSWORD") or "").strip()
    if not mig_pass:
        print("ERRO: Defina SURREAL_MIGRATION_PASSWORD independente antes do bootstrap.", file=sys.stderr)
        return 1

    app_user = _safe_ident(os.environ.get("SURREAL_APP_USER", "bucketows_app"), "SURREAL_APP_USER")
    app_pass = (os.environ.get("SURREAL_APP_PASSWORD") or "").strip()
    if not app_pass:
        print("ERRO: Defina SURREAL_APP_PASSWORD independente antes do bootstrap.", file=sys.stderr)
        return 1

    bkp_user = _safe_ident(
        os.environ.get("SURREAL_BACKUP_USER", "bucketows_backup"), "SURREAL_BACKUP_USER"
    )
    bkp_pass = (os.environ.get("SURREAL_BACKUP_PASSWORD") or "").strip()
    if not bkp_pass:
        print("ERRO: Defina SURREAL_BACKUP_PASSWORD independente antes do bootstrap.", file=sys.stderr)
        return 1

    root_pass = (
        os.environ.get("SURREAL_ROOT_PASSWORD")
        or os.environ.get("SURREAL_PASSWORD")
        or ""
    ).strip()
    seen_passwords: dict[str, str] = {}
    for label, secret in (
        ("SURREAL_ROOT_PASSWORD", root_pass),
        ("SURREAL_MIGRATION_PASSWORD", mig_pass),
        ("SURREAL_APP_PASSWORD", app_pass),
        ("SURREAL_BACKUP_PASSWORD", bkp_pass),
    ):
        if not secret:
            continue
        if len(secret) < 16:
            print(f"ERRO: {label} deve ter ao menos 16 caracteres.", file=sys.stderr)
            return 1
        if secret in seen_passwords:
            other = seen_passwords[secret]
            print(
                f"ERRO: {label} não pode reutilizar o mesmo segredo de {other}.",
                file=sys.stderr,
            )
            return 1
        seen_passwords[secret] = label

    # Separação estrita de identidades no banco (Seção 7):
    # - migrator: OWNER (aplica schema DDL em bucketows-init)
    # - app: EDITOR (leitura/escrita DML em runtime, sem alteração de schema)
    # - backup: VIEWER (exportação consistente somente leitura)
    await repo_query(f"DEFINE NAMESPACE IF NOT EXISTS {ns};")
    await repo_query(f"USE NS {ns}; DEFINE DATABASE IF NOT EXISTS {db};")
    if mig_pass:
        await repo_query(
            f"DEFINE USER IF NOT EXISTS {mig_user} ON DATABASE PASSWORD {json.dumps(mig_pass)} ROLES OWNER;"
        )
    await repo_query(
        f"DEFINE USER IF NOT EXISTS {app_user} ON DATABASE PASSWORD {json.dumps(app_pass)} ROLES EDITOR;"
    )
    await repo_query(
        f"DEFINE USER IF NOT EXISTS {bkp_user} ON ROOT PASSWORD {json.dumps(bkp_pass)} ROLES VIEWER;"
    )
    print(
        f"[BucketOWS DB] Bootstrap concluído para {ns}/{db} "
        f"(migrator={mig_user}[DB:OWNER], runtime={app_user}[DB:EDITOR], backup={bkp_user}[ROOT:VIEWER])."
    )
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
