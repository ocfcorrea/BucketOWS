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
from open_notebook.security.secrets import load_secret_env

SURREAL_IDENT_PATTERN = r"^[a-zA-Z_][a-zA-Z0-9_]{1,63}$"
_IDENT_RE = re.compile(SURREAL_IDENT_PATTERN)


def _safe_ident(value: str, label: str) -> str:
    if not _IDENT_RE.match(value):
        raise ValueError(f"Identificador inválido para {label}: {value!r}")
    return value


def _collect_db_role_credentials() -> tuple[str, str, str, str, str, str, str, str]:
    ns = _safe_ident(os.environ.get("SURREAL_NAMESPACE", "bucketows"), "SURREAL_NAMESPACE")
    db = _safe_ident(os.environ.get("SURREAL_DATABASE", "bucketows"), "SURREAL_DATABASE")
    if "SURREAL_ROOT_USER" in os.environ:
        _safe_ident(os.environ["SURREAL_ROOT_USER"], "SURREAL_ROOT_USER")

    mig_user = _safe_ident(
        os.environ.get("SURREAL_MIGRATION_USER", "bucketows_migrator"), "SURREAL_MIGRATION_USER"
    )
    mig_pass = (load_secret_env("SURREAL_MIGRATION_PASSWORD") or "").strip()
    if not mig_pass:
        raise ValueError("Defina SURREAL_MIGRATION_PASSWORD independente antes do bootstrap.")

    app_user = _safe_ident(os.environ.get("SURREAL_APP_USER", "bucketows_app"), "SURREAL_APP_USER")
    app_pass = (load_secret_env("SURREAL_APP_PASSWORD") or "").strip()
    if not app_pass:
        raise ValueError("Defina SURREAL_APP_PASSWORD independente antes do bootstrap.")

    bkp_user = _safe_ident(
        os.environ.get("SURREAL_BACKUP_USER", "bucketows_backup"), "SURREAL_BACKUP_USER"
    )
    bkp_pass = (load_secret_env("SURREAL_BACKUP_PASSWORD") or "").strip()
    if not bkp_pass:
        raise ValueError("Defina SURREAL_BACKUP_PASSWORD independente antes do bootstrap.")

    root_pass = (
        load_secret_env("SURREAL_ROOT_PASSWORD")
        or load_secret_env("SURREAL_PASSWORD")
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
            raise ValueError(f"{label} deve ter ao menos 16 caracteres.")
        if secret in seen_passwords:
            other = seen_passwords[secret]
            raise ValueError(f"{label} não pode reutilizar o mesmo segredo de {other}.")
        seen_passwords[secret] = label
    return ns, db, mig_user, mig_pass, app_user, app_pass, bkp_user, bkp_pass


async def _bootstrap(*, sync_passwords: bool = True) -> int:
    try:
        ns, db, mig_user, mig_pass, app_user, app_pass, bkp_user, bkp_pass = (
            _collect_db_role_credentials()
        )
    except ValueError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    # Separação estrita de identidades no banco (Seção 7 / RG05-021):
    # - migrator: OWNER (aplica schema DDL em bucketows-init)
    # - app: EDITOR (leitura/escrita DML em runtime, sem alteração de schema)
    # - backup: VIEWER (exportação consistente somente leitura)
    clause = "OVERWRITE" if sync_passwords else "IF NOT EXISTS"
    await repo_query(f"DEFINE NAMESPACE IF NOT EXISTS {ns};")
    await repo_query(f"USE NS {ns}; DEFINE DATABASE IF NOT EXISTS {db};")
    await repo_query(
        f"DEFINE USER {clause} {mig_user} ON DATABASE PASSWORD {json.dumps(mig_pass)} ROLES OWNER;"
    )
    await repo_query(
        f"DEFINE USER {clause} {app_user} ON DATABASE PASSWORD {json.dumps(app_pass)} ROLES EDITOR;"
    )
    await repo_query(
        f"DEFINE USER {clause} {bkp_user} ON ROOT PASSWORD {json.dumps(bkp_pass)} ROLES VIEWER;"
    )
    print(
        f"[BucketOWS DB] Bootstrap concluído para {ns}/{db} "
        f"(migrator={mig_user}[DB:OWNER], runtime={app_user}[DB:EDITOR], backup={bkp_user}[ROOT:VIEWER])."
    )
    return 0


async def _rotate_users() -> int:
    """Atualiza senhas dos usuários técnicos do SurrealDB sem recriar o banco."""
    return await _bootstrap(sync_passwords=True)


async def _regenerate_bootstrap_token(ttl_hours: int) -> int:
    from open_notebook.auth.rbac import PolicyDecisionPoint
    from open_notebook.auth.service import AuthService, BootstrapUnavailableError
    from open_notebook.database.state_store import build_backend_from_env
    from open_notebook.security.audit import AuditLogger
    from open_notebook.security.crypto import KeyRing, SecretCipher

    raw_token = (load_secret_env("BOOTSTRAP_TOKEN") or "").strip()
    if len(raw_token) < 16:
        print(
            "ERRO: Defina BOOTSTRAP_TOKEN com ao menos 16 caracteres para regenerar.",
            file=sys.stderr,
        )
        return 1
    backend = build_backend_from_env(require_for_prod=True)
    if backend is None:
        print(
            "ERRO: Backend SurrealDB persistente obrigatório (defina SURREAL_URL) para regenerar o token de bootstrap.",
            file=sys.stderr,
        )
        return 1
    enc_key = load_secret_env("OPEN_NOTEBOOK_ENCRYPTION_KEY") or ""
    prev_enc_keys = load_secret_env("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS")
    sess_sec = (load_secret_env("SESSION_SECRET") or "").strip()
    if len(enc_key.strip()) < 16 or len(sess_sec) < 16:
        print(
            "ERRO: OPEN_NOTEBOOK_ENCRYPTION_KEY e SESSION_SECRET obrigatórios (>=16 chars).",
            file=sys.stderr,
        )
        return 1
    audit = AuditLogger(backend=backend)
    pdp = PolicyDecisionPoint(backend=backend)
    cipher = SecretCipher(KeyRing.from_env(active_secret=enc_key, previous_raw=prev_enc_keys))
    auth = AuthService(pdp=pdp, audit=audit, cipher=cipher, session_pepper=sess_sec, backend=backend)
    try:
        auth.regenerate_bootstrap_token(raw_token, ttl_hours=ttl_hours)
    except BootstrapUnavailableError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    print(f"[BucketOWS DB] Token de bootstrap renovado com validade de {ttl_hours}h.")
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
    parser.add_argument(
        "action",
        choices=["bootstrap", "migrate", "rotate-users", "regenerate-bootstrap-token"],
    )
    parser.add_argument("--ttl-hours", type=int, default=24)
    args = parser.parse_args()
    if args.action == "bootstrap":
        return asyncio.run(_bootstrap())
    if args.action == "rotate-users":
        return asyncio.run(_rotate_users())
    if args.action == "regenerate-bootstrap-token":
        return asyncio.run(_regenerate_bootstrap_token(args.ttl_hours))
    return asyncio.run(_migrate())


if __name__ == "__main__":
    raise SystemExit(main())
