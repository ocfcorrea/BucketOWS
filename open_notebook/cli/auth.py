"""CLI de inicialização segura (uso único) do Superadministrador e geração de BOOTSTRAP_TOKEN."""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys

from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.auth.service import AuthService, BootstrapUnavailableError
from open_notebook.database.state_store import build_backend_from_env
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.secrets import validate_startup_secrets


def _build_auth_service() -> AuthService:
    secrets_map = validate_startup_secrets()
    enc_key = secrets_map.get("OPEN_NOTEBOOK_ENCRYPTION_KEY") or os.environ.get(
        "OPEN_NOTEBOOK_ENCRYPTION_KEY", ""
    )
    if not enc_key:
        raise RuntimeError("OPEN_NOTEBOOK_ENCRYPTION_KEY obrigatório.")
    session_secret = secrets_map.get("SESSION_SECRET") or os.environ.get("SESSION_SECRET", "")
    backend = build_backend_from_env(require_for_prod=True)
    cipher = SecretCipher(KeyRing.from_master_secret(enc_key))
    audit = AuditLogger(backend=backend)
    pdp = PolicyDecisionPoint(backend=backend)
    return AuthService(
        pdp=pdp,
        audit=audit,
        cipher=cipher,
        session_pepper=session_secret,
        backend=backend,
    )


def main() -> int:
    parser = argparse.ArgumentParser(prog="bucketows-auth")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c_sup = sub.add_parser("create-superadmin")
    c_sup.add_argument("--username", required=True)
    c_sup.add_argument("--full-name", required=True)
    c_sup.add_argument("--email", default=None)

    c_tok = sub.add_parser("generate-bootstrap-token")
    c_tok.add_argument("--ttl-minutes", type=int, default=30)

    args = parser.parse_args()
    svc = _build_auth_service()

    if args.cmd == "generate-bootstrap-token":
        raw = secrets.token_urlsafe(24)
        try:
            svc.configure_bootstrap_token(raw, ttl_minutes=args.ttl_minutes)
            print(f"[BucketOWS] BOOTSTRAP_TOKEN gerado (uso único, expira em {args.ttl_minutes} min):")
            print(raw)
            return 0
        except BootstrapUnavailableError as exc:
            print(f"ERRO: {exc}", file=sys.stderr)
            return 1

    if args.cmd == "create-superadmin":
        password = os.environ.get("BUCKETOWS_INIT_PASSWORD") or getpass.getpass(
            "Senha do Superadministrador (mín. 15 caracteres): "
        )
        try:
            user = svc.bootstrap_superadmin(
                username=args.username,
                full_name=args.full_name,
                password=password,
                email=args.email,
                via_cli=True,
            )
            print(f"[BucketOWS] Superadministrador criado com ID {user.id} ({user.username}).")
            return 0
        except (BootstrapUnavailableError, ValueError) as exc:
            print(f"ERRO: {exc}", file=sys.stderr)
            return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
