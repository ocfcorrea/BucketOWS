"""CLI de inicialização segura (uso único) do Superadministrador."""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.auth.service import AuthService, BootstrapUnavailableError
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import KeyRing, SecretCipher


def main() -> int:
    parser = argparse.ArgumentParser(prog="bucketows-auth")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c_sup = sub.add_parser("create-superadmin")
    c_sup.add_argument("--username", required=True)
    c_sup.add_argument("--full-name", required=True)
    c_sup.add_argument("--email", default=None)

    args = parser.parse_args()
    if args.cmd == "create-superadmin":
        secret = os.environ.get("OPEN_NOTEBOOK_ENCRYPTION_KEY", "dev-bootstrap-secret-key-min16")
        password = os.environ.get("BUCKETOWS_INIT_PASSWORD") or getpass.getpass(
            "Senha do Superadministrador (mín. 15 caracteres): "
        )
        cipher = SecretCipher(KeyRing.from_master_secret(secret))
        svc = AuthService(pdp=PolicyDecisionPoint(), audit=AuditLogger(), cipher=cipher)
        try:
            user = svc.bootstrap_superadmin(
                username=args.username,
                full_name=args.full_name,
                password=password,
                email=args.email,
            )
            print(f"[BucketOWS] Superadministrador criado com ID {user.id} ({user.username}).")
            return 0
        except (BootstrapUnavailableError, ValueError) as exc:
            print(f"ERRO: {exc}", file=sys.stderr)
            return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
