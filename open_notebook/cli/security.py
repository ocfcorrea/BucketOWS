"""CLI de verificação da postura de segurança do BucketOWS."""

from __future__ import annotations

import argparse
import os
import sys

from open_notebook.security.secrets import (
    SecretConfigurationError,
    validate_startup_secrets,
)


def verify_config() -> int:
    errors = []
    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    try:
        validate_startup_secrets(app_env=app_env)
    except SecretConfigurationError as exc:
        errors.append(str(exc))

    if os.environ.get("ALLOW_PUBLIC_REGISTRATION", "false").strip().lower() == "true":
        errors.append("ALLOW_PUBLIC_REGISTRATION deve permanecer false.")
    if os.environ.get("ALLOW_EXTERNAL_TELEMETRY", "false").strip().lower() == "true":
        errors.append("ALLOW_EXTERNAL_TELEMETRY deve permanecer false.")
    if app_env == "production" and os.environ.get("CLAMAV_REQUIRED", "true").strip().lower() != "true":
        errors.append("CLAMAV_REQUIRED deve ser true em produção.")

    if errors:
        for err in errors:
            print(f"[FALHA DE SEGURANÇA] {err}", file=sys.stderr)
        return 1
    print("[BucketOWS Security] Verificação de configuração aprovada.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="bucketows-security")
    parser.add_argument("action", choices=["verify-config"])
    args = parser.parse_args()
    if args.action == "verify-config":
        return verify_config()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
