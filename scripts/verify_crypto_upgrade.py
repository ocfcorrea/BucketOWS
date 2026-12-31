"""Prova descartável de equivalência do KeyRing entre duas imagens isoladas."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.secrets import (
    OpenBaoSecretProvider,
    SecretProvider,
    get_secret_provider,
)

_PREVIOUS_ENCRYPTION_KEYS = "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS"


class CompatibilityError(RuntimeError):
    """A compatibilidade não pode ser comprovada."""


def _legacy_previous_source(
    provider: SecretProvider, name: str, previous: Optional[str]
) -> str:
    """Classifica a fonte efetiva sem expor valores em provedores anteriores."""
    cache = getattr(provider, "_cache", None)
    if isinstance(cache, dict) and name in cache:
        return "openbao_kv" if isinstance(provider, OpenBaoSecretProvider) else "provedor"
    if previous is None:
        return "ausente"
    file_path = os.environ.get(f"{name}_FILE")
    file_value: Optional[str] = None
    if file_path:
        path = Path(file_path)
        try:
            if path.exists() and path.is_file():
                file_value = path.read_text(encoding="utf-8").rstrip("\r\n")
        except Exception:
            file_value = None
    is_openbao = isinstance(provider, OpenBaoSecretProvider)
    if file_value and file_value == previous:
        return "openbao_fallback_arquivo" if is_openbao else "arquivo"
    if name in os.environ and os.environ.get(name) == previous:
        return "openbao_fallback_ambiente" if is_openbao else "ambiente"
    return "provedor"


def _previous_with_source(provider: SecretProvider) -> tuple[Optional[str], str]:
    getter = getattr(provider, "get_secret_with_source", None)
    if callable(getter):
        value, source = getter(_PREVIOUS_ENCRYPTION_KEYS)
        return value, str(source)
    previous = provider.get_secret(_PREVIOUS_ENCRYPTION_KEYS)
    return previous, _legacy_previous_source(
        provider, _PREVIOUS_ENCRYPTION_KEYS, previous
    )


def resolve_origin(provider: SecretProvider) -> tuple[KeyRing, str]:
    active = provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY")
    if not active:
        raise CompatibilityError("Chave mestra da origem ausente.")
    factory = getattr(KeyRing, "from_secret_provider", None)
    if factory is not None:
        ring = factory(active_secret=active, provider=provider)
        previous, source = _previous_with_source(provider)
        if previous is None:
            # O contrato estrito só aceita ambiente legado ausente/vazio neste ramo.
            source = "ambiente legado" if os.environ.get(_PREVIOUS_ENCRYPTION_KEYS) else "ausente"
        return ring, source
    # Mesmo contrato do runtime anterior: ID do ambiente e mapa do provedor
    # quando presente, inclusive vazio. Só None acionava o fallback legado.
    previous = provider.get_secret(_PREVIOUS_ENCRYPTION_KEYS)
    if previous is not None:
        getter = getattr(provider, "get_secret_with_source", None)
        if callable(getter):
            _, source = getter(_PREVIOUS_ENCRYPTION_KEYS)
            source = str(source)
        else:
            source = _legacy_previous_source(
                provider, _PREVIOUS_ENCRYPTION_KEYS, previous
            )
    else:
        source = (
            "ambiente legado"
            if os.environ.get(_PREVIOUS_ENCRYPTION_KEYS)
            else "ausente"
        )
    ring = KeyRing.from_env(active_secret=active, previous_raw=previous)
    return ring, source


def resolve_candidate(provider: SecretProvider) -> KeyRing:
    active = provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY")
    if not active:
        raise CompatibilityError("Chave mestra da candidata ausente.")
    return KeyRing.from_secret_provider(active_secret=active, provider=provider)


def create_proof(ring: KeyRing) -> dict[str, Any]:
    run_id = secrets.token_hex(32)
    challenges = {}
    for kid in sorted(ring.keys):
        plain = secrets.token_hex(32)
        cipher = SecretCipher(KeyRing(active_key_id=kid, keys=ring.keys))
        challenges[kid] = {
            "challenge": plain,
            "ciphertext": cipher.encrypt(
                plain, context=f"crypto-upgrade:{run_id}:{kid}"
            ),
        }
    return {
        "format": 1,
        "run_id": run_id,
        "active_id": ring.active_key_id,
        "keys": challenges,
    }


def verify_proof(ring: KeyRing, proof: dict[str, Any]) -> None:
    if proof.get("format") != 1 or proof.get("active_id") != ring.active_key_id:
        raise CompatibilityError(
            "Identificador ativo ou formato da prova incompatível."
        )
    challenges = proof.get("keys")
    if (
        not isinstance(challenges, dict)
        or set(challenges) != set(ring.keys)
        or ring.active_key_id not in challenges
    ):
        raise CompatibilityError("Conjunto de chaves históricas divergente da origem.")
    cipher = SecretCipher(ring)
    for kid, entry in challenges.items():
        try:
            token = entry["ciphertext"]
            if not token.startswith(f"aesgcmv1:{kid}:"):
                raise ValueError("Envelope divergente.")
            plain = cipher.decrypt(
                token, context=f"crypto-upgrade:{proof['run_id']}:{kid}"
            )
            if not hmac.compare_digest(plain, entry["challenge"]):
                raise ValueError("Desafio divergente.")
        except Exception:
            raise CompatibilityError(
                "Material criptográfico incompatível com a origem."
            ) from None


@contextmanager
def _private_directory(path: Path) -> Iterator[int]:
    if os.name != "posix":
        raise CompatibilityError("Execute a prova dentro das imagens Linux isoladas.")
    fd = os.open(
        path.parent,
        os.O_RDONLY | getattr(os, "O_DIRECTORY") | getattr(os, "O_NOFOLLOW"),
    )
    try:
        info = os.fstat(fd)
        if (
            info.st_uid != getattr(os, "geteuid")()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise CompatibilityError(
                "Diretório da prova deve pertencer ao operador e ter modo 0700."
            )
        yield fd
    finally:
        os.close(fd)


def write_proof(path: Path, proof: dict[str, Any]) -> None:
    with _private_directory(path) as directory:
        fd = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW"),
            0o600,
            dir_fd=directory,
        )
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(proof, stream)


def consume_proof(path: Path) -> dict[str, Any]:
    with _private_directory(path) as directory:
        fd = os.open(
            path.name,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW") | getattr(os, "O_NONBLOCK"),
            dir_fd=directory,
        )
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != getattr(os, "geteuid")()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise CompatibilityError(
                    "Arquivo da prova deve ser regular, privado e exclusivo."
                )
            os.unlink(path.name, dir_fd=directory)
            proof = json.load(stream)
            if not isinstance(proof, dict):
                raise CompatibilityError("Formato da prova inválido.")
            return proof


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verifica a equivalência criptográfica pré-upgrade."
    )
    parser.add_argument("mode", choices=("origin", "verify"))
    parser.add_argument("proof", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "origin":
            ring, previous_source = resolve_origin(get_secret_provider())
            write_proof(args.proof, create_proof(ring))
            print(
                f"Prova privada criada. Fonte do histórico da origem: {previous_source}."
            )
        else:
            proof = consume_proof(args.proof)
            verify_proof(resolve_candidate(get_secret_provider()), proof)
            print("Equivalência criptográfica comprovada.")
    except CompatibilityError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:
        # Erros de provedor, arquivo ou parsing podem conter dados sensíveis.
        print(
            "Verificação criptográfica recusada; confira a configuração e a proteção do artefato.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
