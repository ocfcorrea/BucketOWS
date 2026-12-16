"""Verificação e preparação agnóstica de armazenamento persistente no host."""

from __future__ import annotations

import os
import secrets
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

IDENTITY_FILENAME = ".bucketows-storage-identity"


@dataclass
class StorageInspection:
    path: Path
    exists: bool
    is_dir: bool
    writable: bool
    free_mb: int | None
    dedicated_mount: bool | None  # None quando não verificável (ex.: host Windows ou plataforma remota)
    mount_detail: str
    identity_id: str | None
    identity_file: Path


def _decode_mountinfo_path(raw: str) -> str:
    return raw.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def verify_linux_mount_dedicated(target_dir: Path) -> tuple[bool | None, str]:
    """Verifica em Linux `/proc/self/mountinfo` se `target_dir` ou pai reside em montagem distinta de `/`."""
    mountinfo = Path("/proc/self/mountinfo")
    if os.name != "posix" or not mountinfo.is_file():
        return None, "Verificação direta de /proc/self/mountinfo disponível apenas no host Linux."

    resolved = target_dir.resolve()
    best_mp = ""
    best_source = ""
    for line in mountinfo.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(" ", 6)
        if len(parts) < 5:
            continue
        mp = _decode_mountinfo_path(parts[4])
        if str(resolved) == mp or str(resolved).startswith(mp.rstrip("/") + "/") or mp == "/":
            if len(mp) > len(best_mp):
                best_mp = mp
                if " - " in line:
                    after = line.split(" - ", 1)[1].split()
                    best_source = after[1] if len(after) > 1 else ""

    if not best_mp:
        return False, "Ponto de montagem não encontrado em /proc/self/mountinfo."
    if best_mp == "/":
        return False, f"'{resolved}' resolve para a partição raiz '/' (não é volume/disco dedicado)."
    return (
        True,
        f"Mountpoint distinto de '/' detectado em '{best_mp}' (origem={best_source or 'desconhecida'}; validar no host que corresponde ao disco físico dedicado).",
    )


def read_storage_identity(storage_root: Path) -> str | None:
    """Lê BUCKETOWS_STORAGE_ID de `.bucketows-storage-identity` sem criar nem sobrescrever arquivo."""
    id_file = storage_root / IDENTITY_FILENAME
    if not id_file.is_file():
        return None
    for line in id_file.read_text(encoding="utf-8", errors="replace").splitlines():
        clean = line.strip()
        if clean.startswith("BUCKETOWS_STORAGE_ID="):
            val = clean.split("=", 1)[1].strip()
            return val or None
    return None


def inspect_storage(storage_root: Path) -> StorageInspection:
    exists = storage_root.exists()
    is_dir = storage_root.is_dir()
    writable = bool(is_dir and os.access(storage_root, os.W_OK))
    free_mb: int | None = None
    probe_path = storage_root if exists else storage_root.parent
    if probe_path.exists():
        try:
            usage = shutil.disk_usage(probe_path)
            free_mb = int(usage.free // (1024 * 1024))
        except OSError:
            free_mb = None

    dedicated, detail = verify_linux_mount_dedicated(storage_root)
    identity_id = read_storage_identity(storage_root) if is_dir else None
    return StorageInspection(
        path=storage_root,
        exists=exists,
        is_dir=is_dir,
        writable=writable,
        free_mb=free_mb,
        dedicated_mount=dedicated,
        mount_detail=detail,
        identity_id=identity_id,
        identity_file=storage_root / IDENTITY_FILENAME,
    )


def create_storage_identity(
    storage_root: Path,
    *,
    storage_id: str | None = None,
    authorize_create: bool = False,
) -> tuple[str, bool]:
    """Retorna identidade válida existente ou cria `.bucketows-storage-identity` apenas sob autorização explícita.

    Retorna `(storage_id, created_new)`. Nunca substitui uma identidade válida existente.
    """
    existing = read_storage_identity(storage_root)
    if existing:
        return existing, False

    if not authorize_create:
        raise PermissionError(
            f"Identidade '{storage_root / IDENTITY_FILENAME}' ausente e criação automática não autorizada."
        )

    storage_root.mkdir(parents=True, exist_ok=True)
    new_id = (storage_id or f"bucketows-prod-{secrets.token_hex(8)}").strip()
    if not new_id or any(ch.isspace() for ch in new_id):
        raise ValueError(f"Identificador de storage inválido: {new_id!r}")

    id_file = storage_root / IDENTITY_FILENAME
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    id_file.write_text(f"BUCKETOWS_STORAGE_ID={new_id}\nCREATED_AT={now_iso}\n", encoding="utf-8", newline="\n")
    try:
        os.chmod(id_file, 0o640)
    except OSError:
        pass
    return new_id, True
