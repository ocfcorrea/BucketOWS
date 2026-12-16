"""Verificação e preparação agnóstica de armazenamento persistente no host (`STAB-06`..`STAB-08`)."""

from __future__ import annotations

import os
import re
import secrets
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

IDENTITY_FILENAME = ".bucketows-storage-identity"
LEGACY_SENTINEL_FILENAME = ".bucketows-storage-verified"
_STORAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")


@dataclass
class StorageInspection:
    path: Path
    exists: bool
    is_dir: bool
    is_symlink: bool
    writable: bool
    free_mb: int | None
    dedicated_mount: bool | None  # None quando não verificável (ex.: host Windows ou plataforma remota)
    mount_detail: str
    identity_id: str | None
    identity_status: str  # "valid" | "missing" | "invalid" | "empty" | "divergent" | "inaccessible" | "duplicate" | "symlink"
    identity_detail: str
    identity_file: Path


def _decode_mountinfo_path(raw: str) -> str:
    return raw.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def _is_valid_storage_id(value: str) -> bool:
    return bool(_STORAGE_ID_RE.match(value))


def verify_linux_mount_dedicated(target_dir: Path) -> tuple[bool | None, str]:
    """Verifica em Linux `/proc/self/mountinfo` se `target_dir` ou pai reside em montagem distinta de `/`.

    Nota: montagem distinta de `/` é condição necessária em produção, mas não prova isoladamente
    que o destino corresponde ao disco físico correto — exige-se sempre `.bucketows-storage-identity`.
    """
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
        f"Mountpoint distinto de '/' detectado em '{best_mp}' (origem={best_source or 'desconhecida'}; "
        "montagem distinta não comprova o disco físico sozinha — exige sentinela de identidade).",
    )


def classify_storage_identity(
    storage_root: Path,
    *,
    expected_id: str | None = None,
) -> tuple[str, str | None, str]:
    """Classifica o estado da identidade em `missing|valid|invalid|empty|divergent|inaccessible|duplicate|symlink`."""
    if storage_root.is_symlink():
        return "symlink", None, f"Diretório raiz '{storage_root}' é link simbólico proibido."
    if not storage_root.exists() or not storage_root.is_dir():
        return "inaccessible", None, f"Diretório '{storage_root}' ausente ou não é diretório."

    id_file = storage_root / IDENTITY_FILENAME
    legacy_file = storage_root / LEGACY_SENTINEL_FILENAME

    if id_file.is_symlink() or legacy_file.is_symlink():
        return "symlink", None, "Arquivo sentinela de identidade é link simbólico proibido."

    actual_id: str | None = None
    if id_file.exists() or id_file.is_symlink():
        if not id_file.is_file():
            return "invalid", None, f"'{id_file}' existe, mas não é arquivo regular."
        try:
            st = id_file.lstat()
            if os.name == "posix" and st.st_nlink > 1:
                return "invalid", None, f"'{id_file}' possui {st.st_nlink} hardlinks (rejeitado por segurança)."
            raw_text = id_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return "inaccessible", None, f"Sem acesso de leitura em '{id_file}': {exc}"

        if not raw_text.strip():
            return "empty", None, f"Arquivo '{id_file}' existe, mas está vazio."

        found_ids = [
            ln.strip().split("=", 1)[1].strip()
            for ln in raw_text.splitlines()
            if ln.strip().startswith("BUCKETOWS_STORAGE_ID=")
        ]
        if not found_ids:
            return "invalid", None, f"Arquivo '{id_file}' sem chave BUCKETOWS_STORAGE_ID=."
        if len(found_ids) > 1:
            return "duplicate", None, f"Arquivo '{id_file}' contém múltiplas definições de BUCKETOWS_STORAGE_ID."
        candidate = found_ids[0]
        if not _is_valid_storage_id(candidate):
            return "invalid", None, f"Identificador inválido em '{id_file}': {candidate!r}."
        actual_id = candidate

    legacy_id: str | None = None
    if legacy_file.exists():
        if not legacy_file.is_file():
            return "invalid", None, f"Sentinela legada '{legacy_file}' não é arquivo regular."
        try:
            legacy_lines = [ln.strip() for ln in legacy_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        except OSError as exc:
            return "inaccessible", None, f"Sem acesso de leitura em '{legacy_file}': {exc}"
        if not legacy_lines:
            return "empty", None, f"Sentinela legada '{legacy_file}' está vazia."
        legacy_id = legacy_lines[0]
        if not _is_valid_storage_id(legacy_id):
            return "invalid", None, f"Identificador inválido em '{legacy_file}': {legacy_id!r}."
        if actual_id is not None and legacy_id != actual_id:
            return (
                "duplicate",
                None,
                f"Identidades divergentes entre '{id_file.name}' ({actual_id!r}) e '{legacy_file.name}' ({legacy_id!r}).",
            )
        if actual_id is None:
            actual_id = legacy_id

    if actual_id is None:
        return "missing", None, f"Arquivo '{id_file}' ausente."

    if expected_id and expected_id.strip() and actual_id != expected_id.strip():
        return (
            "divergent",
            actual_id,
            f"Identidade divergente (encontrado={actual_id!r}, esperado={expected_id.strip()!r}).",
        )

    return "valid", actual_id, f"Identidade válida ({actual_id})."


def read_storage_identity(storage_root: Path) -> str | None:
    """Lê BUCKETOWS_STORAGE_ID válido sem criar nem sobrescrever arquivo."""
    status, identity_id, _ = classify_storage_identity(storage_root)
    return identity_id if status == "valid" else None


def inspect_storage(storage_root: Path, *, expected_id: str | None = None) -> StorageInspection:
    is_symlink = storage_root.is_symlink()
    exists = storage_root.exists() and not is_symlink
    is_dir = exists and storage_root.is_dir()
    writable = bool(is_dir and os.access(storage_root, os.W_OK))
    free_mb: int | None = None
    probe_path = storage_root if is_dir else storage_root.parent
    if probe_path.exists() and not probe_path.is_symlink():
        try:
            usage = shutil.disk_usage(probe_path)
            free_mb = int(usage.free // (1024 * 1024))
        except OSError:
            free_mb = None

    dedicated, detail = verify_linux_mount_dedicated(storage_root) if is_dir else (None, "Diretório alvo ausente.")
    status, identity_id, id_detail = classify_storage_identity(storage_root, expected_id=expected_id)
    return StorageInspection(
        path=storage_root,
        exists=exists,
        is_dir=is_dir,
        is_symlink=is_symlink,
        writable=writable,
        free_mb=free_mb,
        dedicated_mount=dedicated,
        mount_detail=detail,
        identity_id=identity_id,
        identity_status=status,
        identity_detail=id_detail,
        identity_file=storage_root / IDENTITY_FILENAME,
    )


def create_storage_identity(
    storage_root: Path,
    *,
    storage_id: str | None = None,
    authorize_create: bool = False,
    confirm_target_host: bool = True,
    require_dedicated_mount: bool = False,
    min_free_space_mb: int = 0,
) -> tuple[str, bool]:
    """Retorna identidade válida existente ou cria `.bucketows-storage-identity` de forma exclusiva e auditável.

    Nunca sobrescreve identidade existente (nem mesmo vazia, corrompida, symlink ou divergente).
    """
    if not authorize_create or not confirm_target_host:
        raise PermissionError(
            "Criação da identidade de armazenamento bloqueada: exige autorização explícita e confirmação do host destino."
        )

    if not storage_root.is_absolute():
        raise ValueError(f"STORAGE_HOST_ROOT deve ser um caminho absoluto: {storage_root!r}")
    if storage_root.is_symlink():
        raise PermissionError(f"STORAGE_HOST_ROOT '{storage_root}' é link simbólico; criação de identidade recusada.")
    if not storage_root.exists() or not storage_root.is_dir():
        raise FileNotFoundError(
            f"Diretório de armazenamento '{storage_root}' não existe no host; monte e crie o diretório físico antes."
        )
    if not os.access(storage_root, os.W_OK):
        raise PermissionError(f"Sem permissão de escrita em '{storage_root}'.")

    if min_free_space_mb > 0:
        usage = shutil.disk_usage(storage_root)
        free_mb = int(usage.free // (1024 * 1024))
        if free_mb < min_free_space_mb:
            raise ValueError(
                f"Espaço livre insuficiente em '{storage_root}' ({free_mb} MB < {min_free_space_mb} MB)."
            )

    if require_dedicated_mount:
        dedicated, detail = verify_linux_mount_dedicated(storage_root)
        if dedicated is not True:
            raise PermissionError(f"Mountpoint dedicado não confirmado para '{storage_root}': {detail}")

    status, existing_id, detail = classify_storage_identity(storage_root)
    if status == "valid" and existing_id is not None:
        return existing_id, False
    if status != "missing":
        raise FileExistsError(
            f"Identidade existente em estado '{status}' não será substituída automaticamente: {detail}"
        )

    new_id = (storage_id or f"bucketows-prod-{secrets.token_hex(8)}").strip()
    if not _is_valid_storage_id(new_id):
        raise ValueError(
            f"Identificador de storage inválido: {new_id!r} (use 3-128 chars [A-Za-z0-9._-])."
        )

    id_file = storage_root / IDENTITY_FILENAME
    tmp_file = storage_root / f".{IDENTITY_FILENAME}.tmp.{secrets.token_hex(8)}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = f"BUCKETOWS_STORAGE_ID={new_id}\nCREATED_AT={now_iso}\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(str(tmp_file), flags, 0o640)
        if os.name == "posix":
            os.chmod(tmp_file, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            os.chmod(tmp_file, 0o640)
        try:
            os.link(str(tmp_file), str(id_file))
        except FileExistsError:
            status_after, id_after, detail_after = classify_storage_identity(storage_root)
            if status_after == "valid" and id_after is not None:
                return id_after, False
            raise FileExistsError(
                f"Concorrência detectada ao criar '{id_file}' (estado={status_after}): {detail_after}"
            ) from None
        except OSError:
            excl_fd = os.open(str(id_file), flags, 0o640)
            with os.fdopen(excl_fd, "w", encoding="utf-8", newline="\n") as dst_fh:
                dst_fh.write(payload)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
            if os.name == "posix":
                os.chmod(id_file, 0o640)
    except FileExistsError:
        status_after, id_after, detail_after = classify_storage_identity(storage_root)
        if status_after == "valid" and id_after is not None:
            return id_after, False
        raise FileExistsError(
            f"Concorrência detectada ao criar '{id_file}' (estado={status_after}): {detail_after}"
        ) from None
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        tmp_file.unlink(missing_ok=True)
    return new_id, True
