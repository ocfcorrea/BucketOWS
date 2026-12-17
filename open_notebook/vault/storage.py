"""Armazenamento seguro em Vault com caminhos opacos, SHA-256, escrita atômica e proteção de disco."""

from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set
from uuid import uuid4

from pydantic import BaseModel, Field


class StorageQuotaError(RuntimeError):
    """Espaço insuficiente ou disco em estado crítico (>= 90%)."""


class IntegrityMismatchError(RuntimeError):
    """Divergência de integridade SHA-256 ou arquivo ausente."""


class UploadLimitExceededError(ValueError):
    """Arquivo enviado excede o limite máximo configurado para streaming."""


class UploadIncompleteError(ValueError):
    """Upload interrompido ou truncado antes de completar o tamanho declarado."""


@dataclass(frozen=True)
class DiskStatus:
    total_bytes: int
    used_bytes: int
    free_bytes: int
    used_percent: float
    level: Literal["ok", "warning", "alert", "critical"]


class StoredFileMetadata(BaseModel):
    id: str = Field(default_factory=lambda: f"file_object:{uuid4().hex}")
    sha256: str
    storage_key: str
    size_bytes: int
    mime_type: str
    ref_count: int = 1
    quarantine_status: str = "approved"
    delete_claim_token: Optional[str] = None
    delete_claim_expires_at: Optional[datetime] = None
    version: int = 1


class VaultStorage:
    """Gerenciador físico de armazenamento com caminhos opacos e segregação por finalidade."""

    SUBDIRS = (
        "originals",
        "quarantine",
        "derivatives",
        "extracted",
        "transcripts",
        "previews",
        "exports",
        "tmp",
    )

    def __init__(
        self,
        root: Optional[str | Path] = None,
        *,
        warn_pct: float = 75.0,
        alert_pct: float = 85.0,
        critical_pct: float = 90.0,
        min_free_reserve_bytes: int = 256 * 1024 * 1024,
    ) -> None:
        self.root = Path(root or os.environ.get("STORAGE_ROOT", "./data/vault")).resolve()
        self.warn_pct = warn_pct
        self.alert_pct = alert_pct
        self.critical_pct = critical_pct
        self.min_free_reserve_bytes = min_free_reserve_bytes
        self.ensure_layout()

    def ensure_layout(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        for sub in self.SUBDIRS:
            (self.root / sub).mkdir(parents=True, exist_ok=True)

    def subdir(self, name: str) -> Path:
        if name not in self.SUBDIRS:
            raise ValueError(f"Subdiretório de vault inválido: {name}")
        return self.root / name

    def check_disk_status(self, incoming_bytes: int = 0) -> DiskStatus:
        usage = shutil.disk_usage(self.root)
        used_pct = (usage.used / usage.total) * 100.0 if usage.total else 100.0
        projected_free = usage.free - max(0, incoming_bytes)
        if used_pct >= self.critical_pct or projected_free < self.min_free_reserve_bytes:
            level: Literal["ok", "warning", "alert", "critical"] = "critical"
        elif used_pct >= self.alert_pct:
            level = "alert"
        elif used_pct >= self.warn_pct:
            level = "warning"
        else:
            level = "ok"
        return DiskStatus(
            total_bytes=usage.total,
            used_bytes=usage.used,
            free_bytes=usage.free,
            used_percent=round(used_pct, 2),
            level=level,
        )

    def assert_writable(self, incoming_bytes: int = 0) -> DiskStatus:
        status = self.check_disk_status(incoming_bytes=incoming_bytes)
        if status.level == "critical":
            raise StorageQuotaError(
                f"Armazenamento em condição crítica ({status.used_percent}% usado). "
                "Novos uploads e processamentos bloqueados para prevenir corrupção."
            )
        return status

    def resolve_safe_path(self, area: str, relative_key: str) -> Path:
        base = self.subdir(area).resolve()
        candidate = (base / relative_key).resolve()
        if candidate != base and not str(candidate).startswith(str(base) + os.sep):
            raise ValueError("Path traversal detectado no acesso ao vault.")
        return candidate

    def write_quarantine_atomic(self, content: bytes) -> tuple[Path, str]:
        """Grava upload em quarentena de forma atômica e calcula SHA-256."""
        self.assert_writable(incoming_bytes=len(content))
        q_dir = self.subdir("quarantine")
        token = uuid4().hex
        tmp_path = q_dir / f".{token}.part"
        final_path = q_dir / token

        digest = hashlib.sha256()
        try:
            with open(tmp_path, "wb") as fh:
                self._restrict_file_mode(tmp_path)
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            digest.update(content)
            os.replace(tmp_path, final_path)
            self._restrict_file_mode(final_path)
            return final_path, digest.hexdigest()
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    @staticmethod
    def _restrict_file_mode(path: Path) -> None:
        if os.name == "posix":
            os.chmod(path, 0o640)

    async def write_quarantine_from_stream(
        self,
        read_chunk_coro: Any,
        *,
        max_bytes: int,
        chunk_size: int = 1024 * 1024,
        expected_size: Optional[int] = None,
    ) -> tuple[Path, str, int]:
        """Grava upload em blocos diretamente para quarentena temporária + SHA-256 incremental."""
        if max_bytes <= 0:
            raise UploadLimitExceededError("Limite máximo de upload inválido.")
        if expected_size is not None and expected_size > max_bytes:
            raise UploadLimitExceededError(
                f"Arquivo de {expected_size} bytes excede o limite máximo permitido de {max_bytes} bytes."
            )
        self.assert_writable(incoming_bytes=max(0, expected_size or 0))
        q_dir = self.subdir("quarantine")
        token = uuid4().hex
        tmp_path = q_dir / f".{token}.part"
        final_path = q_dir / token

        digest = hashlib.sha256()
        total_bytes = 0
        try:
            with open(tmp_path, "wb") as fh:
                self._restrict_file_mode(tmp_path)
                while True:
                    chunk = await read_chunk_coro(chunk_size)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise UploadLimitExceededError(
                            f"Arquivo excede o limite máximo permitido de {max_bytes} bytes."
                        )
                    self.assert_writable(incoming_bytes=len(chunk))
                    fh.write(chunk)
                    digest.update(chunk)
                if expected_size is not None and total_bytes != expected_size:
                    raise UploadIncompleteError(
                        f"Upload incompleto: recebidos {total_bytes} de {expected_size} bytes."
                    )
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, final_path)
            self._restrict_file_mode(final_path)
            return final_path, digest.hexdigest(), total_bytes
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            final_path.unlink(missing_ok=True)
            raise

    def copy_quarantine_to_original(
        self, quarantine_path: Path, expected_sha256: str
    ) -> tuple[str, Path]:
        """Copia atomicamente arquivo validado da quarentena para originals/<prefix>/<uuid> mantendo a origem."""
        resolved_q = quarantine_path.resolve()
        q_root = self.subdir("quarantine").resolve()
        if not str(resolved_q).startswith(str(q_root) + os.sep):
            raise ValueError("Arquivo fora da pasta de quarentena.")
        if not resolved_q.exists():
            raise FileNotFoundError("Arquivo em quarentena não encontrado.")

        actual_sha = self.compute_sha256(resolved_q)
        if actual_sha != expected_sha256:
            raise IntegrityMismatchError("Hash SHA-256 divergiu antes da promoção para originals.")

        storage_key = f"{actual_sha[:2]}/{uuid4().hex}"
        dest = self.resolve_safe_path("originals", storage_key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = dest.parent / f".{dest.name}.part"
        try:
            # Quarentena e originals compartilham o mesmo volume persistente:
            # hardlink atômico evita duplicar 2 GiB em disco quando possível.
            try:
                os.link(resolved_q, tmp_dest)
                os.replace(tmp_dest, dest)
                self._restrict_file_mode(dest)
                return storage_key, dest
            except OSError:
                tmp_dest.unlink(missing_ok=True)
            self.assert_writable(incoming_bytes=resolved_q.stat().st_size)
            with open(resolved_q, "rb") as src, open(tmp_dest, "wb") as dst:
                self._restrict_file_mode(tmp_dest)
                shutil.copyfileobj(src, dst, length=1024 * 1024)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp_dest, dest)
            self._restrict_file_mode(dest)
            return storage_key, dest
        except BaseException:
            tmp_dest.unlink(missing_ok=True)
            raise

    def promote_to_original(self, quarantine_path: Path, expected_sha256: str) -> tuple[str, Path]:
        """Move atomicamente arquivo validado da quarentena para originals/<prefix>/<uuid>."""
        resolved_q = quarantine_path.resolve()
        q_root = self.subdir("quarantine").resolve()
        if not str(resolved_q).startswith(str(q_root) + os.sep):
            raise ValueError("Arquivo fora da pasta de quarentena.")
        if not resolved_q.exists():
            raise FileNotFoundError("Arquivo em quarentena não encontrado.")

        actual_sha = self.compute_sha256(resolved_q)
        if actual_sha != expected_sha256:
            raise IntegrityMismatchError("Hash SHA-256 divergiu antes da promoção para originals.")

        storage_key = f"{actual_sha[:2]}/{uuid4().hex}"
        dest = self.resolve_safe_path("originals", storage_key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.replace(resolved_q, dest)
        return storage_key, dest

    def compute_sha256(self, file_path: Path) -> str:
        digest = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def verify_original_integrity(self, storage_key: str, expected_sha256: str) -> bool:
        target = self.resolve_safe_path("originals", storage_key)
        if not target.exists():
            raise IntegrityMismatchError(f"Arquivo original ausente: {storage_key}")
        actual = self.compute_sha256(target)
        if actual != expected_sha256:
            raise IntegrityMismatchError(
                f"Corrupção detectada em {storage_key}: esperado {expected_sha256}, obtido {actual}."
            )
        return True

    def delete_original_if_unreferenced(self, storage_key: str, ref_count: int) -> bool:
        """Exclui fisicamente apenas quando ref_count <= 0."""
        if ref_count > 0:
            return False
        target = self.resolve_safe_path("originals", storage_key)
        if target.exists():
            target.unlink()
            return True
        return False

    def cleanup_tmp(self) -> int:
        """Limpa apenas arquivos temporários descartáveis (nunca exclui documentos originais)."""
        tmp_dir = self.subdir("tmp")
        removed = 0
        for item in tmp_dir.iterdir():
            if item.is_file():
                item.unlink(missing_ok=True)
                removed += 1
            elif item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
                removed += 1
        return removed

    def reconcile(self, known_objects: List[StoredFileMetadata]) -> Dict[str, List[str]]:
        """Reconcilia registros do banco com arquivos físicos em originals/ (Seção 35)."""
        missing: List[str] = []
        hash_mismatches: List[str] = []
        known_keys: Set[str] = set()

        for obj in known_objects:
            known_keys.add(obj.storage_key)
            path = self.resolve_safe_path("originals", obj.storage_key)
            if not path.exists():
                missing.append(obj.storage_key)
                continue
            if self.compute_sha256(path) != obj.sha256:
                hash_mismatches.append(obj.storage_key)

        orig_root = self.subdir("originals").resolve()
        orphans: List[str] = []
        for path in orig_root.rglob("*"):
            if path.is_file():
                rel = path.relative_to(orig_root).as_posix()
                if rel not in known_keys:
                    orphans.append(rel)

        return {
            "missing": missing,
            "hash_mismatches": hash_mismatches,
            "orphans": orphans,
        }
