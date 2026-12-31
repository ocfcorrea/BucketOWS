"""Armazenamento seguro em Vault com caminhos opacos, SHA-256, escrita atômica e proteção de disco."""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import sys
import threading
import time
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Literal, Optional, Sequence, Set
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


class PreparedWriteLockBusyError(RuntimeError):
    """Trava física de publicação da cópia preparada ainda detida por produtor ativo."""


@dataclass(frozen=True)
class DiskStatus:
    total_bytes: int
    used_bytes: int
    free_bytes: int
    used_percent: float
    level: Literal["ok", "warning", "alert", "critical"]
    # Origem da medição (path real consultado) e disponibilidade do filesystem.
    path: Optional[str] = None
    device: Optional[str] = None
    available: bool = True
    error: Optional[str] = None
    measured_at: Optional[str] = None


@dataclass(frozen=True)
class AreaStorageStatus:
    """Estado de um subdiretório do vault no filesystem em que ele realmente reside."""

    area: str
    path: str
    device: Optional[str]
    disk: DiskStatus


@dataclass(frozen=True)
class FilesystemEntry:
    """Capacidade física deduplicada por dispositivo (um disco pode abrigar várias áreas)."""

    device: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    used_percent: float
    level: Literal["ok", "warning", "alert", "critical"]
    areas: List[str]
    sample_path: str


def _measure_clock() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        writable_areas: Optional[Sequence[str]] = None,
    ) -> None:
        self.root = Path(root or os.environ.get("STORAGE_ROOT", "./data/vault")).resolve()
        self.warn_pct = warn_pct
        self.alert_pct = alert_pct
        self.critical_pct = critical_pct
        self.min_free_reserve_bytes = min_free_reserve_bytes
        if writable_areas is None:
            raw_env = os.environ.get("BUCKETOWS_STORAGE_WRITABLE_AREAS", "").strip()
            if raw_env:
                writable_areas = tuple(
                    item.strip() for item in raw_env.split(",") if item.strip()
                )
            else:
                writable_areas = self.WRITABLE_AREAS
        unknown_areas = set(writable_areas) - set(self.SUBDIRS)
        if unknown_areas:
            raise ValueError(
                f"Áreas graváveis inválidas para VaultStorage: {sorted(unknown_areas)}"
            )
        self.writable_areas: tuple[str, ...] = tuple(writable_areas)
        # Cache de integridade por assinatura de arquivo (tamanho/mtime/inode/device):
        # evita reler o SHA-256 integral a cada requisição Range/HEAD do mesmo original imutável,
        # detectando alteração por mudança de assinatura e invalidando por TTL.
        self._integrity_lock = threading.RLock()
        self._integrity_cache: Dict[str, tuple[tuple[int, int, int, int], str, float]] = {}
        try:
            max_conc = max(1, int(os.environ.get("INTEGRITY_MAX_CONCURRENT", "2") or "2"))
        except ValueError:
            max_conc = 2
        self._integrity_sem = threading.BoundedSemaphore(max_conc)
        self._prealloc_local = threading.local()
        self._prep_locks_guard = threading.Lock()
        self._prep_locks: Dict[str, threading.Lock] = {}
        self.rehash_count = 0
        self.ensure_layout()

    def ensure_layout(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        for sub in self.SUBDIRS:
            (self.root / sub).mkdir(parents=True, exist_ok=True)

    def subdir(self, name: str) -> Path:
        if name not in self.SUBDIRS:
            raise ValueError(f"Subdiretório de vault inválido: {name}")
        return self.root / name

    # Áreas graváveis (o Compose monta cada subdiretório individualmente; o diretório
    # raiz `/data/vault` pode residir no overlay do container, NÃO no disco documental).
    WRITABLE_AREAS: tuple[str, ...] = ("quarantine", "originals", "tmp", "exports", "transcripts", "derivatives", "extracted", "previews")

    def area_paths(self) -> Dict[str, Path]:
        return {area: (self.root / area) for area in self.SUBDIRS}

    @staticmethod
    def _device_of(path: Path) -> tuple[Optional[str], Optional[int]]:
        """Identifica o dispositivo físico que REALLY contém o caminho.

        Em Linux usamos ``os.stat(path).st_dev``; caminhos em mount points distintos
        (ex.: `/data/vault/originals` em /dev/sdc e `/data/vault` em overlay) têm
        dispositivos diferentes. No Windows / fallback usamos o caminho normalizado.
        """
        try:
            st = os.stat(path)
            return f"st_dev:{st.st_dev}", int(st.st_dev)
        except OSError:
            return None, None

    def _classify_with_thresholds(self, used_pct: float, free_bytes: int, incoming_bytes: int, *, reserve_bytes: Optional[int] = None) -> Literal["ok", "warning", "alert", "critical"]:
        reserve = self.min_free_reserve_bytes if reserve_bytes is None else reserve_bytes
        projected_free = free_bytes - max(0, incoming_bytes)
        if used_pct >= self.critical_pct or projected_free < reserve:
            return "critical"
        if used_pct >= self.alert_pct:
            return "alert"
        if used_pct >= self.warn_pct:
            return "warning"
        return "ok"

    def check_path_disk_status(
        self,
        path: Path,
        incoming_bytes: int = 0,
        *,
        reserve_bytes: Optional[int] = None,
        area: Optional[str] = None,
        require_exists: bool = False,
        writable: Optional[bool] = None,
    ) -> DiskStatus:
        """Mede o filesystem REAL do caminho informado, sem presumir que ``self.root`` o representa.

        Para áreas configuradas do vault (``require_exists=True``/``area`` informado), exige que o
        diretório exista e seja diretório acessível — nunca sobe para o diretório pai como
        substituto (evita declarar disponível uma área que desapareceu do mount).
        """
        measured_at = _measure_clock()
        probe = Path(path)
        must_exist = require_exists or area is not None
        if must_exist:
            if not probe.exists() or not probe.is_dir():
                return DiskStatus(
                    total_bytes=0, used_bytes=0, free_bytes=0, used_percent=100.0,
                    level="critical", path=str(path), device=None, available=False,
                    error=f"Área de armazenamento ausente ou inválida: {path}",
                    measured_at=measured_at,
                )
            must_write = (
                bool(writable)
                if writable is not None
                else (area in self.writable_areas if area is not None else False)
            )
            required_mode = os.R_OK | os.X_OK | (os.W_OK if must_write else 0)
            try:
                accessible = os.access(probe, required_mode)
            except OSError as exc:
                accessible = False
                access_error = str(exc)
            else:
                access_error = (
                    "sem permissão de leitura/execução"
                    if not must_write
                    else "sem permissão de leitura/execução/escrita"
                )
            if not accessible:
                return DiskStatus(
                    total_bytes=0, used_bytes=0, free_bytes=0, used_percent=100.0,
                    level="critical", path=str(path), device=None, available=False,
                    error=f"Área de armazenamento inacessível ({access_error}): {path}",
                    measured_at=measured_at,
                )
        else:
            # Consultas de capacidade para caminhos ainda não criados: sobe até o ancestral existente.
            while not probe.exists() and probe != probe.parent:
                probe = probe.parent
        try:
            usage = shutil.disk_usage(probe)
        except OSError as exc:
            return DiskStatus(
                total_bytes=0, used_bytes=0, free_bytes=0, used_percent=100.0,
                level="critical", path=str(path), device=None, available=False,
                error=f"{type(exc).__name__}: {exc}", measured_at=measured_at,
            )
        device, _ = self._device_of(probe)
        total = usage.total
        used_pct = (usage.used / total) * 100.0 if total else 100.0
        level = self._classify_with_thresholds(
            used_pct, int(usage.free), incoming_bytes, reserve_bytes=reserve_bytes
        )
        return DiskStatus(
            total_bytes=int(usage.total),
            used_bytes=int(usage.used),
            free_bytes=int(usage.free),
            used_percent=round(used_pct, 2),
            level=level,
            path=str(path),
            device=device,
            available=True,
            error=None,
            measured_at=measured_at,
        )

    def check_area_disk_status(self, area: str, incoming_bytes: int = 0) -> DiskStatus:
        if area not in self.SUBDIRS:
            raise ValueError(f"Subdiretório de vault inválido: {area}")
        return self.check_path_disk_status(self.subdir(area), incoming_bytes=incoming_bytes, area=area)

    def check_disk_status(self, incoming_bytes: int = 0, *, area: Optional[str] = None) -> DiskStatus:
        """Mede o espaço real da área gravável solicitada.

        Sem ``area`` explícita, verifica as áreas graváveis críticas (quarantine, originals,
        tmp) e retorna o pior estado — nunca consulta apenas o overlay de ``self.root``.
        """
        if area is not None:
            return self.check_area_disk_status(area, incoming_bytes=incoming_bytes)
        statuses = [
            self.check_area_disk_status(a, incoming_bytes=incoming_bytes)
            for a in ("quarantine", "originals", "tmp")
        ]
        order = {"ok": 0, "warning": 1, "alert": 2, "critical": 3}
        worst = max(statuses, key=lambda s: order.get(s.level, 3))
        return worst

    def assert_writable(self, incoming_bytes: int = 0, *, area: Optional[str] = None) -> DiskStatus:
        status = self.check_disk_status(incoming_bytes=incoming_bytes, area=area)
        if not status.available:
            raise StorageQuotaError(
                "Filesystem de armazenamento indisponível"
                + (f" para a área '{area}'" if area else "")
                + f": {status.error or 'erro desconhecido'}."
            )
        if status.level == "critical":
            raise StorageQuotaError(
                f"Armazenamento em condição crítica ({status.used_percent}% usado, "
                f"livre {status.free_bytes} bytes em {status.path or area or 'destino'}). "
                "Novos uploads e processamentos bloqueados para prevenir corrupção."
            )
        return status

    def filesystem_report(self) -> List[FilesystemEntry]:
        """Capacidade física deduplicada por dispositivo, com as áreas que residem em cada um."""
        by_device: Dict[str, FilesystemEntry] = {}
        order = {"ok": 0, "warning": 1, "alert": 2, "critical": 3}
        for area in self.SUBDIRS:
            path = self.subdir(area)
            if not path.is_dir():
                # Área configurada ausente: não usar o filesystem do pai como substituto
                continue
            device, _ = self._device_of(path)
            key = device or f"path:{path}"
            try:
                usage = shutil.disk_usage(path)
                used_pct = (usage.used / usage.total) * 100.0 if usage.total else 100.0
                level = self._classify_with_thresholds(used_pct, int(usage.free), 0)
                entry = FilesystemEntry(
                    device=key,
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    free_bytes=int(usage.free),
                    used_percent=round(used_pct, 2),
                    level=level,
                    areas=[area],
                    sample_path=str(path),
                )
            except OSError:
                continue
            existing = by_device.get(key)
            if existing is None:
                by_device[key] = entry
            else:
                # Mesmo dispositivo: não soma de novo a capacidade total.
                merged_areas = list(existing.areas)
                if area not in merged_areas:
                    merged_areas.append(area)
                if order.get(level, 3) > order.get(existing.level, 3):
                    # Use as métricas da amostra que determinou o nível mais grave
                    by_device[key] = FilesystemEntry(
                        device=entry.device,
                        total_bytes=entry.total_bytes,
                        used_bytes=entry.used_bytes,
                        free_bytes=entry.free_bytes,
                        used_percent=entry.used_percent,
                        level=level,
                        areas=merged_areas,
                        sample_path=entry.sample_path,
                    )
                else:
                    by_device[key] = FilesystemEntry(
                        device=existing.device,
                        total_bytes=existing.total_bytes,
                        used_bytes=existing.used_bytes,
                        free_bytes=existing.free_bytes,
                        used_percent=existing.used_percent,
                        level=existing.level,
                        areas=merged_areas,
                        sample_path=existing.sample_path,
                    )
        return list(by_device.values())

    def storage_report(self, incoming_bytes: int = 0, *, include_logical: bool = True) -> Dict[str, Any]:
        """Relatório completo: filesystems físicos deduplicados + áreas + uso lógico opcional.

        Não monta Docker socket nem acessa o host: mede apenas os caminhos montados na API
        (com o Compose montando cada subdiretório do vault no disco documental real).
        ``include_logical=False`` evita percorrer o vault (uso emHealth/centro de segurança).
        """
        measured_at = _measure_clock()
        areas: List[Dict[str, Any]] = []
        for area in self.SUBDIRS:
            path = self.subdir(area)
            writable = area in self.writable_areas
            status = self.check_path_disk_status(
                path,
                incoming_bytes=incoming_bytes if writable and area in ("quarantine", "tmp", "originals") else 0,
                area=area,
                writable=writable,
            )
            areas.append(
                {
                    "area": area,
                    "path": str(path),
                    "writable": writable,
                    "device": status.device,
                    "available": status.available,
                    "error": status.error,
                    "total_bytes": status.total_bytes,
                    "used_bytes": status.used_bytes,
                    "free_bytes": status.free_bytes,
                    "used_percent": status.used_percent,
                    "level": status.level,
                    "measured_at": status.measured_at or measured_at,
                }
            )
        filesystems = [
            {
                "device": fs.device,
                "total_bytes": fs.total_bytes,
                "used_bytes": fs.used_bytes,
                "free_bytes": fs.free_bytes,
                "used_percent": fs.used_percent,
                "level": fs.level,
                "areas": fs.areas,
                "sample_path": fs.sample_path,
            }
            for fs in self.filesystem_report()
        ]
        logical = self.logical_usage_cached() if include_logical else None
        return {
            "measured_at": measured_at,
            "source": "os.stat/shutil.disk_usage por subdiretório do vault",
            "filesystems": filesystems,
            "areas": areas,
            "logical_usage": logical,
            "critical_areas": [a["area"] for a in areas if a["writable"] and a["level"] == "critical"],
            "unavailable_areas": [a["area"] for a in areas if not a["available"]],
            "thresholds": {
                "warn_pct": self.warn_pct,
                "alert_pct": self.alert_pct,
                "critical_pct": self.critical_pct,
                "min_free_reserve_bytes": self.min_free_reserve_bytes,
            },
        }

    def logical_usage_cached(self, ttl_seconds: Optional[float] = None) -> List[Dict[str, Any]]:
        """Cache curto (TTL) para a varredura custosa de uso lógico por área."""
        ttl = (
            float(ttl_seconds)
            if ttl_seconds is not None
            else float(os.environ.get("STORAGE_LOGICAL_USAGE_TTL_SECONDS", "60") or "60")
        )
        now = time.monotonic()
        cached = getattr(self, "_logical_cache", None)
        if cached is not None and ttl > 0 and (now - cached[0]) < ttl:
            return cached[1]
        result = self.logical_usage()
        self._logical_cache = (now, result)
        return result

    def logical_usage(self) -> List[Dict[str, Any]]:
        """Consumo lógico exclusivo do BucketOWS por área (soma real de arquivos)."""
        usage: List[Dict[str, Any]] = []
        for area in self.SUBDIRS:
            path = self.subdir(area)
            total_bytes = 0
            files = 0
            available = path.exists()
            if available:
                for root_dir, _dirs, filenames in os.walk(path):
                    for name in filenames:
                        try:
                            st = os.stat(os.path.join(root_dir, name))
                            total_bytes += int(st.st_size)
                            files += 1
                        except OSError:
                            continue
            usage.append(
                {
                    "area": area,
                    "path": str(path),
                    "logical_bytes": total_bytes,
                    "files": files,
                    "available": available,
                }
            )
        return usage

    @staticmethod
    def _normalize_windows_long_path(path: Path) -> Path:
        text = str(path)
        if os.name == "nt":
            if text.startswith("\\\\?\\UNC\\"):
                text = "\\\\" + text[8:]
            elif text.startswith("\\\\?\\"):
                text = text[4:]
        return Path(text)

    @classmethod
    def _resolved_path_key(cls, path: Path) -> str:
        return os.path.normcase(str(cls._normalize_windows_long_path(path)))

    def resolve_safe_path(self, area: str, relative_key: str) -> Path:
        base = self.subdir(area).resolve()
        candidate = (base / relative_key).resolve()
        base_key = self._resolved_path_key(base)
        candidate_key = self._resolved_path_key(candidate)
        if candidate_key != base_key and not candidate_key.startswith(base_key + os.sep):
            raise ValueError("Path traversal detectado no acesso ao vault.")
        return self._normalize_windows_long_path(candidate)

    def write_quarantine_atomic(self, content: bytes) -> tuple[Path, str]:
        """Grava upload em quarentena de forma atômica e calcula SHA-256."""
        self.assert_writable(incoming_bytes=len(content), area="quarantine")
        q_dir = self.subdir("quarantine")
        token = uuid4().hex
        tmp_path = q_dir / f".{token}.part"
        final_path = q_dir / token

        digest = hashlib.sha256()
        try:
            with open(tmp_path, "wb") as fh:
                self._restrict_fd_mode(fh.fileno(), tmp_path)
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

    @classmethod
    def _restrict_fd_mode(cls, fd: int, path: Optional[Path] = None) -> None:
        """Restringe permissões (0o640) diretamente pelo descritor aberto em POSIX."""
        if os.name == "posix":
            fchmod_fn = getattr(os, "fchmod", None)
            if callable(fchmod_fn):
                fchmod_fn(fd, 0o640)
                return
            if path is not None:
                cls._restrict_file_mode(path)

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
        self.assert_writable(incoming_bytes=max(0, expected_size or 0), area="quarantine")
        q_dir = self.subdir("quarantine")
        token = uuid4().hex
        tmp_path = q_dir / f".{token}.part"
        final_path = q_dir / token

        digest = hashlib.sha256()
        total_bytes = 0
        try:
            with open(tmp_path, "wb") as fh:
                self._restrict_fd_mode(fh.fileno(), tmp_path)
                while True:
                    chunk = await read_chunk_coro(chunk_size)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise UploadLimitExceededError(
                            f"Arquivo excede o limite máximo permitido de {max_bytes} bytes."
                        )
                    if expected_size is not None:
                        # Inclui o bloco atual (ainda não gravado) no espaço pendente:
                        # (expected_size - total_bytes) é o que falta após este bloco.
                        pending = max(0, expected_size - total_bytes) + len(chunk)
                    else:
                        pending = len(chunk)
                    self.assert_writable(incoming_bytes=pending, area="quarantine")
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

    def allocate_original_key(self, expected_sha256: str) -> str:
        """Aloca chave opaca única e não reutilizável em originals/<prefix>/<uuid>."""
        clean_sha = "".join(
            ch
            for ch in (expected_sha256 or "").strip().lower()
            if ch in "0123456789abcdef"
        )
        if len(clean_sha) < 2:
            raise ValueError(
                "Hash SHA-256 inválido para alocação de chave em originals."
            )
        storage_key = f"{clean_sha[:2]}/{uuid4().hex}"
        dest = self.resolve_safe_path("originals", storage_key)
        if dest.exists():
            storage_key = f"{clean_sha[:2]}/{uuid4().hex}"
            self.resolve_safe_path("originals", storage_key)
        return storage_key

    def _prepared_lock_file_path(self, record_key: str) -> tuple[str, Path]:
        clean_key = "".join(ch for ch in (record_key or "") if ch.isalnum() or ch == "_")[:64]
        if not clean_key:
            raise ValueError("Identificador de preparação inválido para trava física.")
        locks_dir = self.subdir("tmp") / "prep_locks"
        locks_dir.mkdir(parents=True, exist_ok=True)
        return clean_key, locks_dir / f"{clean_key}.lock"

    @contextmanager
    def try_acquire_prepared_write_lock(
        self, record_key: str, *, blocking: bool = False
    ) -> Iterator[None]:
        """Serializa publicação física e limpeza de cópia preparada entre threads e processos.

        Combina ``threading.Lock`` por chave (isolamento intra-processo) e trava exclusiva
        de arquivo do sistema operacional (``fcntl.flock`` em POSIX, ``msvcrt.locking`` em
        Windows) em ``tmp/prep_locks/``, liberada automaticamente pelo kernel em ``SIGKILL``.
        Valida identidade de inode após obter a trava OS para eliminar corrida ``flock``+``unlink``.
        """
        clean_key, lock_path = self._prepared_lock_file_path(record_key)
        while True:
            with self._prep_locks_guard:
                tlock = self._prep_locks.get(clean_key)
                if tlock is None:
                    tlock = threading.Lock()
                    self._prep_locks[clean_key] = tlock
            if not tlock.acquire(blocking=blocking):
                raise PreparedWriteLockBusyError(
                    f"Produtor ainda ativo na publicação física de '{clean_key}'."
                )
            with self._prep_locks_guard:
                if self._prep_locks.get(clean_key) is tlock:
                    break
            tlock.release()

        fd: Optional[int] = None
        os_locked = False
        try:
            for _attempt in range(8):
                cur_fd: Optional[int] = None
                cur_locked = False
                try:
                    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                    cur_fd = os.open(str(lock_path), open_flags, 0o600)
                    self._restrict_fd_mode(cur_fd, lock_path)
                    if os.fstat(cur_fd).st_size == 0:
                        os.write(cur_fd, b"1")
                    os.lseek(cur_fd, 0, os.SEEK_SET)
                    if sys.platform != "win32":
                        import fcntl

                        flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
                        try:
                            fcntl.flock(cur_fd, flags)
                            cur_locked = True
                        except OSError as exc:
                            if isinstance(exc, BlockingIOError) or exc.errno in (
                                errno.EACCES,
                                errno.EAGAIN,
                                errno.EWOULDBLOCK,
                            ):
                                raise PreparedWriteLockBusyError(
                                    f"Trava OS de publicação física ocupada para '{clean_key}'."
                                ) from exc
                            raise
                        try:
                            st_fd = os.fstat(cur_fd)
                            st_path = os.stat(lock_path)
                        except FileNotFoundError:
                            st_fd = None
                            st_path = None
                        if (
                            st_fd is None
                            or st_path is None
                            or (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino)
                        ):
                            try:
                                os.lseek(cur_fd, 0, os.SEEK_SET)
                                fcntl.flock(cur_fd, fcntl.LOCK_UN)
                            except OSError:
                                pass
                            try:
                                os.close(cur_fd)
                            except OSError:
                                pass
                            continue
                    else:
                        import msvcrt

                        mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
                        try:
                            msvcrt.locking(cur_fd, mode, 1)
                            cur_locked = True
                        except OSError as exc:
                            if isinstance(exc, (BlockingIOError, PermissionError)) or exc.errno in (
                                errno.EACCES,
                                errno.EAGAIN,
                                errno.EWOULDBLOCK,
                                getattr(errno, "EDEADLK", 36),
                            ):
                                raise PreparedWriteLockBusyError(
                                    f"Trava OS de publicação física ocupada para '{clean_key}'."
                                ) from exc
                            raise
                    fd = cur_fd
                    os_locked = cur_locked
                    break
                except BaseException:
                    if cur_fd is not None:
                        if cur_locked:
                            try:
                                os.lseek(cur_fd, 0, os.SEEK_SET)
                                if sys.platform != "win32":
                                    import fcntl

                                    fcntl.flock(cur_fd, fcntl.LOCK_UN)
                                else:
                                    import msvcrt

                                    msvcrt.locking(cur_fd, msvcrt.LK_UNLCK, 1)
                            except OSError:
                                pass
                        try:
                            os.close(cur_fd)
                        except OSError:
                            pass
                    raise
            if fd is None:
                raise PreparedWriteLockBusyError(
                    f"Contenção concorrente na remoção do arquivo de trava '{clean_key}'."
                )
            yield
        finally:
            if fd is not None:
                if os_locked:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        if sys.platform != "win32":
                            import fcntl

                            fcntl.flock(fd, fcntl.LOCK_UN)
                        else:
                            import msvcrt

                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                try:
                    os.close(fd)
                except OSError:
                    pass
            tlock.release()

    def cleanup_prepared_write_lock(self, record_key: str) -> None:
        """Remove com segurança arquivo de trava e entrada `_prep_locks` somente quando ociosos."""
        try:
            clean_key, lock_path = self._prepared_lock_file_path(record_key)
        except ValueError:
            return
        with self._prep_locks_guard:
            tlock = self._prep_locks.get(clean_key)
            if tlock is None:
                tlock = threading.Lock()
                tlock.acquire()
                self._prep_locks[clean_key] = tlock
            elif not tlock.acquire(blocking=False):
                return

        fd: Optional[int] = None
        os_locked = False
        should_pop = False
        try:
            try:
                open_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(lock_path), open_flags)
            except FileNotFoundError:
                should_pop = True
                return
            except OSError:
                return

            try:
                if sys.platform != "win32":
                    import fcntl

                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        os_locked = True
                    except OSError:
                        return
                    try:
                        st_fd = os.fstat(fd)
                        st_path = os.stat(lock_path)
                    except FileNotFoundError:
                        should_pop = True
                        return
                    except OSError:
                        return
                    if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
                        return
                    try:
                        lock_path.unlink(missing_ok=True)
                    except OSError:
                        return
                    should_pop = not lock_path.exists()
                else:
                    import msvcrt

                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        os_locked = True
                    except OSError:
                        return
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                        os_locked = False
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                        fd = None
                    except OSError:
                        return
                    try:
                        lock_path.unlink(missing_ok=True)
                    except OSError:
                        return
                    should_pop = not lock_path.exists()
            finally:
                if fd is not None:
                    if os_locked:
                        try:
                            os.lseek(fd, 0, os.SEEK_SET)
                            if sys.platform != "win32":
                                import fcntl

                                fcntl.flock(fd, fcntl.LOCK_UN)
                            else:
                                import msvcrt

                                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                        except OSError:
                            pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        finally:
            if should_pop:
                with self._prep_locks_guard:
                    if self._prep_locks.get(clean_key) is tlock:
                        self._prep_locks.pop(clean_key, None)
            tlock.release()

    def is_operation_lock_held(self, record_key: str) -> bool:
        """Verifica sem bloquear se existe thread ou processo vivo segurando a trava OS de `record_key`."""
        clean_key = "".join(ch for ch in (record_key or "") if ch.isalnum() or ch == "_")[:64]
        if not clean_key:
            return False
        with self._prep_locks_guard:
            tlock = self._prep_locks.get(clean_key)
            if tlock is not None and tlock.locked():
                return True
        lock_path = self.subdir("tmp") / "prep_locks" / f"{clean_key}.lock"
        try:
            os.stat(lock_path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise RuntimeError(
                f"Falha indeterminada ao inspecionar trava OS '{clean_key}': {exc}"
            ) from exc
        try:
            with self.try_acquire_prepared_write_lock(clean_key, blocking=False):
                return False
        except PreparedWriteLockBusyError:
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise RuntimeError(
                f"Falha indeterminada ao sondar trava OS '{clean_key}': {exc}"
            ) from exc

    @contextmanager
    def preallocated_original_key(
        self,
        storage_key: str,
        *,
        on_progress: Optional[Callable[[], None]] = None,
        publish_guard: Optional[Callable[[], AbstractContextManager[None]]] = None,
    ) -> Iterator[None]:
        """Injeta chave pré-registrada e ganchos de coordenação para copy_quarantine_to_original."""
        prev_key = getattr(self._prealloc_local, "storage_key", None)
        prev_progress = getattr(self._prealloc_local, "on_progress", None)
        prev_guard = getattr(self._prealloc_local, "publish_guard", None)
        self._prealloc_local.storage_key = storage_key
        self._prealloc_local.on_progress = on_progress
        self._prealloc_local.publish_guard = publish_guard
        try:
            yield
        finally:
            self._prealloc_local.storage_key = prev_key
            self._prealloc_local.on_progress = prev_progress
            self._prealloc_local.publish_guard = prev_guard

    def copy_quarantine_to_original(
        self,
        quarantine_path: Path,
        expected_sha256: str,
        *,
        storage_key: Optional[str] = None,
    ) -> tuple[str, Path]:
        """Copia atomicamente arquivo validado da quarentena para originals/<prefix>/<uuid> mantendo a origem."""
        preallocated = getattr(self._prealloc_local, "storage_key", None)
        on_progress = getattr(self._prealloc_local, "on_progress", None)
        publish_guard = getattr(self._prealloc_local, "publish_guard", None)
        self._prealloc_local.storage_key = None
        self._prealloc_local.on_progress = None
        self._prealloc_local.publish_guard = None
        resolved_q = quarantine_path.resolve()
        q_root = self.subdir("quarantine").resolve()
        resolved_q_key = self._resolved_path_key(resolved_q)
        q_root_key = self._resolved_path_key(q_root)
        if not resolved_q_key.startswith(q_root_key + os.sep):
            raise ValueError("Arquivo fora da pasta de quarentena.")
        if not resolved_q.exists():
            raise FileNotFoundError("Arquivo em quarentena não encontrado.")

        prev_hash_progress = getattr(self._prealloc_local, "hash_progress", None)
        self._prealloc_local.hash_progress = on_progress
        try:
            actual_sha = self.compute_sha256(resolved_q)
        finally:
            self._prealloc_local.hash_progress = prev_hash_progress
        if actual_sha != expected_sha256:
            raise IntegrityMismatchError("Hash SHA-256 divergiu antes da promoção para originals.")

        chosen_key = (storage_key or preallocated or "").strip()
        if chosen_key:
            if not chosen_key.startswith(f"{actual_sha[:2]}/"):
                raise ValueError(
                    "Prefixo da chave pré-alocada diverge do SHA-256 validado."
                )
            dest = self.resolve_safe_path("originals", chosen_key)
            if dest.exists():
                raise FileExistsError(
                    f"Chave pré-alocada já existe fisicamente em originals: {chosen_key}"
                )
            final_storage_key = chosen_key
        else:
            final_storage_key = f"{actual_sha[:2]}/{uuid4().hex}"
            dest = self.resolve_safe_path("originals", final_storage_key)

        guard_cm = publish_guard() if publish_guard is not None else nullcontext()
        with guard_cm:
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp_dest = dest.parent / f".{dest.name}.part"
            try:
                # Quarentena e originals compartilham o mesmo volume persistente:
                # hardlink atômico evita duplicar 2 GiB em disco quando possível.
                try:
                    os.link(resolved_q, tmp_dest)
                    os.replace(tmp_dest, dest)
                    self._restrict_file_mode(dest)
                    return final_storage_key, dest
                except OSError:
                    tmp_dest.unlink(missing_ok=True)
                self.assert_writable(incoming_bytes=resolved_q.stat().st_size, area="originals")
                with open(resolved_q, "rb") as src, open(tmp_dest, "wb") as dst:
                    self._restrict_fd_mode(dst.fileno(), tmp_dest)
                    while True:
                        buf = src.read(1024 * 1024)
                        if not buf:
                            break
                        if on_progress is not None:
                            on_progress()
                        dst.write(buf)
                    dst.flush()
                    os.fsync(dst.fileno())
                if on_progress is not None:
                    on_progress()
                os.replace(tmp_dest, dest)
                self._restrict_file_mode(dest)
                return final_storage_key, dest
            except BaseException:
                tmp_dest.unlink(missing_ok=True)
                raise

    def delete_prepared_original_artifacts(self, storage_key: str) -> bool:
        """Remove destino final e artefato parcial (.part) de cópia preparada não adotada."""
        dest = self.resolve_safe_path("originals", storage_key)
        tmp_dest = dest.parent / f".{dest.name}.part"
        removed = False
        if tmp_dest.exists():
            tmp_dest.unlink()
            removed = True
        if dest.exists():
            dest.unlink()
            removed = True
        return removed

    def promote_to_original(self, quarantine_path: Path, expected_sha256: str) -> tuple[str, Path]:
        """Move atomicamente arquivo validado da quarentena para originals/<prefix>/<uuid>."""
        resolved_q = quarantine_path.resolve()
        q_root = self.subdir("quarantine").resolve()
        resolved_q_key = self._resolved_path_key(resolved_q)
        q_root_key = self._resolved_path_key(q_root)
        if not resolved_q_key.startswith(q_root_key + os.sep):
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

    def compute_sha256(
        self,
        file_path: Path,
        *,
        on_progress: Optional[Callable[[], None]] = None,
    ) -> str:
        progress_cb = on_progress or getattr(self._prealloc_local, "hash_progress", None)
        digest = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                if progress_cb is not None:
                    progress_cb()
                digest.update(chunk)
        return digest.hexdigest()

    def _integrity_ttl_seconds(self) -> float:
        try:
            return max(0.0, float(os.environ.get("INTEGRITY_CACHE_TTL_SECONDS", "300") or "300"))
        except ValueError:
            return 300.0

    def verify_original_integrity(self, storage_key: str, expected_sha256: str) -> bool:
        target = self.resolve_safe_path("originals", storage_key)
        try:
            st = os.stat(target)
        except OSError as exc:
            raise IntegrityMismatchError(f"Arquivo original ausente: {storage_key}") from exc
        signature = (int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), int(getattr(st, "st_ino", 0)), int(getattr(st, "st_dev", 0)))
        cache_key = str(target)
        ttl = self._integrity_ttl_seconds()
        with self._integrity_lock:
            cached = self._integrity_cache.get(cache_key)
            if cached is not None:
                c_sig, c_expected, c_time = cached
                if c_sig == signature and c_expected == expected_sha256 and (time.monotonic() - c_time) <= ttl:
                    return True
        with self._integrity_sem:
            actual = self.compute_sha256(target)
        self.rehash_count += 1
        if actual != expected_sha256:
            with self._integrity_lock:
                self._integrity_cache.pop(cache_key, None)
            raise IntegrityMismatchError(
                f"Corrupção detectada em {storage_key}: esperado {expected_sha256}, obtido {actual}."
            )
        with self._integrity_lock:
            if len(self._integrity_cache) > 4096:
                self._integrity_cache.clear()
            self._integrity_cache[cache_key] = (signature, expected_sha256, time.monotonic())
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
        """Limpa apenas arquivos temporários descartáveis (nunca exclui documentos originais nem travas ativas)."""
        tmp_dir = self.subdir("tmp")
        removed = 0
        for item in tmp_dir.iterdir():
            if item.name == "prep_locks":
                continue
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
