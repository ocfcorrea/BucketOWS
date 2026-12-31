"""Serviço de Bibliotecas, Diretórios, Documentos, Versões, Classificação e Lixeira."""

from __future__ import annotations

import hashlib
import inspect
import random
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Literal,
    MutableMapping,
    Optional,
    Set,
    Tuple,
)
from uuid import uuid4

from loguru import logger
from pydantic import BaseModel, Field

from open_notebook.auth.models import PermissionCatalog, ScopeType
from open_notebook.auth.rbac import PolicyDecisionPoint, ResourceNode
from open_notebook.database.state_store import (
    PersistentModelList,
    PersistentModelMap,
    RagClaimAuthorityLostError,
    SurrealBackend,
    SurrealTransportAbortedError,
    get_surreal_heartbeat_timeout,
)
from open_notebook.security.audit import AuditLogger
from open_notebook.security.egress import DataClassification
from open_notebook.vault.quarantine import (
    QuarantinePipeline,
    QuarantineStatus,
    ScanVerdict,
)
from open_notebook.vault.storage import (
    PreparedWriteLockBusyError,
    StoredFileMetadata,
    VaultStorage,
)


def finalize_vault_inflight_ops_counts(
    raw: Dict[str, Any],
    *,
    storage: Any,
    local_inflight: int,
    fail_closed_error_cls: type[Exception] = RuntimeError,
    include_totals: bool = True,
) -> Dict[str, int]:
    """Consolida contadores DB + sondagem fail-closed de travas OS + atividade local em processo."""
    expired_rag = [str(k) for k in (raw.get("expired_rag_keys") or []) if k]
    expired_phys_unlink = [str(k) for k in (raw.get("expired_phys_unlink_keys") or []) if k]
    expired_repdel = [str(k) for k in (raw.get("expired_repdel_keys") or []) if k]
    expired_prep = [str(k) for k in (raw.get("expired_prep_keys") or []) if k]
    pending_prep = [str(k) for k in (raw.get("pending_prep_keys") or []) if k]

    all_probe_keys = (
        expired_rag + expired_phys_unlink + expired_repdel + expired_prep + pending_prep
    )
    probed_cache: Dict[str, bool] = {}
    if all_probe_keys:
        if storage is None or not hasattr(storage, "is_operation_lock_held"):
            raise fail_closed_error_cls(
                "Storage indisponível para sondar travas OS de operações físicas do Vault (fail-closed)."
            )
        for key in all_probe_keys:
            if key in probed_cache:
                continue
            try:
                probed_cache[key] = bool(storage.is_operation_lock_held(key))
            except Exception as exc:
                raise fail_closed_error_cls(
                    f"Falha ao sondar trava OS '{key}' durante drenagem do Vault (fail-closed): {exc}"
                ) from exc

    live_expired_rag = sum(1 for k in expired_rag if probed_cache.get(k, False))
    live_expired_phys_unlink = sum(
        1 for k in expired_phys_unlink if probed_cache.get(k, False)
    )
    live_expired_repdel = sum(1 for k in expired_repdel if probed_cache.get(k, False))
    live_expired_prep = sum(1 for k in expired_prep if probed_cache.get(k, False))
    live_pending_prep = sum(1 for k in pending_prep if probed_cache.get(k, False))

    counts: Dict[str, int] = {
        "file_object_deleting": int(raw.get("file_object_deleting") or 0),
        "physical_unlink_inflight": int(raw.get("physical_unlink_inflight") or 0)
        + live_expired_phys_unlink,
        "replaced_original_deleting": int(raw.get("replaced_original_deleting") or 0)
        + live_expired_repdel,
        "prepared_original_deleting": int(raw.get("prepared_original_deleting") or 0)
        + live_expired_prep,
        "prepared_original_publishing": int(raw.get("prepared_original_publishing") or 0)
        + live_pending_prep,
        "rag_index_cleaning": int(raw.get("rag_index_cleaning") or 0)
        + live_expired_rag,
    }
    if include_totals:
        db_total = sum(counts.values())
        counts["local_inflight_ops"] = int(local_inflight)
        counts["total"] = max(db_total, int(local_inflight))
    return counts


class LibraryKind(str, Enum):
    PRIVATE = "private"
    SHARED = "shared"
    GROUP = "group"
    RESTRICTED = "restricted"


class DocumentStatus(str, Enum):
    QUARANTINED = "quarantined"
    QUEUED = "queued"
    PROCESSING = "processing"
    READY = "ready"
    FAILED = "failed"
    TRASHED = "trashed"
    PENDING_DELETE = "pending_delete"


class VaultIntegrityError(ValueError):
    """Violação de invariante estrutural entre biblioteca, diretório, documento ou arquivo."""


class UploadLeaseLostError(VaultIntegrityError):
    """Reserva de upload perdeu autoridade (lease inexistente, expirado, consumido ou divergente)."""


class UploadPersistenceIndeterminateError(RuntimeError):
    """Resultado observado da persistência e reconciliação da reserva do upload."""

    def __init__(
        self,
        message: str,
        *,
        document_id: str,
        version_id: Optional[str],
        file_object_id: str,
        document_state: str = "unknown",
        persisted_confirmed: bool = False,
        recovery_command: Optional[str] = None,
        reservation_reconciliation_required: bool = True,
    ) -> None:
        super().__init__(message)
        self.document_id = document_id
        self.version_id = version_id
        self.file_object_id = file_object_id
        self.document_state = document_state
        self.persisted_confirmed = persisted_confirmed
        self.recovery_command = recovery_command
        self.reservation_reconciliation_required = reservation_reconciliation_required


class UploadCompensationBlockedError(VaultIntegrityError):
    """Compensação recusada de forma confirmada porque existe job correspondente."""


class UploadCompensationIndeterminateError(VaultIntegrityError):
    """Resultado da compensação desconhecido (possível commit sem confirmação)."""


class RagIndexCleanupError(RuntimeError):
    """Falha na remoção de chunks/índice RAG após exclusão lógica do documento."""

    def __init__(
        self,
        message: str,
        *,
        document_id: str,
        original_error: BaseException,
        logical_deleted: bool = True,
        physical_deleted: bool = True,
        reconciliation_queued: bool = False,
    ) -> None:
        super().__init__(message)
        self.document_id = document_id
        self.original_error = original_error
        self.logical_deleted = logical_deleted
        self.physical_deleted = physical_deleted
        self.reconciliation_queued = reconciliation_queued


class PurgeAuditError(RuntimeError):
    """Falha ao gravar o evento de auditoria após remoção lógica e física concluídas."""

    def __init__(
        self,
        message: str,
        *,
        document_id: str,
        original_error: BaseException,
        logical_deleted: bool = True,
        physical_deleted: bool = True,
    ) -> None:
        super().__init__(message)
        self.document_id = document_id
        self.original_error = original_error
        self.logical_deleted = logical_deleted
        self.physical_deleted = physical_deleted


class RagCleanupBlockedError(RuntimeError):
    """Limpeza RAG bloqueada por quiesce de backup ou modo de manutenção ativo."""


class RagCleanupInProgressError(RuntimeError):
    """Outro executor ativo já detém o claim `rag_index_cleaning` para o documento."""


@dataclass
class _HeartbeatMonitor:
    """Monitor de liveness do heartbeat independente de operações físicas/RAG (F14-02)."""

    renewals_ok: int = 0
    consecutive_failures: int = 0
    last_error: Optional[Exception] = None
    authority_lost: threading.Event = field(default_factory=threading.Event)
    renewal_failed: threading.Event = field(default_factory=threading.Event)
    last_confirmed_expiry_mono: float = 0.0

    def assert_healthy(self, *, safety_margin_seconds: float = 1.0) -> None:
        if self.authority_lost.is_set():
            raise RagClaimAuthorityLostError(
                "Autoridade do claim perdida durante a operação (heartbeat revogado/expirado)."
            )
        if (
            self.last_confirmed_expiry_mono > 0.0
            and time.monotonic()
            >= (self.last_confirmed_expiry_mono - max(0.0, float(safety_margin_seconds)))
        ):
            self.renewal_failed.set()
            raise RagClaimAuthorityLostError(
                "Lease da operação expirou sem confirmação de renovação; execução interrompida (fail-closed)."
            )


_FILE_SHA_GUARD_LEASE_SECONDS = 15
_PREPARED_RENEW_INTERVAL_SECONDS = 10.0
_PREPARED_PHYSICAL_WRITE_LEASE_SECONDS = 30
DEFAULT_RECONCILE_BATCH_SIZE = 10
DEFAULT_RECONCILE_MAX_SECONDS = 5.0
_UNSET_CURSOR: Any = object()


class _PreparedCopyRequired(RuntimeError):
    """Sinaliza que a cópia física deve ser preparada fora da trava por SHA."""


class _OriginalVerificationRequired(RuntimeError):
    """Sinaliza que o hash do original deve ser verificado fora da trava por SHA."""

    def __init__(self, storage_key: str) -> None:
        super().__init__(
            f"Verificação SHA-256 fora da trava necessária para '{storage_key}'."
        )
        self.storage_key = storage_key


class _FileShaGuardLease:
    """Renova e valida a autoridade da trava CAS por SHA ou registro antes e dentro de mutações."""

    def __init__(
        self,
        *,
        lock: Any,
        holder: str,
        owner_token: str,
        fencing_token: int,
        param_prefix: str = "sha_lock",
        error_marker: str = "SHA_GUARD_LOCK_LOST",
    ) -> None:
        self._lock = lock
        self._holder = holder
        self._owner_token = owner_token
        self._fencing_token = fencing_token
        self._param_prefix = param_prefix
        self._error_marker = error_marker

    @property
    def fencing_token(self) -> int:
        return self._fencing_token

    def ensure_owned(self) -> None:
        from open_notebook.database.state_store import DistributedLockConflictError

        try:
            self._lock.renew(
                holder=self._holder,
                ttl_seconds=_FILE_SHA_GUARD_LEASE_SECONDS,
                owner_token=self._owner_token,
                fencing_token=self._fencing_token,
            )
        except DistributedLockConflictError as exc:
            raise UploadLeaseLostError(
                "Autoridade da trava distribuída por SHA-256 expirou ou foi perdida; "
                "mutação do Vault recusada."
            ) from exc

    def lock_guard_sql(self) -> str:
        """Trecho SurrealQL para validar e versionar a trava atomicamente na transação."""
        holder_field = getattr(self._lock, "holder_field", "holder")
        p = self._param_prefix
        marker = self._error_marker
        return (
            f"LET ${p} = (SELECT * FROM ${p}_rid LIMIT 1);\n"
            f"IF array::len(${p}) != 1\n"
            f"   OR (${p}[0].lock_state ?? '') != 'active'\n"
            f"   OR (${p}[0].{holder_field} ?? '') != ${p}_holder\n"
            f"   OR (${p}[0].owner_token ?? '') != ${p}_owner\n"
            f"   OR (${p}[0].fencing_token ?? -1) != ${p}_fence\n"
            f"   OR (${p}[0].expires_at ?? NONE) == NONE\n"
            f"   OR ${p}[0].expires_at <= time::now() {{\n"
            f'    THROW "{marker}";\n'
            "};\n"
            f"LET ${p}_bump = (\n"
            f"    UPDATE ${p}_rid SET\n"
            "        version = (version ?? 0) + 1\n"
            "    WHERE lock_state = 'active'\n"
            f"      AND {holder_field} = ${p}_holder\n"
            f"      AND owner_token = ${p}_owner\n"
            f"      AND fencing_token = ${p}_fence\n"
            "      AND expires_at > time::now()\n"
            "    RETURN AFTER\n"
            ");\n"
            f"IF array::len(${p}_bump) != 1 {{\n"
            f'    THROW "{marker}";\n'
            "};\n"
        )

    def lock_params(self) -> Dict[str, Any]:
        p = self._param_prefix
        return {
            f"{p}_rid": self._lock.rid,
            f"{p}_holder": self._holder,
            f"{p}_owner": self._owner_token,
            f"{p}_fence": self._fencing_token,
        }


@dataclass
class _PreparedOriginal:
    """Rastreia responsabilidade durável de cópia física preparada em originals/."""

    record_key: str
    storage_key: str
    owner_token: str
    sha256: str
    upload_lease_id: Optional[str] = None
    adopted: bool = False
    indeterminate: bool = False
    discarded: bool = False
    physical_written: bool = False


class PrivacyPolicy(BaseModel):
    local_only: bool = True
    external_query_allowed: bool = False
    download_allowed: bool = True
    export_allowed: bool = True
    sharing_allowed: bool = False
    indexing_allowed: bool = True
    ocr_allowed: bool = True
    transcription_allowed: bool = True
    summary_allowed: bool = True
    retention_days: Optional[int] = None

    @classmethod
    def most_restrictive(cls, policies: List["PrivacyPolicy"]) -> "PrivacyPolicy":
        if not policies:
            return cls()
        return cls(
            local_only=any(p.local_only for p in policies),
            external_query_allowed=all(p.external_query_allowed for p in policies)
            and not any(p.local_only for p in policies),
            download_allowed=all(p.download_allowed for p in policies),
            export_allowed=all(p.export_allowed for p in policies),
            sharing_allowed=all(p.sharing_allowed for p in policies),
            indexing_allowed=all(p.indexing_allowed for p in policies),
            ocr_allowed=all(p.ocr_allowed for p in policies),
            transcription_allowed=all(p.transcription_allowed for p in policies),
            summary_allowed=all(p.summary_allowed for p in policies),
        )


class Library(BaseModel):
    id: str = Field(default_factory=lambda: f"library:{uuid4().hex}")
    name: str
    description: str = ""
    kind: LibraryKind = LibraryKind.PRIVATE
    owner_id: str
    classification: DataClassification = DataClassification.INTERNAL
    privacy_policy: PrivacyPolicy = Field(default_factory=PrivacyPolicy)
    deleted_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Folder(BaseModel):
    id: str = Field(default_factory=lambda: f"folder:{uuid4().hex}")
    library_id: str
    parent_id: Optional[str] = None
    name: str
    owner_id: str
    inherit_permissions: bool = True
    classification: Optional[DataClassification] = None
    privacy_policy: Optional[PrivacyPolicy] = None
    deleted_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DocumentVersion(BaseModel):
    id: str = Field(default_factory=lambda: f"document_version:{uuid4().hex}")
    document_id: str
    version_number: int
    file_object_id: str
    sha256: str
    size_bytes: int
    mime_type: str
    created_by: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Document(BaseModel):
    id: str = Field(default_factory=lambda: f"document:{uuid4().hex}")
    library_id: str
    folder_id: Optional[str] = None
    title: str
    original_filename: str
    format: str
    owner_id: str
    classification: Optional[DataClassification] = None
    privacy_policy: Optional[PrivacyPolicy] = None
    inherit_permissions: bool = True
    current_version_id: Optional[str] = None
    version_ids: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    collections: List[str] = Field(default_factory=list)
    is_favorite_by: Set[str] = Field(default_factory=set)
    status: DocumentStatus = DocumentStatus.QUARANTINED
    quarantine_status: QuarantineStatus = QuarantineStatus.RECEIVED
    quarantine_reason: Optional[str] = None
    deleted_at: Optional[datetime] = None
    purge_after: Optional[datetime] = None
    active_generation_id: Optional[str] = None
    last_fencing_token: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DeletionTombstone(BaseModel):
    id: str = Field(default_factory=lambda: f"deletion_tombstone:{uuid4().hex}")
    target_type: Literal["document", "folder", "library"]
    target_id: str
    deleted_by: str
    deleted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    reason: str = "purge"


class LibraryService:
    """Camada de domínio segura para Bibliotecas, Diretórios, Upload, Versões e Lixeira."""

    TRASH_RETENTION_DAYS = 30

    def __init__(
        self,
        *,
        pdp: PolicyDecisionPoint,
        storage: VaultStorage,
        quarantine: QuarantinePipeline,
        audit: AuditLogger,
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        self.pdp = pdp
        self.storage = storage
        self.quarantine = quarantine
        self.audit = audit
        self.backend = backend
        self._file_ref_lock = threading.RLock()
        self._inflight_file_reservations: Dict[str, int] = {}
        self._pending_replaced_unlinks: Set[str] = set()
        self._in_flight_replaced_unlinks: Set[str] = set()
        self._inflight_physical_ops: int = 0
        self._backup_quiesce_checker: Optional[Callable[[], bool]] = None
        self._pending_rag_cleanups: Dict[str, str] = {}
        self._active_rag_cleanups: Dict[str, str] = {}
        self._last_reconcile_cursor: Optional[str] = None
        self._last_unlink_reconcile_cursor: Optional[str] = None
        self._last_rag_reconcile_cursor: Optional[str] = None

        self.libraries: MutableMapping[str, Library] = PersistentModelMap(
            table="library", model_cls=Library, backend=backend
        )
        self.folders: MutableMapping[str, Folder] = PersistentModelMap(
            table="folder", model_cls=Folder, backend=backend
        )
        self.documents: PersistentModelMap[Document] = PersistentModelMap(
            table="document", model_cls=Document, backend=backend
        )
        self.versions: MutableMapping[str, DocumentVersion] = PersistentModelMap(
            table="document_version", model_cls=DocumentVersion, backend=backend
        )
        self.file_objects_by_id: MutableMapping[str, StoredFileMetadata] = PersistentModelMap(
            table="file_object", model_cls=StoredFileMetadata, backend=backend
        )
        self.file_objects_by_sha: MutableMapping[str, StoredFileMetadata] = PersistentModelMap(
            table="file_object",
            model_cls=StoredFileMetadata,
            backend=backend,
            lookup_field="sha256",
            key_extractor=lambda f: f.sha256,
        )
        self.tombstones: PersistentModelList[DeletionTombstone] = PersistentModelList(
            table="deletion_tombstone",
            model_cls=DeletionTombstone,
            backend=backend,
            order_by="deleted_at",
        )

    def set_backup_quiesce_checker(
        self, checker: Optional[Callable[[], bool]]
    ) -> None:
        """Registra sonda de backup quiesce para coordenação no modo em memória (backend=None)."""
        self._backup_quiesce_checker = checker

    def _is_in_memory_backup_quiesce_active(self) -> bool:
        checker = self._backup_quiesce_checker
        if checker is None:
            return False
        try:
            return bool(checker())
        except Exception:
            return True

    def inflight_physical_ops_count(self) -> int:
        """Retorna o número de operações físicas admitidas em andamento no processo."""
        with self._file_ref_lock:
            return int(self._inflight_physical_ops)

    @contextmanager
    def _track_inflight_physical_op(self) -> Iterator[None]:
        """Contabiliza operação física/RAG admitida em andamento no processo atual."""
        with self._file_ref_lock:
            self._inflight_physical_ops += 1
        try:
            yield
        finally:
            with self._file_ref_lock:
                self._inflight_physical_ops = max(0, self._inflight_physical_ops - 1)

    @contextmanager
    def _physical_op_heartbeat(
        self,
        renew_fn: Callable[..., Any],
        *,
        interval_seconds: float,
        lease_seconds: Optional[float] = None,
        use_independent_connection: bool = True,
        track_local_inflight: bool = True,
    ) -> Iterator[_HeartbeatMonitor]:
        """Mantém o lease renovado em thread daemon (com conexão independente e retry).

        - O heartbeat sempre usa uma conexão isolada (lock e WebSocket próprios) quando
          o backend é ``SurrealBackend``, para não disputar ``self.backend._lock`` com a
          operação principal e permitir teardown que encerre somente o próprio transporte.
          O parâmetro ``use_independent_connection`` é mantido por compatibilidade.
        - Se ``renew_fn`` retornar explicitamente ``False``, sinaliza ``authority_lost`` e encerra.
        - Se ``renew_fn`` lançar exceção transitória, registra ``renewal_failed`` e continua
          tentando com backoff reduzido em vez de abandonar permanentemente o heartbeat.
        - Contabiliza ``_inflight_physical_ops`` durante todo o bloco para que o dreno
          intra-processo nunca libere backup enquanto a operação segue ativa.
        """
        _ = use_independent_connection
        monitor = _HeartbeatMonitor(
            last_confirmed_expiry_mono=(
                time.monotonic() + float(lease_seconds)
                if lease_seconds is not None and float(lease_seconds) > 0
                else 0.0
            )
        )
        local_cm = (
            self._track_inflight_physical_op() if track_local_inflight else nullcontext()
        )
        if not isinstance(self.backend, SurrealBackend):
            with local_cm:
                yield monitor
            return

        hb_timeout = get_surreal_heartbeat_timeout()
        hb_backend: SurrealBackend = self.backend.open_independent_backend(
            rpc_timeout=hb_timeout,
            connect_timeout=hb_timeout,
        )

        stop_evt = threading.Event()
        step = max(0.05, min(10.0, float(interval_seconds)))
        retry_step = max(0.05, min(1.0, step / 2.0))

        def _beat() -> None:
            wait_for = step
            while not stop_evt.wait(timeout=wait_for):
                if stop_evt.is_set() or (
                    hb_backend is not None and hb_backend.is_aborted()
                ):
                    return
                try:
                    res = renew_fn(hb_backend)
                    if stop_evt.is_set():
                        return
                    if res is False:
                        monitor.authority_lost.set()
                        return
                    monitor.renewals_ok += 1
                    monitor.consecutive_failures = 0
                    monitor.last_error = None
                    monitor.renewal_failed.clear()
                    if lease_seconds is not None and float(lease_seconds) > 0:
                        monitor.last_confirmed_expiry_mono = time.monotonic() + float(
                            lease_seconds
                        )
                    wait_for = step
                except SurrealTransportAbortedError:
                    return
                except Exception as exc:
                    if stop_evt.is_set():
                        return
                    monitor.consecutive_failures += 1
                    monitor.last_error = exc
                    monitor.renewal_failed.set()
                    logger.warning(
                        "Falha transitória no heartbeat da operação física/RAG (tentativa {}): {}",
                        monitor.consecutive_failures,
                        exc,
                    )
                    wait_for = retry_step

        thread = threading.Thread(
            target=_beat,
            name="vault-phys-heartbeat",
            daemon=True,
        )
        with local_cm:
            thread.start()
            try:
                yield monitor
            finally:
                stop_evt.set()
                thread.join(timeout=0.15)
                # Encerra somente o transporte independente do heartbeat; nunca aborta
                # a conexão compartilhada de outra operação concorrente.
                hb_backend.abort_connection(permanent=True)
                if thread.is_alive():
                    thread.join(timeout=2.0)

    def _require(
        self,
        user_id: str,
        permission: str,
        node: Optional[ResourceNode] = None,
        *,
        token_scopes: Optional[Set[str]] = None,
    ) -> None:
        decision = self.pdp.evaluate(user_id, permission, node, token_scopes=token_scopes)
        if not decision.allowed:
            self.audit.record(
                action=f"authz.denied.{permission}",
                resource_type=node.scope_type.value if node else "system",
                resource_id=node.scope_id if node else None,
                outcome="denied",
                actor_id=user_id,
                reason=decision.reason,
            )
            raise PermissionError(decision.reason)

    def library_node(self, library_id: str) -> ResourceNode:
        lib = self.libraries.get(library_id)
        if not lib or lib.deleted_at is not None:
            raise KeyError("Biblioteca não encontrada ou removida.")
        return ResourceNode(
            scope_type=ScopeType.LIBRARY,
            scope_id=lib.id,
            inherit_permissions=True,
            owner_id=lib.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=[],
        )

    def folder_node(self, folder_id: str) -> ResourceNode:
        folder = self.folders.get(folder_id)
        if not folder or folder.deleted_at is not None:
            raise KeyError("Diretório não encontrado ou removido.")
        lib = self.libraries.get(folder.library_id)
        if not lib or lib.deleted_at is not None:
            raise VaultIntegrityError(
                f"Invariante violada: diretório '{folder_id}' referencia biblioteca inexistente ou removida '{folder.library_id}'."
            )
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        cursor = folder.parent_id
        visited: Set[str] = {folder.id}
        while cursor:
            if cursor in visited:
                raise VaultIntegrityError(
                    f"Ciclo detectado na árvore de diretórios envolvendo '{cursor}'."
                )
            visited.add(cursor)
            parent = self.folders.get(cursor)
            if not parent or parent.deleted_at is not None:
                raise VaultIntegrityError(
                    f"Invariante violada: diretório '{folder.id}' aponta para ancestral inexistente '{cursor}'."
                )
            if parent.library_id != folder.library_id:
                raise VaultIntegrityError(
                    f"Invariante violada: diretório ancestral '{parent.id}' pertence à biblioteca '{parent.library_id}' != '{folder.library_id}'."
                )
            ancestors.append((ScopeType.FOLDER, parent.id, parent.inherit_permissions))
            cursor = parent.parent_id
        ancestors.append((ScopeType.LIBRARY, lib.id, True))
        return ResourceNode(
            scope_type=ScopeType.FOLDER,
            scope_id=folder.id,
            inherit_permissions=folder.inherit_permissions,
            owner_id=folder.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=ancestors,
        )

    def document_node(self, document_id: str) -> ResourceNode:
        doc = self.documents.get(document_id)
        if not doc:
            raise KeyError("Documento não encontrado.")
        lib = self.libraries.get(doc.library_id)
        if not lib or lib.deleted_at is not None:
            raise VaultIntegrityError(
                f"Invariante violada: documento '{document_id}' referencia biblioteca inexistente '{doc.library_id}'."
            )
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        if doc.folder_id:
            if doc.folder_id not in self.folders:
                raise VaultIntegrityError(
                    f"Invariante violada: documento '{document_id}' referencia diretório inexistente '{doc.folder_id}'."
                )
            folder = self.folders[doc.folder_id]
            if folder.library_id != doc.library_id:
                raise VaultIntegrityError(
                    f"Invariante violada: diretório '{doc.folder_id}' pertence à biblioteca '{folder.library_id}', mas documento indica '{doc.library_id}'."
                )
            f_node = self.folder_node(doc.folder_id)
            ancestors.append((ScopeType.FOLDER, f_node.scope_id, f_node.inherit_permissions))
            ancestors.extend(f_node.ancestors)
        else:
            ancestors.append((ScopeType.LIBRARY, lib.id, True))
        return ResourceNode(
            scope_type=ScopeType.DOCUMENT,
            scope_id=doc.id,
            inherit_permissions=doc.inherit_permissions,
            owner_id=doc.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=ancestors,
        )

    def effective_classification(self, document_id: str) -> DataClassification:
        doc = self.documents[document_id]
        lib = self.libraries[doc.library_id]
        classes: List[DataClassification] = [lib.classification]
        cursor = doc.folder_id
        while cursor and cursor in self.folders:
            folder = self.folders[cursor]
            if folder.classification is not None:
                classes.append(folder.classification)
            cursor = folder.parent_id
        if doc.classification is not None:
            classes.append(doc.classification)
        return DataClassification.most_restrictive(classes)

    def effective_privacy_policy(self, document_id: str) -> PrivacyPolicy:
        doc = self.documents[document_id]
        lib = self.libraries[doc.library_id]
        policies: List[PrivacyPolicy] = [lib.privacy_policy]
        cursor = doc.folder_id
        while cursor and cursor in self.folders:
            folder = self.folders[cursor]
            if folder.privacy_policy is not None:
                policies.append(folder.privacy_policy)
            cursor = folder.parent_id
        if doc.privacy_policy is not None:
            policies.append(doc.privacy_policy)
        eff = PrivacyPolicy.most_restrictive(policies)
        if self.effective_classification(document_id) == DataClassification.RESTRICTED:
            eff.local_only = True
            eff.external_query_allowed = False
        return eff

    def create_library(
        self,
        *,
        actor_id: str,
        name: str,
        kind: LibraryKind = LibraryKind.PRIVATE,
        description: str = "",
        classification: DataClassification = DataClassification.INTERNAL,
        token_scopes: Optional[Set[str]] = None,
    ) -> Library:
        if actor_id.startswith("service_account:"):
            raise PermissionError("Contas de serviço não estão autorizadas a criar bibliotecas.")
        self._require(actor_id, PermissionCatalog.LIBRARIES_CREATE, token_scopes=token_scopes)
        lib = Library(
            name=name.strip(),
            description=description.strip(),
            kind=kind,
            owner_id=actor_id,
            classification=classification,
        )
        self.libraries[lib.id] = lib
        self.audit.record(
            action="libraries.create",
            resource_type="library",
            resource_id=lib.id,
            outcome="success",
            actor_id=actor_id,
            details={"kind": kind.value, "classification": classification.value},
        )
        return lib

    def create_folder(
        self,
        *,
        actor_id: str,
        library_id: str,
        name: str,
        parent_id: Optional[str] = None,
        inherit_permissions: bool = True,
        classification: Optional[DataClassification] = None,
        token_scopes: Optional[Set[str]] = None,
    ) -> Folder:
        lib = self.libraries.get(library_id)
        if not lib or lib.deleted_at is not None:
            raise KeyError("Biblioteca não encontrada.")
        if parent_id:
            parent = self.folders.get(parent_id)
            if not parent or parent.deleted_at is not None:
                raise KeyError("Diretório pai não encontrado.")
            if parent.library_id != library_id:
                raise ValueError("Diretório pai pertence a outra biblioteca.")
            target_node = self.folder_node(parent_id)
        else:
            target_node = self.library_node(library_id)
        self._require(
            actor_id, PermissionCatalog.FOLDERS_CREATE, target_node, token_scopes=token_scopes
        )
        folder = Folder(
            library_id=library_id,
            parent_id=parent_id,
            name=name.strip(),
            owner_id=actor_id,
            inherit_permissions=inherit_permissions,
            classification=classification,
        )
        self.folders[folder.id] = folder
        self.audit.record(
            action="folders.create",
            resource_type="folder",
            resource_id=folder.id,
            outcome="success",
            actor_id=actor_id,
        )
        return folder

    def prevalidate_upload(
        self,
        *,
        actor_id: str,
        library_id: str,
        folder_id: Optional[str] = None,
        existing_document_id: Optional[str] = None,
        token_scopes: Optional[Set[str]] = None,
    ) -> Optional[Document]:
        """Valida autorização e invariantes estruturais antes de qualquer escrita em disco."""
        lib = self.libraries.get(library_id)
        if not lib or lib.deleted_at is not None:
            raise KeyError("Biblioteca não encontrada.")
        if folder_id:
            folder = self.folders.get(folder_id)
            if not folder or folder.deleted_at is not None:
                raise KeyError("Diretório não encontrado.")
            if folder.library_id != library_id:
                raise ValueError("Diretório informado não pertence à biblioteca selecionada.")
            target_node = self.folder_node(folder_id)
        else:
            target_node = self.library_node(library_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_UPLOAD, target_node, token_scopes=token_scopes)

        if existing_document_id:
            existing_doc = self.documents.get(existing_document_id)
            if not existing_doc or existing_doc.deleted_at is not None:
                raise KeyError("Documento existente para nova versão não encontrado ou excluído.")
            if existing_doc.library_id != library_id or existing_doc.folder_id != folder_id:
                raise ValueError(
                    "Nova versão deve corresponder exatamente à biblioteca e ao diretório do documento."
                )
            self._require(
                actor_id,
                PermissionCatalog.DOCUMENTS_MANAGE_VERSIONS,
                self.document_node(existing_doc.id),
                token_scopes=token_scopes,
            )
            return existing_doc
        return None

    def _rollback_file_reservation(
        self,
        file_object_id: str,
        *,
        version_id: Optional[str] = None,
        lease_id: Optional[str] = None,
    ) -> bool:
        """Compensa uma reserva de file_object somente quando nenhuma versão associada existe.

        Retorna ``True`` se houve compensação e ``False`` se recusada (ex.: versão
        já persistida no banco) ou falha de comunicação.
        """
        if self.backend is not None:
            from open_notebook.database.state_store import to_record_id

            if not lease_id:
                return False
            try:
                frid = to_record_id("file_object", file_object_id)
                vrid = to_record_id("document_version", version_id) if version_id else None
                lrid = to_record_id("system_state", lease_id)
                frid_str = str(frid)
                from open_notebook.database.state_store import SurrealTransactionError

                last_exc: Optional[Exception] = None
                for attempt in range(4):
                    try:
                        rows = self.backend.run_transaction(
                            """
                    BEGIN TRANSACTION;
                    LET $existing_ver = IF $vrid != NONE { (SELECT id FROM $vrid LIMIT 1) } ELSE { [] };
                    IF array::len($existing_ver) > 0 {
                        THROW "ROLLBACK_REFUSED_VERSION_EXISTS";
                    };
                    LET $lease_rows = (SELECT * FROM $lrid LIMIT 1);
                    LET $lease_ok = (
                        array::len($lease_rows) == 1
                        AND string::concat($lease_rows[0].key ?? '') == $lkey
                        AND string::concat($lease_rows[0].value ?? '') == $frid_str
                        AND string::concat($lease_rows[0].owner ?? '') == $lkey
                        AND ($lease_rows[0].state ?? '') == 'upload_reserved'
                        AND ($lease_rows[0].finished_at ?? NONE) != NONE
                        AND $lease_rows[0].finished_at > time::now()
                    );
                    LET $tx_out = IF $lease_ok != true THEN {
                        false
                    } ELSE {
                        LET $cur = (SELECT ref_count, quarantine_status FROM $frid)[0];
                        LET $did_update = IF $cur != NONE AND $cur.quarantine_status == 'approved' AND $cur.ref_count >= 1 {
                            LET $next_ref = $cur.ref_count - 1;
                            UPDATE $frid SET
                                ref_count = $next_ref,
                                quarantine_status = IF $next_ref == 0 THEN 'pending_delete' ELSE 'approved' END,
                                delete_claim_token = IF $next_ref == 0 THEN NONE ELSE delete_claim_token END,
                                delete_claim_expires_at = IF $next_ref == 0 THEN NONE ELSE delete_claim_expires_at END,
                                version = (version ?? 1) + 1
                            WHERE ref_count == $cur.ref_count AND quarantine_status = 'approved';
                            DELETE $lrid WHERE key = $lkey AND string::concat(value ?? '') = $frid_str AND state = 'upload_reserved';
                            true
                        } ELSE {
                            DELETE $lrid WHERE key = $lkey AND string::concat(value ?? '') = $frid_str AND state = 'upload_reserved';
                            false
                        };
                        $did_update
                    } END;
                    COMMIT TRANSACTION;
                    RETURN $tx_out;
                    """,
                            {
                                "frid": frid,
                                "vrid": vrid,
                                "lrid": lrid,
                                "lkey": str(lease_id),
                                "frid_str": frid_str,
                            },
                        )
                        return bool(rows and rows[0] is True)
                    except SurrealTransactionError as exc:
                        last_exc = exc
                        if attempt < 3 and (
                            exc.has_marker("read or write conflict")
                            or exc.has_marker("can be retried")
                            or exc.has_marker("transaction conflict")
                        ):
                            time.sleep(0.01 * (attempt + 1))
                            continue
                        return False
                    except Exception:
                        return False
                if last_exc is not None:
                    return False
                return False
            except Exception:
                return False

        with self._file_ref_lock:
            if version_id and version_id in self.versions:
                return False
            if lease_id:
                cur_inflight = int(self._inflight_file_reservations.get(file_object_id, 0))
                if cur_inflight > 1:
                    self._inflight_file_reservations[file_object_id] = cur_inflight - 1
                else:
                    self._inflight_file_reservations.pop(file_object_id, None)
            fobj = self.file_objects_by_id.get(file_object_id)
            if fobj and fobj.ref_count >= 1:
                fobj.ref_count -= 1
                if fobj.ref_count == 0:
                    fobj.quarantine_status = QuarantineStatus.PENDING_DELETE.value
                    fobj.delete_claim_token = None
                    fobj.delete_claim_expires_at = None
                fobj.version += 1
                self.file_objects_by_id[fobj.id] = fobj
                return True
        return False

    def _release_upload_lease(
        self, file_object_id: str, lease_id: Optional[str]
    ) -> None:
        """Libera o marcador de upload em andamento sem alterar ``ref_count``."""
        if not lease_id:
            return
        if self.backend is None:
            with self._file_ref_lock:
                cur_inflight = int(self._inflight_file_reservations.get(file_object_id, 0))
                if cur_inflight > 1:
                    self._inflight_file_reservations[file_object_id] = cur_inflight - 1
                else:
                    self._inflight_file_reservations.pop(file_object_id, None)
            return
        from open_notebook.database.state_store import to_record_id

        try:
            lrid = to_record_id("system_state", lease_id)
            frid = to_record_id("file_object", file_object_id)
            self.backend.query(
                """
                DELETE $lrid WHERE key = $lkey
                  AND string::concat(value ?? '') = $frid_str
                  AND (owner ?? '') = $lkey
                  AND state IN ['upload_reserved', 'upload_committed'];
                """,
                {"lrid": lrid, "lkey": str(lease_id), "frid_str": str(frid)},
            )
        except Exception:
            pass

    def _renew_upload_lease(
        self,
        file_object_id: str,
        lease_id: Optional[str],
        *,
        lease_seconds: int = 120,
    ) -> bool:
        """Renova lease ativo somente se ainda pertencer a este gravador e não tiver expirado."""
        if not lease_id:
            raise UploadLeaseLostError(
                "Reserva de upload sem lease de autoridade; operação recusada."
            )
        if self.backend is None:
            return True
        from open_notebook.database.state_store import to_record_id

        lrid = to_record_id("system_state", lease_id)
        frid = to_record_id("file_object", file_object_id)
        lease_until = datetime.now(timezone.utc) + timedelta(
            seconds=max(15, int(lease_seconds))
        )
        rows = self.backend.query_with_retry(
            """
            UPDATE $lrid SET
                finished_at = $until,
                version = (version ?? 1) + 1,
                updated_at = time::now()
            WHERE key = $lkey
              AND string::concat(value ?? '') = $frid_str
              AND string::concat(owner ?? '') = $lkey
              AND state = 'upload_reserved'
              AND finished_at != NONE
              AND finished_at > time::now()
            RETURN AFTER;
            """,
            {
                "lrid": lrid,
                "lkey": str(lease_id),
                "frid_str": str(frid),
                "until": lease_until,
            },
            idempotent=True,
        )
        if len(rows) != 1 or not isinstance(rows[0], dict):
            raise UploadLeaseLostError(
                "Autoridade do lease de upload expirada, ausente ou divergente; renovação recusada."
            )
        return True

    def rollback_uploaded_document(
        self,
        *,
        document_id: str,
        version_id: Optional[str] = None,
        file_object_id: Optional[str] = None,
        restored_document: Optional[Document] = None,
        processing_queue: Optional[Any] = None,
        idempotency_key: Optional[str] = None,
    ) -> None:
        """Compensa upload persistido somente quando não existe job de processamento.

        Remove a versão/documento recém-gravados (ou restaura o documento anterior) e
        devolve a reserva de ``file_object`` na mesma transação persistente. A ausência
        de job correspondente é verificada dentro da própria transação (coordenada com
        a admissão): se o job existir, nada é apagado e a reconciliação fica pendente.
        """
        version = self.versions.get(version_id) if version_id else None
        resolved_file_id = file_object_id or (
            getattr(version, "file_object_id", None) if version is not None else None
        )
        if self.backend is None:
            has_job = False
            checker = getattr(processing_queue, "has_job_for_upload", None)
            if callable(checker):
                has_job = bool(
                    checker(
                        document_id=document_id,
                        document_version_id=version_id,
                        idempotency_key=idempotency_key,
                    )
                )
            if has_job:
                raise UploadCompensationBlockedError(
                    "Compensação recusada: existe job de processamento para o upload; "
                    "documento, versão e arquivo foram preservados."
                )
            if version_id and version is not None:
                self.versions.pop(version_id, None)
            if restored_document is not None:
                self.documents[restored_document.id] = restored_document
            else:
                self.documents.pop(document_id, None)
            if resolved_file_id:
                self._rollback_file_reservation(str(resolved_file_id))
            return
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _prepare_payload,
            to_record_id,
        )

        params: Dict[str, Any] = {
            "drid": to_record_id("document", document_id),
            "doc_id": document_id,
            "ver_id": version_id or "",
            "idem": idempotency_key or "",
        }
        lines: List[str] = [
            "BEGIN TRANSACTION;",
            "LET $existing_jobs = (SELECT id FROM processing_job "
            "WHERE document_id = $doc_id "
            "OR ($ver_id != '' AND document_version_id = $ver_id) "
            "OR ($idem != '' AND idempotency_key = $idem) LIMIT 1);",
            'IF array::len($existing_jobs) > 0 { THROW "UPLOAD_COMPENSATION_JOB_EXISTS"; };',
        ]
        if version_id:
            params["vrid"] = to_record_id("document_version", version_id)
            lines.append("LET $removed_v = (DELETE $vrid RETURN BEFORE);")
        else:
            lines.append("LET $removed_v = [];")
        if resolved_file_id:
            params["frid"] = to_record_id("file_object", resolved_file_id)
            lines.extend(
                [
                    "IF array::len($removed_v) == 1 {",
                    "    LET $cur = (SELECT ref_count, quarantine_status FROM $frid)[0];",
                    "    IF $cur != NONE AND $cur.quarantine_status == 'approved' AND $cur.ref_count >= 1 {",
                    "        LET $next_ref = $cur.ref_count - 1;",
                    "        UPDATE $frid SET",
                    "            ref_count = $next_ref,",
                    "            quarantine_status = IF $next_ref == 0 THEN 'pending_delete' ELSE 'approved' END,",
                    "            delete_claim_token = IF $next_ref == 0 THEN NONE ELSE delete_claim_token END,",
                    "            delete_claim_expires_at = IF $next_ref == 0 THEN NONE ELSE delete_claim_expires_at END,",
                    "            version = (version ?? 1) + 1",
                    "        WHERE ref_count == $cur.ref_count AND quarantine_status = 'approved';",
                    "    };",
                    "};",
                ]
            )
        if restored_document is not None:
            params["ddata"] = _prepare_payload(
                "document", restored_document.model_dump(mode="python")
            )
            lines.append("UPSERT $drid CONTENT $ddata;")
        else:
            lines.append("DELETE $drid;")
        lines.extend(["COMMIT TRANSACTION;", "RETURN {status: 'rolled_back'};"])
        try:
            self.backend.run_transaction("\n".join(lines), params)
        except SurrealTransactionError as exc:
            if exc.has_marker("UPLOAD_COMPENSATION_JOB_EXISTS"):
                raise UploadCompensationBlockedError(
                    "Compensação recusada: existe job de processamento para o upload; "
                    "documento, versão e arquivo foram preservados."
                ) from exc
            raise UploadCompensationIndeterminateError(
                "Compensação do upload teve resultado indeterminado; confirme o estado "
                f"do documento '{document_id}' antes de afirmar preservação: {exc}"
            ) from exc
        except Exception as exc:
            raise UploadCompensationIndeterminateError(
                "Compensação do upload teve resultado indeterminado; confirme o estado "
                f"do documento '{document_id}' antes de afirmar preservação: {exc}"
            ) from exc

    def uploaded_document_state(
        self, *, document_id: str, version_id: Optional[str] = None
    ) -> str:
        """Estado observado do documento/versão após eventual compensação.

        Retorna ``present``, ``absent`` ou ``unknown`` para permitir que a API não
        afirme preservação quando a transação de compensação teve resultado incerto.
        """
        if self.backend is None:
            doc = self.documents.get(document_id)
            version = self.versions.get(version_id) if version_id else None
            if doc is not None and (
                not version_id
                or (
                    version is not None
                    and str(version.document_id) == str(doc.id)
                    and str(doc.current_version_id or "") == str(version.id)
                )
            ):
                return "present"
            if doc is None and version is None:
                return "absent"
            return "unknown"
        from open_notebook.database.state_store import to_record_id

        doc_present = False
        version_present = False
        try:
            doc_row = self.backend.query(
                "SELECT id FROM $rid;", {"rid": to_record_id("document", document_id)}
            )
            doc_present = bool(doc_row)
            if version_id:
                ver_rows = self.backend.query(
                    "SELECT id, document_id FROM $rid;",
                    {"rid": to_record_id("document_version", version_id)},
                )
                if ver_rows and isinstance(ver_rows[0], dict):
                    ver_doc = str(to_record_id("document", str(ver_rows[0].get("document_id"))))
                    version_present = ver_doc == str(to_record_id("document", document_id))
        except Exception:
            return "unknown"
        if doc_present and (not version_id or version_present):
            return "present"
        if not doc_present and (not version_id or not version_present):
            return "absent"
        return "unknown"

    def _inspect_persisted_upload_state(
        self,
        *,
        document_id: str,
        version_id: str,
        is_version_append: bool,
    ) -> str:
        """Verifica se a versão recém-submetida existe no armazenamento persistente.

        Retorna ``present``, ``absent`` ou ``unknown``. Em apêndice de versão sobre
        documento existente, ``absent`` exige ausência explícita da nova versão mesmo
        que o documento base já exista.
        """
        if self.backend is None:
            ver = self.versions.get(version_id)
            if ver is not None:
                return "present"
            doc = self.documents.get(document_id)
            if is_version_append:
                if doc is None or version_id not in (doc.version_ids or []):
                    return "absent"
                return "unknown"
            if doc is None:
                return "absent"
            return "unknown"

        from open_notebook.database.state_store import to_record_id

        try:
            drid = to_record_id("document", document_id)
            vrid = to_record_id("document_version", version_id)
            ver_rows = self.backend.query(
                "SELECT id, document_id FROM $rid LIMIT 1;", {"rid": vrid}
            )
            if ver_rows and isinstance(ver_rows[0], dict):
                return "present"
            doc_rows = self.backend.query(
                "SELECT id, version_ids FROM $rid LIMIT 1;", {"rid": drid}
            )
            if is_version_append:
                if not doc_rows:
                    return "absent"
                vids = [str(v) for v in (doc_rows[0].get("version_ids") or [])]
                if str(vrid) not in vids and version_id not in vids:
                    return "absent"
                return "unknown"
            if not doc_rows:
                return "absent"
            return "unknown"
        except Exception:
            return "unknown"

    def _run_upload_persistence_tx(
        self,
        backend: SurrealBackend,
        sql: str,
        params: Dict[str, Any],
    ) -> Any:
        """Executa transação idempotente de upload com retry de conflito/resposta perdida.

        A própria transação verifica existência de documento/versão antes de escrever,
        portanto repetir após conflito abortado ou resposta perdida após commit não
        duplica registros nem sobrescreve conteúdo concorrente.
        """
        from open_notebook.database.state_store import SurrealTransactionError

        attempts = 16
        for attempt in range(attempts):
            try:
                return backend.run_transaction(sql, params)
            except Exception as exc:
                if isinstance(exc, SurrealTransactionError):
                    if exc.has_marker("UPLOAD_LEASE_LOST") or exc.has_marker(
                        "UPLOAD_LEASE_MISMATCH"
                    ):
                        lease_err = UploadLeaseLostError(
                            "Autoridade do lease de upload perdida ou divergente; "
                            "persistência do documento/versão recusada sem escrita."
                        )
                        setattr(lease_err, "tx_rolled_back", True)
                        raise lease_err from exc
                    if exc.has_marker("UPLOAD_FILE_INVALID"):
                        file_err = VaultIntegrityError(
                            "Arquivo reservado não está elegível (ausente, liberado para "
                            "exclusão ou divergente); persistência recusada sem escrita."
                        )
                        setattr(file_err, "tx_rolled_back", True)
                        raise file_err from exc
                    if exc.has_marker("UPLOAD_DOCUMENT_MISSING") or exc.has_marker(
                        "UPLOAD_DOCUMENT_DELETED"
                    ):
                        doc_err = VaultIntegrityError(
                            "Documento foi removido durante o upload da nova versão."
                        )
                        setattr(doc_err, "tx_rolled_back", True)
                        raise doc_err from exc
                    if exc.has_marker("UPLOAD_RECORD_INCOMPLETE") or exc.has_marker(
                        "UPLOAD_VERSION_INCONSISTENT"
                    ):
                        inconsistent_err = VaultIntegrityError(
                            "Persistência do upload ficou inconsistente; operação abortada."
                        )
                        setattr(inconsistent_err, "tx_rolled_back", True)
                        raise inconsistent_err from exc
                message = str(exc).lower()
                retryable = isinstance(exc, (ConnectionError, TimeoutError)) or any(
                    token in message
                    for token in (
                        "read or write conflict",
                        "can be retried",
                        "transaction conflict",
                        "serialization",
                        "deadlock",
                        "closed",
                        "broken pipe",
                        "connection",
                        "eof",
                        "timeout",
                    )
                )
                if attempt + 1 < attempts and retryable:
                    time.sleep(0.01 * (attempt + 1))
                    continue
                raise
        raise AssertionError("Retry de persistência de upload esgotado sem exceção.")

    def _persist_new_document_version_atomic(
        self,
        backend: SurrealBackend,
        *,
        doc: Document,
        version: DocumentVersion,
        now: datetime,
        lease_id: Optional[str] = None,
    ) -> None:
        from open_notebook.database.state_store import _prepare_payload, to_record_id

        if not lease_id:
            raise UploadLeaseLostError(
                "Persistência de upload recusada: lease de reserva obrigatório ausente."
            )
        drid = to_record_id("document", doc.id)
        vrid = to_record_id("document_version", version.id)
        frid = to_record_id("file_object", version.file_object_id)
        lrid = to_record_id("system_state", lease_id)
        sql = """
BEGIN TRANSACTION;
LET $lease_rows = (SELECT * FROM $lrid LIMIT 1);
IF array::len($lease_rows) != 1 { THROW "UPLOAD_LEASE_LOST"; };
LET $lease = $lease_rows[0];
IF string::concat($lease.key ?? '') != $lkey
   OR string::concat($lease.value ?? '') != $frid_str
   OR string::concat($lease.owner ?? '') != $lkey {
    THROW "UPLOAD_LEASE_MISMATCH";
};
LET $lease_state = ($lease.state ?? '');
LET $tx_out = IF $lease_state == 'upload_committed' THEN {
    IF string::concat($lease.details.committed_version_id ?? '') != $vrid_str
       OR string::concat($lease.details.file_object_id ?? '') != $frid_str {
        THROW "UPLOAD_LEASE_MISMATCH";
    };
    LET $comm_doc = (SELECT id FROM $drid LIMIT 1);
    LET $comm_ver = (SELECT id, document_id, file_object_id FROM $vrid LIMIT 1);
    IF array::len($comm_doc) != 1 OR array::len($comm_ver) != 1 {
        THROW "UPLOAD_RECORD_INCOMPLETE";
    };
    IF string::concat($comm_ver[0].document_id ?? '') != $drid_str
       OR string::concat($comm_ver[0].file_object_id ?? '') != $frid_str {
        THROW "UPLOAD_VERSION_INCONSISTENT";
    };
    RETURN {status: 'ok', idempotent: true};
} ELSE IF $lease_state == 'upload_reserved' THEN {
    IF ($lease.finished_at ?? NONE) == NONE OR $lease.finished_at <= time::now() {
        THROW "UPLOAD_LEASE_LOST";
    };
    LET $frows = (SELECT ref_count, quarantine_status, delete_claim_token, sha256 FROM $frid LIMIT 1);
    IF array::len($frows) != 1
       OR (($frows[0].quarantine_status ?? '') != 'approved')
       OR (($frows[0].ref_count ?? 0) < 1)
       OR $frows[0].delete_claim_token != NONE
       OR string::concat($frows[0].sha256 ?? '') != $sha_str {
        THROW "UPLOAD_FILE_INVALID";
    };
    LET $existing_doc = (SELECT id FROM $drid LIMIT 1);
    LET $existing_ver = (SELECT id, document_id, file_object_id FROM $vrid LIMIT 1);
    IF array::len($existing_doc) == 1 AND array::len($existing_ver) == 1 {
        // Reentrada idempotente após commit confirmado: registros já existem.
        IF string::concat($existing_ver[0].document_id ?? '') != $drid_str
           OR string::concat($existing_ver[0].file_object_id ?? '') != $frid_str {
            THROW "UPLOAD_VERSION_INCONSISTENT";
        };
    } ELSE IF array::len($existing_doc) == 0 AND array::len($existing_ver) == 0 {
        UPSERT $drid CONTENT $ddata;
        UPSERT $vrid CONTENT $vdata;
    } ELSE {
        THROW "UPLOAD_RECORD_INCOMPLETE";
    };
    LET $leased = (
        UPDATE $lrid SET
            state = 'upload_committed',
            details = {
                file_object_id: $frid_str,
                committed_version_id: $vrid_str,
                committed_at: time::now()
            },
            version = (version ?? 1) + 1,
            updated_at = time::now()
        WHERE state = 'upload_reserved'
          AND string::concat(value ?? '') = $frid_str
        RETURN AFTER
    );
    IF array::len($leased) != 1 { THROW "UPLOAD_LEASE_LOST"; };
    RETURN {status: 'ok'};
} ELSE {
    THROW "UPLOAD_LEASE_LOST";
} END;
COMMIT TRANSACTION;
RETURN $tx_out;
"""
        self._run_upload_persistence_tx(
            backend,
            sql,
            {
                "drid": drid,
                "vrid": vrid,
                "frid": frid,
                "lrid": lrid,
                "lkey": str(lease_id),
                "frid_str": str(frid),
                "drid_str": str(drid),
                "vrid_str": str(vrid),
                "sha_str": str(version.sha256),
                "ddata": _prepare_payload("document", doc.model_dump(mode="python")),
                "vdata": _prepare_payload(
                    "document_version", version.model_dump(mode="python")
                ),
                "now": now,
            },
        )

    def _append_document_version_atomic(
        self,
        backend: SurrealBackend,
        *,
        document_id: str,
        version: DocumentVersion,
        now: datetime,
        lease_id: Optional[str] = None,
    ) -> None:
        from open_notebook.database.state_store import _prepare_payload, to_record_id

        if not lease_id:
            raise UploadLeaseLostError(
                "Persistência de upload recusada: lease de reserva obrigatório ausente."
            )
        drid = to_record_id("document", document_id)
        vrid = to_record_id("document_version", version.id)
        frid = to_record_id("file_object", version.file_object_id)
        lrid = to_record_id("system_state", lease_id)
        sql = """
BEGIN TRANSACTION;
LET $lease_rows = (SELECT * FROM $lrid LIMIT 1);
IF array::len($lease_rows) != 1 { THROW "UPLOAD_LEASE_LOST"; };
LET $lease = $lease_rows[0];
IF string::concat($lease.key ?? '') != $lkey
   OR string::concat($lease.value ?? '') != $frid_str
   OR string::concat($lease.owner ?? '') != $lkey {
    THROW "UPLOAD_LEASE_MISMATCH";
};
LET $lease_state = ($lease.state ?? '');
LET $tx_out = IF $lease_state == 'upload_committed' THEN {
    IF string::concat($lease.details.committed_version_id ?? '') != $vrid_str
       OR string::concat($lease.details.file_object_id ?? '') != $frid_str {
        THROW "UPLOAD_LEASE_MISMATCH";
    };
    LET $comm_doc = (SELECT id, version_ids FROM $drid LIMIT 1);
    LET $comm_ver = (SELECT id, document_id, file_object_id FROM $vrid LIMIT 1);
    IF array::len($comm_doc) != 1 OR array::len($comm_ver) != 1 {
        THROW "UPLOAD_RECORD_INCOMPLETE";
    };
    IF string::concat($comm_ver[0].document_id ?? '') != $drid_str
       OR string::concat($comm_ver[0].file_object_id ?? '') != $frid_str
       OR string::concat($vrid) NOT IN ($comm_doc[0].version_ids ?? []) {
        THROW "UPLOAD_VERSION_INCONSISTENT";
    };
    RETURN {status: 'ok', idempotent: true};
} ELSE IF $lease_state == 'upload_reserved' THEN {
    IF ($lease.finished_at ?? NONE) == NONE OR $lease.finished_at <= time::now() {
        THROW "UPLOAD_LEASE_LOST";
    };
    LET $frows = (SELECT ref_count, quarantine_status, delete_claim_token, sha256 FROM $frid LIMIT 1);
    IF array::len($frows) != 1
       OR (($frows[0].quarantine_status ?? '') != 'approved')
       OR (($frows[0].ref_count ?? 0) < 1)
       OR $frows[0].delete_claim_token != NONE
       OR string::concat($frows[0].sha256 ?? '') != $sha_str {
        THROW "UPLOAD_FILE_INVALID";
    };
    LET $docs = (SELECT * FROM $drid LIMIT 1);
    IF array::len($docs) != 1 { THROW "UPLOAD_DOCUMENT_MISSING"; };
    LET $d = $docs[0];
    IF $d.deleted_at != NONE { THROW "UPLOAD_DOCUMENT_DELETED"; };
    LET $existing_ver = (SELECT id, document_id, file_object_id FROM $vrid LIMIT 1);
    IF array::len($existing_ver) == 0 {
        LET $vids = ($d.version_ids ?? []);
        LET $next = array::len($vids) + 1;
        UPSERT $vrid CONTENT $vdata;
        UPDATE $vrid SET version_number = $next;
        UPDATE $drid SET
            version_ids = array::concat($vids, [string::concat($vrid)]),
            current_version_id = string::concat($vrid),
            updated_at = $now;
    } ELSE {
        IF string::concat($existing_ver[0].document_id ?? '') != $drid_str
           OR string::concat($existing_ver[0].file_object_id ?? '') != $frid_str
           OR string::concat($vrid) NOT IN ($d.version_ids ?? []) {
            THROW "UPLOAD_VERSION_INCONSISTENT";
        };
    };
    LET $leased = (
        UPDATE $lrid SET
            state = 'upload_committed',
            details = {
                file_object_id: $frid_str,
                committed_version_id: $vrid_str,
                committed_at: time::now()
            },
            version = (version ?? 1) + 1,
            updated_at = time::now()
        WHERE state = 'upload_reserved'
          AND string::concat(value ?? '') = $frid_str
        RETURN AFTER
    );
    IF array::len($leased) != 1 { THROW "UPLOAD_LEASE_LOST"; };
    RETURN {status: 'ok'};
} ELSE {
    THROW "UPLOAD_LEASE_LOST";
} END;
COMMIT TRANSACTION;
RETURN $tx_out;
"""
        self._run_upload_persistence_tx(
            backend,
            sql,
            {
                "drid": drid,
                "vrid": vrid,
                "frid": frid,
                "lrid": lrid,
                "lkey": str(lease_id),
                "frid_str": str(frid),
                "drid_str": str(drid),
                "vrid_str": str(vrid),
                "sha_str": str(version.sha256),
                "vdata": _prepare_payload(
                    "document_version", version.model_dump(mode="python")
                ),
                "now": now,
            },
        )

    @contextmanager
    def _file_sha_distributed_guard(
        self, sha256: str
    ) -> Iterator[Optional[_FileShaGuardLease]]:
        """Serializa alterações concorrentes do mesmo SHA-256 via trava CAS distribuída.

        Necessário também para a engine ``memory`` do SurrealDB v2.7.0 usada na CI,
        na qual transações concorrentes com ``UPDATE ... WHERE version = $ver``
        podem cometer em sobreposição sem lançar conflito serializável.

        O TTL de 15 segundos cobre apenas seções críticas curtas de banco; trabalhos
        demorados de hash/cópia física ficam fora da trava (incluindo verificação de
        ``approved``, ``pending_delete`` e reentrada por lease existente). ``ensure_owned()``
        renova e valida a autoridade antes das mutações, e ``lock_guard_sql()`` reaplica
        titularidade, ``owner_token``, ``fencing_token`` e validade atomicamente dentro da
        própria transação (com incremento de ``version`` na trava), falhando fechada com
        ``UploadLeaseLostError`` se o lease expirar ou for assumido por outro titular.
        """
        from open_notebook.database.state_store import (
            DistributedLeaseLock,
            DistributedLockConflictError,
        )

        if not isinstance(self.backend, SurrealBackend) or not sha256:
            yield None
            return

        clean_sha = "".join(ch for ch in sha256.lower() if ch in "0123456789abcdef")[:32]
        if not clean_sha:
            yield None
            return

        lock = DistributedLeaseLock(
            backend=self.backend,
            table="backup_lock",
            record_key=f"file_sha_{clean_sha}",
        )
        holder = f"vault-file-{uuid4().hex}"
        lease = None
        last_exc: Optional[Exception] = None
        for attempt in range(80):
            try:
                lease = lock.acquire(
                    holder=holder, ttl_seconds=_FILE_SHA_GUARD_LEASE_SECONDS
                )
                break
            except DistributedLockConflictError as exc:
                last_exc = exc
                time.sleep(min(0.05, 0.008 + 0.004 * (attempt % 6)) + random.uniform(0.0, 0.005))
                continue
        if lease is None:
            raise RuntimeError(
                f"Falha ao adquirir trava distribuída de arquivo para SHA '{clean_sha[:12]}': {last_exc}"
            )
        guard_lease = _FileShaGuardLease(
            lock=lock,
            holder=holder,
            owner_token=lease.owner_token,
            fencing_token=lease.fencing_token,
        )
        try:
            yield guard_lease
        finally:
            try:
                lock.release(
                    holder=holder,
                    owner_token=lease.owner_token,
                    fencing_token=lease.fencing_token,
                )
            except Exception:
                pass

    @contextmanager
    def _prepared_record_distributed_guard(
        self, record_key: str
    ) -> Iterator[Optional[_FileShaGuardLease]]:
        """Serializa descarte/limpeza de uma obrigação individual de cópia preparada."""
        from open_notebook.database.state_store import (
            DistributedLeaseLock,
            DistributedLockConflictError,
        )

        if not isinstance(self.backend, SurrealBackend) or not record_key:
            yield None
            return

        clean_key = "".join(
            ch for ch in record_key if ch.isalnum() or ch == "_"
        )[:64]
        if not clean_key:
            yield None
            return

        lock = DistributedLeaseLock(
            backend=self.backend,
            table="backup_lock",
            record_key=f"prep_{clean_key}",
        )
        holder = f"vault-prep-{uuid4().hex}"
        lease = None
        last_exc: Optional[Exception] = None
        for attempt in range(40):
            try:
                lease = lock.acquire(
                    holder=holder, ttl_seconds=_FILE_SHA_GUARD_LEASE_SECONDS
                )
                break
            except DistributedLockConflictError as exc:
                last_exc = exc
                time.sleep(
                    min(0.05, 0.008 + 0.004 * (attempt % 6))
                    + random.uniform(0.0, 0.005)
                )
                continue
        if lease is None:
            raise RuntimeError(
                f"Falha ao adquirir trava distribuída da cópia preparada '{clean_key}': {last_exc}"
            )
        guard_lease = _FileShaGuardLease(
            lock=lock,
            holder=holder,
            owner_token=lease.owner_token,
            fencing_token=lease.fencing_token,
            param_prefix="prep_lock",
            error_marker="PREP_GUARD_LOCK_LOST",
        )
        try:
            yield guard_lease
        finally:
            try:
                lock.release(
                    holder=holder,
                    owner_token=lease.owner_token,
                    fencing_token=lease.fencing_token,
                )
            except Exception:
                pass

    def _cleanup_released_prepared_lock(
        self,
        record_key: str,
        *,
        expected_fencing_token: Optional[int] = None,
    ) -> bool:
        """Remove registro terminal liberado `backup_lock:prep_<key>` fora do contexto da trava (F13-08).

        Garante que:
        - apenas chaves válidas com prefixo `prep_orig_` são consideradas (nunca `singleton` ou `file_sha_*`);
        - a obrigação `system_state:<key>` já foi encerrada/removida antes da exclusão da trava;
        - a remoção ocorre apenas se a trava estiver no estado terminal real gravado por
          `DistributedLeaseLock.release()` (`lock_state = 'released'`, `holder = NONE`,
          `owner_token = NONE`, `expires_at` ausente ou vencido) e com `fencing_token`
          compatível quando informado, impedindo apagar uma reaquisição concorrente.
        """
        if not isinstance(self.backend, SurrealBackend) or not record_key:
            return False
        from open_notebook.database.state_store import to_record_id

        clean_key = "".join(
            ch for ch in record_key if ch.isalnum() or ch == "_"
        )[:64]
        if not clean_key or not clean_key.startswith("prep_orig_"):
            return False
        try:
            res = self.backend.run_transaction(
                """
                BEGIN TRANSACTION;
                LET $still_present = array::len((SELECT id FROM $prid LIMIT 1));
                LET $deleted = IF $still_present == 0 THEN (
                    DELETE $lrid
                    WHERE lock_state = 'released'
                      AND holder = NONE
                      AND owner_token = NONE
                      AND (expires_at = NONE OR expires_at <= time::now())
                      AND ($expected_fence == NONE OR fencing_token == $expected_fence)
                    RETURN BEFORE
                ) ELSE [] END;
                COMMIT TRANSACTION;
                RETURN array::len($deleted);
                """,
                {
                    "prid": to_record_id("system_state", clean_key),
                    "lrid": to_record_id("backup_lock", f"prep_{clean_key}"),
                    "expected_fence": (
                        int(expected_fencing_token)
                        if expected_fencing_token is not None
                        else None
                    ),
                },
            )
            return bool(res and int(res[0] or 0) > 0)
        except Exception:
            return False

    def _create_prepared_original(
        self,
        *,
        q_path: Path,
        sha256: str,
        upload_lease_id: Optional[str],
        lease_seconds: int,
        tracked_out: List[_PreparedOriginal],
    ) -> _PreparedOriginal:
        """Registra obrigação durável em system_state ANTES de criar bytes físicos em originals/."""
        assert self.backend is not None
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            to_record_id,
        )

        storage_key = self.storage.allocate_original_key(sha256)
        record_key = f"prep_orig_{uuid4().hex}"
        owner_token = f"prep:{uuid4().hex}"
        prep_ttl = max(60, int(lease_seconds))
        lease_until = datetime.now(timezone.utc) + timedelta(seconds=prep_ttl)
        prid = to_record_id("system_state", record_key)
        reg_sql = """
BEGIN TRANSACTION;
LET $existing = (SELECT * FROM $prid LIMIT 1);
LET $out = IF array::len($existing) == 1 THEN {
    IF string::concat($existing[0].owner ?? '') != $powner
       OR string::concat($existing[0].value ?? '') != $skey {
        THROW "PREPARED_ORIGINAL_ID_CONFLICT";
    };
    RETURN $existing[0];
} ELSE {
    LET $created = (
        CREATE $prid SET
            key = $pkey,
            state = 'prepared_original_active',
            value = $skey,
            details = {
                sha256: $sha,
                upload_lease_id: $ulease
            },
            owner = $powner,
            started_at = time::now(),
            finished_at = $until,
            version = 1,
            updated_at = time::now()
        RETURN AFTER
    );
    RETURN $created[0];
} END;
COMMIT TRANSACTION;
RETURN $out;
"""
        reg_params = {
            "prid": prid,
            "pkey": record_key,
            "skey": storage_key,
            "sha": sha256,
            "ulease": str(upload_lease_id or ""),
            "powner": owner_token,
            "until": lease_until,
        }
        last_exc: Optional[Exception] = None
        for attempt in range(6):
            try:
                self.backend.run_transaction(reg_sql, reg_params)
                last_exc = None
                break
            except SurrealTransactionError as exc:
                if exc.has_marker("PREPARED_ORIGINAL_ID_CONFLICT"):
                    raise
                last_exc = exc
                if attempt < 5:
                    time.sleep(0.01 * (attempt + 1))
                    continue
                raise
            except (ConnectionError, TimeoutError) as exc:
                last_exc = exc
                if attempt < 5:
                    time.sleep(0.01 * (attempt + 1))
                    continue
                raise
        if last_exc is not None:
            raise last_exc

        prep = _PreparedOriginal(
            record_key=record_key,
            storage_key=storage_key,
            owner_token=owner_token,
            sha256=sha256,
            upload_lease_id=upload_lease_id,
        )
        # Registra no rastreador local imediatamente após o commit persistente e ANTES
        # de gravar bytes em originals/, cobrindo falhas ou interrupções durante a cópia.
        tracked_out.append(prep)

        renew_interval = max(
            0.5, min(float(_PREPARED_RENEW_INTERVAL_SECONDS), float(prep_ttl) / 3.0)
        )
        last_renew_at = time.monotonic()
        in_publish_write = False
        publish_guard_entered = False

        def _heartbeat_prep(*, force: bool = False) -> None:
            nonlocal last_renew_at
            if not isinstance(self.backend, SurrealBackend):
                return
            now_mono = time.monotonic()
            if not force and (now_mono - last_renew_at) < renew_interval:
                return
            self._renew_prepared_original_lease(
                prep,
                lease_seconds=prep_ttl,
                physical_write_lease_seconds=(
                    _PREPARED_PHYSICAL_WRITE_LEASE_SECONDS if in_publish_write else None
                ),
            )
            last_renew_at = time.monotonic()

        def _fenced_cleanup_after_revocation(target_key: str) -> None:
            assert self.backend is not None
            rev_lease_seconds = 60
            rev_claim_token = f"revdel:{uuid4().hex}"
            rev_lease_until = datetime.now(timezone.utc) + timedelta(
                seconds=rev_lease_seconds
            )
            rev_local_deadline = time.monotonic() + float(rev_lease_seconds)
            claim_status = ""
            try:
                with self._prepared_record_distributed_guard(record_key) as pguard:
                    pl_sql = pguard.lock_guard_sql() if pguard is not None else ""
                    pl_params = pguard.lock_params() if pguard is not None else {}
                    if pguard is not None:
                        pguard.ensure_owned()
                    tx_res = self.backend.run_transaction(
                        "BEGIN TRANSACTION;\n"
                        + pl_sql
                        + """
                        LET $refs = (
                            SELECT count() AS c FROM file_object
                            WHERE storage_key = $target_key
                            GROUP ALL
                        );
                        LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
                        LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                        LET $backup_active = array::len($bl) = 1
                            AND $bl[0].lock_state IN ['active', 'pending']
                            AND $bl[0].expires_at > time::now();
                        LET $out = IF $ref_total > 0 THEN {
                            RETURN {status: 'referenced'};
                        } ELSE IF $backup_active THEN {
                            UPSERT $prid SET
                                key = $pkey,
                                state = 'prepared_original_pending_unlink',
                                value = $target_key,
                                details = {
                                    sha256: $sha,
                                    upload_lease_id: $ulease,
                                    publish_state: 'revoked_deferred_backup'
                                },
                                owner = NONE,
                                finished_at = NONE,
                                lease_until = NONE,
                                last_error = 'Limpeza pós-revogação adiada por quiesce de backup ativo.',
                                version = (version ?? 0) + 1,
                                updated_at = time::now();
                            RETURN {status: 'deferred_backup'};
                        } ELSE {
                            UPSERT $prid SET
                                key = $pkey,
                                state = 'prepared_original_deleting',
                                value = $target_key,
                                details = {
                                    sha256: $sha,
                                    upload_lease_id: $ulease,
                                    publish_state: 'revoked_deleting'
                                },
                                owner = $ctok,
                                finished_at = $lease,
                                lease_until = NONE,
                                version = (version ?? 0) + 1,
                                updated_at = time::now();
                            RETURN {status: 'claimed'};
                        } END;
                        COMMIT TRANSACTION;
                        RETURN $out;
                        """,
                        {
                            "prid": prid,
                            "pkey": record_key,
                            "target_key": target_key,
                            "sha": sha256,
                            "ulease": str(upload_lease_id or ""),
                            "ctok": rev_claim_token,
                            "lease": rev_lease_until,
                            **pl_params,
                        },
                    )
                    if isinstance(tx_res, list) and tx_res and isinstance(tx_res[0], dict):
                        claim_status = str(tx_res[0].get("status") or "")
            except Exception:
                # Sem confirmação autoritativa do banco: preserva bytes/obrigação (fail-closed).
                prep.indeterminate = True
                return
            if claim_status in ("referenced", "deferred_backup"):
                prep.discarded = True
                return
            if claim_status != "claimed":
                prep.indeterminate = True
                return
            if time.monotonic() >= rev_local_deadline - 1.0:
                try:
                    with self._prepared_record_distributed_guard(record_key) as pguard:
                        pl_sql = pguard.lock_guard_sql() if pguard is not None else ""
                        pl_params = pguard.lock_params() if pguard is not None else {}
                        if pguard is not None:
                            pguard.ensure_owned()
                        self.backend.query_with_retry(
                            "BEGIN TRANSACTION;\n"
                            + pl_sql
                            + """
                            UPDATE $prid SET
                                state = 'prepared_original_pending_unlink',
                                owner = NONE,
                                finished_at = NONE,
                                lease_until = NONE,
                                last_error = 'Claim de limpeza pós-revogação expirou antes do unlink físico.',
                                version = (version ?? 1) + 1,
                                updated_at = time::now()
                            WHERE key = $pkey
                              AND state = 'prepared_original_deleting'
                              AND owner = $ctok;
                            COMMIT TRANSACTION;
                            """,
                            {
                                "prid": prid,
                                "pkey": record_key,
                                "ctok": rev_claim_token,
                                **pl_params,
                            },
                        )
                except Exception:
                    pass
                prep.discarded = True
                return
            def _renew_rev_claim(
                hb_backend: Optional[SurrealBackend] = None,
            ) -> None:
                target = hb_backend if hb_backend is not None else self.backend
                assert target is not None
                next_exp = datetime.now(timezone.utc) + timedelta(
                    seconds=rev_lease_seconds
                )
                target.query_with_retry(
                    """
                    UPDATE $prid SET
                        finished_at = $next_exp,
                        version = (version ?? 1) + 1,
                        updated_at = time::now()
                    WHERE key = $pkey AND state = 'prepared_original_deleting' AND owner = $ctok;
                    """,
                    {"prid": prid, "pkey": record_key, "ctok": rev_claim_token, "next_exp": next_exp},
                    idempotent=True,
                )

            try:
                with self._physical_op_heartbeat(
                    _renew_rev_claim,
                    interval_seconds=float(rev_lease_seconds) / 3.0,
                    use_independent_connection=True,
                ):
                    self.storage.delete_prepared_original_artifacts(target_key)
            except Exception as unlink_exc:
                # Falha física no unlink pós-revogação: garante obrigação durável em system_state
                # para que o worker reconcilie posteriormente.
                try:
                    with self._prepared_record_distributed_guard(record_key) as pguard:
                        pl_sql = pguard.lock_guard_sql() if pguard is not None else ""
                        pl_params = pguard.lock_params() if pguard is not None else {}
                        if pguard is not None:
                            pguard.ensure_owned()
                        self.backend.run_transaction(
                            "BEGIN TRANSACTION;\n"
                            + pl_sql
                            + """
                            LET $refs = (
                                SELECT count() AS c FROM file_object
                                WHERE storage_key = $target_key
                                GROUP ALL
                            );
                            LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
                            IF $ref_total == 0 {
                                UPSERT $prid SET
                                    key = $pkey,
                                    state = 'prepared_original_pending_unlink',
                                    value = $target_key,
                                    details = {
                                        sha256: $sha,
                                        upload_lease_id: $ulease,
                                        publish_state: 'revoked_unlink_failed'
                                    },
                                    owner = NONE,
                                    finished_at = NONE,
                                    lease_until = NONE,
                                    last_error = $err,
                                    version = (version ?? 0) + 1,
                                    updated_at = time::now();
                            };
                            COMMIT TRANSACTION;
                            """,
                            {
                                "prid": prid,
                                "pkey": record_key,
                                "target_key": target_key,
                                "sha": sha256,
                                "ulease": str(upload_lease_id or ""),
                                "err": str(unlink_exc)[:500],
                                **pl_params,
                            },
                        )
                except Exception:
                    prep.indeterminate = True
                    return
                self.audit.record(
                    action="vault.cleanup.unlink_failed",
                    resource_type="file_object",
                    resource_id=record_key,
                    outcome="denied",
                    reason=f"Falha ao remover cópia preparada revogada '{target_key}': {unlink_exc}",
                )
                prep.discarded = True
                return
            # Artefatos removidos com sucesso; encerra claim deleting (sem bloqueio por backup para drenar).
            rev_lock_fence: Optional[int] = None
            rev_deleted_ok = False
            try:
                with self._prepared_record_distributed_guard(record_key) as pguard:
                    pl_sql = pguard.lock_guard_sql() if pguard is not None else ""
                    pl_params = pguard.lock_params() if pguard is not None else {}
                    if pguard is not None:
                        pguard.ensure_owned()
                        rev_lock_fence = pguard.fencing_token
                    self.backend.query_with_retry(
                        "BEGIN TRANSACTION;\n"
                        + pl_sql
                        + """
                        DELETE $prid
                        WHERE key = $pkey
                          AND state = 'prepared_original_deleting'
                          AND owner = $ctok
                        RETURN BEFORE;
                        COMMIT TRANSACTION;
                        """,
                        {
                            "prid": prid,
                            "pkey": record_key,
                            "ctok": rev_claim_token,
                            **pl_params,
                        },
                    )
                    rev_deleted_ok = True
            except Exception:
                pass
            if rev_deleted_ok:
                self._cleanup_released_prepared_lock(
                    record_key, expected_fencing_token=rev_lock_fence
                )
            prep.discarded = True

        @contextmanager
        def _publish_guard() -> Iterator[None]:
            nonlocal in_publish_write, last_renew_at, publish_guard_entered
            publish_guard_entered = True
            cleanup_local_lock_after = False
            os_lock_cm = (
                self.storage.try_acquire_prepared_write_lock(record_key, blocking=True)
                if hasattr(self.storage, "try_acquire_prepared_write_lock")
                else nullcontext()
            )
            try:
                with os_lock_cm:
                    if isinstance(self.backend, SurrealBackend):
                        now_utc = datetime.now(timezone.utc)
                        renew_until = now_utc + timedelta(seconds=prep_ttl)
                        write_lease_until = now_utc + timedelta(
                            seconds=_PREPARED_PHYSICAL_WRITE_LEASE_SECONDS
                        )
                        with self._prepared_record_distributed_guard(record_key) as pguard:
                            pl_sql = pguard.lock_guard_sql() if pguard is not None else ""
                            pl_params = pguard.lock_params() if pguard is not None else {}
                            if pguard is not None:
                                pguard.ensure_owned()
                            try:
                                self.backend.run_transaction(
                                    "BEGIN TRANSACTION;\n"
                                    + pl_sql
                                    + """
                                    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                                    IF array::len($bl) = 1
                                       AND $bl[0].lock_state IN ['active', 'pending']
                                       AND $bl[0].expires_at > time::now() {
                                        THROW "BACKUP_QUIESCE_ACTIVE";
                                    };
                                    LET $upd = (
                                        UPDATE $prid SET
                                            finished_at = $until,
                                            lease_until = $write_lease,
                                            details = {
                                                sha256: $sha,
                                                upload_lease_id: $ulease,
                                                publish_state: 'publishing'
                                            },
                                            version = (version ?? 1) + 1,
                                            updated_at = time::now()
                                        WHERE key = $pkey
                                          AND state = 'prepared_original_active'
                                          AND owner = $powner
                                          AND value = $skey
                                          AND finished_at != NONE
                                          AND finished_at > time::now()
                                        RETURN AFTER
                                    );
                                    IF array::len($upd) != 1 {
                                        THROW "PREPARED_ORIGINAL_LEASE_LOST";
                                    };
                                    COMMIT TRANSACTION;
                                    RETURN $upd[0];
                                    """,
                                    {
                                        "prid": prid,
                                        "pkey": record_key,
                                        "powner": owner_token,
                                        "skey": storage_key,
                                        "sha": sha256,
                                        "ulease": str(upload_lease_id or ""),
                                        "until": renew_until,
                                        "write_lease": write_lease_until,
                                        **pl_params,
                                    },
                                )
                            except SurrealTransactionError as exc:
                                if exc.has_marker("BACKUP_QUIESCE_ACTIVE"):
                                    raise RuntimeError(
                                        "Publicação física de cópia preparada bloqueada durante quiesce de backup ativo."
                                    ) from exc
                                if exc.has_marker("PREPARED_ORIGINAL_LEASE_LOST") or exc.has_marker(
                                    "PREP_GUARD_LOCK_LOST"
                                ):
                                    prep.discarded = True
                                    cleanup_local_lock_after = True
                                    raise UploadLeaseLostError(
                                        "Autoridade da cópia física preparada expirou ou foi revogada antes da gravação física."
                                    ) from exc
                                raise
                        last_renew_at = time.monotonic()

                    def _renew_publish_lease_bg(
                        hb_backend: Optional[SurrealBackend] = None,
                    ) -> None:
                        self._renew_prepared_original_lease(
                            prep,
                            lease_seconds=prep_ttl,
                            physical_write_lease_seconds=_PREPARED_PHYSICAL_WRITE_LEASE_SECONDS,
                            backend=hb_backend,
                        )

                    in_publish_write = True
                    try:
                        with self._physical_op_heartbeat(
                            _renew_publish_lease_bg,
                            interval_seconds=float(_PREPARED_PHYSICAL_WRITE_LEASE_SECONDS) / 3.0,
                            use_independent_connection=True,
                        ):
                            yield
                    except BaseException:
                        in_publish_write = False
                        if isinstance(self.backend, SurrealBackend):
                            try:
                                self.backend.query_with_retry(
                                    """
                                    UPDATE $prid SET
                                        lease_until = NONE,
                                        version = (version ?? 1) + 1,
                                        updated_at = time::now()
                                    WHERE key = $pkey
                                      AND state = 'prepared_original_active'
                                      AND owner = $powner;
                                    """,
                                    {"prid": prid, "pkey": record_key, "powner": owner_token},
                                    idempotent=True,
                                )
                            except Exception:
                                pass
                        raise

                    in_publish_write = False
                    prep.physical_written = True
                    if isinstance(self.backend, SurrealBackend):
                        post_until = datetime.now(timezone.utc) + timedelta(seconds=prep_ttl)
                        try:
                            with self._prepared_record_distributed_guard(record_key) as pguard:
                                pl_sql = pguard.lock_guard_sql() if pguard is not None else ""
                                pl_params = pguard.lock_params() if pguard is not None else {}
                                if pguard is not None:
                                    pguard.ensure_owned()
                                self.backend.run_transaction(
                                    "BEGIN TRANSACTION;\n"
                                    + pl_sql
                                    + """
                                    LET $upd = (
                                        UPDATE $prid SET
                                            finished_at = $until,
                                            lease_until = NONE,
                                            details = {
                                                sha256: $sha,
                                                upload_lease_id: $ulease,
                                                publish_state: 'published'
                                            },
                                            version = (version ?? 1) + 1,
                                            updated_at = time::now()
                                        WHERE key = $pkey
                                          AND state = 'prepared_original_active'
                                          AND owner = $powner
                                          AND value = $skey
                                          AND finished_at != NONE
                                          AND finished_at > time::now()
                                        RETURN AFTER
                                    );
                                    IF array::len($upd) != 1 {
                                        THROW "PREPARED_ORIGINAL_LEASE_LOST";
                                    };
                                    COMMIT TRANSACTION;
                                    RETURN $upd[0];
                                    """,
                                    {
                                        "prid": prid,
                                        "pkey": record_key,
                                        "powner": owner_token,
                                        "skey": storage_key,
                                        "sha": sha256,
                                        "ulease": str(upload_lease_id or ""),
                                        "until": post_until,
                                        **pl_params,
                                    },
                                )
                        except SurrealTransactionError as exc:
                            if exc.has_marker("PREPARED_ORIGINAL_LEASE_LOST") or exc.has_marker(
                                "PREP_GUARD_LOCK_LOST"
                            ):
                                _fenced_cleanup_after_revocation(storage_key)
                                if prep.discarded and not prep.indeterminate:
                                    cleanup_local_lock_after = True
                                raise UploadLeaseLostError(
                                    "Autoridade da cópia física preparada foi revogada durante a gravação; "
                                    "artefato descartado sob fencing."
                                ) from exc
                            raise
                        except UploadLeaseLostError:
                            _fenced_cleanup_after_revocation(storage_key)
                            if prep.discarded and not prep.indeterminate:
                                cleanup_local_lock_after = True
                            raise
                        except Exception:
                            prep.indeterminate = True
                            raise
                        last_renew_at = time.monotonic()
            finally:
                if cleanup_local_lock_after and hasattr(
                    self.storage, "cleanup_prepared_write_lock"
                ):
                    try:
                        if (
                            not isinstance(self.backend, SurrealBackend)
                            or self.backend.get_by_id(record_key, table="system_state") is None
                        ):
                            self.storage.cleanup_prepared_write_lock(record_key)
                    except Exception:
                        pass

        with self.storage.preallocated_original_key(
            storage_key, on_progress=_heartbeat_prep, publish_guard=_publish_guard
        ):
            actual_key, _ = self.storage.copy_quarantine_to_original(q_path, sha256)

        if actual_key != storage_key:
            try:
                upd = self.backend.query_with_retry(
                    """
                    UPDATE $prid SET
                        value = $actual_key,
                        lease_until = NONE,
                        version = (version ?? 1) + 1,
                        updated_at = time::now()
                    WHERE key = $pkey
                      AND state = 'prepared_original_active'
                      AND owner = $powner
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    RETURN AFTER;
                    """,
                    {
                        "prid": prid,
                        "pkey": record_key,
                        "powner": owner_token,
                        "actual_key": actual_key,
                    },
                    idempotent=True,
                )
                if len(upd) != 1:
                    _fenced_cleanup_after_revocation(actual_key)
                    raise UploadLeaseLostError(
                        "Não foi possível vincular chave física efetiva à obrigação da cópia preparada."
                    )
                prep.storage_key = actual_key
            except UploadLeaseLostError:
                raise
            except BaseException:
                _fenced_cleanup_after_revocation(actual_key)
                raise
        elif not publish_guard_entered:
            prep.physical_written = True
            if isinstance(self.backend, SurrealBackend):
                try:
                    self._renew_prepared_original_lease(prep, lease_seconds=prep_ttl)
                except UploadLeaseLostError:
                    _fenced_cleanup_after_revocation(prep.storage_key)
                    raise
        return prep

    def _renew_prepared_original_lease(
        self,
        prep: _PreparedOriginal,
        *,
        lease_seconds: int,
        physical_write_lease_seconds: Optional[int] = None,
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        """Renova e confirma titularidade ativa da cópia preparada sem ocultar limpeza pendente."""
        target = backend if backend is not None else self.backend
        if not isinstance(target, SurrealBackend):
            return
        from open_notebook.database.state_store import to_record_id

        prid = to_record_id("system_state", prep.record_key)
        now_utc = datetime.now(timezone.utc)
        lease_until = now_utc + timedelta(seconds=max(60, int(lease_seconds)))
        params: Dict[str, Any] = {
            "prid": prid,
            "pkey": prep.record_key,
            "powner": prep.owner_token,
            "skey": prep.storage_key,
            "until": lease_until,
        }
        write_lease_sql = ""
        if physical_write_lease_seconds is not None:
            write_lease_sql = ",\n                lease_until = $write_lease"
            params["write_lease"] = now_utc + timedelta(
                seconds=max(5, int(physical_write_lease_seconds))
            )
        rows = target.query_with_retry(
            f"""
            UPDATE $prid SET
                finished_at = $until{write_lease_sql},
                version = (version ?? 1) + 1,
                updated_at = time::now()
            WHERE key = $pkey
              AND state = 'prepared_original_active'
              AND owner = $powner
              AND value = $skey
              AND finished_at != NONE
              AND finished_at > time::now()
            RETURN AFTER;
            """,
            params,
            idempotent=True,
        )
        if len(rows) != 1 or not isinstance(rows[0], dict):
            raise UploadLeaseLostError(
                "Autoridade da cópia física preparada expirou ou foi reivindicada para limpeza; "
                "adoção recusada."
            )

    def _discard_prepared_original(
        self, prep: _PreparedOriginal, *, lease_seconds: int = 60
    ) -> bool:
        """Descarta de forma segura cópia preparada comprovadamente não adotada fora da trava por SHA."""
        if self.backend is None or prep.adopted or prep.indeterminate or prep.discarded:
            return False
        from open_notebook.database.state_store import to_record_id

        prid = to_record_id("system_state", prep.record_key)
        claim_token = f"prepdel:{uuid4().hex}"
        effective_lease = max(5, int(lease_seconds))
        lease_until = datetime.now(timezone.utc) + timedelta(
            seconds=effective_lease
        )
        claim_local_deadline = time.monotonic() + float(effective_lease)
        record_exists = True
        early_return = False
        cleanup_lock_after = False
        early_lock_fence: Optional[int] = None
        try:
            with self._prepared_record_distributed_guard(prep.record_key) as prep_guard:
                prep_lock_sql = (
                    prep_guard.lock_guard_sql() if prep_guard is not None else ""
                )
                prep_lock_params = (
                    prep_guard.lock_params() if prep_guard is not None else {}
                )
                if prep_guard is not None:
                    prep_guard.ensure_owned()
                    early_lock_fence = prep_guard.fencing_token
                claim_rows = self.backend.run_transaction(
                    "BEGIN TRANSACTION;\n"
                    + prep_lock_sql
                    + """
LET $refs = (
    SELECT count() AS c FROM file_object
    WHERE storage_key = $target_key
    GROUP ALL
);
LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
LET $backup_active = array::len($bl) = 1
    AND $bl[0].lock_state IN ['active', 'pending']
    AND $bl[0].expires_at > time::now();
LET $tx_out = IF $ref_total > 0 THEN {
    DELETE $prid
    WHERE key = $pkey
      AND state = 'prepared_original_active'
      AND owner = $powner;
    RETURN {status: 'already_referenced', record_exists: false};
} ELSE IF $backup_active THEN {
    LET $deferred = (
        UPDATE $prid SET
            state = 'prepared_original_pending_unlink',
            owner = NONE,
            finished_at = NONE,
            lease_until = NONE,
            last_error = 'Descarte físico adiado por quiesce de backup ativo.',
            version = (version ?? 1) + 1,
            updated_at = time::now()
        WHERE key = $pkey
          AND state = 'prepared_original_active'
          AND owner = $powner
        RETURN AFTER
    );
    LET $still_present = array::len((SELECT id FROM $prid LIMIT 1)) > 0;
    RETURN {status: 'deferred_backup', record_exists: $still_present};
} ELSE {
    LET $claimed = (
        UPDATE $prid SET
            state = 'prepared_original_deleting',
            owner = $ctok,
            finished_at = $lease,
            lease_until = NONE,
            version = (version ?? 1) + 1,
            updated_at = time::now()
        WHERE key = $pkey
          AND state = 'prepared_original_active'
          AND owner = $powner
        RETURN AFTER
    );
    IF array::len($claimed) != 1 {
        LET $still_present = array::len((SELECT id FROM $prid LIMIT 1)) > 0;
        RETURN {status: 'not_claimable', record_exists: $still_present};
    };
    RETURN {status: 'claimed', record_exists: true};
} END;
COMMIT TRANSACTION;
RETURN $tx_out;
""",
                    {
                        "prid": prid,
                        "pkey": prep.record_key,
                        "powner": prep.owner_token,
                        "target_key": prep.storage_key,
                        "ctok": claim_token,
                        "lease": lease_until,
                        **prep_lock_params,
                    },
                )
                payload_out = (
                    claim_rows[0]
                    if isinstance(claim_rows, list)
                    and len(claim_rows) == 1
                    and isinstance(claim_rows[0], dict)
                    else {}
                )
                status = str(payload_out.get("status") or "")
                record_exists = bool(payload_out.get("record_exists", True))
                if status != "claimed":
                    if status == "already_referenced":
                        prep.discarded = True
                        early_return = True
                        cleanup_lock_after = True
                    elif status == "deferred_backup":
                        # Backup ativo: garante obrigação persistente se marcador já havia sido removido
                        if not record_exists and prep.physical_written:
                            try:
                                self.backend.run_transaction(
                                    "BEGIN TRANSACTION;\n"
                                    + prep_lock_sql
                                    + """
                                    UPSERT $prid SET
                                        key = $pkey,
                                        state = 'prepared_original_pending_unlink',
                                        value = $target_key,
                                        details = {
                                            sha256: $sha,
                                            upload_lease_id: $ulease,
                                            publish_state: 'late_discard_deferred_backup'
                                        },
                                        owner = NONE,
                                        finished_at = NONE,
                                        lease_until = NONE,
                                        last_error = 'Descarte tardio adiado por quiesce de backup ativo.',
                                        version = (version ?? 0) + 1,
                                        updated_at = time::now();
                                    COMMIT TRANSACTION;
                                    """,
                                    {
                                        "prid": prid,
                                        "pkey": prep.record_key,
                                        "target_key": prep.storage_key,
                                        "sha": prep.sha256,
                                        "ulease": str(prep.upload_lease_id or ""),
                                        **prep_lock_params,
                                    },
                                )
                            except Exception:
                                return False
                        prep.discarded = True
                        return False
                    # Se o marcador já foi removido (ex.: reconciliação concorrente) mas bytes físicos
                    # sobreviveram no disco com 0 referências em file_object, coordena claim com backup
                    # antes de limpar fisicamente.
                    elif not record_exists and prep.physical_written:
                        try:
                            late_claim_token = f"latedel:{uuid4().hex}"
                            late_lease_until = datetime.now(timezone.utc) + timedelta(
                                seconds=effective_lease
                            )
                            late_deadline = time.monotonic() + float(effective_lease)
                            late_res = self.backend.run_transaction(
                                "BEGIN TRANSACTION;\n"
                                + prep_lock_sql
                                + """
                                LET $refs = (
                                    SELECT count() AS c FROM file_object
                                    WHERE storage_key = $target_key
                                    GROUP ALL
                                );
                                LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
                                LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                                LET $backup_active = array::len($bl) = 1
                                    AND $bl[0].lock_state IN ['active', 'pending']
                                    AND $bl[0].expires_at > time::now();
                                LET $out = IF $ref_total > 0 THEN {
                                    RETURN {status: 'referenced'};
                                } ELSE IF $backup_active THEN {
                                    UPSERT $prid SET
                                        key = $pkey,
                                        state = 'prepared_original_pending_unlink',
                                        value = $target_key,
                                        details = {
                                            sha256: $sha,
                                            upload_lease_id: $ulease,
                                            publish_state: 'late_discard_deferred_backup'
                                        },
                                        owner = NONE,
                                        finished_at = NONE,
                                        lease_until = NONE,
                                        last_error = 'Descarte tardio adiado por quiesce de backup ativo.',
                                        version = (version ?? 0) + 1,
                                        updated_at = time::now();
                                    RETURN {status: 'deferred_backup'};
                                } ELSE {
                                    UPSERT $prid SET
                                        key = $pkey,
                                        state = 'prepared_original_deleting',
                                        value = $target_key,
                                        details = {
                                            sha256: $sha,
                                            upload_lease_id: $ulease,
                                            publish_state: 'late_discard_deleting'
                                        },
                                        owner = $ctok,
                                        finished_at = $lease,
                                        lease_until = NONE,
                                        version = (version ?? 0) + 1,
                                        updated_at = time::now();
                                    RETURN {status: 'claimed'};
                                } END;
                                COMMIT TRANSACTION;
                                RETURN $out;
                                """,
                                {
                                    "prid": prid,
                                    "pkey": prep.record_key,
                                    "target_key": prep.storage_key,
                                    "sha": prep.sha256,
                                    "ulease": str(prep.upload_lease_id or ""),
                                    "ctok": late_claim_token,
                                    "lease": late_lease_until,
                                    **prep_lock_params,
                                },
                            )
                            late_status = (
                                str(late_res[0].get("status") or "")
                                if isinstance(late_res, list)
                                and late_res
                                and isinstance(late_res[0], dict)
                                else ""
                            )
                            if late_status == "claimed" and time.monotonic() < (
                                late_deadline - min(1.0, effective_lease * 0.1)
                            ):
                                lock_cm = (
                                    self.storage.try_acquire_prepared_write_lock(
                                        prep.record_key, blocking=False
                                    )
                                    if hasattr(self.storage, "try_acquire_prepared_write_lock")
                                    else nullcontext()
                                )
                                with lock_cm:
                                    try:
                                        self.storage.delete_prepared_original_artifacts(
                                            prep.storage_key
                                        )
                                        self.backend.query_with_retry(
                                            "BEGIN TRANSACTION;\n"
                                            + prep_lock_sql
                                            + """
                                            DELETE $prid
                                            WHERE key = $pkey
                                              AND state = 'prepared_original_deleting'
                                              AND owner = $ctok
                                            RETURN BEFORE;
                                            COMMIT TRANSACTION;
                                            """,
                                            {
                                                "prid": prid,
                                                "pkey": prep.record_key,
                                                "ctok": late_claim_token,
                                                **prep_lock_params,
                                            },
                                        )
                                        cleanup_lock_after = True
                                    except Exception as late_exc:
                                        try:
                                            self.backend.run_transaction(
                                                "BEGIN TRANSACTION;\n"
                                                + prep_lock_sql
                                                + """
                                                UPDATE $prid SET
                                                    state = 'prepared_original_pending_unlink',
                                                    owner = NONE,
                                                    finished_at = NONE,
                                                    lease_until = NONE,
                                                    last_error = $err,
                                                    version = (version ?? 1) + 1,
                                                    updated_at = time::now()
                                                WHERE key = $pkey
                                                  AND state = 'prepared_original_deleting'
                                                  AND owner = $ctok;
                                                COMMIT TRANSACTION;
                                                """,
                                                {
                                                    "prid": prid,
                                                    "pkey": prep.record_key,
                                                    "ctok": late_claim_token,
                                                    "err": str(late_exc)[:500],
                                                    **prep_lock_params,
                                                },
                                            )
                                        except Exception:
                                            pass
                            elif late_status == "referenced":
                                cleanup_lock_after = True
                        except PreparedWriteLockBusyError:
                            pass
                        except Exception:
                            return False
                        prep.discarded = True
                        early_return = True
                    else:
                        prep.discarded = True
                        early_return = True
                        if not record_exists:
                            cleanup_lock_after = True
            if early_return:
                if cleanup_lock_after:
                    if hasattr(self.storage, "cleanup_prepared_write_lock"):
                        self.storage.cleanup_prepared_write_lock(prep.record_key)
                    self._cleanup_released_prepared_lock(
                        prep.record_key, expected_fencing_token=early_lock_fence
                    )
                return False
        except Exception as exc:
            # Fail-closed: sem confirmação do banco, preserva bytes e marcador persistente
            # para reconciliação posterior pelo worker após expiração do lease.
            logger.warning(
                "Não foi possível confirmar descarte imediato da cópia preparada '{}' ({}); "
                "preservada para reconciliação durável.",
                prep.record_key,
                exc,
            )
            return False

        claim_margin = min(1.0, effective_lease * 0.1)
        if time.monotonic() >= (claim_local_deadline - claim_margin):
            try:
                with self._prepared_record_distributed_guard(prep.record_key) as prep_guard:
                    prep_lock_sql = (
                        prep_guard.lock_guard_sql() if prep_guard is not None else ""
                    )
                    prep_lock_params = (
                        prep_guard.lock_params() if prep_guard is not None else {}
                    )
                    if prep_guard is not None:
                        prep_guard.ensure_owned()
                    self.backend.query_with_retry(
                        "BEGIN TRANSACTION;\n"
                        + prep_lock_sql
                        + """
                        UPDATE $prid SET
                            state = 'prepared_original_pending_unlink',
                            owner = NONE,
                            finished_at = NONE,
                            lease_until = NONE,
                            last_error = 'Claim de descarte expirou localmente antes do unlink físico.',
                            version = (version ?? 1) + 1,
                            updated_at = time::now()
                        WHERE key = $pkey
                          AND state = 'prepared_original_deleting'
                          AND owner = $ctok;
                        COMMIT TRANSACTION;
                        """,
                        {
                            "prid": prid,
                            "pkey": prep.record_key,
                            "ctok": claim_token,
                            **prep_lock_params,
                        },
                    )
            except Exception:
                pass
            return False

        def _renew_discard_claim(
            hb_backend: Optional[SurrealBackend] = None,
        ) -> None:
            target = hb_backend if hb_backend is not None else self.backend
            assert target is not None
            next_exp = datetime.now(timezone.utc) + timedelta(seconds=effective_lease)
            target.query_with_retry(
                """
                UPDATE $prid SET
                    finished_at = $next_exp,
                    version = (version ?? 1) + 1,
                    updated_at = time::now()
                WHERE key = $pkey AND state = 'prepared_original_deleting' AND owner = $ctok;
                """,
                {"prid": prid, "pkey": prep.record_key, "ctok": claim_token, "next_exp": next_exp},
                idempotent=True,
            )

        try:
            lock_cm_del = (
                self.storage.try_acquire_prepared_write_lock(
                    prep.record_key, blocking=False
                )
                if hasattr(self.storage, "try_acquire_prepared_write_lock")
                else nullcontext()
            )
            with lock_cm_del:
                with self._physical_op_heartbeat(
                    _renew_discard_claim,
                    interval_seconds=float(effective_lease) / 3.0,
                    use_independent_connection=True,
                ):
                    removed = self.storage.delete_prepared_original_artifacts(
                        prep.storage_key
                    )
        except Exception as exc:
            try:
                with self._prepared_record_distributed_guard(prep.record_key) as prep_guard:
                    prep_lock_sql = (
                        prep_guard.lock_guard_sql() if prep_guard is not None else ""
                    )
                    prep_lock_params = (
                        prep_guard.lock_params() if prep_guard is not None else {}
                    )
                    if prep_guard is not None:
                        prep_guard.ensure_owned()
                    self.backend.query_with_retry(
                        "BEGIN TRANSACTION;\n"
                        + prep_lock_sql
                        + """
                        UPDATE $prid SET
                            state = 'prepared_original_pending_unlink',
                            owner = NONE,
                            finished_at = NONE,
                            lease_until = NONE,
                            last_error = $err,
                            version = (version ?? 1) + 1,
                            updated_at = time::now()
                        WHERE key = $pkey
                          AND state = 'prepared_original_deleting'
                          AND owner = $ctok;
                        COMMIT TRANSACTION;
                        """,
                        {
                            "prid": prid,
                            "pkey": prep.record_key,
                            "ctok": claim_token,
                            "err": str(exc)[:500],
                            **prep_lock_params,
                        },
                    )
            except Exception:
                pass
            self.audit.record(
                action="vault.cleanup.unlink_failed",
                resource_type="file_object",
                resource_id=prep.record_key,
                outcome="denied",
                reason=f"Falha ao remover cópia física preparada '{prep.storage_key}': {exc}",
            )
            prep.discarded = True
            return False

        final_lock_fence: Optional[int] = None
        try:
            with self._prepared_record_distributed_guard(prep.record_key) as prep_guard:
                prep_lock_sql = (
                    prep_guard.lock_guard_sql() if prep_guard is not None else ""
                )
                prep_lock_params = (
                    prep_guard.lock_params() if prep_guard is not None else {}
                )
                if prep_guard is not None:
                    prep_guard.ensure_owned()
                    final_lock_fence = prep_guard.fencing_token
                self.backend.query_with_retry(
                    "BEGIN TRANSACTION;\n"
                    + prep_lock_sql
                    + """
                    DELETE $prid
                    WHERE key = $pkey
                      AND state = 'prepared_original_deleting'
                      AND owner = $ctok
                    RETURN BEFORE;
                    COMMIT TRANSACTION;
                    """,
                    {
                        "prid": prid,
                        "pkey": prep.record_key,
                        "ctok": claim_token,
                        **prep_lock_params,
                    },
                )
            if hasattr(self.storage, "cleanup_prepared_write_lock"):
                self.storage.cleanup_prepared_write_lock(prep.record_key)
            self._cleanup_released_prepared_lock(
                prep.record_key, expected_fencing_token=final_lock_fence
            )
        except Exception as exc:
            logger.warning(
                "Cópia preparada '{}' removida fisicamente, mas confirmação persistente falhou ({}); "
                "reconciliação posterior concluirá o marcador idempotentemente.",
                prep.record_key,
                exc,
            )
        prep.discarded = True
        return removed

    def _verify_original_integrity(self, storage_key: str, sha256: str) -> bool:
        """Valida confinamento, existência, leitura e SHA-256 de um original no Vault."""
        if not storage_key:
            return False
        target = self.storage.resolve_safe_path("originals", storage_key)
        try:
            return (
                target.exists()
                and target.is_file()
                and self.storage.compute_sha256(target) == sha256
            )
        except OSError:
            return False

    def _upload_original_precheck(self, sha256: str) -> Tuple[bool, Optional[str]]:
        """Verifica fora da trava se há cópia física a preparar/validar.

        Retorna ``(precisa_copia, storage_key_validada)``. Tanto no ramo ``approved``
        quanto em ``pending_delete``, ``storage_key_validada`` só é devolvida após
        confirmar existência, leitura e igualdade exata do SHA-256 fora da trava.
        """
        assert self.backend is not None
        from open_notebook.database.state_store import _normalize_from_surreal

        rows = self.backend.query_with_retry(
            "SELECT * FROM file_object WHERE sha256 = $sha LIMIT 1;",
            {"sha": sha256},
            idempotent=True,
        )
        if not rows or not isinstance(rows[0], dict):
            return True, None
        existing = StoredFileMetadata.model_validate(_normalize_from_surreal(rows[0]))
        if existing.quarantine_status in (
            QuarantineStatus.APPROVED.value,
            QuarantineStatus.PENDING_DELETE.value,
        ):
            if self._verify_original_integrity(existing.storage_key, sha256):
                return False, existing.storage_key
            return True, None
        if existing.quarantine_status == QuarantineStatus.DELETING.value:
            return True, None
        return False, None

    def _reserve_or_promote_file_object(
        self,
        *,
        q_path: Path,
        sha256: str,
        content_size: int,
        mime_type: str,
        lease_id: Optional[str] = None,
        lease_seconds: int = 120,
    ) -> StoredFileMetadata:
        """Coordena deduplicação, reserva de referência e promoção sem corrida com exclusão física."""
        if self.backend is None:
            with self._file_ref_lock:
                existing_obj = self.file_objects_by_sha.get(sha256)
                if existing_obj is not None:
                    if existing_obj.quarantine_status == QuarantineStatus.APPROVED.value and existing_obj.ref_count >= 1:
                        target = self.storage.resolve_safe_path("originals", existing_obj.storage_key)
                        if not target.exists():
                            old_key = existing_obj.storage_key
                            new_key, _ = self.storage.copy_quarantine_to_original(q_path, sha256)
                            existing_obj.storage_key = new_key
                            if old_key and old_key != new_key:
                                self._pending_replaced_unlinks.add(old_key)
                        q_path.unlink(missing_ok=True)
                        existing_obj.ref_count += 1
                        existing_obj.version += 1
                        self.file_objects_by_id[existing_obj.id] = existing_obj
                        self.file_objects_by_sha[sha256] = existing_obj
                        if lease_id:
                            self._inflight_file_reservations[existing_obj.id] = (
                                int(self._inflight_file_reservations.get(existing_obj.id, 0)) + 1
                            )
                        return existing_obj
                    if existing_obj.quarantine_status == QuarantineStatus.PENDING_DELETE.value and existing_obj.delete_claim_token is None:
                        target = self.storage.resolve_safe_path("originals", existing_obj.storage_key)
                        if not target.exists() or self.storage.compute_sha256(target) != sha256:
                            old_key = existing_obj.storage_key
                            new_key, _ = self.storage.copy_quarantine_to_original(q_path, sha256)
                            existing_obj.storage_key = new_key
                            if old_key and old_key != new_key:
                                self._pending_replaced_unlinks.add(old_key)
                        q_path.unlink(missing_ok=True)
                        existing_obj.ref_count = 1
                        existing_obj.quarantine_status = QuarantineStatus.APPROVED.value
                        existing_obj.delete_claim_token = None
                        existing_obj.delete_claim_expires_at = None
                        existing_obj.version += 1
                        self.file_objects_by_id[existing_obj.id] = existing_obj
                        self.file_objects_by_sha[sha256] = existing_obj
                        if lease_id:
                            self._inflight_file_reservations[existing_obj.id] = (
                                int(self._inflight_file_reservations.get(existing_obj.id, 0)) + 1
                            )
                        return existing_obj
                    if existing_obj.quarantine_status == QuarantineStatus.DELETING.value:
                        old_key = existing_obj.storage_key
                        new_key, _ = self.storage.copy_quarantine_to_original(q_path, sha256)
                        q_path.unlink(missing_ok=True)
                        existing_obj.storage_key = new_key
                        if old_key and old_key != new_key:
                            self._pending_replaced_unlinks.add(old_key)
                        existing_obj.size_bytes = content_size
                        existing_obj.mime_type = mime_type
                        existing_obj.ref_count = 1
                        existing_obj.quarantine_status = QuarantineStatus.APPROVED.value
                        existing_obj.delete_claim_token = None
                        existing_obj.delete_claim_expires_at = None
                        existing_obj.version += 1
                        self.file_objects_by_id[existing_obj.id] = existing_obj
                        self.file_objects_by_sha[sha256] = existing_obj
                        if lease_id:
                            self._inflight_file_reservations[existing_obj.id] = (
                                int(self._inflight_file_reservations.get(existing_obj.id, 0)) + 1
                            )
                        return existing_obj
                    raise VaultIntegrityError(
                        f"Estado inválido de file_object durante upload: {existing_obj.quarantine_status}"
                    )

                storage_key, _ = self.storage.promote_to_original(q_path, sha256)
                file_obj = StoredFileMetadata(
                    sha256=sha256,
                    storage_key=storage_key,
                    size_bytes=content_size,
                    mime_type=mime_type,
                    ref_count=1,
                    quarantine_status=QuarantineStatus.APPROVED.value,
                    version=1,
                )
                self.file_objects_by_id[file_obj.id] = file_obj
                self.file_objects_by_sha[sha256] = file_obj
                if lease_id:
                    self._inflight_file_reservations[file_obj.id] = (
                        int(self._inflight_file_reservations.get(file_obj.id, 0)) + 1
                    )
                return file_obj

        assert self.backend is not None
        all_prepared: List[_PreparedOriginal] = []
        available_prepared: List[_PreparedOriginal] = []
        verified_keys: Set[str] = set()
        corrupt_keys: Set[str] = set()
        force_copy = False
        skip_precheck = False
        try:
            for _attempt in range(6):
                if not skip_precheck:
                    needs_copy, verified_target_key = self._upload_original_precheck(sha256)
                    if verified_target_key:
                        verified_keys.add(verified_target_key)
                    if (needs_copy or force_copy) and not available_prepared:
                        prep = self._create_prepared_original(
                            q_path=q_path,
                            sha256=sha256,
                            upload_lease_id=lease_id,
                            lease_seconds=lease_seconds,
                            tracked_out=all_prepared,
                        )
                        available_prepared.append(prep)
                elif force_copy and not available_prepared:
                    prep = self._create_prepared_original(
                        q_path=q_path,
                        sha256=sha256,
                        upload_lease_id=lease_id,
                        lease_seconds=lease_seconds,
                        tracked_out=all_prepared,
                    )
                    available_prepared.append(prep)
                force_copy = False
                skip_precheck = False
                try:
                    with self._file_sha_distributed_guard(sha256) as guard_lease:
                        return self._reserve_or_promote_file_object_surreal(
                            q_path=q_path,
                            sha256=sha256,
                            content_size=content_size,
                            mime_type=mime_type,
                            lease_id=lease_id,
                            lease_seconds=lease_seconds,
                            prepared_originals=available_prepared,
                            guard_lease=guard_lease,
                            verified_keys=verified_keys,
                            corrupt_keys=corrupt_keys,
                        )
                except _OriginalVerificationRequired as ver_exc:
                    if self._verify_original_integrity(ver_exc.storage_key, sha256):
                        verified_keys.add(ver_exc.storage_key)
                        corrupt_keys.discard(ver_exc.storage_key)
                    else:
                        corrupt_keys.add(ver_exc.storage_key)
                        verified_keys.discard(ver_exc.storage_key)
                        force_copy = True
                    skip_precheck = True
                    continue
                except _PreparedCopyRequired:
                    force_copy = True
                    skip_precheck = True
                    continue
            raise RuntimeError(
                "Não foi possível preparar a cópia física fora da trava por SHA após "
                "mudanças concorrentes de estado do arquivo."
            )
        finally:
            for prep_item in reversed(all_prepared):
                if prep_item.adopted:
                    if hasattr(self.storage, "cleanup_prepared_write_lock"):
                        self.storage.cleanup_prepared_write_lock(prep_item.record_key)
                    self._cleanup_released_prepared_lock(prep_item.record_key)
                    continue
                if (
                    not prep_item.indeterminate
                    and not prep_item.discarded
                ):
                    self._discard_prepared_original(
                        prep_item, lease_seconds=lease_seconds
                    )

    def _reserve_or_promote_file_object_surreal(
        self,
        *,
        q_path: Path,
        sha256: str,
        content_size: int,
        mime_type: str,
        lease_id: Optional[str] = None,
        lease_seconds: int = 120,
        prepared_originals: Optional[List[_PreparedOriginal]] = None,
        prepared_copy: Optional[List[str]] = None,
        guard_lease: Optional[_FileShaGuardLease] = None,
        verified_keys: Optional[Set[str]] = None,
        corrupt_keys: Optional[Set[str]] = None,
        verified_target_key: Optional[str] = None,
    ) -> StoredFileMetadata:
        assert self.backend is not None
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _normalize_from_surreal,
            _prepare_payload,
            to_record_id,
        )

        _ = prepared_copy
        if not lease_id:
            lease_id = f"upload_lease_{uuid4().hex}"
        lrid = to_record_id("system_state", lease_id)
        lkey = str(lease_id)
        lease_until = datetime.now(timezone.utc) + timedelta(seconds=max(15, int(lease_seconds)))
        available_prepared = (
            prepared_originals if prepared_originals is not None else []
        )
        verified_set: Set[str] = set(verified_keys) if verified_keys is not None else set()
        if verified_target_key:
            verified_set.add(verified_target_key)
        corrupt_set: Set[str] = set(corrupt_keys) if corrupt_keys is not None else set()
        sha_lock_sql = guard_lease.lock_guard_sql() if guard_lease is not None else ""
        sha_lock_params = guard_lease.lock_params() if guard_lease is not None else {}

        def _ensure_guard() -> None:
            if guard_lease is not None:
                guard_lease.ensure_owned()

        def _probe_record_by_rid(target_rid: Any) -> Optional[List[Any]]:
            assert self.backend is not None
            try:
                if isinstance(self.backend, SurrealBackend):
                    return self.backend.query_with_retry(
                        "SELECT * FROM $rid LIMIT 1;",
                        {"rid": target_rid},
                        idempotent=True,
                    )
                return self.backend.query(
                    "SELECT * FROM $rid LIMIT 1;",
                    {"rid": target_rid},
                )
            except Exception:
                return None

        def _take_prepared_copy_or_raise() -> _PreparedOriginal:
            if available_prepared:
                prep_cand = available_prepared.pop()
                self._renew_prepared_original_lease(
                    prep_cand, lease_seconds=lease_seconds
                )
                return prep_cand
            raise _PreparedCopyRequired(
                "Estado do arquivo exige cópia física ainda não preparada fora da trava por SHA."
            )

        def _prep_sql_params(prep_obj: _PreparedOriginal) -> Dict[str, Any]:
            return {
                "prep_rid": to_record_id("system_state", prep_obj.record_key),
                "prep_key": prep_obj.record_key,
                "prep_owner": prep_obj.owner_token,
            }

        prep_validate_sql = """
LET $prep_rows = (SELECT * FROM $prep_rid LIMIT 1);
IF array::len($prep_rows) != 1 {
    THROW "PREPARED_ORIGINAL_LEASE_LOST";
};
LET $prep_doc = $prep_rows[0];
IF string::concat($prep_doc.key ?? '') != $prep_key
   OR ($prep_doc.state ?? '') != 'prepared_original_active'
   OR string::concat($prep_doc.owner ?? '') != $prep_owner
   OR string::concat($prep_doc.value ?? '') != $nk
   OR ($prep_doc.finished_at ?? NONE) == NONE
   OR $prep_doc.finished_at <= time::now() {
    THROW "PREPARED_ORIGINAL_LEASE_LOST";
};
"""
        prep_delete_sql = """
LET $consumed_prep = (
    DELETE $prep_rid
    WHERE key = $prep_key
      AND state = 'prepared_original_active'
      AND owner = $prep_owner
    RETURN BEFORE
);
IF array::len($consumed_prep) != 1 {
    THROW "PREPARED_ORIGINAL_LEASE_LOST";
};
"""

        def _reraise_lease_marker(exc: Exception) -> None:
            if isinstance(exc, UploadLeaseLostError):
                raise exc
            if isinstance(exc, SurrealTransactionError):
                if exc.has_marker("SHA_GUARD_LOCK_LOST"):
                    raise UploadLeaseLostError(
                        "Autoridade da trava distribuída por SHA-256 expirou ou foi perdida; "
                        "mutação do Vault recusada."
                    ) from exc
                if exc.has_marker("PREPARED_ORIGINAL_LEASE_LOST"):
                    raise UploadLeaseLostError(
                        "Autoridade da cópia física preparada expirou, divergiu ou foi reivindicada "
                        "para limpeza; adoção recusada."
                    ) from exc
                if exc.has_marker("UPLOAD_LEASE_LOST"):
                    raise UploadLeaseLostError(
                        "Lease de reserva expirado/ausente durante a reserva do arquivo."
                    ) from exc
                if exc.has_marker("UPLOAD_LEASE_MISMATCH"):
                    raise VaultIntegrityError(
                        "Lease de reserva diverge do arquivo_object/titular; reserva recusada."
                    ) from exc

        def _fenced_repair_file_object(
            *,
            frid: Any,
            expected_key: str,
            expected_version: int,
            prep: _PreparedOriginal,
            failure_message: str,
        ) -> StoredFileMetadata:
            assert self.backend is not None
            new_key = prep.storage_key
            replaced_key = f"replaced_orig_{uuid4().hex}"
            replaced_rid = to_record_id("system_state", replaced_key)
            repair_sql = (
                "BEGIN TRANSACTION;\n"
                + sha_lock_sql
                + prep_validate_sql
                + """
LET $upd = (
    UPDATE $rid SET
        storage_key = $nk,
        size_bytes = $sz,
        mime_type = $mime,
        version = (version ?? 1) + 1
    WHERE quarantine_status = 'approved'
      AND ref_count >= 1
      AND (version ?? 1) = $ver
      AND storage_key = $expected_key
    RETURN AFTER
);
IF array::len($upd) != 1 {
    THROW "FILE_REPAIR_CONFLICT";
};
"""
                + prep_delete_sql
                + """
IF $expected_key != '' AND $nk != '' AND $expected_key != $nk {
    CREATE $replaced_rid SET
        key = $replaced_key,
        state = 'replaced_original_pending_unlink',
        value = $expected_key,
        details = {
            file_object_id: string::concat($rid),
            sha256: $sha,
            new_storage_key: $nk,
        },
        owner = NONE,
        started_at = time::now(),
        finished_at = NONE,
        version = 1,
        updated_at = time::now();
};
COMMIT TRANSACTION;
RETURN $upd[0];
"""
            )
            repair_params: Dict[str, Any] = {
                "rid": frid,
                "nk": new_key,
                "sz": content_size,
                "mime": mime_type,
                "ver": int(expected_version),
                "expected_key": expected_key,
                "replaced_rid": replaced_rid,
                "replaced_key": replaced_key,
                "sha": sha256,
                **_prep_sql_params(prep),
                **sha_lock_params,
            }
            try:
                _ensure_guard()
                rows_raw = self.backend.run_transaction(repair_sql, repair_params)
            except Exception as exc:
                if isinstance(exc, UploadLeaseLostError):
                    raise
                if isinstance(exc, SurrealTransactionError):
                    _reraise_lease_marker(exc)
                    raise VaultIntegrityError(failure_message) from exc
                # Resultado ambíguo: consulta estado persistido antes de autorizar descarte.
                probe = _probe_record_by_rid(frid)
                if isinstance(probe, list):
                    if (
                        len(probe) == 1
                        and isinstance(probe[0], dict)
                        and str(probe[0].get("storage_key") or "") == new_key
                        and str(probe[0].get("quarantine_status") or "")
                        == QuarantineStatus.APPROVED.value
                        and int(probe[0].get("ref_count") or 0) >= 1
                    ):
                        prep.adopted = True
                        return StoredFileMetadata.model_validate(
                            _normalize_from_surreal(probe[0])
                        )
                else:
                    # tx e probe falharam: preserva bytes e obrigação em system_state
                    # para reconciliação autoritativa após expiração do lease.
                    prep.indeterminate = True
                raise
            rows = (
                [r for r in rows_raw if isinstance(r, dict)]
                if isinstance(rows_raw, list)
                else []
            )
            if len(rows) != 1:
                raise VaultIntegrityError(failure_message)
            prep.adopted = True
            return StoredFileMetadata.model_validate(_normalize_from_surreal(rows[0]))

        def _lease_gate_sql(
            update_set: str,
            where_clause: str,
            *,
            consume_prepared: bool = False,
        ) -> str:
            check_prep_block = prep_validate_sql if consume_prepared else ""
            del_prep_block = prep_delete_sql if consume_prepared else ""
            return f"""
BEGIN TRANSACTION;
{sha_lock_sql}
LET $lease_rows = (SELECT * FROM $lrid LIMIT 1);
LET $tx_out = IF array::len($lease_rows) > 0 THEN {{
    IF string::concat($lease_rows[0].key ?? '') != $lkey
       OR string::concat($lease_rows[0].value ?? '') != $frid_str
       OR (($lease_rows[0].owner ?? '') != '' AND string::concat($lease_rows[0].owner ?? '') != $lkey)
       OR NOT (($lease_rows[0].state ?? '') IN ['upload_reserved', 'upload_committed']) {{
        THROW "UPLOAD_LEASE_MISMATCH";
    }};
    IF ($lease_rows[0].state ?? '') == 'upload_reserved'
       AND (($lease_rows[0].finished_at ?? NONE) == NONE OR $lease_rows[0].finished_at <= time::now()) {{
        THROW "UPLOAD_LEASE_LOST";
    }};
    LET $cur = (SELECT * FROM $rid LIMIT 1);
    RETURN IF array::len($cur) == 1 THEN $cur[0] ELSE NONE END;
}} ELSE {{
    {check_prep_block}
    LET $prev_rows = (SELECT storage_key FROM $rid WHERE {where_clause} LIMIT 1);
    LET $prev_key = IF array::len($prev_rows) == 1 THEN string::concat($prev_rows[0].storage_key ?? '') ELSE '' END;
    LET $upd = (
        UPDATE $rid SET
            {update_set}
        WHERE {where_clause}
        RETURN AFTER
    );
    IF array::len($upd) == 1 {{
        {del_prep_block}
        CREATE $lrid SET
            key = $lkey,
            state = 'upload_reserved',
            value = $frid_str,
            owner = $lkey,
            started_at = time::now(),
            finished_at = $lease_until,
            version = 1,
            updated_at = time::now();
        LET $next_key = string::concat($upd[0].storage_key ?? '');
        IF $prev_key != '' AND $next_key != '' AND $prev_key != $next_key {{
            CREATE $replaced_rid SET
                key = $replaced_key,
                state = 'replaced_original_pending_unlink',
                value = $prev_key,
                details = {{
                    file_object_id: $frid_str,
                    sha256: $sha,
                    new_storage_key: $next_key,
                }},
                owner = NONE,
                started_at = time::now(),
                finished_at = NONE,
                version = 1,
                updated_at = time::now();
        }};
    }};
    RETURN IF array::len($upd) == 1 THEN $upd[0] ELSE NONE END;
}} END;
COMMIT TRANSACTION;
RETURN $tx_out;
"""

        def _run_file_reserve_tx(
            tx_sql: str, tx_params: Dict[str, Any]
        ) -> List[Dict[str, Any]]:
            assert self.backend is not None
            for _att in range(4):
                replaced_key = f"replaced_orig_{uuid4().hex}"
                merged_params = {
                    **tx_params,
                    **sha_lock_params,
                    "replaced_rid": to_record_id("system_state", replaced_key),
                    "replaced_key": replaced_key,
                    "sha": sha256,
                }
                try:
                    _ensure_guard()
                    raw = self.backend.run_transaction(tx_sql, merged_params)
                    if isinstance(raw, list):
                        return [r for r in raw if isinstance(r, dict)]
                    return []
                except SurrealTransactionError as tx_exc:
                    _reraise_lease_marker(tx_exc)
                    msg = str(tx_exc).lower()
                    if _att < 3 and any(
                        tok in msg
                        for tok in (
                            "read or write conflict",
                            "can be retried",
                            "transaction conflict",
                            "serialization",
                            "deadlock",
                        )
                    ):
                        time.sleep(0.01 * (_att + 1))
                        continue
                    raise
            return []

        def _existing_lease_reservation() -> Optional[StoredFileMetadata]:
            """Reconhece reserva já confirmada pelo lease_id (resposta perdida após commit)."""
            assert self.backend is not None
            lease_rows = self.backend.query_with_retry(
                """
                SELECT *,
                    (finished_at != NONE AND finished_at > time::now()) AS lease_active
                FROM $lrid LIMIT 1;
                """,
                {"lrid": lrid},
                idempotent=True,
            )
            if not lease_rows:
                return None
            lease_row = lease_rows[0]
            if not isinstance(lease_row, dict):
                raise VaultIntegrityError("Registro de lease de upload inválido.")
            if str(lease_row.get("key") or "") != lkey:
                raise VaultIntegrityError(
                    "Lease de upload pertence a outra operação; reserva recusada."
                )
            owner = str(lease_row.get("owner") or "")
            if owner and owner != lkey:
                raise VaultIntegrityError(
                    "Titularidade do lease de upload divergente; reserva recusada."
                )
            lease_state = str(lease_row.get("state") or "")
            if lease_state not in ("upload_reserved", "upload_committed"):
                raise UploadLeaseLostError(
                    f"Lease de upload em estado não autorizado ('{lease_state}'); reserva recusada."
                )
            if lease_state == "upload_reserved" and not bool(lease_row.get("lease_active")):
                raise UploadLeaseLostError(
                    "Lease de upload expirado; reserva não pode ser renovada/repetida sem autoridade."
                )
            frid_value = str(lease_row.get("value") or "")
            try:
                frid_existing = to_record_id("file_object", frid_value)
            except ValueError as exc:
                raise VaultIntegrityError(
                    f"Lease de upload referencia file_object inválido: {frid_value!r}."
                ) from exc
            row_existing = self.backend.get_by_id(
                str(frid_existing), table="file_object"
            )
            if not isinstance(row_existing, dict):
                raise VaultIntegrityError(
                    f"Lease de upload aponta para file_object inexistente '{frid_existing}'."
                )
            file_obj = StoredFileMetadata.model_validate(
                _normalize_from_surreal(row_existing)
            )
            if file_obj.sha256 != sha256:
                raise VaultIntegrityError(
                    "Lease de upload pertence a file_object de outro SHA-256; reserva recusada."
                )
            if (
                file_obj.quarantine_status != QuarantineStatus.APPROVED.value
                or int(file_obj.ref_count or 0) < 1
            ):
                raise UploadLeaseLostError(
                    "Reserva de upload não está mais elegível no file_object "
                    f"(status={file_obj.quarantine_status}, ref_count={file_obj.ref_count})."
                )
            target = self.storage.resolve_safe_path("originals", file_obj.storage_key)
            target_ok = (
                file_obj.storage_key in verified_set
                and target.exists()
                and target.is_file()
            )
            if not target_ok:
                if (
                    file_obj.storage_key not in corrupt_set
                    and target.exists()
                    and target.is_file()
                ):
                    raise _OriginalVerificationRequired(file_obj.storage_key)
                if not q_path.exists():
                    raise VaultIntegrityError(
                        "Arquivo original da reserva ausente/divergente e sem cópia em quarentena para reparo."
                    )
                repair_prep = _take_prepared_copy_or_raise()
                file_obj = _fenced_repair_file_object(
                    frid=frid_existing,
                    expected_key=file_obj.storage_key,
                    expected_version=int(file_obj.version or 1),
                    prep=repair_prep,
                    failure_message=(
                        "Falha ao confirmar reparo do original da reserva após resposta perdida."
                    ),
                )
            q_path.unlink(missing_ok=True)
            return file_obj

        last_conflict = "conflito concorrente de file_object"
        for _ in range(12):
            _ensure_guard()
            existing_lease = _existing_lease_reservation()
            if existing_lease is not None:
                return existing_lease
            found_rows = self.backend.query_with_retry(
                "SELECT * FROM file_object WHERE sha256 = $sha LIMIT 1;",
                {"sha": sha256},
                idempotent=True,
            )
            if found_rows and isinstance(found_rows[0], dict):
                existing = StoredFileMetadata.model_validate(_normalize_from_surreal(found_rows[0]))
                frid = to_record_id("file_object", existing.id)
                cur_ver = int(existing.version or 1)
                frid_str = str(frid)

                if existing.quarantine_status == QuarantineStatus.APPROVED.value:
                    previous_ref_count = int(existing.ref_count or 0)
                    target_existing = self.storage.resolve_safe_path(
                        "originals", existing.storage_key
                    )
                    existing_verified = (
                        existing.storage_key in verified_set
                        and target_existing.exists()
                        and target_existing.is_file()
                    )
                    approve_prep: Optional[_PreparedOriginal] = None
                    if not existing_verified:
                        if (
                            existing.storage_key not in corrupt_set
                            and target_existing.exists()
                            and target_existing.is_file()
                        ):
                            raise _OriginalVerificationRequired(existing.storage_key)
                        approve_prep = _take_prepared_copy_or_raise()
                    if approve_prep is not None:
                        approve_set = (
                            "storage_key = $nk,\n            size_bytes = $sz,\n"
                            "            mime_type = $mime,\n"
                            "            ref_count = ref_count + 1,\n"
                            "            version = (version ?? 1) + 1"
                        )
                        approve_params: Dict[str, Any] = {
                            "rid": frid,
                            "nk": approve_prep.storage_key,
                            "sz": content_size,
                            "mime": mime_type,
                            "ver": cur_ver,
                            "lrid": lrid,
                            "lkey": lkey,
                            "frid_str": frid_str,
                            "lease_until": lease_until,
                            **_prep_sql_params(approve_prep),
                        }
                    else:
                        approve_set = (
                            "ref_count = ref_count + 1,\n            version = (version ?? 1) + 1"
                        )
                        approve_params = {
                            "rid": frid,
                            "ver": cur_ver,
                            "lrid": lrid,
                            "lkey": lkey,
                            "frid_str": frid_str,
                            "lease_until": lease_until,
                        }
                    approve_sql = _lease_gate_sql(
                        approve_set,
                        "quarantine_status = 'approved'\n          AND ref_count >= 1\n          AND delete_claim_token = NONE\n          AND (version ?? 1) = $ver",
                        consume_prepared=approve_prep is not None,
                    )
                    try:
                        upd_rows = _run_file_reserve_tx(approve_sql, approve_params)
                    except (UploadLeaseLostError, VaultIntegrityError):
                        raise
                    except SurrealTransactionError as exc:
                        _reraise_lease_marker(exc)
                        if approve_prep is not None:
                            available_prepared.append(approve_prep)
                        last_conflict = "conflito transacional ao reservar file_object approved"
                        continue
                    except Exception as exc:
                        _reraise_lease_marker(exc)
                        if approve_prep is not None:
                            probe = _probe_record_by_rid(frid)
                            if not isinstance(probe, list):
                                # Resultado desconhecido: preserva ambas as cópias e a obrigação em system_state.
                                approve_prep.indeterminate = True
                                raise
                            if (
                                len(probe) == 1
                                and isinstance(probe[0], dict)
                                and str(probe[0].get("storage_key") or "")
                                == approve_prep.storage_key
                                and str(probe[0].get("quarantine_status") or "")
                                == QuarantineStatus.APPROVED.value
                                and int(probe[0].get("ref_count") or 0) >= 1
                            ):
                                approve_prep.adopted = True
                                q_path.unlink(missing_ok=True)
                                return StoredFileMetadata.model_validate(
                                    _normalize_from_surreal(probe[0])
                                )
                            available_prepared.append(approve_prep)
                        last_conflict = "conflito transacional ao reservar file_object approved"
                        continue
                    if (
                        len(upd_rows) == 1
                        and isinstance(upd_rows[0], dict)
                        and str(upd_rows[0].get("quarantine_status") or "") == QuarantineStatus.APPROVED.value
                        and int(upd_rows[0].get("version") or 0) == cur_ver + 1
                        and int(upd_rows[0].get("ref_count") or 0) == previous_ref_count + 1
                        and int(upd_rows[0].get("ref_count") or 0) >= 2
                        and upd_rows[0].get("delete_claim_token") is None
                    ):
                        if approve_prep is not None:
                            approve_prep.adopted = True
                        file_obj = StoredFileMetadata.model_validate(_normalize_from_surreal(upd_rows[0]))
                        target = self.storage.resolve_safe_path("originals", file_obj.storage_key)
                        if not target.exists() or not target.is_file():
                            if approve_prep is not None:
                                raise VaultIntegrityError(
                                    f"Original recém-promovido ausente após reserva: {file_obj.storage_key}."
                                )
                            repair_prep = _take_prepared_copy_or_raise()
                            file_obj = _fenced_repair_file_object(
                                frid=frid,
                                expected_key=file_obj.storage_key,
                                expected_version=int(file_obj.version or 1),
                                prep=repair_prep,
                                failure_message=(
                                    "Falha ao confirmar reparo transacional do original approved."
                                ),
                            )
                        q_path.unlink(missing_ok=True)
                        return file_obj
                    if approve_prep is not None:
                        available_prepared.append(approve_prep)
                    last_conflict = "UPDATE de incremento ref_count não confirmou reserva"
                    continue

                if existing.quarantine_status == QuarantineStatus.PENDING_DELETE.value:
                    pd_prep: Optional[_PreparedOriginal] = None
                    target = self.storage.resolve_safe_path("originals", existing.storage_key)
                    target_verified = (
                        existing.storage_key in verified_set
                        and target.exists()
                        and target.is_file()
                    )
                    if not target_verified:
                        if (
                            existing.storage_key not in corrupt_set
                            and target.exists()
                            and target.is_file()
                        ):
                            raise _OriginalVerificationRequired(existing.storage_key)
                        pd_prep = _take_prepared_copy_or_raise()
                    if pd_prep is not None:
                        set_clause = (
                            "storage_key = $nk,\n            size_bytes = $sz,\n"
                            "            mime_type = $mime,\n            ref_count = 1,\n"
                            "            quarantine_status = 'approved',\n"
                            "            delete_claim_token = NONE,\n"
                            "            delete_claim_expires_at = NONE,\n"
                            "            version = (version ?? 1) + 1"
                        )
                        params: Dict[str, Any] = {
                            "rid": frid,
                            "nk": pd_prep.storage_key,
                            "sz": content_size,
                            "mime": mime_type,
                            "ver": cur_ver,
                            "lrid": lrid,
                            "lkey": lkey,
                            "frid_str": frid_str,
                            "lease_until": lease_until,
                            **_prep_sql_params(pd_prep),
                        }
                    else:
                        set_clause = (
                            "ref_count = 1,\n            quarantine_status = 'approved',\n"
                            "            delete_claim_token = NONE,\n"
                            "            delete_claim_expires_at = NONE,\n"
                            "            version = (version ?? 1) + 1"
                        )
                        params = {
                            "rid": frid,
                            "ver": cur_ver,
                            "lrid": lrid,
                            "lkey": lkey,
                            "frid_str": frid_str,
                            "lease_until": lease_until,
                        }
                    pending_sql = _lease_gate_sql(
                        set_clause,
                        "quarantine_status = 'pending_delete'\n          AND ref_count = 0\n          AND delete_claim_token = NONE\n          AND (version ?? 1) = $ver",
                        consume_prepared=pd_prep is not None,
                    )
                    try:
                        upd_rows = _run_file_reserve_tx(pending_sql, params)
                    except (UploadLeaseLostError, VaultIntegrityError):
                        raise
                    except SurrealTransactionError as exc:
                        _reraise_lease_marker(exc)
                        if pd_prep is not None:
                            available_prepared.append(pd_prep)
                        last_conflict = "conflito ao recuperar registro pending_delete"
                        continue
                    except Exception as exc:
                        _reraise_lease_marker(exc)
                        if pd_prep is not None:
                            probe = _probe_record_by_rid(frid)
                            if (
                                isinstance(probe, list)
                                and len(probe) == 1
                                and isinstance(probe[0], dict)
                            ):
                                if (
                                    str(probe[0].get("quarantine_status") or "")
                                    == QuarantineStatus.APPROVED.value
                                    and int(probe[0].get("ref_count") or 0) >= 1
                                    and str(probe[0].get("storage_key") or "")
                                    == pd_prep.storage_key
                                ):
                                    pd_prep.adopted = True
                                    q_path.unlink(missing_ok=True)
                                    return StoredFileMetadata.model_validate(
                                        _normalize_from_surreal(probe[0])
                                    )
                                available_prepared.append(pd_prep)
                            elif not isinstance(probe, list):
                                # Resultado desconhecido do probe: preserva ambas as cópias e obrigação.
                                pd_prep.indeterminate = True
                                raise
                            else:
                                available_prepared.append(pd_prep)
                        last_conflict = "conflito ao recuperar registro pending_delete"
                        continue
                    if (
                        len(upd_rows) == 1
                        and isinstance(upd_rows[0], dict)
                        and str(upd_rows[0].get("quarantine_status") or "") == QuarantineStatus.APPROVED.value
                        and int(upd_rows[0].get("ref_count") or 0) == 1
                    ):
                        if pd_prep is not None:
                            pd_prep.adopted = True
                        file_obj = StoredFileMetadata.model_validate(_normalize_from_surreal(upd_rows[0]))
                        target_after = self.storage.resolve_safe_path("originals", file_obj.storage_key)
                        if not target_after.exists() or not target_after.is_file():
                            if pd_prep is not None:
                                raise VaultIntegrityError(
                                    f"Original recém-promovido ausente após reserva: {file_obj.storage_key}."
                                )
                            repair_prep = _take_prepared_copy_or_raise()
                            file_obj = _fenced_repair_file_object(
                                frid=frid,
                                expected_key=file_obj.storage_key,
                                expected_version=int(file_obj.version or 1),
                                prep=repair_prep,
                                failure_message=(
                                    "Falha ao confirmar reparo transacional do original pending_delete."
                                ),
                            )
                        q_path.unlink(missing_ok=True)
                        return file_obj
                    if pd_prep is not None:
                        available_prepared.append(pd_prep)
                    last_conflict = "conflito ao recuperar registro pending_delete"
                    continue

                if existing.quarantine_status == QuarantineStatus.DELETING.value:
                    # Nunca reutiliza storage_key sob exclusão física ativa: usa cópia com UUID único
                    # preparada e registrada fora da trava por SHA.
                    del_prep = _take_prepared_copy_or_raise()
                    del_new_key = del_prep.storage_key
                    deleting_sql = _lease_gate_sql(
                        "storage_key = $nk,\n            size_bytes = $sz,\n"
                        "            mime_type = $mime,\n            ref_count = 1,\n"
                        "            quarantine_status = 'approved',\n"
                        "            delete_claim_token = NONE,\n"
                        "            delete_claim_expires_at = NONE,\n"
                        "            version = (version ?? 1) + 1",
                        "quarantine_status = 'deleting'\n          AND (version ?? 1) = $ver",
                        consume_prepared=True,
                    )
                    try:
                        upd_rows = _run_file_reserve_tx(
                            deleting_sql,
                            {
                                "rid": frid,
                                "nk": del_new_key,
                                "sz": content_size,
                                "mime": mime_type,
                                "ver": cur_ver,
                                "lrid": lrid,
                                "lkey": lkey,
                                "frid_str": frid_str,
                                "lease_until": lease_until,
                                **_prep_sql_params(del_prep),
                            },
                        )
                    except (UploadLeaseLostError, VaultIntegrityError):
                        raise
                    except SurrealTransactionError as exc:
                        _reraise_lease_marker(exc)
                        raise
                    except Exception as exc:
                        _reraise_lease_marker(exc)
                        probe = _probe_record_by_rid(frid)
                        if isinstance(probe, list):
                            if (
                                len(probe) == 1
                                and isinstance(probe[0], dict)
                                and str(probe[0].get("storage_key") or "") == del_new_key
                                and str(probe[0].get("quarantine_status") or "")
                                == QuarantineStatus.APPROVED.value
                                and int(probe[0].get("ref_count") or 0) >= 1
                            ):
                                del_prep.adopted = True
                                q_path.unlink(missing_ok=True)
                                return StoredFileMetadata.model_validate(
                                    _normalize_from_surreal(probe[0])
                                )
                        else:
                            del_prep.indeterminate = True
                        raise
                    if (
                        len(upd_rows) == 1
                        and isinstance(upd_rows[0], dict)
                        and str(upd_rows[0].get("storage_key") or "") == del_new_key
                        and str(upd_rows[0].get("quarantine_status") or "") == QuarantineStatus.APPROVED.value
                        and int(upd_rows[0].get("ref_count") or 0) == 1
                    ):
                        del_prep.adopted = True
                        q_path.unlink(missing_ok=True)
                        return StoredFileMetadata.model_validate(_normalize_from_surreal(upd_rows[0]))
                    # Outro processo concluiu DELETE ou venceu o CAS: reutiliza cópia preparada ativa
                    available_prepared.append(del_prep)
                    last_conflict = "conflito ao substituir registro em deleting"
                    continue

                raise VaultIntegrityError(
                    f"Estado inválido de file_object durante upload: {existing.quarantine_status}"
                )

            # Nenhum registro existente para o SHA-256: usa cópia isolada preparada
            # fora da trava e executa CREATE exclusivo com consumo atômico da obrigação.
            create_prep = _take_prepared_copy_or_raise()
            new_key = create_prep.storage_key
            candidate = StoredFileMetadata(
                sha256=sha256,
                storage_key=new_key,
                size_bytes=content_size,
                mime_type=mime_type,
                ref_count=1,
                quarantine_status=QuarantineStatus.APPROVED.value,
                delete_claim_token=None,
                delete_claim_expires_at=None,
                version=1,
            )
            payload = _prepare_payload("file_object", candidate.model_dump(mode="python"))
            cand_rid = to_record_id("file_object", candidate.id)
            cand_frid_str = str(cand_rid)
            try:
                _ensure_guard()
                created_raw = self.backend.run_transaction(
                    f"""
                    BEGIN TRANSACTION;
                    {sha_lock_sql}
                    LET $lease_rows = (SELECT * FROM $lrid LIMIT 1);
                    LET $tx_out = IF array::len($lease_rows) > 0 THEN {{
                        IF string::concat($lease_rows[0].key ?? '') != $lkey
                           OR string::concat($lease_rows[0].value ?? '') != $frid_str
                           OR (($lease_rows[0].owner ?? '') != '' AND string::concat($lease_rows[0].owner ?? '') != $lkey)
                           OR NOT (($lease_rows[0].state ?? '') IN ['upload_reserved', 'upload_committed']) {{
                            THROW "UPLOAD_LEASE_MISMATCH";
                        }};
                        LET $cur = (SELECT * FROM $rid LIMIT 1);
                        RETURN IF array::len($cur) == 1 THEN $cur[0] ELSE NONE END;
                    }} ELSE {{
                        {prep_validate_sql}
                        LET $created = (CREATE $rid CONTENT $data RETURN AFTER);
                        IF array::len($created) == 1 {{
                            {prep_delete_sql}
                            CREATE $lrid SET
                                key = $lkey,
                                state = 'upload_reserved',
                                value = $frid_str,
                                owner = $lkey,
                                started_at = time::now(),
                                finished_at = $lease_until,
                                version = 1,
                                updated_at = time::now();
                        }};
                        RETURN IF array::len($created) == 1 THEN $created[0] ELSE NONE END;
                    }} END;
                    COMMIT TRANSACTION;
                    RETURN $tx_out;
                    """,
                    {
                        "rid": cand_rid,
                        "nk": new_key,
                        "data": payload,
                        "lrid": lrid,
                        "lkey": lkey,
                        "frid_str": cand_frid_str,
                        "lease_until": lease_until,
                        **_prep_sql_params(create_prep),
                        **sha_lock_params,
                    },
                )
                created = (
                    [r for r in created_raw if isinstance(r, dict)]
                    if isinstance(created_raw, list)
                    else []
                )
            except Exception as exc:
                if isinstance(exc, UploadLeaseLostError):
                    raise
                _reraise_lease_marker(exc)
                low = str(exc).lower()
                is_conflict = any(
                    marker in low
                    for marker in ("already contains", "already exists", "unique", "idx_file_object_sha", "conflict")
                )
                if isinstance(exc, SurrealTransactionError):
                    if is_conflict:
                        available_prepared.append(create_prep)
                        last_conflict = str(exc)
                        continue
                    raise
                # Falha ambígua de transporte: verifica antes de autorizar descarte ou reutilização.
                probe = _probe_record_by_rid(cand_rid)
                if isinstance(probe, list):
                    if (
                        len(probe) == 1
                        and isinstance(probe[0], dict)
                        and str(probe[0].get("sha256") or "") == sha256
                        and str(probe[0].get("storage_key") or "") == new_key
                        and int(probe[0].get("ref_count") or 0) >= 1
                    ):
                        create_prep.adopted = True
                        q_path.unlink(missing_ok=True)
                        return StoredFileMetadata.model_validate(
                            _normalize_from_surreal(probe[0])
                        )
                    if is_conflict:
                        available_prepared.append(create_prep)
                        last_conflict = str(exc)
                        continue
                    raise
                create_prep.indeterminate = True
                raise

            if (
                len(created) == 1
                and isinstance(created[0], dict)
                and str(created[0].get("sha256") or "") == sha256
                and str(created[0].get("storage_key") or "") == new_key
            ):
                create_prep.adopted = True
                q_path.unlink(missing_ok=True)
                return StoredFileMetadata.model_validate(_normalize_from_surreal(created[0]))
            probe = _probe_record_by_rid(cand_rid)
            if (
                isinstance(probe, list)
                and len(probe) == 1
                and isinstance(probe[0], dict)
                and str(probe[0].get("sha256") or "") == sha256
                and str(probe[0].get("storage_key") or "") == new_key
                and int(probe[0].get("ref_count") or 0) >= 1
            ):
                create_prep.adopted = True
                q_path.unlink(missing_ok=True)
                return StoredFileMetadata.model_validate(_normalize_from_surreal(probe[0]))
            if not isinstance(probe, list):
                create_prep.indeterminate = True
                raise RuntimeError(
                    "Resultado indeterminado ao confirmar CREATE de file_object."
                )
            available_prepared.append(create_prep)
            last_conflict = "CREATE de file_object não retornou confirmação"

        q_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Falha ao confirmar reserva persistente de arquivo após tentativas concorrentes ({last_conflict})."
        )

    def upload_document(
        self,
        *,
        actor_id: str,
        library_id: str,
        filename: str,
        content: Optional[bytes] = None,
        quarantined_file: Optional[Tuple[Path, str, int]] = None,
        title: Optional[str] = None,
        folder_id: Optional[str] = None,
        classification: Optional[DataClassification] = None,
        tags: Optional[List[str]] = None,
        existing_document_id: Optional[str] = None,
        token_scopes: Optional[Set[str]] = None,
    ) -> Tuple[Document, ScanVerdict]:
        self.prevalidate_upload(
            actor_id=actor_id,
            library_id=library_id,
            folder_id=folder_id,
            existing_document_id=existing_document_id,
            token_scopes=token_scopes,
        )

        if quarantined_file is not None:
            q_path, sha256, content_size = quarantined_file
        elif content is not None:
            q_path, sha256 = self.storage.write_quarantine_atomic(content)
            content_size = len(content)
        else:
            raise ValueError("Conteúdo ou arquivo em quarentena obrigatório para upload.")
        try:
            verdict = self.quarantine.validate_and_scan(filename=filename, file_path=q_path)
        except Exception:
            q_path.unlink(missing_ok=True)
            raise

        ext = Path(filename).suffix.lower().lstrip(".")
        if verdict.status != QuarantineStatus.APPROVED:
            # Retém arquivo em quarentena ou descarta se malicioso
            if verdict.status == QuarantineStatus.SUSPICIOUS:
                q_path.unlink(missing_ok=True)
            doc = Document(
                library_id=library_id,
                folder_id=folder_id,
                title=(title or Path(filename).stem).strip(),
                original_filename=Path(filename).name,
                format=ext,
                owner_id=actor_id,
                classification=classification,
                tags=tags or [],
                status=DocumentStatus.QUARANTINED,
                quarantine_status=verdict.status,
                quarantine_reason=verdict.reason,
            )
            self.documents[doc.id] = doc
            self.audit.record(
                action="documents.upload.quarantined",
                resource_type="document",
                resource_id=doc.id,
                outcome="denied" if verdict.status == QuarantineStatus.SUSPICIOUS else "success",
                actor_id=actor_id,
                reason=verdict.reason,
            )
            return doc, verdict

        # Deduplicação e reserva persistente coordenada por SHA-256 (FIX-02)
        lease_id = f"upload_lease_{uuid4().hex}"
        try:
            file_obj = self._reserve_or_promote_file_object(
                q_path=q_path,
                sha256=sha256,
                content_size=content_size,
                mime_type=verdict.detected_mime,
                lease_id=lease_id,
            )
        except Exception:
            q_path.unlink(missing_ok=True)
            raise

        tx_stage = "not_executed"
        persisted_confirmed = False
        doc_id_for_state: Optional[str] = None
        ver_id_for_state: Optional[str] = None
        is_version_append = bool(existing_document_id)
        try:
            now = datetime.now(timezone.utc)
            if existing_document_id:
                doc = self.documents[existing_document_id]
                doc_id_for_state = doc.id
                self._require(
                    actor_id,
                    PermissionCatalog.DOCUMENTS_MANAGE_VERSIONS,
                    self.document_node(doc.id),
                    token_scopes=token_scopes,
                )
                ver = DocumentVersion(
                    document_id=doc.id,
                    version_number=0,
                    file_object_id=file_obj.id,
                    sha256=sha256,
                    size_bytes=content_size,
                    mime_type=verdict.detected_mime,
                    created_by=actor_id,
                )
                ver_id_for_state = ver.id
                if self.backend is None:
                    tx_stage = "executing"
                    next_num = len(doc.version_ids) + 1
                    ver = ver.model_copy(update={"version_number": next_num})
                    self.versions[ver.id] = ver
                    doc.version_ids.append(ver.id)
                    doc.current_version_id = ver.id
                    doc.updated_at = now
                    self.documents[doc.id] = doc
                    tx_stage = "persisted"
                    persisted_confirmed = True
                    self._release_upload_lease(file_obj.id, lease_id)
                else:
                    self._renew_upload_lease(file_obj.id, lease_id)
                    with self._file_sha_distributed_guard(sha256):
                        tx_stage = "executing"
                        self._append_document_version_atomic(
                            self.backend,
                            document_id=doc.id,
                            version=ver,
                            now=now,
                            lease_id=lease_id,
                        )
                    tx_stage = "persisted"
                    persisted_confirmed = True
                    stored_ver = self.versions.get(ver.id)
                    if stored_ver is None:
                        raise VaultIntegrityError(
                            f"Versão '{ver.id}' não confirmada após upload atômico."
                        )
                    ver = stored_ver
                    next_num = int(ver.version_number)
                    updated_doc = self.documents.get(doc.id)
                    if updated_doc is None:
                        raise VaultIntegrityError(
                            f"Documento '{doc.id}' não confirmado após upload da versão."
                        )
                    doc = updated_doc
                    self._release_upload_lease(file_obj.id, lease_id)
            else:
                doc = Document(
                    library_id=library_id,
                    folder_id=folder_id,
                    title=(title or Path(filename).stem).strip(),
                    original_filename=Path(filename).name,
                    format=ext,
                    owner_id=actor_id,
                    classification=classification,
                    tags=tags or [],
                    status=DocumentStatus.QUEUED,
                    quarantine_status=QuarantineStatus.APPROVED,
                    quarantine_reason=verdict.reason,
                )
                ver = DocumentVersion(
                    document_id=doc.id,
                    version_number=1,
                    file_object_id=file_obj.id,
                    sha256=sha256,
                    size_bytes=content_size,
                    mime_type=verdict.detected_mime,
                    created_by=actor_id,
                )
                doc_id_for_state = doc.id
                ver_id_for_state = ver.id
                next_num = 1
                doc.version_ids = [ver.id]
                doc.current_version_id = ver.id
                doc.updated_at = now
                if self.backend is None:
                    tx_stage = "executing"
                    self.documents[doc.id] = doc
                    self.versions[ver.id] = ver
                    tx_stage = "persisted"
                    persisted_confirmed = True
                    self._release_upload_lease(file_obj.id, lease_id)
                else:
                    self._renew_upload_lease(file_obj.id, lease_id)
                    with self._file_sha_distributed_guard(sha256):
                        tx_stage = "executing"
                        self._persist_new_document_version_atomic(
                            self.backend,
                            doc=doc,
                            version=ver,
                            now=now,
                            lease_id=lease_id,
                        )
                    tx_stage = "persisted"
                    persisted_confirmed = True
                    self._release_upload_lease(file_obj.id, lease_id)
        except Exception as exc:
            def _compensate_reservation() -> bool:
                try:
                    with self._file_sha_distributed_guard(sha256):
                        return self._rollback_file_reservation(
                            file_obj.id, version_id=ver_id_for_state, lease_id=lease_id
                        )
                except Exception:
                    return False

            def _recovery_cmd() -> Optional[str]:
                if not doc_id_for_state:
                    return None
                try:
                    from open_notebook.processing.queue import upload_recovery_command

                    return upload_recovery_command(
                        document_id=str(doc_id_for_state),
                        document_version_id=ver_id_for_state,
                    )
                except Exception:
                    return None

            # 1. Transação comprovadamente não executada (falha pré-transação: RBAC, validação, LookupError).
            if tx_stage == "not_executed":
                _compensate_reservation()
                raise

            # 3 e 5. Transação confirmadamente persistida e falha de leitura/confirmação posterior ao commit.
            if persisted_confirmed:
                self._release_upload_lease(file_obj.id, lease_id)
                raise UploadPersistenceIndeterminateError(
                    "Upload persistido no repositório, mas a leitura posterior ao commit falhou; "
                    "reserva do arquivo preservada sem decrementar ref_count.",
                    document_id=str(doc_id_for_state or ""),
                    version_id=ver_id_for_state,
                    file_object_id=file_obj.id,
                    document_state="present",
                    persisted_confirmed=True,
                    recovery_command=_recovery_cmd(),
                ) from exc

            observed = "unknown"
            if doc_id_for_state and ver_id_for_state:
                observed = self._inspect_persisted_upload_state(
                    document_id=str(doc_id_for_state),
                    version_id=str(ver_id_for_state),
                    is_version_append=is_version_append,
                )

            # A primeira leitura de ausência é provisória: uma tentativa anterior
            # pode confirmar antes da compensação. Só o consumo confirmado do
            # lease, seguido de nova leitura de ausência, autoriza esse resultado.
            compensated = False
            if observed == "absent" and doc_id_for_state and ver_id_for_state:
                compensated = _compensate_reservation()
                after = self._inspect_persisted_upload_state(
                    document_id=str(doc_id_for_state),
                    version_id=str(ver_id_for_state),
                    is_version_append=is_version_append,
                )
                if after == "present":
                    observed = "present"
                elif not compensated or after != "absent":
                    observed = "unknown"

            # Preserva as exceções de domínio quando a reversão e ausência foram confirmadas.
            if (
                observed == "absent"
                and isinstance(exc, VaultIntegrityError)
                and getattr(exc, "tx_rolled_back", False)
            ):
                raise
            if observed == "present":
                self._release_upload_lease(file_obj.id, lease_id)
                detail = "Persistência do upload confirmada; retome o processamento sem reenviar o arquivo."
            elif observed == "absent":
                detail = "Ausência da versão confirmada após compensação da reserva."
            else:
                # Mantém a proteção restante para reconciliação.
                detail = "Resultado da persistência ainda indeterminado."
            raise UploadPersistenceIndeterminateError(
                detail,
                document_id=str(doc_id_for_state or ""),
                version_id=ver_id_for_state,
                file_object_id=file_obj.id,
                document_state=observed,
                persisted_confirmed=(observed == "present"),
                recovery_command=_recovery_cmd() if observed != "absent" else None,
                reservation_reconciliation_required=not compensated and observed != "present",
            ) from exc

        self.audit.record(
            action="documents.upload",
            resource_type="document",
            resource_id=doc.id,
            outcome="success",
            actor_id=actor_id,
            details={"sha256": sha256, "version": next_num},
        )
        return doc, verdict

    def resolve_document_file(
        self,
        *,
        actor_id: str,
        document_id: str,
        for_download: bool = False,
        token_scopes: Optional[Set[str]] = None,
    ) -> Tuple[Path, Document]:
        if document_id not in self.documents:
            raise KeyError("Documento não encontrado.")
        doc = self.documents[document_id]
        if doc.deleted_at is not None or doc.status == DocumentStatus.QUARANTINED:
            raise PermissionError("Documento indisponível (em quarentena ou na lixeira).")

        perm = PermissionCatalog.DOCUMENTS_DOWNLOAD if for_download else PermissionCatalog.DOCUMENTS_PREVIEW
        self._require(actor_id, perm, self.document_node(document_id), token_scopes=token_scopes)

        policy = self.effective_privacy_policy(document_id)
        if for_download and not policy.download_allowed:
            raise PermissionError("Política de privacidade do documento bloqueia downloads.")

        ver = self.versions[doc.current_version_id or ""]
        file_obj = self.file_objects_by_id[ver.file_object_id]
        self.storage.verify_original_integrity(file_obj.storage_key, file_obj.sha256)
        path = self.storage.resolve_safe_path("originals", file_obj.storage_key)
        self.audit.record(
            action="documents.download" if for_download else "documents.preview",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )
        return path, doc

    def read_document_bytes(
        self,
        *,
        actor_id: str,
        document_id: str,
        for_download: bool = False,
        token_scopes: Optional[Set[str]] = None,
    ) -> Tuple[bytes, Document]:
        path, doc = self.resolve_document_file(
            actor_id=actor_id,
            document_id=document_id,
            for_download=for_download,
            token_scopes=token_scopes,
        )
        return path.read_bytes(), doc

    def change_classification(
        self,
        *,
        actor_id: str,
        document_id: str,
        new_classification: DataClassification,
        token_scopes: Optional[Set[str]] = None,
    ) -> Document:
        doc = self.documents[document_id]
        self._require(
            actor_id,
            PermissionCatalog.DOCUMENTS_MANAGE_ACCESS,
            self.document_node(document_id),
            token_scopes=token_scopes,
        )
        old = self.effective_classification(document_id)
        now = datetime.now(timezone.utc)
        updated = self.documents.patch(
            document_id,
            {"classification": new_classification.value, "updated_at": now},
        )
        if updated is not None:
            doc = updated
        else:
            doc.classification = new_classification
            doc.updated_at = now
            self.documents[doc.id] = doc
        self.audit.record(
            action="documents.classification.change",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
            details={"old": old.value, "new": new_classification.value},
        )
        return doc

    def _resolve_user_universe(self, caller_user_ids: Optional[List[str]] = None) -> List[str]:
        """Determina no backend todos os usuários relevantes antes de avaliar expansão de acesso."""
        uids: Set[str] = set(caller_user_ids or [])
        for assn in self.pdp.assignments:
            if assn.subject_type == "user":
                uids.add(assn.subject_id)
        for rule in self.pdp.rules:
            if rule.subject_type == "user":
                uids.add(rule.subject_id)
        for grp in self.pdp.groups.values():
            uids.update(grp.member_user_ids)
        for lib in self.libraries.values():
            uids.add(lib.owner_id)
        for f in self.folders.values():
            uids.add(f.owner_id)
        for d in self.documents.values():
            uids.add(d.owner_id)
        return sorted(uid for uid in uids if uid)

    def move_document(
        self,
        *,
        actor_id: str,
        document_id: str,
        target_library_id: str,
        target_folder_id: Optional[str] = None,
        all_user_ids: Optional[List[str]] = None,
        confirm_access_expansion: bool = False,
        token_scopes: Optional[Set[str]] = None,
    ) -> Document:
        doc = self.documents.get(document_id)
        if not doc or doc.deleted_at is not None or doc.status == DocumentStatus.PENDING_DELETE:
            raise KeyError("Documento foi excluído ou não está disponível para movimentação.")
        src_node = self.document_node(document_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_MOVE, src_node, token_scopes=token_scopes)

        target_lib = self.libraries.get(target_library_id)
        if not target_lib or target_lib.deleted_at is not None:
            raise KeyError("Biblioteca de destino não encontrada.")
        if target_folder_id:
            target_folder = self.folders.get(target_folder_id)
            if not target_folder or target_folder.deleted_at is not None:
                raise KeyError("Diretório de destino não encontrado.")
            if target_folder.library_id != target_library_id:
                raise ValueError("Diretório de destino não pertence à biblioteca de destino.")
            dst_node = self.folder_node(target_folder_id)
        else:
            dst_node = self.library_node(target_library_id)

        self._require(actor_id, PermissionCatalog.DOCUMENTS_UPLOAD, dst_node, token_scopes=token_scopes)

        evaluated_users = [
            uid for uid in self._resolve_user_universe(all_user_ids) if uid != actor_id
        ]
        if evaluated_users:
            impact = self.pdp.simulate_move_impact(
                user_ids=evaluated_users, source_node=src_node, destination_node=dst_node
            )
            if impact["gained_access"] and not confirm_access_expansion:
                raise PermissionError(
                    "Movimentação amplia o acesso a outros usuários e exige confirmação explícita."
                )

        now = datetime.now(timezone.utc)
        updated = self.documents.patch(
            document_id,
            {
                "library_id": target_library_id,
                "folder_id": target_folder_id,
                "updated_at": now,
            },
            where="deleted_at = NONE",
        )
        if updated is None:
            raise KeyError("Documento foi excluído ou não está mais disponível para movimentação.")
        doc = updated
        self.audit.record(
            action="documents.move",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
            details={"target_library": target_library_id, "target_folder": target_folder_id},
        )
        return doc

    def soft_delete_document(
        self,
        *,
        actor_id: str,
        document_id: str,
        token_scopes: Optional[Set[str]] = None,
    ) -> Document:
        doc = self.documents[document_id]
        self._require(
            actor_id,
            PermissionCatalog.DOCUMENTS_DELETE,
            self.document_node(document_id),
            token_scopes=token_scopes,
        )
        now = datetime.now(timezone.utc)
        purge_at = now + timedelta(days=self.TRASH_RETENTION_DAYS)
        updated = self.documents.patch(
            document_id,
            {
                "deleted_at": now,
                "purge_after": purge_at,
                "status": DocumentStatus.TRASHED.value,
                "updated_at": now,
            },
        )
        if updated is not None:
            doc = updated
        else:
            doc.deleted_at = now
            doc.purge_after = purge_at
            doc.status = DocumentStatus.TRASHED
            self.documents[doc.id] = doc
        self.audit.record(
            action="documents.trash",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )
        return doc

    def restore_document(
        self,
        *,
        actor_id: str,
        document_id: str,
        token_scopes: Optional[Set[str]] = None,
    ) -> Document:
        doc = self.documents.get(document_id)
        if not doc:
            raise KeyError("Documento não encontrado.")
        if doc.status == DocumentStatus.PENDING_DELETE:
            raise ValueError("Documento em processo de exclusão definitiva não pode ser restaurado.")
        self._require(
            actor_id,
            PermissionCatalog.DOCUMENTS_RESTORE,
            self.document_node(document_id),
            token_scopes=token_scopes,
        )
        restored_status = (
            DocumentStatus.READY
            if doc.quarantine_status == QuarantineStatus.APPROVED
            else DocumentStatus.QUARANTINED
        )
        now = datetime.now(timezone.utc)
        updated = self.documents.patch(
            document_id,
            {
                "deleted_at": None,
                "purge_after": None,
                "status": restored_status.value,
                "updated_at": now,
            },
        )
        if updated is not None:
            doc = updated
        else:
            doc.deleted_at = None
            doc.purge_after = None
            doc.status = restored_status
            doc.updated_at = now
            self.documents[doc.id] = doc
        self.audit.record(
            action="documents.restore",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )
        return doc

    def reconcile_file_object_references(
        self, file_object_id: str, *, require_operational: bool = False
    ) -> Dict[str, Any]:
        """Reconcilia ``ref_count`` e estado de ``file_object`` a partir de versões reais.

        Protege reservas em andamento: enquanto existir lease ativo de upload em curso
        (``system_state`` com ``state = 'upload_reserved'`` não expirado) para este
        ``file_object``, não decrementa ``ref_count`` nem move o arquivo para
        ``pending_delete``. Corrige reservas excedentes apenas quando não há uploads
        ativos em voo e garante ``approved`` enquanto houver versões associadas.
        """
        if self.backend is not None:
            from open_notebook.database.state_store import (
                SurrealTransactionError,
                to_record_id,
            )

            frid = to_record_id("file_object", file_object_id)
            cur_row = self.backend.get_by_id(file_object_id, table="file_object")
            if cur_row is None and not require_operational:
                return {
                    "status": "absent",
                    "file_object_id": f"{frid}",
                    "reconciled": False,
                }
            cur_row = cur_row or {}
            # Fast-path fail-closed: nunca espera trava/transação enquanto existe lease
            # ativo deste arquivo; upload em voo permanece protegido sem bloquear a API.
            active_lease_rows = self.backend.query(
                """
                SELECT count() AS c FROM system_state
                WHERE state = 'upload_reserved'
                  AND value = string::concat($frid)
                  AND finished_at != NONE
                  AND finished_at > time::now()
                GROUP ALL;
                """,
                {"frid": frid},
            )
            try:
                active_leases_now = (
                    int(active_lease_rows[0].get("c") or 0)
                    if active_lease_rows and isinstance(active_lease_rows[0], dict)
                    else 0
                )
            except (TypeError, ValueError):
                active_leases_now = 0
            if active_leases_now > 0:
                try:
                    ref_rows = self.backend.query(
                        """
                        SELECT count() AS c FROM document_version
                        WHERE file_object_id = $frid
                           OR string::concat(file_object_id ?? '') = string::concat($frid)
                        GROUP ALL;
                        """,
                        {"frid": frid},
                    )
                    actual_refs_now = (
                        int(ref_rows[0].get("c") or 0)
                        if ref_rows and isinstance(ref_rows[0], dict)
                        else 0
                    )
                except Exception:
                    actual_refs_now = int(cur_row.get("ref_count") or 0)
                return {
                    "status": "upload_in_flight",
                    "file_object_id": str(frid),
                    "previous_ref_count": int(cur_row.get("ref_count") or 0),
                    "actual_refs": actual_refs_now,
                    "active_upload_leases": active_leases_now,
                    "quarantine_status": str(cur_row.get("quarantine_status") or ""),
                    "reconciled": False,
                }
            sha_guard = str((cur_row or {}).get("sha256") or "")
            sql = """
BEGIN TRANSACTION;
IF $require_operational {
    LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
    IF array::len($mt) != 1 OR $mt[0].state != 'normal'
       OR (array::len($bl) = 1 AND $bl[0].lock_state IN ['active', 'pending']
           AND $bl[0].expires_at > time::now()) {
        THROW "FILE_RECONCILE_BLOCKED";
    };
};
LET $cur_rows = (SELECT * FROM $frid LIMIT 1);
LET $tx_out = IF array::len($cur_rows) != 1 THEN {
    DELETE system_state WHERE state = 'upload_reserved' AND value = string::concat($frid)
      AND finished_at != NONE AND finished_at <= time::now();
    RETURN {
        status: 'absent',
        file_object_id: string::concat($frid),
        reconciled: false
    };
} ELSE {
    LET $cur = $cur_rows[0];
    LET $cur_ver = ($cur.version ?? 1);
    LET $prev_ref = ($cur.ref_count ?? 0);
    LET $prev_status = ($cur.quarantine_status ?? 'approved');
    LET $refs = (
        SELECT count() AS c FROM document_version
        WHERE file_object_id = $frid
           OR string::concat(file_object_id ?? '') = string::concat($frid)
        GROUP ALL
    );
    LET $actual = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
    LET $lease_rows = (
        SELECT count() AS c FROM system_state
        WHERE state = 'upload_reserved'
          AND value = string::concat($frid)
          AND finished_at != NONE
          AND finished_at > time::now()
        GROUP ALL
    );
    LET $active_leases = IF array::len($lease_rows) > 0 THEN ($lease_rows[0].c ?? 0) ELSE 0 END;
    RETURN IF $active_leases > 0 THEN {
        RETURN {
            status: 'upload_in_flight',
            file_object_id: string::concat($frid),
            previous_ref_count: $prev_ref,
            actual_refs: $actual,
            active_upload_leases: $active_leases,
            quarantine_status: $prev_status,
            reconciled: false
        };
    } ELSE IF $prev_status == 'deleting' THEN {
        // Preserva `deleting` enquanto um unlink antigo puder retomar: nunca converte
        // para pending_delete nem limpa o claim (evita reutilização do storage_key).
        RETURN {
            status: 'deleting_locked',
            file_object_id: string::concat($frid),
            previous_ref_count: $prev_ref,
            actual_refs: $actual,
            active_upload_leases: 0,
            quarantine_status: $prev_status,
            reconciled: false
        };
    } ELSE {
        LET $target_status = IF $actual > 0 THEN 'approved' ELSE 'pending_delete' END;
        LET $upd = (
            UPDATE $frid SET
                ref_count = $actual,
                quarantine_status = $target_status,
                delete_claim_token = NONE,
                delete_claim_expires_at = NONE,
                version = (version ?? 1) + 1
            WHERE (version ?? 1) = $cur_ver
            RETURN AFTER
        );
        IF array::len($upd) != 1 {
            THROW "FILE_RECONCILE_CONFLICT";
        };
        DELETE system_state WHERE state = 'upload_reserved' AND value = string::concat($frid)
          AND finished_at != NONE AND finished_at <= time::now();
        RETURN {
            status: 'ok',
            file_object_id: string::concat($frid),
            previous_ref_count: $prev_ref,
            actual_refs: $actual,
            active_upload_leases: 0,
            quarantine_status: $target_status,
            reconciled: ($prev_ref != $actual OR $prev_status != $target_status)
        };
    } END;
} END;
COMMIT TRANSACTION;
RETURN $tx_out;
"""
            with self._file_sha_distributed_guard(sha_guard) as guard_lease:
                sha_lock_sql = (
                    guard_lease.lock_guard_sql() if guard_lease is not None else ""
                )
                sha_lock_params = (
                    guard_lease.lock_params() if guard_lease is not None else {}
                )
                fenced_sql = sql.replace(
                    "BEGIN TRANSACTION;\n",
                    "BEGIN TRANSACTION;\n" + sha_lock_sql,
                    1,
                )
                last_exc: Optional[Exception] = None
                for attempt in range(8):
                    try:
                        if guard_lease is not None:
                            guard_lease.ensure_owned()
                        rows = self.backend.run_transaction(
                            fenced_sql,
                            {
                                "frid": frid,
                                "require_operational": require_operational,
                                **sha_lock_params,
                            },
                        )
                        if rows and isinstance(rows[0], dict):
                            return dict(rows[0])
                        raise RuntimeError(
                            f"Reconciliação de referências para '{frid}' sem retorno estruturado."
                        )
                    except SurrealTransactionError as exc:
                        if exc.has_marker("SHA_GUARD_LOCK_LOST"):
                            raise UploadLeaseLostError(
                                "Autoridade da trava distribuída por SHA-256 expirou ou foi perdida durante reconciliação."
                            ) from exc
                        last_exc = exc
                        if attempt < 7 and (
                            exc.has_marker("FILE_RECONCILE_CONFLICT")
                            or exc.has_marker("read or write conflict")
                            or exc.has_marker("can be retried")
                        ):
                            time.sleep(0.01 * (attempt + 1))
                            continue
                        raise
                raise RuntimeError(
                    f"Falha ao reconciliar referências de '{file_object_id}' após retries: {last_exc}"
                )

        with self._file_ref_lock:
            fobj = self.file_objects_by_id.get(file_object_id)
            if fobj is None:
                return {
                    "status": "absent",
                    "file_object_id": file_object_id,
                    "reconciled": False,
                }
            prev_ref = int(fobj.ref_count)
            prev_status = str(fobj.quarantine_status)
            actual = sum(
                1 for v in self.versions.values() if v.file_object_id == file_object_id
            )
            inflight = int(self._inflight_file_reservations.get(file_object_id, 0))
            if inflight > 0:
                return {
                    "status": "upload_in_flight",
                    "file_object_id": file_object_id,
                    "previous_ref_count": prev_ref,
                    "actual_refs": actual,
                    "active_upload_leases": inflight,
                    "quarantine_status": prev_status,
                    "reconciled": False,
                }
            if prev_status == QuarantineStatus.DELETING.value:
                return {
                    "status": "deleting_locked",
                    "file_object_id": file_object_id,
                    "previous_ref_count": prev_ref,
                    "actual_refs": actual,
                    "active_upload_leases": 0,
                    "quarantine_status": prev_status,
                    "reconciled": False,
                }
            target_status = (
                QuarantineStatus.APPROVED.value
                if actual > 0
                else QuarantineStatus.PENDING_DELETE.value
            )
            fobj.ref_count = actual
            fobj.quarantine_status = target_status
            fobj.delete_claim_token = None
            fobj.delete_claim_expires_at = None
            fobj.version += 1
            self.file_objects_by_id[fobj.id] = fobj
            return {
                "status": "ok",
                "file_object_id": file_object_id,
                "previous_ref_count": prev_ref,
                "actual_refs": actual,
                "active_upload_leases": 0,
                "quarantine_status": target_status,
                "reconciled": (prev_ref != actual or prev_status != target_status),
            }

    def reconcile_abandoned_upload_reservations(
        self,
        *,
        max_items: int = DEFAULT_RECONCILE_BATCH_SIZE,
        max_seconds: float = DEFAULT_RECONCILE_MAX_SECONDS,
        after_file_id: Any = _UNSET_CURSOR,
        stop_event: Optional[threading.Event] = None,
    ) -> Dict[str, Any]:
        """Reconciliador limitado por ciclo para leases expirados de uploads.

        Processa no máximo ``max_items`` objetos ordenados por ``file_id`` (e respeita
        o orçamento ``max_seconds`` entre itens), isolando falhas por objeto e mantendo
        cursor rotativo para evitar starvation de objetos posteriores ou bloqueio da
        fila do worker. Erros de integridade/autorização são registrados explicitamente.
        """
        summary: Dict[str, Any] = {
            "scanned": 0,
            "reconciled": 0,
            "in_flight": 0,
            "deleting_locked": 0,
            "absent": 0,
            "failed": 0,
            "skipped": 0,
            "errors": [],
            "blocked": False,
            "stopped_early": False,
            "exhausted": True,
            "next_cursor": None,
        }
        if self.backend is None:
            return summary

        from open_notebook.database.state_store import SurrealTransactionError

        batch_limit = max(1, int(max_items))
        time_budget = max(0.05, float(max_seconds))
        cursor: Optional[str] = (
            self._last_reconcile_cursor
            if after_file_id is _UNSET_CURSOR
            else (str(after_file_id).strip() or None)
        )
        params: Dict[str, Any] = {"lim": batch_limit + 1}
        cursor_clause = ""
        if cursor:
            cursor_clause = " AND `value` > $after"
            params["after"] = cursor

        candidates = self.backend.query(
            f"""
            SELECT `value` AS file_id FROM system_state
            WHERE state = 'upload_reserved'
              AND finished_at != NONE
              AND finished_at <= time::now(){cursor_clause}
            GROUP BY file_id
            ORDER BY file_id ASC
            LIMIT $lim;
            """,
            params,
        )
        rows = [r for r in (candidates or []) if isinstance(r, dict)]
        has_more = len(rows) > batch_limit
        page = rows[:batch_limit]

        deadline = time.monotonic() + time_budget
        last_file_id: Optional[str] = cursor
        for row in page:
            if stop_event is not None and stop_event.is_set():
                summary["stopped_early"] = True
                break
            if summary["scanned"] > 0 and time.monotonic() >= deadline:
                summary["stopped_early"] = True
                break
            file_id = str(row.get("file_id") or "").strip()
            if not file_id.startswith("file_object:"):
                if file_id:
                    last_file_id = file_id
                summary["skipped"] += 1
                continue
            summary["scanned"] += 1
            try:
                res = self.reconcile_file_object_references(
                    file_id, require_operational=True
                )
            except SurrealTransactionError as exc:
                if exc.has_marker("FILE_RECONCILE_BLOCKED"):
                    summary["blocked"] = True
                    summary["scanned"] -= 1
                    break
                if file_id:
                    last_file_id = file_id
                summary["failed"] += 1
                summary["errors"].append(
                    {
                        "file_object_id": file_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )
                logger.warning(
                    "Falha transitória ao reconciliar reserva expirada de '{}': {}",
                    file_id,
                    exc,
                )
                continue
            except (VaultIntegrityError, PermissionError) as exc:
                if file_id:
                    last_file_id = file_id
                summary["failed"] += 1
                summary["errors"].append(
                    {
                        "file_object_id": file_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )
                logger.error(
                    "Erro de integridade/autorização ao reconciliar reserva expirada de '{}': {}",
                    file_id,
                    exc,
                )
                continue
            except Exception as exc:
                if file_id:
                    last_file_id = file_id
                summary["failed"] += 1
                summary["errors"].append(
                    {
                        "file_object_id": file_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )
                logger.warning(
                    "Falha ao reconciliar reserva expirada de '{}': {}",
                    file_id,
                    exc,
                )
                continue

            if file_id:
                last_file_id = file_id
            status = str(res.get("status") or "")
            if status == "upload_in_flight":
                summary["in_flight"] += 1
            elif status == "deleting_locked":
                summary["deleting_locked"] += 1
            elif status == "absent":
                summary["absent"] += 1
            elif res.get("reconciled"):
                summary["reconciled"] += 1

        if summary["blocked"]:
            summary["exhausted"] = False
            summary["next_cursor"] = last_file_id
        elif summary["stopped_early"] or has_more:
            summary["exhausted"] = False
            summary["next_cursor"] = last_file_id
        else:
            summary["exhausted"] = True
            summary["next_cursor"] = None

        if after_file_id is _UNSET_CURSOR:
            self._last_reconcile_cursor = summary["next_cursor"]
        return summary

    def reconcile_pending_file_unlinks(
        self,
        *,
        max_items: int = DEFAULT_RECONCILE_BATCH_SIZE,
        max_seconds: float = DEFAULT_RECONCILE_MAX_SECONDS,
        lease_seconds: int = 60,
        after_cursor: Any = _UNSET_CURSOR,
        stop_event: Optional[threading.Event] = None,
        require_operational: bool = True,
    ) -> Dict[str, Any]:
        """Reconciliador periódico limitado para obrigações de limpeza física do Vault (CR37-F12-04).

        Processa de forma paginada, cooperativa e sem starvation:
        - originais substituídos (`replaced_original_pending_unlink` / `replaced_original_deleting` expirado);
        - cópias preparadas não adotadas ou expiradas (`prepared_original_*`);
        - registros `file_object` com `ref_count = 0` em `pending_delete` ou `deleting` expirado.

        Isola falhas de E/S (`OSError`) por item preservando a obrigação para nova tentativa,
        respeita `stop_event`, orçamento temporal cooperativo e barreiras operacionais
        (`backup quiesce` e `maintenance`). No modo `backend=None`, opera apenas sobre o
        estado em memória do processo atual (sem durabilidade após reinício).
        """
        summary: Dict[str, Any] = {
            "scanned": 0,
            "removed": 0,
            "skipped": 0,
            "failed": 0,
            "errors": [],
            "blocked": False,
            "stopped_early": False,
            "exhausted": True,
            "next_cursor": None,
        }
        batch_limit = max(1, int(max_items))
        time_budget = max(0.05, float(max_seconds))
        deadline = time.monotonic() + time_budget
        raw_cursor: Optional[str] = (
            self._last_unlink_reconcile_cursor
            if after_cursor is _UNSET_CURSOR
            else (None if after_cursor is None else (str(after_cursor).strip() or None))
        )
        if raw_cursor is None:
            start_phase = "s"
            s_after: Optional[str] = None
            f_after: Optional[str] = None
        elif raw_cursor.startswith("s:"):
            start_phase = "s"
            s_after = raw_cursor[2:] or None
            f_after = None
        elif raw_cursor.startswith("f:"):
            start_phase = "f"
            s_after = None
            f_after = raw_cursor[2:] or None
        else:
            start_phase = "s"
            s_after = raw_cursor
            f_after = None

        last_cursor: Optional[str] = raw_cursor
        has_more = False

        if self.backend is None:
            if self._is_in_memory_backup_quiesce_active():
                summary["blocked"] = True
                summary["exhausted"] = False
                summary["next_cursor"] = last_cursor
                if after_cursor is _UNSET_CURSOR:
                    self._last_unlink_reconcile_cursor = summary["next_cursor"]
                return summary
            now = datetime.now(timezone.utc)
            run_f = start_phase == "f"
            if start_phase == "s":
                with self._file_ref_lock:
                    rep_keys = sorted(
                        k
                        for k in self._pending_replaced_unlinks
                        if s_after is None or k > s_after
                    )
                s_has_more = len(rep_keys) > batch_limit
                for rep_key in rep_keys[:batch_limit]:
                    if stop_event is not None and stop_event.is_set():
                        summary["stopped_early"] = True
                        break
                    if summary["scanned"] > 0 and time.monotonic() >= deadline:
                        summary["stopped_early"] = True
                        break
                    item_cursor = f"s:{rep_key}"
                    summary["scanned"] += 1
                    claimed_rep = False
                    still_ref = False
                    blocked_by_quiesce = False
                    with self._file_ref_lock:
                        if self._is_in_memory_backup_quiesce_active():
                            blocked_by_quiesce = True
                        elif rep_key in self._pending_replaced_unlinks and rep_key not in self._in_flight_replaced_unlinks:
                            still_ref = any(
                                obj.storage_key == rep_key
                                for obj in self.file_objects_by_id.values()
                            )
                            if not still_ref:
                                self._in_flight_replaced_unlinks.add(rep_key)
                                self._inflight_physical_ops += 1
                                claimed_rep = True
                    if blocked_by_quiesce:
                        summary["blocked"] = True
                        summary["scanned"] -= 1
                        break
                    if still_ref:
                        self.audit.record(
                            action="vault.cleanup.replaced_still_referenced",
                            resource_type="file_object",
                            resource_id=rep_key,
                            outcome="denied",
                            reason=f"Cópia '{rep_key}' ainda referenciada em file_object; unlink recusado.",
                        )
                        last_cursor = item_cursor
                        summary["skipped"] += 1
                        continue
                    if not claimed_rep:
                        last_cursor = item_cursor
                        summary["skipped"] += 1
                        continue
                    try:
                        if self.storage.delete_original_if_unreferenced(rep_key, 0):
                            summary["removed"] += 1
                        else:
                            summary["skipped"] += 1
                        with self._file_ref_lock:
                            self._pending_replaced_unlinks.discard(rep_key)
                        last_cursor = item_cursor
                    except Exception as exc:
                        self.audit.record(
                            action="vault.cleanup.unlink_failed",
                            resource_type="file_object",
                            resource_id=rep_key,
                            outcome="denied",
                            reason=f"Falha ao remover cópia substituída '{rep_key}': {exc}",
                        )
                        last_cursor = item_cursor
                        summary["failed"] += 1
                        summary["errors"].append(
                            {
                                "obligation_id": rep_key,
                                "kind": "replaced_original",
                                "error_type": type(exc).__name__,
                                "error": str(exc),
                            }
                        )
                    finally:
                        with self._file_ref_lock:
                            self._in_flight_replaced_unlinks.discard(rep_key)
                            self._inflight_physical_ops = max(
                                0, self._inflight_physical_ops - 1
                            )
                if summary["blocked"] or summary["stopped_early"] or s_has_more:
                    has_more = True
                else:
                    rem = batch_limit - int(summary["scanned"])
                    if rem > 0 and not (
                        summary["scanned"] > 0 and time.monotonic() >= deadline
                    ):
                        run_f = True
                    else:
                        with self._file_ref_lock:
                            referenced_ids = {
                                v.file_object_id for v in self.versions.values()
                            }
                            any_f = any(
                                int(fo.ref_count) == 0
                                and fo.id not in referenced_ids
                                and (
                                    (
                                        fo.quarantine_status
                                        == QuarantineStatus.PENDING_DELETE.value
                                        and fo.delete_claim_token is None
                                    )
                                    or (
                                        fo.quarantine_status
                                        == QuarantineStatus.DELETING.value
                                        and fo.delete_claim_expires_at is not None
                                        and fo.delete_claim_expires_at <= now
                                    )
                                )
                                for fo in self.file_objects_by_id.values()
                            )
                        if any_f:
                            has_more = True
                            last_cursor = "f:"

            if run_f and not summary["blocked"] and not summary["stopped_early"]:
                f_limit = max(1, batch_limit - int(summary["scanned"]))
                with self._file_ref_lock:
                    referenced_ids = {v.file_object_id for v in self.versions.values()}
                    f_cands: List[Tuple[str, str]] = sorted(
                        (
                            (fo.sha256, fo.id)
                            for fo in self.file_objects_by_id.values()
                            if (f_after is None or fo.sha256 > f_after)
                            and int(fo.ref_count) == 0
                            and fo.id not in referenced_ids
                            and (
                                (
                                    fo.quarantine_status
                                    == QuarantineStatus.PENDING_DELETE.value
                                    and fo.delete_claim_token is None
                                )
                                or (
                                    fo.quarantine_status
                                    == QuarantineStatus.DELETING.value
                                    and fo.delete_claim_expires_at is not None
                                    and fo.delete_claim_expires_at <= now
                                )
                            )
                        ),
                        key=lambda item: item[0],
                    )
                f_has_more = len(f_cands) > f_limit
                for cand_sha, cand_id in f_cands[:f_limit]:
                    if stop_event is not None and stop_event.is_set():
                        summary["stopped_early"] = True
                        break
                    if summary["scanned"] > 0 and time.monotonic() >= deadline:
                        summary["stopped_early"] = True
                        break
                    item_cursor = f"f:{cand_sha}"
                    summary["scanned"] += 1
                    claimed_item: Optional[Tuple[str, str, str, str]] = None
                    blocked_by_quiesce = False
                    with self._file_ref_lock:
                        if self._is_in_memory_backup_quiesce_active():
                            blocked_by_quiesce = True
                        else:
                            cur = self.file_objects_by_id.get(cand_id)
                            referenced_now = {
                                v.file_object_id for v in self.versions.values()
                            }
                            if (
                                cur is not None
                                and int(cur.ref_count) == 0
                                and cur.id not in referenced_now
                                and (
                                    (
                                        cur.quarantine_status
                                        == QuarantineStatus.PENDING_DELETE.value
                                        and cur.delete_claim_token is None
                                    )
                                    or (
                                        cur.quarantine_status
                                        == QuarantineStatus.DELETING.value
                                        and cur.delete_claim_expires_at is not None
                                        and cur.delete_claim_expires_at <= now
                                    )
                                )
                            ):
                                claim_tok = f"del:{uuid4().hex}"
                                captured_id = cur.id
                                captured_sha = cur.sha256
                                captured_key = cur.storage_key
                                cur.quarantine_status = QuarantineStatus.DELETING.value
                                cur.delete_claim_token = claim_tok
                                cur.delete_claim_expires_at = now + timedelta(
                                    seconds=max(5, int(lease_seconds))
                                )
                                cur.version += 1
                                self.file_objects_by_id[captured_id] = cur
                                self.file_objects_by_sha[captured_sha] = cur
                                self._inflight_physical_ops += 1
                                claimed_item = (
                                    captured_id,
                                    captured_sha,
                                    captured_key,
                                    claim_tok,
                                )
                    if blocked_by_quiesce:
                        summary["blocked"] = True
                        summary["scanned"] -= 1
                        break
                    if claimed_item is None:
                        last_cursor = item_cursor
                        summary["skipped"] += 1
                        continue
                    f_id, f_sha, f_key, ctok = claimed_item
                    try:
                        self.storage.delete_original_if_unreferenced(f_key, 0)
                    except Exception as exc:
                        with self._file_ref_lock:
                            cur_err = self.file_objects_by_id.get(f_id)
                            if (
                                cur_err is not None
                                and cur_err.delete_claim_token == ctok
                                and cur_err.quarantine_status
                                == QuarantineStatus.DELETING.value
                                and cur_err.storage_key == f_key
                            ):
                                cur_err.quarantine_status = (
                                    QuarantineStatus.PENDING_DELETE.value
                                )
                                cur_err.delete_claim_token = None
                                cur_err.delete_claim_expires_at = None
                                cur_err.version += 1
                                self.file_objects_by_id[f_id] = cur_err
                                self.file_objects_by_sha[f_sha] = cur_err
                            self._inflight_physical_ops = max(
                                0, self._inflight_physical_ops - 1
                            )
                        self.audit.record(
                            action="vault.cleanup.unlink_failed",
                            resource_type="file_object",
                            resource_id=f_id,
                            outcome="denied",
                            reason=f"Falha ao remover arquivo físico '{f_key}': {exc}",
                        )
                        last_cursor = item_cursor
                        summary["failed"] += 1
                        summary["errors"].append(
                            {
                                "obligation_id": f_id,
                                "kind": "file_object",
                                "error_type": type(exc).__name__,
                                "error": str(exc),
                            }
                        )
                        continue
                    with self._file_ref_lock:
                        cur_ok = self.file_objects_by_id.get(f_id)
                        if (
                            cur_ok is not None
                            and cur_ok.quarantine_status
                            == QuarantineStatus.DELETING.value
                            and cur_ok.delete_claim_token == ctok
                            and cur_ok.storage_key == f_key
                            and int(cur_ok.ref_count) == 0
                        ):
                            self.file_objects_by_id.pop(f_id, None)
                            if self.file_objects_by_sha.get(f_sha) is cur_ok:
                                self.file_objects_by_sha.pop(f_sha, None)
                        self._inflight_physical_ops = max(
                            0, self._inflight_physical_ops - 1
                        )
                    last_cursor = item_cursor
                    summary["removed"] += 1
                if summary["blocked"] or summary["stopped_early"] or f_has_more:
                    has_more = True

            if summary["blocked"] or summary["stopped_early"] or has_more:
                summary["exhausted"] = False
                summary["next_cursor"] = last_cursor
            else:
                summary["exhausted"] = True
                summary["next_cursor"] = None
            if after_cursor is _UNSET_CURSOR:
                self._last_unlink_reconcile_cursor = summary["next_cursor"]
            return summary

        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _normalize_from_surreal,
        )

        if require_operational:
            try:
                gate_rows = self.backend.query(
                    """
                    RETURN {
                        mt: (SELECT state FROM system_state:maintenance LIMIT 1),
                        bl: (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1),
                        now: time::now()
                    };
                    """
                )
                if isinstance(gate_rows, list) and len(gate_rows) == 1 and isinstance(
                    gate_rows[0], dict
                ):
                    g = _normalize_from_surreal(gate_rows[0])
                    mt_list = g.get("mt") if isinstance(g.get("mt"), list) else []
                    bl_list = g.get("bl") if isinstance(g.get("bl"), list) else []
                    mt_ok = (
                        len(mt_list) == 1
                        and isinstance(mt_list[0], dict)
                        and str(mt_list[0].get("state") or "") == "normal"
                    )
                    bl_active = False
                    if len(bl_list) == 1 and isinstance(bl_list[0], dict):
                        bl_state = str(bl_list[0].get("lock_state") or "")
                        if bl_state in ("active", "pending"):
                            active_chk = self.backend.query(
                                "SELECT id FROM backup_lock:singleton WHERE lock_state IN ['active', 'pending'] AND expires_at > time::now() LIMIT 1;"
                            )
                            bl_active = bool(active_chk)
                    if not mt_ok or bl_active:
                        summary["blocked"] = True
                        summary["exhausted"] = False
                        summary["next_cursor"] = last_cursor
                        if after_cursor is _UNSET_CURSOR:
                            self._last_unlink_reconcile_cursor = summary["next_cursor"]
                        return summary
            except Exception:
                pass

        run_f_surreal = start_phase == "f"
        if start_phase == "s":
            s_params: Dict[str, Any] = {"lim": batch_limit + 1}
            s_cursor_clause = ""
            if s_after:
                s_cursor_clause = " AND key > $after"
                s_params["after"] = s_after
            s_candidates = self.backend.query(
                f"""
                SELECT * FROM system_state
                WHERE (
                    (
                        state IN ['replaced_original_pending_unlink', 'prepared_original_pending_unlink']
                        AND owner = NONE
                    )
                    OR (
                        state IN [
                            'replaced_original_deleting',
                            'prepared_original_active',
                            'prepared_original_deleting'
                        ]
                        AND finished_at != NONE
                        AND finished_at <= time::now()
                    )
                ){s_cursor_clause}
                ORDER BY key ASC
                LIMIT $lim;
                """,
                s_params,
            )
            s_rows = [
                _normalize_from_surreal(r)
                for r in (s_candidates or [])
                if isinstance(r, dict)
            ]
            s_has_more = len(s_rows) > batch_limit
            for row in s_rows[:batch_limit]:
                if stop_event is not None and stop_event.is_set():
                    summary["stopped_early"] = True
                    break
                if summary["scanned"] > 0 and time.monotonic() >= deadline:
                    summary["stopped_early"] = True
                    break
                rec_key = str(
                    row.get("key") or str(row.get("id") or "").split(":", 1)[-1]
                ).strip()
                if not rec_key:
                    summary["skipped"] += 1
                    continue
                st_name = str(row.get("state") or "")
                item_cursor = f"s:{rec_key}"
                summary["scanned"] += 1
                try:
                    if st_name.startswith("replaced_original_"):
                        res_cnt = self._cleanup_single_replaced_original_surreal(
                            row=row,
                            lease_seconds=lease_seconds,
                            raise_on_unlink_error=True,
                            require_operational=require_operational,
                        )
                    else:
                        res_cnt = self._cleanup_single_prepared_original_surreal(
                            row=row,
                            lease_seconds=lease_seconds,
                            raise_on_unlink_error=True,
                            require_operational=require_operational,
                        )
                except SurrealTransactionError as exc:
                    if exc.has_marker("FILE_CLEANUP_BLOCKED"):
                        summary["blocked"] = True
                        summary["scanned"] -= 1
                        break
                    last_cursor = item_cursor
                    summary["failed"] += 1
                    summary["errors"].append(
                        {
                            "obligation_id": rec_key,
                            "kind": st_name,
                            "error_type": type(exc).__name__,
                            "error": str(exc),
                        }
                    )
                    logger.warning(
                        "Falha transacional ao limpar obrigação '{}': {}",
                        rec_key,
                        exc,
                    )
                    continue
                except Exception as exc:
                    last_cursor = item_cursor
                    summary["failed"] += 1
                    summary["errors"].append(
                        {
                            "obligation_id": rec_key,
                            "kind": st_name,
                            "error_type": type(exc).__name__,
                            "error": str(exc),
                        }
                    )
                    logger.warning(
                        "Falha isolada ao limpar obrigação '{}': {}",
                        rec_key,
                        exc,
                    )
                    continue

                last_cursor = item_cursor
                if res_cnt > 0:
                    summary["removed"] += res_cnt
                else:
                    summary["skipped"] += 1

            if summary["blocked"] or summary["stopped_early"] or s_has_more:
                has_more = True
            else:
                rem = batch_limit - int(summary["scanned"])
                if rem > 0 and not (
                    summary["scanned"] > 0 and time.monotonic() >= deadline
                ):
                    run_f_surreal = True
                else:
                    f_peek = self.backend.query(
                        """
                        SELECT sha256 FROM file_object
                        WHERE ref_count = 0
                          AND (
                            (quarantine_status = 'pending_delete' AND delete_claim_token = NONE)
                            OR (
                                quarantine_status = 'deleting'
                                AND delete_claim_expires_at != NONE
                                AND delete_claim_expires_at <= time::now()
                            )
                          )
                        ORDER BY sha256 ASC
                        LIMIT 1;
                        """
                    )
                    if f_peek:
                        has_more = True
                        last_cursor = "f:"

        if (
            run_f_surreal
            and not summary["blocked"]
            and not summary["stopped_early"]
        ):
            f_limit = max(1, batch_limit - int(summary["scanned"]))
            f_params: Dict[str, Any] = {"lim": f_limit + 1}
            f_cursor_clause = ""
            if f_after:
                f_cursor_clause = " AND sha256 > $after"
                f_params["after"] = f_after
            f_candidates = self.backend.query(
                f"""
                SELECT * FROM file_object
                WHERE ref_count = 0
                  AND (
                    (quarantine_status = 'pending_delete' AND delete_claim_token = NONE)
                    OR (
                        quarantine_status = 'deleting'
                        AND delete_claim_expires_at != NONE
                        AND delete_claim_expires_at <= time::now()
                    )
                  ){f_cursor_clause}
                ORDER BY sha256 ASC
                LIMIT $lim;
                """,
                f_params,
            )
            f_rows = [
                _normalize_from_surreal(r)
                for r in (f_candidates or [])
                if isinstance(r, dict)
            ]
            f_has_more = len(f_rows) > f_limit
            for raw_f in f_rows[:f_limit]:
                if stop_event is not None and stop_event.is_set():
                    summary["stopped_early"] = True
                    break
                if summary["scanned"] > 0 and time.monotonic() >= deadline:
                    summary["stopped_early"] = True
                    break
                fobj = StoredFileMetadata.model_validate(raw_f)
                item_cursor = f"f:{fobj.sha256}"
                summary["scanned"] += 1
                try:
                    res_cnt = self._cleanup_single_pending_unlink_surreal(
                        fobj=fobj,
                        lease_seconds=lease_seconds,
                        raise_on_unlink_error=True,
                        require_operational=require_operational,
                    )
                except SurrealTransactionError as exc:
                    if exc.has_marker("FILE_CLEANUP_BLOCKED"):
                        summary["blocked"] = True
                        summary["scanned"] -= 1
                        break
                    last_cursor = item_cursor
                    summary["failed"] += 1
                    summary["errors"].append(
                        {
                            "obligation_id": fobj.id,
                            "kind": "file_object",
                            "error_type": type(exc).__name__,
                            "error": str(exc),
                        }
                    )
                    logger.warning(
                        "Falha transacional ao limpar file_object '{}': {}",
                        fobj.id,
                        exc,
                    )
                    continue
                except Exception as exc:
                    last_cursor = item_cursor
                    summary["failed"] += 1
                    summary["errors"].append(
                        {
                            "obligation_id": fobj.id,
                            "kind": "file_object",
                            "error_type": type(exc).__name__,
                            "error": str(exc),
                        }
                    )
                    logger.warning(
                        "Falha isolada ao limpar file_object '{}': {}",
                        fobj.id,
                        exc,
                    )
                    continue

                last_cursor = item_cursor
                if res_cnt > 0:
                    summary["removed"] += res_cnt
                else:
                    summary["skipped"] += 1

            if summary["blocked"] or summary["stopped_early"] or f_has_more:
                has_more = True

        if summary["blocked"]:
            summary["exhausted"] = False
            summary["next_cursor"] = last_cursor
        elif summary["stopped_early"] or has_more:
            summary["exhausted"] = False
            summary["next_cursor"] = last_cursor
        else:
            summary["exhausted"] = True
            summary["next_cursor"] = None

        if after_cursor is _UNSET_CURSOR:
            self._last_unlink_reconcile_cursor = summary["next_cursor"]
        return summary

    def cleanup_pending_unlinks(
        self,
        *,
        lease_seconds: int = 60,
        raise_on_unlink_error: bool = False,
        target_file_object_ids: Optional[Set[str]] = None,
    ) -> int:
        """Executa limpeza física sob reivindicação exclusiva persistente (`deleting` e originais substituídos).

        Quando ``target_file_object_ids`` é informado (ex.: limpeza estrita ao final de
        ``purge_document``), restringe a execução exclusivamente aos ``file_object`` do
        documento excluído, impedindo que falhas de E/S de outros documentos ou de
        marcadores globais interrompam a operação corrente.
        """
        removed = 0
        if target_file_object_ids is not None and not target_file_object_ids:
            return 0
        if self.backend is not None:
            from open_notebook.database.state_store import (
                _normalize_from_surreal,
                to_record_id,
            )

            try:
                if target_file_object_ids is not None:
                    target_rids = [
                        to_record_id("file_object", fid)
                        for fid in sorted(target_file_object_ids)
                        if str(fid).strip()
                    ]
                    if not target_rids:
                        return 0
                    candidates = self.backend.query(
                        """
                        SELECT * FROM file_object
                        WHERE id IN $target_rids
                          AND quarantine_status IN ['pending_delete', 'deleting']
                          AND ref_count = 0;
                        """,
                        {"target_rids": target_rids},
                    )
                else:
                    candidates = self.backend.query(
                        """
                        SELECT * FROM file_object
                        WHERE quarantine_status IN ['pending_delete', 'deleting']
                          AND ref_count = 0;
                        """
                    )
            except Exception:
                if raise_on_unlink_error and target_file_object_ids is not None:
                    raise
                return 0

            for raw_row in candidates or []:
                if not isinstance(raw_row, dict):
                    continue
                fobj = StoredFileMetadata.model_validate(_normalize_from_surreal(raw_row))
                removed += self._cleanup_single_pending_unlink_surreal(
                    fobj=fobj,
                    lease_seconds=lease_seconds,
                    raise_on_unlink_error=raise_on_unlink_error,
                )

            if target_file_object_ids is not None:
                return removed

            try:
                replaced_rows = self.backend.query(
                    """
                    SELECT * FROM system_state
                    WHERE state IN ['replaced_original_pending_unlink', 'replaced_original_deleting'];
                    """
                )
            except Exception:
                return removed

            for raw_rep in replaced_rows or []:
                if not isinstance(raw_rep, dict):
                    continue
                # Limpeza de originais substituídos é sempre oportunista/recuperável:
                # falhas são auditadas e preservadas em last_error sem abortar o lote.
                removed += self._cleanup_single_replaced_original_surreal(
                    row=_normalize_from_surreal(raw_rep),
                    lease_seconds=lease_seconds,
                    raise_on_unlink_error=False,
                )

            try:
                prepared_rows = self.backend.query(
                    """
                    SELECT * FROM system_state
                    WHERE state = 'prepared_original_pending_unlink'
                       OR (
                            state IN ['prepared_original_active', 'prepared_original_deleting']
                            AND finished_at != NONE
                            AND finished_at <= time::now()
                       );
                    """
                )
            except Exception:
                return removed

            for raw_prep in prepared_rows or []:
                if not isinstance(raw_prep, dict):
                    continue
                removed += self._cleanup_single_prepared_original_surreal(
                    row=_normalize_from_surreal(raw_prep),
                    lease_seconds=lease_seconds,
                )
            return removed

        scoped_ids = (
            {str(fid) for fid in target_file_object_ids if str(fid).strip()}
            if target_file_object_ids is not None
            else None
        )
        now = datetime.now(timezone.utc)
        while True:
            claimed: Optional[Tuple[str, str, str, str]] = None
            blocked_by_quiesce = False
            with self._file_ref_lock:
                if self._is_in_memory_backup_quiesce_active():
                    blocked_by_quiesce = True
                else:
                    referenced_ids = {v.file_object_id for v in self.versions.values()}
                    for fobj in list(self.file_objects_by_id.values()):
                        if scoped_ids is not None and fobj.id not in scoped_ids:
                            continue
                        if int(fobj.ref_count) > 0 or fobj.id in referenced_ids:
                            continue
                        can_claim = (
                            fobj.quarantine_status == QuarantineStatus.PENDING_DELETE.value
                            and fobj.delete_claim_token is None
                        ) or (
                            fobj.quarantine_status == QuarantineStatus.DELETING.value
                            and fobj.delete_claim_expires_at is not None
                            and fobj.delete_claim_expires_at <= now
                        )
                        if not can_claim:
                            continue
                        claim_token = f"del:{uuid4().hex}"
                        fobj.quarantine_status = QuarantineStatus.DELETING.value
                        fobj.delete_claim_token = claim_token
                        fobj.delete_claim_expires_at = now + timedelta(seconds=max(5, int(lease_seconds)))
                        fobj.version += 1
                        self.file_objects_by_id[fobj.id] = fobj
                        self.file_objects_by_sha[fobj.sha256] = fobj
                        self._inflight_physical_ops += 1
                        claimed = (fobj.id, fobj.sha256, fobj.storage_key, claim_token)
                        break
            if blocked_by_quiesce:
                if raise_on_unlink_error:
                    raise RuntimeError(
                        "Exclusão física bloqueada durante quiesce de backup ativo."
                    )
                break
            if claimed is None:
                break
            f_id, f_sha, f_key, ctok = claimed
            try:
                self.storage.delete_original_if_unreferenced(f_key, 0)
            except Exception as exc:
                with self._file_ref_lock:
                    cur = self.file_objects_by_id.get(f_id)
                    if (
                        cur
                        and cur.delete_claim_token == ctok
                        and cur.quarantine_status == QuarantineStatus.DELETING.value
                        and cur.storage_key == f_key
                    ):
                        cur.quarantine_status = QuarantineStatus.PENDING_DELETE.value
                        cur.delete_claim_token = None
                        cur.delete_claim_expires_at = None
                        cur.version += 1
                        self.file_objects_by_id[f_id] = cur
                        self.file_objects_by_sha[f_sha] = cur
                    self._inflight_physical_ops = max(0, self._inflight_physical_ops - 1)
                self.audit.record(
                    action="vault.cleanup.unlink_failed",
                    resource_type="file_object",
                    resource_id=f_id,
                    outcome="denied",
                    reason=f"Falha ao remover arquivo físico '{f_key}': {exc}",
                )
                if raise_on_unlink_error:
                    raise
                break
            with self._file_ref_lock:
                cur = self.file_objects_by_id.get(f_id)
                if (
                    cur
                    and cur.quarantine_status == QuarantineStatus.DELETING.value
                    and cur.delete_claim_token == ctok
                    and cur.storage_key == f_key
                    and int(cur.ref_count) == 0
                ):
                    self.file_objects_by_id.pop(f_id, None)
                    if self.file_objects_by_sha.get(f_sha) is cur:
                        self.file_objects_by_sha.pop(f_sha, None)
                self._inflight_physical_ops = max(0, self._inflight_physical_ops - 1)
            removed += 1

        if scoped_ids is not None:
            return removed

        for rep_key in list(self._pending_replaced_unlinks):
            claimed_rep = False
            still_ref = False
            blocked_by_quiesce = False
            with self._file_ref_lock:
                if self._is_in_memory_backup_quiesce_active():
                    blocked_by_quiesce = True
                elif rep_key in self._pending_replaced_unlinks and rep_key not in self._in_flight_replaced_unlinks:
                    still_ref = any(
                        obj.storage_key == rep_key
                        for obj in self.file_objects_by_id.values()
                    )
                    if not still_ref:
                        self._in_flight_replaced_unlinks.add(rep_key)
                        self._inflight_physical_ops += 1
                        claimed_rep = True
            if blocked_by_quiesce:
                break
            if still_ref:
                self.audit.record(
                    action="vault.cleanup.replaced_still_referenced",
                    resource_type="file_object",
                    resource_id=rep_key,
                    outcome="denied",
                    reason=f"Cópia '{rep_key}' ainda referenciada em file_object; unlink recusado.",
                )
                continue
            if not claimed_rep:
                continue
            try:
                if self.storage.delete_original_if_unreferenced(rep_key, 0):
                    removed += 1
                with self._file_ref_lock:
                    self._pending_replaced_unlinks.discard(rep_key)
            except Exception as exc:
                self.audit.record(
                    action="vault.cleanup.unlink_failed",
                    resource_type="file_object",
                    resource_id=rep_key,
                    outcome="denied",
                    reason=f"Falha ao remover cópia substituída '{rep_key}': {exc}",
                )
                continue
            finally:
                with self._file_ref_lock:
                    self._in_flight_replaced_unlinks.discard(rep_key)
                    self._inflight_physical_ops = max(0, self._inflight_physical_ops - 1)
        return removed

    def _cleanup_single_pending_unlink_surreal(
        self,
        *,
        fobj: StoredFileMetadata,
        lease_seconds: int,
        raise_on_unlink_error: bool,
        require_operational: bool = False,
    ) -> int:
        """Executa claim e remoção física individual protegida por trava CAS distribuída por SHA-256."""
        assert self.backend is not None
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            to_record_id,
        )

        frid = to_record_id("file_object", fobj.id)
        clean_fobj_id = "".join(
            ch for ch in str(fobj.id) if ch.isalnum() or ch == "_"
        )[:52]
        os_lock_key = (
            f"phys_fobj_{clean_fobj_id}"
            if clean_fobj_id
            else ""
        )
        claim_token = f"del:{uuid4().hex}"
        op_key = f"phys_unlink_{claim_token.replace(':', '_')}"
        if not os_lock_key:
            os_lock_key = op_key
        op_rid = to_record_id("system_state", op_key)
        effective_lease = max(5, int(lease_seconds))
        lease_until = datetime.now(timezone.utc) + timedelta(seconds=effective_lease)
        claim_local_deadline = time.monotonic() + float(effective_lease)
        op_guard_sql = """
                    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                    IF array::len($bl) = 1
                       AND $bl[0].lock_state IN ['active', 'pending']
                       AND $bl[0].expires_at > time::now() {
                        THROW "FILE_CLEANUP_BLOCKED";
                    };
                    IF $require_operational {
                        LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
                        IF array::len($mt) != 1 OR $mt[0].state != 'normal' {
                            THROW "FILE_CLEANUP_BLOCKED";
                        };
                    };
"""

        unlink_os_lock_cm = (
            self.storage.try_acquire_prepared_write_lock(os_lock_key, blocking=False)
            if hasattr(self.storage, "try_acquire_prepared_write_lock")
            else nullcontext()
        )
        db_deleted = False
        try:
            with unlink_os_lock_cm:
                with self._file_sha_distributed_guard(fobj.sha256) as guard_lease:
                    sha_lock_sql = (
                        guard_lease.lock_guard_sql() if guard_lease is not None else ""
                    )
                    sha_lock_params = (
                        guard_lease.lock_params() if guard_lease is not None else {}
                    )
                    try:
                        if guard_lease is not None:
                            guard_lease.ensure_owned()
                        self.backend.run_transaction(
                            "BEGIN TRANSACTION;\n"
                            + sha_lock_sql
                            + op_guard_sql
                            + """
                            LET $refs = (
                                SELECT count() AS c FROM document_version
                                WHERE file_object_id = $frid
                                   OR string::concat(file_object_id ?? '') = string::concat($frid)
                                GROUP ALL
                            );
                            LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
                            IF $ref_total > 0 {
                                THROW "FILE_STILL_REFERENCED";
                            };
                            LET $leases = (
                                SELECT count() AS c FROM system_state
                                WHERE state = 'upload_reserved'
                                  AND value = string::concat($frid)
                                  AND finished_at != NONE
                                  AND finished_at > time::now()
                                GROUP ALL
                            );
                            LET $lease_total = IF array::len($leases) > 0 THEN ($leases[0].c ?? 0) ELSE 0 END;
                            IF $lease_total > 0 {
                                THROW "UPLOAD_IN_FLIGHT";
                            };
                            LET $claimed = (
                                UPDATE $frid SET
                                    quarantine_status = 'deleting',
                                    delete_claim_token = $ctok,
                                    delete_claim_expires_at = $lease,
                                    version = (version ?? 1) + 1
                                WHERE ref_count = 0
                                  AND (
                                    (quarantine_status = 'pending_delete' AND delete_claim_token = NONE)
                                    OR (quarantine_status = 'deleting' AND delete_claim_expires_at != NONE AND delete_claim_expires_at <= time::now())
                                  )
                                RETURN AFTER
                            );
                            IF array::len($claimed) != 1 {
                                THROW "DELETE_CLAIM_CONFLICT";
                            };
                            CREATE $op_rid SET
                                key = $op_key,
                                state = 'physical_unlink_inflight',
                                value = string::concat($claimed[0].storage_key ?? ''),
                                details = {
                                    file_object_id: string::concat($frid),
                                    claim_token: $ctok,
                                    os_lock_key: $os_lock_key
                                },
                                owner = $ctok,
                                finished_at = $lease,
                                version = 1,
                                updated_at = time::now();
                            COMMIT TRANSACTION;
                            RETURN $claimed[0];
                            """,
                            {
                                "frid": frid,
                                "op_rid": op_rid,
                                "op_key": op_key,
                                "os_lock_key": os_lock_key,
                                "ctok": claim_token,
                                "lease": lease_until,
                                "require_operational": require_operational,
                                **sha_lock_params,
                            },
                        )
                    except SurrealTransactionError as exc:
                        if (require_operational or raise_on_unlink_error) and exc.has_marker("FILE_CLEANUP_BLOCKED"):
                            raise
                        return 0
                    except Exception as exc:
                        if (require_operational or raise_on_unlink_error) and "FILE_CLEANUP_BLOCKED" in str(exc):
                            raise SurrealTransactionError(["FILE_CLEANUP_BLOCKED"]) from exc
                        return 0

                    verified = self.backend.get_by_id(fobj.id, table="file_object")
                    if not isinstance(verified, dict):
                        try:
                            self.backend.query_with_retry(
                                "DELETE $op_rid WHERE key = $op_key AND owner = $ctok;",
                                {"op_rid": op_rid, "op_key": op_key, "ctok": claim_token},
                                idempotent=True,
                            )
                        except Exception:
                            pass
                        return 0
                    if (
                        str(verified.get("quarantine_status") or "") != QuarantineStatus.DELETING.value
                        or str(verified.get("delete_claim_token") or "") != claim_token
                        or int(verified.get("ref_count") or 0) != 0
                    ):
                        try:
                            self.backend.query_with_retry(
                                "DELETE $op_rid WHERE key = $op_key AND owner = $ctok;",
                                {"op_rid": op_rid, "op_key": op_key, "ctok": claim_token},
                                idempotent=True,
                            )
                        except Exception:
                            pass
                        return 0
                    claimed_storage_key = str(verified.get("storage_key") or "").strip()
                    if not claimed_storage_key:
                        try:
                            self.backend.query_with_retry(
                                "DELETE $op_rid WHERE key = $op_key AND owner = $ctok;",
                                {"op_rid": op_rid, "op_key": op_key, "ctok": claim_token},
                                idempotent=True,
                            )
                        except Exception:
                            pass
                        return 0

                def _clear_inflight_op() -> None:
                    assert self.backend is not None
                    try:
                        self.backend.query_with_retry(
                            "DELETE $op_rid WHERE key = $op_key AND owner = $ctok;",
                            {"op_rid": op_rid, "op_key": op_key, "ctok": claim_token},
                            idempotent=True,
                        )
                    except Exception:
                        pass

                claim_margin = min(1.0, effective_lease * 0.1)
                if time.monotonic() >= (claim_local_deadline - claim_margin):
                    with self._file_sha_distributed_guard(fobj.sha256) as guard_lease:
                        sha_lock_sql = (
                            guard_lease.lock_guard_sql() if guard_lease is not None else ""
                        )
                        sha_lock_params = (
                            guard_lease.lock_params() if guard_lease is not None else {}
                        )
                        try:
                            if guard_lease is not None:
                                guard_lease.ensure_owned()
                            self.backend.query_with_retry(
                                "BEGIN TRANSACTION;\n"
                                + sha_lock_sql
                                + """
                                UPDATE $frid SET
                                    quarantine_status = 'deleting',
                                    delete_claim_token = NONE,
                                    delete_claim_expires_at = time::now(),
                                    version = (version ?? 1) + 1
                                WHERE quarantine_status = 'deleting'
                                  AND delete_claim_token = $ctok
                                  AND storage_key = $claimed_key;
                                DELETE $op_rid WHERE key = $op_key AND owner = $ctok;
                                COMMIT TRANSACTION;
                                """,
                                {
                                    "frid": frid,
                                    "op_rid": op_rid,
                                    "op_key": op_key,
                                    "ctok": claim_token,
                                    "claimed_key": claimed_storage_key,
                                    **sha_lock_params,
                                },
                            )
                        except Exception:
                            _clear_inflight_op()
                    if raise_on_unlink_error:
                        raise TimeoutError(
                            f"Claim de exclusão física para '{fobj.id}' expirou antes da remoção em disco."
                        )
                    return 0

                def _renew_unlink_op(hb_backend: Optional[SurrealBackend] = None) -> bool:
                    target = hb_backend if hb_backend is not None else self.backend
                    assert target is not None
                    rows = target.query_with_retry(
                        f"""
                        LET $u1 = (
                            UPDATE $op_rid SET
                                finished_at = IF finished_at > (time::now() + {effective_lease}s)
                                    THEN finished_at
                                    ELSE (time::now() + {effective_lease}s)
                                END,
                                version = (version ?? 1) + 1,
                                updated_at = time::now()
                            WHERE key = $op_key
                              AND state = 'physical_unlink_inflight'
                              AND owner = $ctok
                              AND finished_at != NONE
                              AND finished_at > time::now()
                            RETURN AFTER
                        );
                        LET $u2 = (
                            UPDATE $frid SET
                                delete_claim_expires_at = IF delete_claim_expires_at > (time::now() + {effective_lease}s)
                                    THEN delete_claim_expires_at
                                    ELSE (time::now() + {effective_lease}s)
                                END,
                                version = (version ?? 1) + 1
                            WHERE quarantine_status = 'deleting'
                              AND delete_claim_token = $ctok
                              AND storage_key = $claimed_key
                              AND delete_claim_expires_at != NONE
                              AND delete_claim_expires_at > time::now()
                            RETURN AFTER
                        );
                        RETURN {{ op_ok: array::len($u1) = 1, fobj_ok: array::len($u2) = 1 }};
                        """,
                        {
                            "op_rid": op_rid,
                            "op_key": op_key,
                            "frid": frid,
                            "ctok": claim_token,
                            "claimed_key": claimed_storage_key,
                        },
                        idempotent=True,
                    )
                    if not rows or not isinstance(rows[0], dict):
                        return False
                    return bool(rows[0].get("op_ok")) and bool(rows[0].get("fobj_ok"))

                try:
                    with self._physical_op_heartbeat(
                        _renew_unlink_op,
                        interval_seconds=float(effective_lease) / 3.0,
                        lease_seconds=float(effective_lease),
                        use_independent_connection=True,
                        track_local_inflight=True,
                    ) as hb:
                        self.storage.delete_original_if_unreferenced(claimed_storage_key, 0)
                        if hb.authority_lost.is_set():
                            raise RuntimeError(
                                f"Autoridade do claim de exclusão física para '{fobj.id}' perdida durante remoção em disco."
                            )
                except Exception as exc:
                    _clear_inflight_op()
                    with self._file_sha_distributed_guard(fobj.sha256) as guard_lease:
                        sha_lock_sql = (
                            guard_lease.lock_guard_sql() if guard_lease is not None else ""
                        )
                        sha_lock_params = (
                            guard_lease.lock_params() if guard_lease is not None else {}
                        )
                        try:
                            if guard_lease is not None:
                                guard_lease.ensure_owned()
                            self.backend.query_with_retry(
                                "BEGIN TRANSACTION;\n"
                                + sha_lock_sql
                                + """
                                UPDATE $frid SET
                                    quarantine_status = 'deleting',
                                    delete_claim_token = NONE,
                                    delete_claim_expires_at = time::now(),
                                    version = (version ?? 1) + 1
                                WHERE quarantine_status = 'deleting'
                                  AND delete_claim_token = $ctok
                                  AND storage_key = $claimed_key;
                                COMMIT TRANSACTION;
                                """,
                                {
                                    "frid": frid,
                                    "ctok": claim_token,
                                    "claimed_key": claimed_storage_key,
                                    **sha_lock_params,
                                },
                            )
                        except Exception:
                            pass
                    self.audit.record(
                        action="vault.cleanup.unlink_failed",
                        resource_type="file_object",
                        resource_id=fobj.id,
                        outcome="denied",
                        reason=f"Falha ao remover arquivo físico '{claimed_storage_key}': {exc}",
                    )
                    if raise_on_unlink_error:
                        raise
                    return 0
                finally:
                    _clear_inflight_op()

                with self._file_sha_distributed_guard(fobj.sha256) as guard_lease:
                    sha_lock_sql = (
                        guard_lease.lock_guard_sql() if guard_lease is not None else ""
                    )
                    sha_lock_params = (
                        guard_lease.lock_params() if guard_lease is not None else {}
                    )
                    if guard_lease is not None:
                        guard_lease.ensure_owned()
                    del_rows = self.backend.run_transaction(
                        "BEGIN TRANSACTION;\n"
                        + sha_lock_sql
                        + """
                        DELETE $frid
                        WHERE quarantine_status = 'deleting'
                          AND delete_claim_token = $ctok
                          AND storage_key = $claimed_key
                          AND ref_count = 0
                        RETURN BEFORE;
                        COMMIT TRANSACTION;
                        """,
                        {
                            "frid": frid,
                            "ctok": claim_token,
                            "claimed_key": claimed_storage_key,
                            **sha_lock_params,
                        },
                    )
                    db_deleted = isinstance(del_rows, list) and len(del_rows) > 0
                return 1 if db_deleted else 0
        except PreparedWriteLockBusyError:
            return 0
        finally:
            if db_deleted and hasattr(self.storage, "cleanup_prepared_write_lock"):
                self.storage.cleanup_prepared_write_lock(os_lock_key)

    def _cleanup_single_replaced_original_surreal(
        self,
        *,
        row: Dict[str, Any],
        lease_seconds: int,
        raise_on_unlink_error: bool,
        require_operational: bool = False,
    ) -> int:
        """Executa limpeza durável e segura de cópia física substituída após commit confirmado."""
        assert self.backend is not None
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            to_record_id,
        )

        rec_key = str(row.get("key") or str(row.get("id") or "").split(":", 1)[-1]).strip()
        if not rec_key:
            return 0
        target_key = str(row.get("value") or "").strip()
        details_raw = row.get("details")
        details: Dict[str, Any] = details_raw if isinstance(details_raw, dict) else {}
        sha256 = str(details.get("sha256") or "").strip()
        file_object_id = str(details.get("file_object_id") or "").strip()
        if not sha256 and file_object_id:
            try:
                fobj_row = self.backend.get_by_id(file_object_id, table="file_object")
                if isinstance(fobj_row, dict):
                    sha256 = str(fobj_row.get("sha256") or "").strip()
            except Exception:
                pass

        rrid = to_record_id("system_state", rec_key)
        claim_token = f"repdel:{uuid4().hex}"
        effective_lease = max(5, int(lease_seconds))
        lease_until = datetime.now(timezone.utc) + timedelta(
            seconds=effective_lease
        )
        claim_local_deadline = time.monotonic() + float(effective_lease)
        op_guard_sql = """
                    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                    IF array::len($bl) = 1
                       AND $bl[0].lock_state IN ['active', 'pending']
                       AND $bl[0].expires_at > time::now() {
                        THROW "FILE_CLEANUP_BLOCKED";
                    };
                    IF $require_operational {
                        LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
                        IF array::len($mt) != 1 OR $mt[0].state != 'normal' {
                            THROW "FILE_CLEANUP_BLOCKED";
                        };
                    };
"""

        rep_os_lock_cm = (
            self.storage.try_acquire_prepared_write_lock(rec_key, blocking=False)
            if hasattr(self.storage, "try_acquire_prepared_write_lock")
            else nullcontext()
        )
        deleted_db_record = False
        try:
            with rep_os_lock_cm:
                with self._file_sha_distributed_guard(sha256) as guard_lease:
                    sha_lock_sql = (
                        guard_lease.lock_guard_sql() if guard_lease is not None else ""
                    )
                    sha_lock_params = (
                        guard_lease.lock_params() if guard_lease is not None else {}
                    )
                    try:
                        if guard_lease is not None:
                            guard_lease.ensure_owned()
                        if not target_key:
                            del_rows = self.backend.run_transaction(
                                "BEGIN TRANSACTION;\n"
                                + sha_lock_sql
                                + op_guard_sql
                                + """
                                DELETE $rrid
                                WHERE key = $rkey
                                  AND (
                                    (state = 'replaced_original_pending_unlink' AND owner = NONE)
                                    OR (state = 'replaced_original_deleting' AND finished_at != NONE AND finished_at <= time::now())
                                  )
                                RETURN BEFORE;
                                COMMIT TRANSACTION;
                                """,
                                {
                                    "rrid": rrid,
                                    "rkey": rec_key,
                                    "require_operational": require_operational,
                                    **sha_lock_params,
                                },
                            )
                            deleted_db_record = bool(del_rows)
                            return 0

                        self.backend.run_transaction(
                            "BEGIN TRANSACTION;\n"
                            + sha_lock_sql
                            + op_guard_sql
                            + """
                            LET $refs = (
                                SELECT count() AS c FROM file_object
                                WHERE storage_key = $target_key
                                GROUP ALL
                            );
                            LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
                            IF $ref_total > 0 {
                                THROW "REPLACED_ORIGINAL_STILL_REFERENCED";
                            };
                            LET $claimed = (
                                UPDATE $rrid SET
                                    state = 'replaced_original_deleting',
                                    owner = $ctok,
                                    finished_at = $lease,
                                    version = (version ?? 1) + 1,
                                    updated_at = time::now()
                                WHERE key = $rkey
                                  AND (
                                    (state = 'replaced_original_pending_unlink' AND owner = NONE)
                                    OR (
                                        state = 'replaced_original_deleting'
                                        AND finished_at != NONE
                                        AND finished_at <= time::now()
                                    )
                                  )
                                RETURN AFTER
                            );
                            IF array::len($claimed) != 1 {
                                THROW "REPLACED_CLAIM_CONFLICT";
                            };
                            COMMIT TRANSACTION;
                            RETURN $claimed[0];
                            """,
                            {
                                "rrid": rrid,
                                "rkey": rec_key,
                                "target_key": target_key,
                                "ctok": claim_token,
                                "lease": lease_until,
                                "require_operational": require_operational,
                                **sha_lock_params,
                            },
                        )
                    except SurrealTransactionError as exc:
                        if (require_operational or raise_on_unlink_error) and exc.has_marker("FILE_CLEANUP_BLOCKED"):
                            raise
                        if exc.has_marker("REPLACED_ORIGINAL_STILL_REFERENCED"):
                            self.audit.record(
                                action="vault.cleanup.replaced_still_referenced",
                                resource_type="file_object",
                                resource_id=file_object_id or rec_key,
                                outcome="denied",
                                reason=f"Original '{target_key}' ainda referenciado por file_object; unlink recusado.",
                            )
                        return 0
                    except Exception as exc:
                        if (require_operational or raise_on_unlink_error) and "FILE_CLEANUP_BLOCKED" in str(exc):
                            raise SurrealTransactionError(["FILE_CLEANUP_BLOCKED"]) from exc
                        if "REPLACED_ORIGINAL_STILL_REFERENCED" in str(exc):
                            self.audit.record(
                                action="vault.cleanup.replaced_still_referenced",
                                resource_type="file_object",
                                resource_id=file_object_id or rec_key,
                                outcome="denied",
                                reason=f"Original '{target_key}' ainda referenciado por file_object; unlink recusado.",
                            )
                        return 0

                    verified = self.backend.get_by_id(rec_key, table="system_state")
                    if not isinstance(verified, dict):
                        return 0
                    if (
                        str(verified.get("state") or "") != "replaced_original_deleting"
                        or str(verified.get("owner") or "") != claim_token
                    ):
                        return 0

                    ref_probe = self.backend.query_with_retry(
                        "SELECT count() AS c FROM file_object WHERE storage_key = $target_key GROUP ALL;",
                        {"target_key": target_key},
                        idempotent=True,
                    )
                    if (
                        isinstance(ref_probe, list)
                        and len(ref_probe) > 0
                        and isinstance(ref_probe[0], dict)
                        and int(ref_probe[0].get("c") or 0) > 0
                    ):
                        return 0

                claim_margin = min(1.0, effective_lease * 0.1)
                if time.monotonic() >= (claim_local_deadline - claim_margin):
                    with self._file_sha_distributed_guard(sha256) as guard_lease:
                        sha_lock_sql = (
                            guard_lease.lock_guard_sql() if guard_lease is not None else ""
                        )
                        sha_lock_params = (
                            guard_lease.lock_params() if guard_lease is not None else {}
                        )
                        try:
                            if guard_lease is not None:
                                guard_lease.ensure_owned()
                            self.backend.query_with_retry(
                                "BEGIN TRANSACTION;\n"
                                + sha_lock_sql
                                + """
                                UPDATE $rrid SET
                                    state = 'replaced_original_pending_unlink',
                                    owner = NONE,
                                    finished_at = NONE,
                                    last_error = 'Claim de exclusão física expirou localmente antes do unlink.',
                                    version = (version ?? 1) + 1,
                                    updated_at = time::now()
                                WHERE key = $rkey
                                  AND state = 'replaced_original_deleting'
                                  AND owner = $ctok;
                                COMMIT TRANSACTION;
                                """,
                                {
                                    "rrid": rrid,
                                    "rkey": rec_key,
                                    "ctok": claim_token,
                                    **sha_lock_params,
                                },
                            )
                        except Exception:
                            pass
                    if raise_on_unlink_error:
                        raise TimeoutError(
                            f"Claim de exclusão física substituída '{rec_key}' expirou antes da remoção em disco."
                        )
                    return 0

                def _renew_replaced_claim(
                    hb_backend: Optional[SurrealBackend] = None,
                ) -> bool:
                    target = hb_backend if hb_backend is not None else self.backend
                    assert target is not None
                    rows = target.query_with_retry(
                        f"""
                        UPDATE $rrid SET
                            finished_at = IF finished_at > (time::now() + {effective_lease}s)
                                THEN finished_at
                                ELSE (time::now() + {effective_lease}s)
                            END,
                            version = (version ?? 1) + 1,
                            updated_at = time::now()
                        WHERE key = $rkey
                          AND state = 'replaced_original_deleting'
                          AND owner = $ctok
                          AND finished_at != NONE
                          AND finished_at > time::now()
                        RETURN AFTER;
                        """,
                        {"rrid": rrid, "rkey": rec_key, "ctok": claim_token},
                        idempotent=True,
                    )
                    return bool(rows)

                try:
                    with self._physical_op_heartbeat(
                        _renew_replaced_claim,
                        interval_seconds=float(effective_lease) / 3.0,
                        lease_seconds=float(effective_lease),
                        use_independent_connection=True,
                        track_local_inflight=True,
                    ) as hb:
                        deleted = self.storage.delete_original_if_unreferenced(target_key, 0)
                        if hb.authority_lost.is_set():
                            raise RuntimeError(
                                f"Autoridade do claim de cópia substituída '{rec_key}' perdida durante remoção em disco."
                            )
                except Exception as exc:
                    with self._file_sha_distributed_guard(sha256) as guard_lease:
                        sha_lock_sql = (
                            guard_lease.lock_guard_sql() if guard_lease is not None else ""
                        )
                        sha_lock_params = (
                            guard_lease.lock_params() if guard_lease is not None else {}
                        )
                        try:
                            if guard_lease is not None:
                                guard_lease.ensure_owned()
                            self.backend.query_with_retry(
                                "BEGIN TRANSACTION;\n"
                                + sha_lock_sql
                                + """
                                UPDATE $rrid SET
                                    state = 'replaced_original_pending_unlink',
                                    owner = NONE,
                                    finished_at = NONE,
                                    last_error = $err,
                                    version = (version ?? 1) + 1,
                                    updated_at = time::now()
                                WHERE key = $rkey
                                  AND state = 'replaced_original_deleting'
                                  AND owner = $ctok;
                                COMMIT TRANSACTION;
                                """,
                                {
                                    "rrid": rrid,
                                    "rkey": rec_key,
                                    "ctok": claim_token,
                                    "err": str(exc)[:500],
                                    **sha_lock_params,
                                },
                            )
                        except Exception:
                            pass
                    self.audit.record(
                        action="vault.cleanup.unlink_failed",
                        resource_type="file_object",
                        resource_id=file_object_id or rec_key,
                        outcome="denied",
                        reason=f"Falha ao remover cópia física substituída '{target_key}': {exc}",
                    )
                    if raise_on_unlink_error:
                        raise
                    return 0

                with self._file_sha_distributed_guard(sha256) as guard_lease:
                    sha_lock_sql = (
                        guard_lease.lock_guard_sql() if guard_lease is not None else ""
                    )
                    sha_lock_params = (
                        guard_lease.lock_params() if guard_lease is not None else {}
                    )
                    if guard_lease is not None:
                        guard_lease.ensure_owned()
                    del_rows = self.backend.run_transaction(
                        "BEGIN TRANSACTION;\n"
                        + sha_lock_sql
                        + """
                        DELETE $rrid
                        WHERE key = $rkey
                          AND state = 'replaced_original_deleting'
                          AND owner = $ctok
                        RETURN BEFORE;
                        COMMIT TRANSACTION;
                        """,
                        {
                            "rrid": rrid,
                            "rkey": rec_key,
                            "ctok": claim_token,
                            **sha_lock_params,
                        },
                    )
                    deleted_db_record = bool(del_rows)
                return 1 if deleted else 0
        except PreparedWriteLockBusyError:
            return 0
        finally:
            if deleted_db_record and hasattr(self.storage, "cleanup_prepared_write_lock"):
                self.storage.cleanup_prepared_write_lock(rec_key)

    def _cleanup_single_prepared_original_surreal(
        self,
        *,
        row: Dict[str, Any],
        lease_seconds: int,
        raise_on_unlink_error: bool = False,
        require_operational: bool = False,
    ) -> int:
        """Executa limpeza durável de cópia preparada não adotada/expirada em system_state."""
        assert self.backend is not None
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            to_record_id,
        )

        rec_key = str(
            row.get("key") or str(row.get("id") or "").split(":", 1)[-1]
        ).strip()
        if not rec_key:
            return 0
        target_key = str(row.get("value") or "").strip()
        details_raw = row.get("details")
        details: Dict[str, Any] = details_raw if isinstance(details_raw, dict) else {}
        sha256 = str(details.get("sha256") or "").strip()
        if not sha256 and "/" in target_key:
            sha256 = target_key.split("/", 1)[0]

        prid = to_record_id("system_state", rec_key)
        claim_token = f"prepdel:{uuid4().hex}"
        effective_lease = max(5, int(lease_seconds))
        lease_until = datetime.now(timezone.utc) + timedelta(
            seconds=effective_lease
        )
        claim_local_deadline = time.monotonic() + float(effective_lease)
        op_guard_sql = """
                    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                    IF array::len($bl) = 1
                       AND $bl[0].lock_state IN ['active', 'pending']
                       AND $bl[0].expires_at > time::now() {
                        THROW "FILE_CLEANUP_BLOCKED";
                    };
                    IF $require_operational {
                        LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
                        IF array::len($mt) != 1 OR $mt[0].state != 'normal' {
                            THROW "FILE_CLEANUP_BLOCKED";
                        };
                    };
"""

        empty_cleaned = False
        empty_lock_fence: Optional[int] = None
        with self._file_sha_distributed_guard(sha256) as sha_guard:
            with self._prepared_record_distributed_guard(rec_key) as prep_guard:
                sha_lock_sql = (
                    sha_guard.lock_guard_sql() if sha_guard is not None else ""
                )
                sha_lock_params = (
                    sha_guard.lock_params() if sha_guard is not None else {}
                )
                prep_lock_sql = (
                    prep_guard.lock_guard_sql() if prep_guard is not None else ""
                )
                prep_lock_params = (
                    prep_guard.lock_params() if prep_guard is not None else {}
                )
                try:
                    if sha_guard is not None:
                        sha_guard.ensure_owned()
                    if prep_guard is not None:
                        prep_guard.ensure_owned()
                        empty_lock_fence = prep_guard.fencing_token
                    if not target_key:
                        try:
                            lock_cm_empty = (
                                self.storage.try_acquire_prepared_write_lock(
                                    rec_key, blocking=False
                                )
                                if hasattr(self.storage, "try_acquire_prepared_write_lock")
                                else nullcontext()
                            )
                            with lock_cm_empty:
                                del_empty_rows = self.backend.run_transaction(
                                    "BEGIN TRANSACTION;\n"
                                    + sha_lock_sql
                                    + prep_lock_sql
                                    + op_guard_sql
                                    + """
                                    DELETE $prid
                                    WHERE key = $pkey
                                      AND (
                                        (state = 'prepared_original_pending_unlink' AND owner = NONE)
                                        OR (
                                            state IN ['prepared_original_active', 'prepared_original_deleting']
                                            AND finished_at != NONE
                                            AND finished_at <= time::now()
                                        )
                                      )
                                    RETURN BEFORE;
                                    COMMIT TRANSACTION;
                                    """,
                                    {
                                        "prid": prid,
                                        "pkey": rec_key,
                                        "require_operational": require_operational,
                                        **sha_lock_params,
                                        **prep_lock_params,
                                    },
                                )
                            empty_cleaned = (
                                isinstance(del_empty_rows, list)
                                and len(del_empty_rows) > 0
                            )
                        except PreparedWriteLockBusyError:
                            return 0
                    else:
                        self.backend.run_transaction(
                            "BEGIN TRANSACTION;\n"
                            + sha_lock_sql
                            + prep_lock_sql
                            + op_guard_sql
                            + """
                            LET $refs = (
                                SELECT count() AS c FROM file_object
                                WHERE storage_key = $target_key
                                GROUP ALL
                            );
                            LET $ref_total = IF array::len($refs) > 0 THEN ($refs[0].c ?? 0) ELSE 0 END;
                            IF $ref_total > 0 {
                                THROW "PREPARED_ORIGINAL_STILL_REFERENCED";
                            };
                            LET $claimed = (
                                UPDATE $prid SET
                                    state = 'prepared_original_deleting',
                                    owner = $ctok,
                                    finished_at = $lease,
                                    lease_until = NONE,
                                    version = (version ?? 1) + 1,
                                    updated_at = time::now()
                                WHERE key = $pkey
                                  AND (
                                    (state = 'prepared_original_pending_unlink' AND owner = NONE)
                                    OR (
                                        state IN ['prepared_original_active', 'prepared_original_deleting']
                                        AND finished_at != NONE
                                        AND finished_at <= time::now()
                                    )
                                  )
                                RETURN AFTER
                            );
                            IF array::len($claimed) != 1 {
                                THROW "PREPARED_CLAIM_CONFLICT";
                            };
                            COMMIT TRANSACTION;
                            RETURN $claimed[0];
                            """,
                            {
                                "prid": prid,
                                "pkey": rec_key,
                                "target_key": target_key,
                                "ctok": claim_token,
                                "lease": lease_until,
                                "require_operational": require_operational,
                                **sha_lock_params,
                                **prep_lock_params,
                            },
                        )
                except SurrealTransactionError as exc:
                    if (require_operational or raise_on_unlink_error) and exc.has_marker("FILE_CLEANUP_BLOCKED"):
                        raise
                    if exc.has_marker("PREPARED_ORIGINAL_STILL_REFERENCED"):
                        self.audit.record(
                            action="vault.cleanup.prepared_still_referenced",
                            resource_type="file_object",
                            resource_id=rec_key,
                            outcome="denied",
                            reason=f"Cópia preparada '{target_key}' está referenciada por file_object; unlink recusado.",
                        )
                    return 0
                except Exception as exc:
                    if (require_operational or raise_on_unlink_error) and "FILE_CLEANUP_BLOCKED" in str(exc):
                        raise SurrealTransactionError(["FILE_CLEANUP_BLOCKED"]) from exc
                    if "PREPARED_ORIGINAL_STILL_REFERENCED" in str(exc):
                        self.audit.record(
                            action="vault.cleanup.prepared_still_referenced",
                            resource_type="file_object",
                            resource_id=rec_key,
                            outcome="denied",
                            reason=f"Cópia preparada '{target_key}' está referenciada por file_object; unlink recusado.",
                        )
                    return 0

                if not empty_cleaned:
                    verified = self.backend.get_by_id(rec_key, table="system_state")
                    if not isinstance(verified, dict):
                        return 0
                    if (
                        str(verified.get("state") or "") != "prepared_original_deleting"
                        or str(verified.get("owner") or "") != claim_token
                    ):
                        return 0

                    ref_probe = self.backend.query_with_retry(
                        "SELECT count() AS c FROM file_object WHERE storage_key = $target_key GROUP ALL;",
                        {"target_key": target_key},
                        idempotent=True,
                    )
                    if (
                        isinstance(ref_probe, list)
                        and len(ref_probe) > 0
                        and isinstance(ref_probe[0], dict)
                        and int(ref_probe[0].get("c") or 0) > 0
                    ):
                        return 0

        if empty_cleaned:
            if hasattr(self.storage, "cleanup_prepared_write_lock"):
                self.storage.cleanup_prepared_write_lock(rec_key)
            self._cleanup_released_prepared_lock(
                rec_key, expected_fencing_token=empty_lock_fence
            )
            return 0

        claim_margin = min(1.0, effective_lease * 0.1)
        if time.monotonic() >= (claim_local_deadline - claim_margin):
            with self._file_sha_distributed_guard(sha256) as sha_guard:
                with self._prepared_record_distributed_guard(rec_key) as prep_guard:
                    sha_lock_sql = (
                        sha_guard.lock_guard_sql() if sha_guard is not None else ""
                    )
                    sha_lock_params = (
                        sha_guard.lock_params() if sha_guard is not None else {}
                    )
                    prep_lock_sql = (
                        prep_guard.lock_guard_sql() if prep_guard is not None else ""
                    )
                    prep_lock_params = (
                        prep_guard.lock_params() if prep_guard is not None else {}
                    )
                    try:
                        if sha_guard is not None:
                            sha_guard.ensure_owned()
                        if prep_guard is not None:
                            prep_guard.ensure_owned()
                        self.backend.query_with_retry(
                            "BEGIN TRANSACTION;\n"
                            + sha_lock_sql
                            + prep_lock_sql
                            + """
                            UPDATE $prid SET
                                state = 'prepared_original_pending_unlink',
                                owner = NONE,
                                finished_at = NONE,
                                lease_until = NONE,
                                last_error = 'Claim de exclusão física preparada expirou localmente antes do unlink.',
                                version = (version ?? 1) + 1,
                                updated_at = time::now()
                            WHERE key = $pkey
                              AND state = 'prepared_original_deleting'
                              AND owner = $ctok;
                            COMMIT TRANSACTION;
                            """,
                            {
                                "prid": prid,
                                "pkey": rec_key,
                                "ctok": claim_token,
                                **sha_lock_params,
                                **prep_lock_params,
                            },
                        )
                    except Exception:
                        pass
            if raise_on_unlink_error:
                raise TimeoutError(
                    f"Claim de exclusão física preparada '{rec_key}' expirou antes da remoção em disco."
                )
            return 0

        def _renew_prepared_claim(
            hb_backend: Optional[SurrealBackend] = None,
        ) -> bool:
            target = hb_backend if hb_backend is not None else self.backend
            assert target is not None
            rows = target.query_with_retry(
                f"""
                UPDATE $prid SET
                    finished_at = IF finished_at > (time::now() + {effective_lease}s)
                        THEN finished_at
                        ELSE (time::now() + {effective_lease}s)
                    END,
                    version = (version ?? 1) + 1,
                    updated_at = time::now()
                WHERE key = $pkey
                  AND state = 'prepared_original_deleting'
                  AND owner = $ctok
                  AND finished_at != NONE
                  AND finished_at > time::now()
                RETURN AFTER;
                """,
                {"prid": prid, "pkey": rec_key, "ctok": claim_token},
                idempotent=True,
            )
            return bool(rows)

        try:
            lock_cm_cleanup = (
                self.storage.try_acquire_prepared_write_lock(
                    rec_key, blocking=False
                )
                if hasattr(self.storage, "try_acquire_prepared_write_lock")
                else nullcontext()
            )
            with lock_cm_cleanup:
                with self._physical_op_heartbeat(
                    _renew_prepared_claim,
                    interval_seconds=float(effective_lease) / 3.0,
                    lease_seconds=float(effective_lease),
                    use_independent_connection=True,
                    track_local_inflight=True,
                ) as hb:
                    deleted = self.storage.delete_prepared_original_artifacts(target_key)
                    if hb.authority_lost.is_set():
                        raise RuntimeError(
                            f"Autoridade do claim de cópia preparada '{rec_key}' perdida durante remoção em disco."
                        )
        except PreparedWriteLockBusyError:
            # Produtor vivo ainda está na janela física de publicação: mantém revogação
            # em prepared_original_pending_unlink (sem deletar o marcador) até o produtor
            # sair ou morrer (SIGKILL libera a trava do kernel).
            with self._file_sha_distributed_guard(sha256) as sha_guard:
                with self._prepared_record_distributed_guard(rec_key) as prep_guard:
                    sha_lock_sql = (
                        sha_guard.lock_guard_sql() if sha_guard is not None else ""
                    )
                    sha_lock_params = (
                        sha_guard.lock_params() if sha_guard is not None else {}
                    )
                    prep_lock_sql = (
                        prep_guard.lock_guard_sql() if prep_guard is not None else ""
                    )
                    prep_lock_params = (
                        prep_guard.lock_params() if prep_guard is not None else {}
                    )
                    try:
                        if sha_guard is not None:
                            sha_guard.ensure_owned()
                        if prep_guard is not None:
                            prep_guard.ensure_owned()
                        self.backend.query_with_retry(
                            "BEGIN TRANSACTION;\n"
                            + sha_lock_sql
                            + prep_lock_sql
                            + """
                            UPDATE $prid SET
                                state = 'prepared_original_pending_unlink',
                                owner = NONE,
                                finished_at = NONE,
                                lease_until = NONE,
                                last_error = 'Produtor ativo na janela de publicação física; limpeza adiada com revogação mantida.',
                                version = (version ?? 1) + 1,
                                updated_at = time::now()
                            WHERE key = $pkey
                              AND state = 'prepared_original_deleting'
                              AND owner = $ctok;
                            COMMIT TRANSACTION;
                            """,
                            {
                                "prid": prid,
                                "pkey": rec_key,
                                "ctok": claim_token,
                                **sha_lock_params,
                                **prep_lock_params,
                            },
                        )
                    except Exception:
                        pass
            return 0
        except Exception as exc:
            with self._file_sha_distributed_guard(sha256) as sha_guard:
                with self._prepared_record_distributed_guard(rec_key) as prep_guard:
                    sha_lock_sql = (
                        sha_guard.lock_guard_sql() if sha_guard is not None else ""
                    )
                    sha_lock_params = (
                        sha_guard.lock_params() if sha_guard is not None else {}
                    )
                    prep_lock_sql = (
                        prep_guard.lock_guard_sql() if prep_guard is not None else ""
                    )
                    prep_lock_params = (
                        prep_guard.lock_params() if prep_guard is not None else {}
                    )
                    try:
                        if sha_guard is not None:
                            sha_guard.ensure_owned()
                        if prep_guard is not None:
                            prep_guard.ensure_owned()
                        self.backend.query_with_retry(
                            "BEGIN TRANSACTION;\n"
                            + sha_lock_sql
                            + prep_lock_sql
                            + """
                            UPDATE $prid SET
                                state = 'prepared_original_pending_unlink',
                                owner = NONE,
                                finished_at = NONE,
                                lease_until = NONE,
                                last_error = $err,
                                version = (version ?? 1) + 1,
                                updated_at = time::now()
                            WHERE key = $pkey
                              AND state = 'prepared_original_deleting'
                              AND owner = $ctok;
                            COMMIT TRANSACTION;
                            """,
                            {
                                "prid": prid,
                                "pkey": rec_key,
                                "ctok": claim_token,
                                "err": str(exc)[:500],
                                **sha_lock_params,
                                **prep_lock_params,
                            },
                        )
                    except Exception:
                        pass
            self.audit.record(
                action="vault.cleanup.unlink_failed",
                resource_type="file_object",
                resource_id=rec_key,
                outcome="denied",
                reason=f"Falha ao remover cópia física preparada '{target_key}': {exc}",
            )
            if raise_on_unlink_error:
                raise
            return 0

        cleanup_lock_fence: Optional[int] = None
        deleted_prep_record = False
        with self._file_sha_distributed_guard(sha256) as sha_guard:
            with self._prepared_record_distributed_guard(rec_key) as prep_guard:
                sha_lock_sql = (
                    sha_guard.lock_guard_sql() if sha_guard is not None else ""
                )
                sha_lock_params = (
                    sha_guard.lock_params() if sha_guard is not None else {}
                )
                prep_lock_sql = (
                    prep_guard.lock_guard_sql() if prep_guard is not None else ""
                )
                prep_lock_params = (
                    prep_guard.lock_params() if prep_guard is not None else {}
                )
                if sha_guard is not None:
                    sha_guard.ensure_owned()
                if prep_guard is not None:
                    prep_guard.ensure_owned()
                    cleanup_lock_fence = prep_guard.fencing_token
                del_prep_rows = self.backend.run_transaction(
                    "BEGIN TRANSACTION;\n"
                    + sha_lock_sql
                    + prep_lock_sql
                    + """
                    DELETE $prid
                    WHERE key = $pkey
                      AND state = 'prepared_original_deleting'
                      AND owner = $ctok
                    RETURN BEFORE;
                    COMMIT TRANSACTION;
                    """,
                    {
                        "prid": prid,
                        "pkey": rec_key,
                        "ctok": claim_token,
                        **sha_lock_params,
                        **prep_lock_params,
                    },
                )
                deleted_prep_record = (
                    isinstance(del_prep_rows, list) and len(del_prep_rows) > 0
                )
        if deleted_prep_record:
            if hasattr(self.storage, "cleanup_prepared_write_lock"):
                self.storage.cleanup_prepared_write_lock(rec_key)
            self._cleanup_released_prepared_lock(
                rec_key, expected_fencing_token=cleanup_lock_fence
            )
            return 1 if deleted else 0
        return 0

    def purge_document(
        self,
        *,
        actor_id: str,
        document_id: str,
        confirmed: bool = False,
        token_scopes: Optional[Set[str]] = None,
    ) -> None:
        if not confirmed:
            raise ValueError("Exclusão definitiva exige confirmação explícita.")
        doc = self.documents.get(document_id)
        if not doc:
            raise KeyError("Documento não encontrado.")
        node = self.document_node(document_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_PURGE, node, token_scopes=token_scopes)

        with self._file_ref_lock:
            now = datetime.now(timezone.utc)
            # Marca estado pending_delete e tombstone antes da remoção para tolerar reinicializações
            self.documents.patch(
                document_id,
                {"status": DocumentStatus.PENDING_DELETE.value, "updated_at": now},
            )
            doc.status = DocumentStatus.PENDING_DELETE
            if not any(
                t.target_type == "document" and t.target_id == document_id
                for t in self.tombstones
            ):
                self.tombstones.append(
                    DeletionTombstone(
                        target_type="document", target_id=document_id, deleted_by=actor_id
                    )
                )

            purged_file_object_ids: Set[str] = set()
            for ver_id in list(doc.version_ids):
                ver = self.versions.get(ver_id)
                if not ver:
                    continue
                fobj = self.file_objects_by_id.get(ver.file_object_id)
                if fobj:
                    purged_file_object_ids.add(fobj.id)
                    if self.backend is not None:
                        from open_notebook.database.state_store import (
                            to_record_id,
                        )

                        vrid = to_record_id("document_version", ver_id)
                        frid = to_record_id("file_object", fobj.id)
                        try:
                            self.backend.query_with_retry(
                                """
                                BEGIN TRANSACTION;
                                LET $dv = (DELETE $vrid RETURN BEFORE);
                                IF array::len($dv) == 1 {
                                    LET $cur = (SELECT ref_count, quarantine_status FROM $frid)[0];
                                    IF $cur == NONE OR $cur.quarantine_status != 'approved' OR $cur.ref_count < 1 {
                                        THROW "REF_COUNT_INVALID";
                                    };
                                    LET $next_ref = $cur.ref_count - 1;
                                    LET $fo = (
                                        UPDATE $frid SET
                                            ref_count = $next_ref,
                                            quarantine_status = IF $next_ref == 0 THEN 'pending_delete' ELSE 'approved' END,
                                            delete_claim_token = IF $next_ref == 0 THEN NONE ELSE delete_claim_token END,
                                            delete_claim_expires_at = IF $next_ref == 0 THEN NONE ELSE delete_claim_expires_at END,
                                            version = (version ?? 1) + 1
                                        WHERE ref_count == $cur.ref_count AND quarantine_status = 'approved'
                                        RETURN AFTER
                                    );
                                    IF array::len($fo) != 1 {
                                        THROW "REF_COUNT_INVALID";
                                    };
                                };
                                COMMIT TRANSACTION;
                                """,
                                {"vrid": vrid, "frid": frid},
                            )
                        except Exception as exc:
                            self.audit.record(
                                action="documents.purge.integrity_abort",
                                resource_type="file_object",
                                resource_id=fobj.id,
                                outcome="denied",
                                actor_id=actor_id,
                                reason=f"Abortado por falha atômica ao remover versão e decrementar ref_count: {exc}",
                            )
                            raise RuntimeError(
                                "Exclusão física abortada (fail-closed): não foi possível confirmar ref_count no banco."
                            ) from exc
                    else:
                        if fobj.ref_count < 1:
                            raise RuntimeError(
                                "Exclusão física abortada (fail-closed): ref_count inválido no registro de arquivo."
                            )
                        # Atualiza file_object e remove versão de forma consistente em memória
                        if ver_id in self.versions:
                            fobj.ref_count -= 1
                            if fobj.ref_count == 0:
                                fobj.quarantine_status = QuarantineStatus.PENDING_DELETE.value
                                fobj.delete_claim_token = None
                                fobj.delete_claim_expires_at = None
                            fobj.version += 1
                            self.file_objects_by_id[fobj.id] = fobj
                            self.file_objects_by_sha[fobj.sha256] = fobj
                            self.versions.pop(ver_id, None)
                else:
                    self.versions.pop(ver_id, None)

            # Remove metadado do documento e chunks persistidos sob protocolo coordenado
            # (admissão contra backup_lock, heartbeat independente e exclusão paginada)
            # antes do unlink estrito restrito exclusivamente aos file_object deste documento.
            self.documents.pop(document_id, None)
            rag_chunk_exc: Optional[Exception] = None
            rag_chunk_queued = False
            if self.backend is not None:
                try:
                    self._delete_document_chunks_coordinated(
                        document_id=document_id,
                        actor_id=actor_id,
                    )
                except Exception as chunk_exc:
                    rag_chunk_exc = chunk_exc
                    rag_chunk_queued = (
                        bool(getattr(chunk_exc, "reconciliation_queued", False))
                        if isinstance(chunk_exc, RagIndexCleanupError)
                        else self.record_pending_rag_cleanup(
                            document_id=document_id,
                            actor_id=actor_id,
                            error=chunk_exc,
                        )
                    )
                    logger.error(
                        "Falha ao remover extracted_chunk do documento '{}' no purge "
                        "(reconciliação_enfileirada={}): {}",
                        document_id,
                        rag_chunk_queued,
                        chunk_exc,
                    )
                    self.audit.record(
                        action="rag.index.cleanup",
                        resource_type="document",
                        resource_id=document_id,
                        outcome="failure",
                        actor_id=actor_id,
                        reason=(
                            "Remoção lógica concluída, mas limpeza de extracted_chunk "
                            f"falhou (reconciliação_enfileirada={rag_chunk_queued}): {chunk_exc}"
                        ),
                    )
            try:
                self.cleanup_pending_unlinks(
                    raise_on_unlink_error=True,
                    target_file_object_ids=purged_file_object_ids,
                )
            except Exception as exc:
                reason = (
                    f"Metadados removidos com tombstone, mas limpeza física falhou: {exc}"
                )
                if rag_chunk_exc is not None:
                    reason += (
                        f"; limpeza de extracted_chunk também falhou "
                        f"(reconciliação_enfileirada={rag_chunk_queued}): {rag_chunk_exc}"
                    )
                self.audit.record(
                    action="documents.purge",
                    resource_type="document",
                    resource_id=document_id,
                    outcome="failure",
                    actor_id=actor_id,
                    reason=reason,
                )
                raise

            if rag_chunk_exc is not None:
                self.audit.record(
                    action="documents.purge",
                    resource_type="document",
                    resource_id=document_id,
                    outcome="failure",
                    actor_id=actor_id,
                    reason=(
                        "Remoção lógica e física concluídas com tombstone, mas limpeza de "
                        f"extracted_chunk falhou (reconciliação_enfileirada={rag_chunk_queued}): "
                        f"{rag_chunk_exc}"
                    ),
                )
                raise RagIndexCleanupError(
                    "Documento removido lógica e fisicamente, mas a limpeza dos chunks RAG falhou.",
                    document_id=document_id,
                    original_error=rag_chunk_exc,
                    logical_deleted=True,
                    physical_deleted=True,
                    reconciliation_queued=rag_chunk_queued,
                ) from rag_chunk_exc

            try:
                self.audit.record(
                    action="documents.purge",
                    resource_type="document",
                    resource_id=document_id,
                    outcome="success",
                    actor_id=actor_id,
                )
            except Exception as audit_exc:
                logger.error(
                    "Remoção lógica e física concluídas para '{}', mas falha ao gravar auditoria: {}",
                    document_id,
                    audit_exc,
                )
                raise PurgeAuditError(
                    "Documento removido lógica e fisicamente, mas o registro de auditoria falhou.",
                    document_id=document_id,
                    original_error=audit_exc,
                    logical_deleted=True,
                    physical_deleted=True,
                ) from audit_exc

    @staticmethod
    def _rag_cleanup_record_key(document_id: str) -> str:
        digest = hashlib.sha256(document_id.encode("utf-8")).hexdigest()[:32]
        return f"rag_cleanup_{digest}"

    @staticmethod
    def _invoke_rag_remove(
        rag_engine: Any,
        document_id: str,
        *,
        batch_size: int = 200,
        before_batch: Optional[Callable[[], None]] = None,
        claim_guard: Optional[Dict[str, Any]] = None,
    ) -> None:
        remove_fn = rag_engine.remove_document_index
        supports_coordinated = False
        try:
            sig = inspect.signature(remove_fn)
            params = sig.parameters
            supports_coordinated = (
                any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                or ("batch_size" in params and "before_batch" in params and "claim_guard" in params)
            )
        except (TypeError, ValueError):
            supports_coordinated = False
        if supports_coordinated:
            remove_fn(
                document_id,
                batch_size=max(1, int(batch_size)),
                before_batch=before_batch,
                claim_guard=claim_guard,
            )
        else:
            if before_batch is not None:
                before_batch()
            remove_fn(document_id)
            if before_batch is not None:
                before_batch()

    def record_pending_rag_cleanup(
        self,
        *,
        document_id: str,
        actor_id: Optional[str] = None,
        error: Optional[BaseException] = None,
        expected_owner: Optional[str] = None,
        rec_key_override: Optional[str] = None,
    ) -> bool:
        """Registra obrigação durável e idempotente para limpeza posterior do índice RAG (F13-04/F14-01).

        Diferencia atomicamente:
        - falha registrada por terceiro enquanto outro executor detém claim ativo vigente
          (preserva `state='rag_index_cleaning'`, `owner`, `finished_at` e `details`);
        - falha do próprio titular (`expected_owner == owner`), retornando com segurança
          para `rag_index_pending_cleanup` sem deixar claim artificialmente ativo;
        - claim expirado ou obrigação já pendente/ausente, persistindo `rag_index_pending_cleanup`.
        """
        clean_doc = str(document_id or "").strip()
        if not clean_doc:
            return False
        err_text = (
            f"{type(error).__name__}: {error}" if error is not None else "falha de limpeza RAG"
        )[:500]
        clean_expected_owner = (
            str(expected_owner).strip() if expected_owner is not None else None
        ) or None
        if self.backend is None:
            with self._file_ref_lock:
                active_owner = self._active_rag_cleanups.get(clean_doc)
                if (
                    active_owner is not None
                    and (
                        clean_expected_owner is None
                        or active_owner != clean_expected_owner
                    )
                ):
                    # Outro executor ativo em memória: preserva titularidade vigente.
                    self._pending_rag_cleanups[clean_doc] = err_text
                    return True
                if clean_expected_owner is not None and active_owner == clean_expected_owner:
                    self._active_rag_cleanups.pop(clean_doc, None)
                self._pending_rag_cleanups[clean_doc] = err_text
            return True

        from open_notebook.database.state_store import to_record_id

        rec_key = (
            str(rec_key_override).strip()
            if rec_key_override is not None and str(rec_key_override).strip()
            else self._rag_cleanup_record_key(clean_doc)
        )
        rid = to_record_id("system_state", rec_key)
        params = {
            "rid": rid,
            "rkey": rec_key,
            "doc_id": clean_doc,
            "actor_id": str(actor_id or ""),
            "err": err_text,
            "expected_owner": clean_expected_owner,
        }
        try:
            if hasattr(self.backend, "run_transaction"):
                self.backend.run_transaction(
                    """
                    BEGIN TRANSACTION;
                    LET $cur = (SELECT * FROM $rid LIMIT 1);
                    LET $has_cur = array::len($cur) == 1;
                    LET $is_active_claim = $has_cur
                        AND $cur[0].state == 'rag_index_cleaning'
                        AND $cur[0].owner != NONE
                        AND $cur[0].finished_at != NONE
                        AND $cur[0].finished_at > time::now();
                    LET $is_same_owner = $has_cur
                        AND $expected_owner != NONE
                        AND $cur[0].state == 'rag_index_cleaning'
                        AND $cur[0].owner == $expected_owner;
                    LET $outcome = IF $is_active_claim AND !$is_same_owner THEN {
                        UPDATE $rid SET
                            last_error = $err,
                            updated_at = time::now()
                        WHERE key = $rkey
                          AND state = 'rag_index_cleaning'
                          AND owner = $cur[0].owner;
                        RETURN 'preserved_active_claim';
                    } ELSE IF $is_same_owner THEN {
                        UPDATE $rid SET
                            state = 'rag_index_pending_cleanup',
                            owner = NONE,
                            finished_at = NONE,
                            last_error = $err,
                            version = (version ?? 1) + 1,
                            updated_at = time::now()
                        WHERE key = $rkey
                          AND state = 'rag_index_cleaning'
                          AND owner = $expected_owner;
                        RETURN 'owner_reverted_to_pending';
                    } ELSE {
                        UPSERT $rid SET
                            key = $rkey,
                            state = 'rag_index_pending_cleanup',
                            value = $doc_id,
                            details = {
                                document_id: $doc_id,
                                actor_id: $actor_id
                            },
                            owner = NONE,
                            finished_at = NONE,
                            last_error = $err,
                            version = (version ?? 0) + 1,
                            updated_at = time::now();
                        RETURN 'recorded_pending';
                    } END;
                    COMMIT TRANSACTION;
                    RETURN $outcome;
                    """,
                    params,
                )
            else:
                self.backend.query_with_retry(
                    """
                    UPSERT $rid SET
                        key = $rkey,
                        state = 'rag_index_pending_cleanup',
                        value = $doc_id,
                        details = {
                            document_id: $doc_id,
                            actor_id: $actor_id
                        },
                        owner = NONE,
                        finished_at = NONE,
                        last_error = $err,
                        version = (version ?? 0) + 1,
                        updated_at = time::now();
                    """,
                    params,
                    idempotent=True,
                )
            return True
        except Exception as persist_exc:
            logger.error(
                "Falha ao persistir obrigação durável de limpeza RAG para '{}': {}",
                clean_doc,
                persist_exc,
            )
            return False

    def clear_pending_rag_cleanup(
        self, document_id: str, *, rec_key_override: Optional[str] = None
    ) -> bool:
        """Remove obrigação pendente de limpeza RAG sem interferir em claims `rag_index_cleaning` ativos."""
        clean_doc = str(document_id or "").strip()
        if not clean_doc:
            return True
        if self.backend is None:
            with self._file_ref_lock:
                if clean_doc in self._active_rag_cleanups:
                    return False
                self._pending_rag_cleanups.pop(clean_doc, None)
            return True
        from open_notebook.database.state_store import to_record_id

        rec_key = (
            str(rec_key_override).strip()
            if rec_key_override is not None and str(rec_key_override).strip()
            else self._rag_cleanup_record_key(clean_doc)
        )
        rid = to_record_id("system_state", rec_key)
        try:
            self.backend.query_with_retry(
                "DELETE $rid WHERE key = $rkey AND state = 'rag_index_pending_cleanup';",
                {"rid": rid, "rkey": rec_key},
                idempotent=True,
            )
            return True
        except Exception as exc:
            logger.warning(
                "Não foi possível remover marcador de limpeza RAG '{}' após sucesso: {}",
                rec_key,
                exc,
            )
            return False

    def _close_rag_cleanup_claim(
        self,
        *,
        rec_key: str,
        claim_token: str,
    ) -> Dict[str, Any]:
        """Encerra claim `rag_index_cleaning` diferenciando confirmação, pendência e indeterminação (F14-03)."""
        assert self.backend is not None
        from open_notebook.database.state_store import to_record_id

        rid = to_record_id("system_state", rec_key)
        try:
            deleted_rows = self.backend.query_with_retry(
                "DELETE $rid WHERE key = $rkey AND state = 'rag_index_cleaning' AND owner = $ctok RETURN BEFORE;",
                {"rid": rid, "rkey": rec_key, "ctok": claim_token},
                idempotent=True,
            )
            if deleted_rows:
                return {
                    "claim_closed": True,
                    "claim_close_status": "closed",
                    "reconciliation_cleared": True,
                    "obligation_recoverable": False,
                }
            logger.warning(
                "DELETE do claim de limpeza RAG '{}' retornou vazio; sondando estado persistido.",
                rec_key,
            )
        except Exception as del_exc:
            logger.warning(
                "Não foi possível encerrar claim de limpeza RAG '{}': {}",
                rec_key,
                del_exc,
            )
        # Sonda read-only para distinguir ausência confirmada, pendência (outro estado/owner) e indeterminação
        try:
            probe = self.backend.get_by_id(rec_key, table="system_state")
        except Exception as probe_exc:
            logger.warning(
                "Sonda pós-DELETE do claim RAG '{}' também falhou (encerramento indeterminado): {}",
                rec_key,
                probe_exc,
            )
            return {
                "claim_closed": False,
                "claim_close_status": "indeterminate",
                "reconciliation_cleared": False,
                "obligation_recoverable": True,
            }
        if probe is None:
            return {
                "claim_closed": True,
                "claim_close_status": "closed_confirmed_by_probe",
                "reconciliation_cleared": True,
                "obligation_recoverable": False,
            }
        return {
            "claim_closed": False,
            "claim_close_status": "pending_recovery",
            "reconciliation_cleared": False,
            "obligation_recoverable": True,
        }

    def has_pending_rag_cleanup(self, document_id: str) -> bool:
        """Indica se existe obrigação pendente de limpeza RAG para o documento informado."""
        clean_doc = str(document_id or "").strip()
        if not clean_doc:
            return False
        if self.backend is None:
            with self._file_ref_lock:
                return clean_doc in self._pending_rag_cleanups
        rec_key = self._rag_cleanup_record_key(clean_doc)
        row = self.backend.get_by_id(rec_key, table="system_state")
        return (
            isinstance(row, dict)
            and str(row.get("state") or "") == "rag_index_pending_cleanup"
            and str(row.get("value") or "") == clean_doc
        )

    def _has_any_rag_cleanup_obligation(self, document_id: str) -> bool:
        clean_doc = str(document_id or "").strip()
        if not clean_doc:
            return False
        if self.backend is None:
            with self._file_ref_lock:
                return (
                    clean_doc in self._pending_rag_cleanups
                    or clean_doc in self._active_rag_cleanups
                )
        rec_key = self._rag_cleanup_record_key(clean_doc)
        row = self.backend.get_by_id(rec_key, table="system_state")
        return (
            isinstance(row, dict)
            and str(row.get("state") or "")
            in ("rag_index_pending_cleanup", "rag_index_cleaning")
            and str(row.get("value") or "") == clean_doc
        )

    def _run_coordinated_rag_cleanup_surreal(
        self,
        *,
        clean_doc: str,
        actor_id: Optional[str],
        delete_fn: Callable[..., None],
        lease_seconds: int = 60,
        require_operational: bool = False,
        preclaimed_token: Optional[str] = None,
        preclaimed_rec_key: Optional[str] = None,
        on_success_audit: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        """Executa limpeza RAG sob protocolo unificado de admissão, trava OS, heartbeat independente e fechamento confirmado (F14-01/F14-02/F14-03)."""
        assert self.backend is not None
        from open_notebook.database.state_store import (
            SurrealTransactionError,
            to_record_id,
        )

        rec_key = (
            str(preclaimed_rec_key).strip()
            if preclaimed_rec_key is not None and str(preclaimed_rec_key).strip()
            else self._rag_cleanup_record_key(clean_doc)
        )
        rid = to_record_id("system_state", rec_key)
        effective_lease = max(5, int(lease_seconds))
        claim_token = preclaimed_token or f"ragdel:{uuid4().hex}"

        if preclaimed_token is None:
            lease_until = datetime.now(timezone.utc) + timedelta(
                seconds=effective_lease
            )
            try:
                self.backend.run_transaction(
                    """
                    BEGIN TRANSACTION;
                    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                    IF array::len($bl) = 1
                       AND $bl[0].lock_state IN ['active', 'pending']
                       AND $bl[0].expires_at > time::now() {
                        THROW "RAG_CLEANUP_BLOCKED";
                    };
                    IF $require_operational {
                        LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
                        IF array::len($mt) != 1 OR $mt[0].state != 'normal' {
                            THROW "RAG_CLEANUP_BLOCKED";
                        };
                    };
                    LET $cur = (SELECT * FROM $rid LIMIT 1);
                    IF array::len($cur) == 1
                       AND $cur[0].state == 'rag_index_cleaning'
                       AND $cur[0].owner != NONE
                       AND $cur[0].finished_at != NONE
                       AND $cur[0].finished_at > time::now() {
                        THROW "RAG_CLEANUP_IN_PROGRESS";
                    };
                    UPSERT $rid SET
                        key = $rkey,
                        state = 'rag_index_cleaning',
                        value = $doc_id,
                        details = {
                            document_id: $doc_id,
                            actor_id: $actor_id
                        },
                        owner = $ctok,
                        finished_at = $lease,
                        version = (version ?? 0) + 1,
                        updated_at = time::now();
                    COMMIT TRANSACTION;
                    """,
                    {
                        "rid": rid,
                        "rkey": rec_key,
                        "doc_id": clean_doc,
                        "actor_id": str(actor_id or ""),
                        "ctok": claim_token,
                        "lease": lease_until,
                        "require_operational": require_operational,
                    },
                )
            except SurrealTransactionError as exc:
                if exc.has_marker("RAG_CLEANUP_BLOCKED"):
                    raise RagCleanupBlockedError(
                        "Limpeza do índice RAG bloqueada durante quiesce de backup ou manutenção ativa."
                    ) from exc
                if exc.has_marker("RAG_CLEANUP_IN_PROGRESS"):
                    raise RagCleanupInProgressError(
                        "Limpeza do índice RAG já está em andamento por outro executor."
                    ) from exc
                raise

        def _renew_rag_claim(hb_backend: Optional[SurrealBackend] = None) -> bool:
            target = hb_backend if hb_backend is not None else self.backend
            assert target is not None
            rows = target.query_with_retry(
                f"""
                UPDATE $rid SET
                    finished_at = IF finished_at > (time::now() + {effective_lease}s)
                        THEN finished_at
                        ELSE (time::now() + {effective_lease}s)
                    END,
                    version = (version ?? 1) + 1,
                    updated_at = time::now()
                WHERE key = $rkey
                  AND state = 'rag_index_cleaning'
                  AND owner = $ctok
                  AND finished_at != NONE
                  AND finished_at > time::now()
                RETURN AFTER;
                """,
                {
                    "rid": rid,
                    "rkey": rec_key,
                    "ctok": claim_token,
                },
                idempotent=True,
            )
            return bool(rows)

        claim_guard: Dict[str, Any] = {
            "rid": rid,
            "rkey": rec_key,
            "ctok": claim_token,
            "lease_seconds": effective_lease,
        }
        os_lock_cm = (
            self.storage.try_acquire_prepared_write_lock(rec_key, blocking=False)
            if hasattr(self.storage, "try_acquire_prepared_write_lock")
            else nullcontext()
        )
        close_res: Dict[str, Any] = {
            "claim_closed": False,
            "claim_close_status": "pending_recovery",
            "reconciliation_cleared": False,
            "obligation_recoverable": True,
        }
        try:
            with os_lock_cm:
                try:
                    with self._physical_op_heartbeat(
                        _renew_rag_claim,
                        interval_seconds=float(effective_lease) / 3.0,
                        lease_seconds=float(effective_lease),
                        use_independent_connection=True,
                        track_local_inflight=True,
                    ) as hb:
                        delete_fn(
                            before_batch=hb.assert_healthy,
                            claim_guard=claim_guard,
                        )
                except Exception as exc:
                    self.record_pending_rag_cleanup(
                        document_id=clean_doc,
                        actor_id=actor_id,
                        error=exc,
                        expected_owner=claim_token,
                        rec_key_override=rec_key,
                    )
                    raise

                try:
                    if on_success_audit is not None:
                        on_success_audit()
                finally:
                    close_res = self._close_rag_cleanup_claim(
                        rec_key=rec_key,
                        claim_token=claim_token,
                    )
        except PreparedWriteLockBusyError as busy_exc:
            # Outro executor vivo ainda segura a trava OS local (mesmo que o lease DB tenha expirado).
            self.record_pending_rag_cleanup(
                document_id=clean_doc,
                actor_id=actor_id,
                error=busy_exc,
                expected_owner=claim_token,
                rec_key_override=rec_key,
            )
            raise RagCleanupInProgressError(
                "Limpeza do índice RAG ainda está ativa em outro processo (trava OS ocupada)."
            ) from busy_exc
        # Não remover o arquivo de trava OS para `rec_key` determinístico/reutilizável:
        # unlink após unlock criaria corrida POSIX flock entre tentativas concorrentes do mesmo documento.
        return close_res

    def _delete_document_chunks_coordinated(
        self,
        *,
        document_id: str,
        actor_id: Optional[str] = None,
        lease_seconds: int = 60,
        batch_size: int = 200,
    ) -> Dict[str, Any]:
        """Remove `extracted_chunk` no purge sob protocolo coordenado com backup_lock, heartbeat independente e lotes paginados."""
        assert self.backend is not None
        clean_doc = str(document_id or "").strip()

        def _delete_chunks(
            *,
            before_batch: Optional[Callable[[], None]] = None,
            claim_guard: Optional[Dict[str, Any]] = None,
        ) -> None:
            assert self.backend is not None
            del_fn = self.backend.delete_where
            supports_paginated = False
            try:
                sig = inspect.signature(del_fn)
                params = sig.parameters
                supports_paginated = (
                    any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                    or ("batch_size" in params and "claim_guard" in params)
                )
            except (TypeError, ValueError):
                supports_paginated = False
            if supports_paginated:
                del_fn(
                    "extracted_chunk",
                    "document_id",
                    clean_doc,
                    target_table="document",
                    batch_size=max(1, int(batch_size)),
                    before_batch=before_batch,
                    claim_guard=claim_guard,
                )
            else:
                if before_batch is not None:
                    before_batch()
                del_fn(
                    "extracted_chunk",
                    "document_id",
                    clean_doc,
                    target_table="document",
                )
                if before_batch is not None:
                    before_batch()

        return self._run_coordinated_rag_cleanup_surreal(
            clean_doc=clean_doc,
            actor_id=actor_id,
            delete_fn=_delete_chunks,
            lease_seconds=lease_seconds,
            require_operational=False,
        )

    def execute_post_purge_rag_cleanup(
        self,
        *,
        document_id: str,
        rag_engine: Any,
        actor_id: Optional[str] = None,
        lease_seconds: int = 60,
        batch_size: int = 200,
    ) -> Dict[str, Any]:
        """Executa limpeza RAG pós-purge (chamada pela API) sob o mesmo protocolo de admissão, autoridade e drenagem (F14-02)."""
        clean_doc = str(document_id or "").strip()
        if self.backend is None:
            claim_token = f"ragmem:{uuid4().hex}"
            with self._file_ref_lock:
                if self._is_in_memory_backup_quiesce_active():
                    raise RagCleanupBlockedError(
                        "Limpeza do índice RAG bloqueada durante quiesce de backup ativo."
                    )
                if clean_doc in self._active_rag_cleanups:
                    raise RagCleanupInProgressError(
                        "Limpeza do índice RAG já está em andamento por outro executor."
                    )
                self._active_rag_cleanups[clean_doc] = claim_token
                self._inflight_physical_ops += 1
            try:
                try:
                    self._invoke_rag_remove(
                        rag_engine, clean_doc, batch_size=batch_size
                    )
                except Exception:
                    with self._file_ref_lock:
                        if self._active_rag_cleanups.get(clean_doc) == claim_token:
                            self._active_rag_cleanups.pop(clean_doc, None)
                    raise
                with self._file_ref_lock:
                    if self._active_rag_cleanups.get(clean_doc) == claim_token:
                        self._active_rag_cleanups.pop(clean_doc, None)
                    self._pending_rag_cleanups.pop(clean_doc, None)
            finally:
                with self._file_ref_lock:
                    if self._active_rag_cleanups.get(clean_doc) == claim_token:
                        self._active_rag_cleanups.pop(clean_doc, None)
                    self._inflight_physical_ops = max(0, self._inflight_physical_ops - 1)
            return {
                "claim_closed": True,
                "claim_close_status": "closed",
                "reconciliation_cleared": True,
                "obligation_recoverable": False,
            }

        def _delete_via_engine(
            *,
            before_batch: Optional[Callable[[], None]] = None,
            claim_guard: Optional[Dict[str, Any]] = None,
        ) -> None:
            self._invoke_rag_remove(
                rag_engine,
                clean_doc,
                batch_size=batch_size,
                before_batch=before_batch,
                claim_guard=claim_guard,
            )

        return self._run_coordinated_rag_cleanup_surreal(
            clean_doc=clean_doc,
            actor_id=actor_id,
            delete_fn=_delete_via_engine,
            lease_seconds=lease_seconds,
            require_operational=False,
        )

    def reconcile_document_rag_cleanup(
        self,
        *,
        actor_id: str,
        document_id: str,
        rag_engine: Any,
        token_scopes: Optional[Set[str]] = None,
        lease_seconds: int = 60,
        batch_size: int = 200,
    ) -> Dict[str, Any]:
        """Reexecuta limpeza do índice RAG para documento já purgado sem exigir sua existência (F13-04/F14-01..03).

        Exige permissão administrativa `documents:purge` (fail-closed), preserva tombstones,
        usa protocolo coordenado com backup_lock/heartbeat independente/exclusão paginada e
        reporta honestamente se o encerramento do claim foi confirmado, pendente ou indeterminado.
        """
        self._require(
            actor_id,
            PermissionCatalog.DOCUMENTS_PURGE,
            node=None,
            token_scopes=token_scopes,
        )
        clean_doc = str(document_id or "").strip()
        if not clean_doc:
            raise KeyError("Documento não encontrado.")
        if self.documents.get(clean_doc) is not None:
            raise ValueError(
                "Documento ainda está ativo; utilize a operação de purge definitiva."
            )
        has_tombstone = any(
            t.target_type == "document" and t.target_id == clean_doc
            for t in self.tombstones
        )
        has_obligation = self._has_any_rag_cleanup_obligation(clean_doc)
        if not has_tombstone and not has_obligation:
            raise KeyError(
                "Documento não encontrado e sem tombstone ou obrigação pendente de limpeza RAG."
            )

        if self.backend is None:
            claim_token = f"ragmem:{uuid4().hex}"
            with self._file_ref_lock:
                if self._is_in_memory_backup_quiesce_active():
                    raise RagCleanupBlockedError(
                        "Limpeza do índice RAG bloqueada durante quiesce de backup ativo."
                    )
                if clean_doc in self._active_rag_cleanups:
                    raise RagCleanupInProgressError(
                        "Limpeza do índice RAG já está em andamento por outro executor."
                    )
                self._active_rag_cleanups[clean_doc] = claim_token
                self._inflight_physical_ops += 1
            try:
                try:
                    self._invoke_rag_remove(
                        rag_engine, clean_doc, batch_size=batch_size
                    )
                except Exception as exc:
                    queued = self.record_pending_rag_cleanup(
                        document_id=clean_doc,
                        actor_id=actor_id,
                        error=exc,
                        expected_owner=claim_token,
                    )
                    self.audit.record(
                        action="rag.index.cleanup",
                        resource_type="document",
                        resource_id=clean_doc,
                        outcome="failure",
                        actor_id=actor_id,
                        reason=(
                            f"Nova tentativa autorizada de limpeza RAG falhou "
                            f"(reconciliação_enfileirada={queued}): {exc}"
                        ),
                    )
                    raise RagIndexCleanupError(
                        "Falha ao reconciliar limpeza do índice RAG do documento purgado.",
                        document_id=clean_doc,
                        original_error=exc,
                        logical_deleted=True,
                        physical_deleted=True,
                        reconciliation_queued=queued,
                    ) from exc

                with self._file_ref_lock:
                    if self._active_rag_cleanups.get(clean_doc) == claim_token:
                        self._active_rag_cleanups.pop(clean_doc, None)
                    self._pending_rag_cleanups.pop(clean_doc, None)
                self.audit.record(
                    action="rag.index.cleanup",
                    resource_type="document",
                    resource_id=clean_doc,
                    outcome="success",
                    actor_id=actor_id,
                    reason="Limpeza do índice RAG reconciliada com sucesso; tombstone preservado.",
                )
            finally:
                with self._file_ref_lock:
                    if self._active_rag_cleanups.get(clean_doc) == claim_token:
                        self._active_rag_cleanups.pop(clean_doc, None)
                    self._inflight_physical_ops = max(0, self._inflight_physical_ops - 1)
            return {
                "document_id": clean_doc,
                "logical_deleted": True,
                "rag_index_deleted": True,
                "tombstone_preserved": has_tombstone,
                "reconciliation_cleared": True,
                "claim_closed": True,
                "claim_close_status": "closed",
                "obligation_recoverable": False,
            }

        def _audit_manual_success() -> None:
            self.audit.record(
                action="rag.index.cleanup",
                resource_type="document",
                resource_id=clean_doc,
                outcome="success",
                actor_id=actor_id,
                reason="Limpeza do índice RAG reconciliada com sucesso; tombstone preservado.",
            )

        def _delete_manual(
            *,
            before_batch: Optional[Callable[[], None]] = None,
            claim_guard: Optional[Dict[str, Any]] = None,
        ) -> None:
            self._invoke_rag_remove(
                rag_engine,
                clean_doc,
                batch_size=batch_size,
                before_batch=before_batch,
                claim_guard=claim_guard,
            )

        try:
            close_res = self._run_coordinated_rag_cleanup_surreal(
                clean_doc=clean_doc,
                actor_id=actor_id,
                delete_fn=_delete_manual,
                lease_seconds=lease_seconds,
                require_operational=False,
                on_success_audit=_audit_manual_success,
            )
        except (RagCleanupBlockedError, RagCleanupInProgressError):
            raise
        except Exception as exc:
            try:
                queued = self._has_any_rag_cleanup_obligation(clean_doc)
            except Exception:
                queued = False
            self.audit.record(
                action="rag.index.cleanup",
                resource_type="document",
                resource_id=clean_doc,
                outcome="failure",
                actor_id=actor_id,
                reason=(
                    f"Nova tentativa autorizada de limpeza RAG falhou "
                    f"(reconciliação_enfileirada={queued}): {exc}"
                ),
            )
            raise RagIndexCleanupError(
                "Falha ao reconciliar limpeza do índice RAG do documento purgado.",
                document_id=clean_doc,
                original_error=exc,
                logical_deleted=True,
                physical_deleted=True,
                reconciliation_queued=queued,
            ) from exc

        return {
            "document_id": clean_doc,
            "logical_deleted": True,
            "rag_index_deleted": True,
            "tombstone_preserved": has_tombstone,
            "reconciliation_cleared": bool(close_res["reconciliation_cleared"]),
            "claim_closed": bool(close_res["claim_closed"]),
            "claim_close_status": str(close_res["claim_close_status"]),
            "obligation_recoverable": bool(close_res["obligation_recoverable"]),
        }

    def reconcile_pending_rag_cleanups(
        self,
        rag_engine: Any,
        *,
        max_items: int = DEFAULT_RECONCILE_BATCH_SIZE,
        max_seconds: float = DEFAULT_RECONCILE_MAX_SECONDS,
        after_cursor: Any = _UNSET_CURSOR,
        stop_event: Optional[threading.Event] = None,
        require_operational: bool = True,
        lease_seconds: int = 60,
        batch_size: int = 200,
    ) -> Dict[str, Any]:
        """Reconciliador periódico limitado e idempotente para obrigações pendentes de limpeza RAG (F13-04/F14-01..03)."""
        summary: Dict[str, Any] = {
            "scanned": 0,
            "removed": 0,
            "skipped": 0,
            "failed": 0,
            "claim_close_pending": 0,
            "claim_close_indeterminate": 0,
            "errors": [],
            "blocked": False,
            "stopped_early": False,
            "exhausted": True,
            "next_cursor": None,
        }
        batch_limit = max(1, int(max_items))
        time_budget = max(0.05, float(max_seconds))
        deadline = time.monotonic() + time_budget
        cursor: Optional[str] = (
            self._last_rag_reconcile_cursor
            if after_cursor is _UNSET_CURSOR
            else (None if after_cursor is None else (str(after_cursor).strip() or None))
        )
        last_cursor: Optional[str] = cursor
        has_more = False

        if self.backend is None:
            if require_operational and self._is_in_memory_backup_quiesce_active():
                summary["blocked"] = True
                summary["exhausted"] = False
                summary["next_cursor"] = last_cursor
                if after_cursor is _UNSET_CURSOR:
                    self._last_rag_reconcile_cursor = summary["next_cursor"]
                return summary
            with self._file_ref_lock:
                doc_ids = sorted(
                    d for d in self._pending_rag_cleanups if cursor is None or d > cursor
                )
            has_more = len(doc_ids) > batch_limit
            for doc_id in doc_ids[:batch_limit]:
                if stop_event is not None and stop_event.is_set():
                    summary["stopped_early"] = True
                    break
                if summary["scanned"] > 0 and time.monotonic() >= deadline:
                    summary["stopped_early"] = True
                    break
                admitted_mem = False
                mem_ctok = f"ragmem:{uuid4().hex}"
                with self._file_ref_lock:
                    if require_operational and self._is_in_memory_backup_quiesce_active():
                        summary["blocked"] = True
                    elif (
                        doc_id in self._pending_rag_cleanups
                        and doc_id not in self._active_rag_cleanups
                    ):
                        self._active_rag_cleanups[doc_id] = mem_ctok
                        self._inflight_physical_ops += 1
                        admitted_mem = True
                if summary["blocked"]:
                    break
                if not admitted_mem:
                    last_cursor = doc_id
                    summary["skipped"] += 1
                    continue
                summary["scanned"] += 1
                try:
                    if self.documents.get(doc_id) is not None:
                        last_cursor = doc_id
                        summary["skipped"] += 1
                        continue
                    try:
                        self._invoke_rag_remove(
                            rag_engine, doc_id, batch_size=batch_size
                        )
                    except Exception as exc:
                        self.record_pending_rag_cleanup(
                            document_id=doc_id,
                            error=exc,
                            expected_owner=mem_ctok,
                        )
                        self.audit.record(
                            action="rag.index.cleanup.reconciled",
                            resource_type="document",
                            resource_id=doc_id,
                            outcome="failure",
                            reason=f"Falha ao reconciliar limpeza RAG para '{doc_id}': {exc}",
                        )
                        last_cursor = doc_id
                        summary["failed"] += 1
                        summary["errors"].append(
                            {
                                "document_id": doc_id,
                                "error_type": type(exc).__name__,
                                "error": str(exc),
                            }
                        )
                        continue
                    with self._file_ref_lock:
                        if self._active_rag_cleanups.get(doc_id) == mem_ctok:
                            self._active_rag_cleanups.pop(doc_id, None)
                        self._pending_rag_cleanups.pop(doc_id, None)
                    self.audit.record(
                        action="rag.index.cleanup.reconciled",
                        resource_type="document",
                        resource_id=doc_id,
                        outcome="success",
                        reason="Limpeza pendente do índice RAG concluída pelo reconciliador.",
                    )
                    last_cursor = doc_id
                    summary["removed"] += 1
                finally:
                    with self._file_ref_lock:
                        if self._active_rag_cleanups.get(doc_id) == mem_ctok:
                            self._active_rag_cleanups.pop(doc_id, None)
                        self._inflight_physical_ops = max(
                            0, self._inflight_physical_ops - 1
                        )

            if summary["blocked"] or summary["stopped_early"] or has_more:
                summary["exhausted"] = False
                summary["next_cursor"] = last_cursor
            else:
                summary["exhausted"] = True
                summary["next_cursor"] = None
            if after_cursor is _UNSET_CURSOR:
                self._last_rag_reconcile_cursor = summary["next_cursor"]
            return summary

        from open_notebook.database.state_store import (
            SurrealTransactionError,
            _normalize_from_surreal,
            to_record_id,
        )

        if require_operational:
            try:
                gate_rows = self.backend.query(
                    """
                    RETURN {
                        mt: (SELECT state FROM system_state:maintenance LIMIT 1),
                        bl: (SELECT id FROM backup_lock:singleton WHERE lock_state IN ['active', 'pending'] AND expires_at > time::now() LIMIT 1)
                    };
                    """
                )
                if (
                    isinstance(gate_rows, list)
                    and len(gate_rows) == 1
                    and isinstance(gate_rows[0], dict)
                ):
                    g = _normalize_from_surreal(gate_rows[0])
                    mt_list = g.get("mt") if isinstance(g.get("mt"), list) else []
                    bl_list = g.get("bl") if isinstance(g.get("bl"), list) else []
                    mt_ok = (
                        len(mt_list) == 1
                        and isinstance(mt_list[0], dict)
                        and str(mt_list[0].get("state") or "") == "normal"
                    )
                    if not mt_ok or bool(bl_list):
                        summary["blocked"] = True
                        summary["exhausted"] = False
                        summary["next_cursor"] = last_cursor
                        if after_cursor is _UNSET_CURSOR:
                            self._last_rag_reconcile_cursor = summary["next_cursor"]
                        return summary
            except Exception:
                summary["blocked"] = True
                summary["exhausted"] = False
                summary["next_cursor"] = last_cursor
                if after_cursor is _UNSET_CURSOR:
                    self._last_rag_reconcile_cursor = summary["next_cursor"]
                return summary

        params: Dict[str, Any] = {"lim": batch_limit + 1}
        cursor_clause = ""
        if cursor:
            cursor_clause = " AND key > $after"
            params["after"] = cursor
        candidates = self.backend.query(
            f"""
            SELECT * FROM system_state
            WHERE (
                (state = 'rag_index_pending_cleanup' AND owner = NONE)
                OR (
                    state = 'rag_index_cleaning'
                    AND finished_at != NONE
                    AND finished_at <= time::now()
                )
            ){cursor_clause}
            ORDER BY key ASC
            LIMIT $lim;
            """,
            params,
        )
        rows = [
            _normalize_from_surreal(r)
            for r in (candidates or [])
            if isinstance(r, dict)
        ]
        has_more = len(rows) > batch_limit
        rag_lease_seconds = max(5, int(lease_seconds))
        for row in rows[:batch_limit]:
            if stop_event is not None and stop_event.is_set():
                summary["stopped_early"] = True
                break
            if summary["scanned"] > 0 and time.monotonic() >= deadline:
                summary["stopped_early"] = True
                break
            rec_key = str(
                row.get("key") or str(row.get("id") or "").split(":", 1)[-1]
            ).strip()
            doc_id = str(row.get("value") or "").strip()
            if not rec_key or not doc_id:
                summary["skipped"] += 1
                if rec_key:
                    last_cursor = rec_key
                continue
            summary["scanned"] += 1
            if self.backend.get_by_id(doc_id, table="document") is not None:
                last_cursor = rec_key
                summary["skipped"] += 1
                continue

            # Se outro processo vivo ainda detém trava OS local para este claim expirado, não rouba.
            if (
                hasattr(self.storage, "is_operation_lock_held")
                and self.storage.is_operation_lock_held(rec_key)
            ):
                last_cursor = rec_key
                summary["skipped"] += 1
                continue

            rid = to_record_id("system_state", rec_key)
            claim_token = f"ragdel:{uuid4().hex}"
            rag_lease_until = datetime.now(timezone.utc) + timedelta(
                seconds=rag_lease_seconds
            )
            try:
                self.backend.run_transaction(
                    """
                    BEGIN TRANSACTION;
                    LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
                    IF array::len($bl) = 1
                       AND $bl[0].lock_state IN ['active', 'pending']
                       AND $bl[0].expires_at > time::now() {
                        THROW "RAG_CLEANUP_BLOCKED";
                    };
                    IF $require_operational {
                        LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
                        IF array::len($mt) != 1 OR $mt[0].state != 'normal' {
                            THROW "RAG_CLEANUP_BLOCKED";
                        };
                    };
                    LET $claimed = (
                        UPDATE $rid SET
                            state = 'rag_index_cleaning',
                            owner = $ctok,
                            finished_at = $lease,
                            version = (version ?? 1) + 1,
                            updated_at = time::now()
                        WHERE key = $rkey
                          AND (
                            (state = 'rag_index_pending_cleanup' AND owner = NONE)
                            OR (
                                state = 'rag_index_cleaning'
                                AND finished_at != NONE
                                AND finished_at <= time::now()
                            )
                          )
                        RETURN AFTER
                    );
                    IF array::len($claimed) != 1 {
                        THROW "RAG_CLAIM_CONFLICT";
                    };
                    COMMIT TRANSACTION;
                    RETURN $claimed[0];
                    """,
                    {
                        "rid": rid,
                        "rkey": rec_key,
                        "ctok": claim_token,
                        "lease": rag_lease_until,
                        "require_operational": require_operational,
                    },
                )
            except SurrealTransactionError as exc:
                if exc.has_marker("RAG_CLEANUP_BLOCKED"):
                    summary["blocked"] = True
                    summary["scanned"] -= 1
                    break
                last_cursor = rec_key
                summary["skipped"] += 1
                continue
            except Exception as exc:
                if "RAG_CLEANUP_BLOCKED" in str(exc):
                    summary["blocked"] = True
                    summary["scanned"] -= 1
                    break
                last_cursor = rec_key
                summary["skipped"] += 1
                continue

            def _audit_worker_success(_doc_id: str = doc_id) -> None:
                self.audit.record(
                    action="rag.index.cleanup.reconciled",
                    resource_type="document",
                    resource_id=_doc_id,
                    outcome="success",
                    reason="Limpeza pendente do índice RAG concluída pelo reconciliador.",
                )

            def _delete_worker(
                *,
                before_batch: Optional[Callable[[], None]] = None,
                claim_guard: Optional[Dict[str, Any]] = None,
                _doc_id: str = doc_id,
            ) -> None:
                self._invoke_rag_remove(
                    rag_engine,
                    _doc_id,
                    batch_size=batch_size,
                    before_batch=before_batch,
                    claim_guard=claim_guard,
                )

            try:
                close_res = self._run_coordinated_rag_cleanup_surreal(
                    clean_doc=doc_id,
                    actor_id=None,
                    delete_fn=_delete_worker,
                    lease_seconds=rag_lease_seconds,
                    require_operational=require_operational,
                    preclaimed_token=claim_token,
                    preclaimed_rec_key=rec_key,
                    on_success_audit=_audit_worker_success,
                )
            except RagCleanupInProgressError:
                last_cursor = rec_key
                summary["skipped"] += 1
                continue
            except Exception as exc:
                self.audit.record(
                    action="rag.index.cleanup.reconciled",
                    resource_type="document",
                    resource_id=doc_id,
                    outcome="failure",
                    reason=f"Falha ao reconciliar limpeza RAG para '{doc_id}': {exc}",
                )
                last_cursor = rec_key
                summary["failed"] += 1
                summary["errors"].append(
                    {
                        "document_id": doc_id,
                        "obligation_id": rec_key,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                )
                continue

            if close_res.get("claim_close_status") == "pending_recovery":
                summary["claim_close_pending"] += 1
            elif close_res.get("claim_close_status") == "indeterminate":
                summary["claim_close_indeterminate"] += 1
            last_cursor = rec_key
            summary["removed"] += 1

        if summary["blocked"] or summary["stopped_early"] or has_more:
            summary["exhausted"] = False
            summary["next_cursor"] = last_cursor
        else:
            summary["exhausted"] = True
            summary["next_cursor"] = None
        if after_cursor is _UNSET_CURSOR:
            self._last_rag_reconcile_cursor = summary["next_cursor"]
        return summary

    def diagnose_integrity(self) -> Dict[str, Any]:
        """Diagnóstico administrativo somente leitura das invariantes de bibliotecas, diretórios, documentos e arquivos."""
        folders_without_library: List[str] = []
        folders_invalid_parent: List[str] = []
        folders_circular: List[str] = []
        for fid, folder in list(self.folders.items()):
            lib = self.libraries.get(folder.library_id)
            if not lib or lib.deleted_at is not None:
                folders_without_library.append(fid)
                continue
            cursor = folder.parent_id
            visited: Set[str] = {fid}
            while cursor:
                if cursor in visited:
                    folders_circular.append(fid)
                    break
                visited.add(cursor)
                parent = self.folders.get(cursor)
                if not parent or parent.deleted_at is not None or parent.library_id != folder.library_id:
                    folders_invalid_parent.append(fid)
                    break
                cursor = parent.parent_id

        docs_without_library: List[str] = []
        docs_missing_folder: List[str] = []
        docs_folder_lib_mismatch: List[str] = []
        for did, doc in list(self.documents.items()):
            lib = self.libraries.get(doc.library_id)
            if not lib or lib.deleted_at is not None:
                docs_without_library.append(did)
                continue
            if doc.folder_id:
                doc_folder = self.folders.get(doc.folder_id)
                if not doc_folder or doc_folder.deleted_at is not None:
                    docs_missing_folder.append(did)
                elif doc_folder.library_id != doc.library_id:
                    docs_folder_lib_mismatch.append(did)

        orphan_versions: List[str] = []
        missing_file_objects: List[str] = []
        ref_counts: Dict[str, int] = {}
        for vid, ver in list(self.versions.items()):
            if ver.document_id not in self.documents:
                orphan_versions.append(vid)
            if ver.file_object_id not in self.file_objects_by_id:
                missing_file_objects.append(ver.file_object_id)
            else:
                ref_counts[ver.file_object_id] = ref_counts.get(ver.file_object_id, 0) + 1

        ref_count_mismatches: List[Dict[str, Any]] = []
        for fobj_id, fobj in list(self.file_objects_by_id.items()):
            expected = ref_counts.get(fobj_id, 0)
            if fobj.ref_count != expected:
                ref_count_mismatches.append(
                    {"file_object_id": fobj_id, "recorded_ref_count": fobj.ref_count, "actual_refs": expected}
                )

        issues_total = (
            len(folders_without_library)
            + len(folders_invalid_parent)
            + len(folders_circular)
            + len(docs_without_library)
            + len(docs_missing_folder)
            + len(docs_folder_lib_mismatch)
            + len(orphan_versions)
            + len(missing_file_objects)
            + len(ref_count_mismatches)
        )
        return {
            "healthy": issues_total == 0,
            "issues_total": issues_total,
            "folders_without_library": sorted(folders_without_library),
            "folders_invalid_parent_or_mismatch": sorted(folders_invalid_parent),
            "folders_circular_chain": sorted(folders_circular),
            "documents_without_library": sorted(docs_without_library),
            "documents_missing_folder": sorted(docs_missing_folder),
            "documents_folder_library_mismatch": sorted(docs_folder_lib_mismatch),
            "orphan_versions": sorted(orphan_versions),
            "missing_file_objects": sorted(set(missing_file_objects)),
            "file_ref_count_mismatches": ref_count_mismatches,
        }

    def inventory_physical_originals(self) -> Dict[str, Any]:
        """Inventário somente leitura (`dry-run`) do ciclo de vida físico em originals/ (CR37-F12-05).

        Diferencia sem mutações ou exclusões destrutivas:
        - originais ativos referenciados por ``file_object``;
        - originais em ``file_object`` pendente/em exclusão (`pending_delete` / `deleting`);
        - cópias preparadas ativas (`prepared_original_active` com lease vigente);
        - obrigações recuperáveis de limpeza (`replaced_original_*`, `prepared_original_*` expiradas/pendentes);
        - atividade concorrente transitória detectada entre snapshots pré e pós-varredura;
        - órfãos históricos não rastreados (ex.: anteriores à CR37-FINAL-12).
        """
        def _canonical_target_key(rel_posix: str) -> Tuple[str, bool]:
            parts = rel_posix.split("/")
            leaf = parts[-1]
            if leaf.startswith(".") and leaf.endswith(".part") and len(leaf) > 6:
                base_leaf = leaf[1:-5]
                prefix = "/".join(parts[:-1])
                return (f"{prefix}/{base_leaf}" if prefix else base_leaf), True
            return rel_posix, False

        def _snapshot_metadata() -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
            ref_active: Set[str] = set()
            ref_pending_del: Set[str] = set()
            prep_active: Set[str] = set()
            obligations: Set[str] = set()
            if self.backend is not None:
                from open_notebook.database.state_store import _normalize_from_surreal

                fobj_rows = (
                    self.backend.query_with_retry(
                        "SELECT * FROM file_object;", idempotent=True
                    )
                    or []
                )
                for raw in fobj_rows:
                    if not isinstance(raw, dict):
                        continue
                    norm = _normalize_from_surreal(raw)
                    skey = str(norm.get("storage_key") or "").strip()
                    if not skey:
                        continue
                    qstat = str(norm.get("quarantine_status") or "")
                    rcount = int(norm.get("ref_count") or 0)
                    if rcount == 0 and qstat in (
                        QuarantineStatus.PENDING_DELETE.value,
                        QuarantineStatus.DELETING.value,
                    ):
                        ref_pending_del.add(skey)
                    else:
                        ref_active.add(skey)

                state_rows = (
                    self.backend.query_with_retry(
                        """
                        SELECT *,
                            (finished_at != NONE AND finished_at > time::now()) AS lease_active
                        FROM system_state
                        WHERE state IN [
                            'replaced_original_pending_unlink',
                            'replaced_original_deleting',
                            'prepared_original_active',
                            'prepared_original_pending_unlink',
                            'prepared_original_deleting'
                        ];
                        """,
                        idempotent=True,
                    )
                    or []
                )
                for raw_st in state_rows:
                    if not isinstance(raw_st, dict):
                        continue
                    norm_st = _normalize_from_surreal(raw_st)
                    skey = str(norm_st.get("value") or "").strip()
                    if not skey:
                        continue
                    st_name = str(norm_st.get("state") or "")
                    if st_name == "prepared_original_active" and bool(
                        norm_st.get("lease_active")
                    ):
                        prep_active.add(skey)
                    else:
                        obligations.add(skey)
            else:
                with self._file_ref_lock:
                    for fobj in self.file_objects_by_id.values():
                        if int(fobj.ref_count) == 0 and fobj.quarantine_status in (
                            QuarantineStatus.PENDING_DELETE.value,
                            QuarantineStatus.DELETING.value,
                        ):
                            ref_pending_del.add(fobj.storage_key)
                        else:
                            ref_active.add(fobj.storage_key)
                    obligations.update(self._pending_replaced_unlinks)
            return ref_active, ref_pending_del, prep_active, obligations

        pre_active, pre_pending_del, pre_prep_active, pre_obligations = (
            _snapshot_metadata()
        )
        orig_root = self.storage.subdir("originals").resolve()
        disk_entries: List[str] = []
        for path in orig_root.rglob("*"):
            if path.is_file():
                disk_entries.append(path.relative_to(orig_root).as_posix())
        disk_entries.sort()
        post_active, post_pending_del, post_prep_active, post_obligations = (
            _snapshot_metadata()
        )

        referenced_files: List[str] = []
        pending_file_object_unlinks: List[str] = []
        active_prepared_files: List[str] = []
        recoverable_obligation_files: List[str] = []
        transient_concurrent_files: List[str] = []
        untracked_historical_orphans: List[str] = []

        active_any = pre_active | post_active
        pending_del_any = pre_pending_del | post_pending_del
        prep_active_any = pre_prep_active | post_prep_active
        obligations_any = pre_obligations | post_obligations
        all_known_pre = (
            pre_active | pre_pending_del | pre_prep_active | pre_obligations
        )
        all_known_post = (
            post_active | post_pending_del | post_prep_active | post_obligations
        )
        on_disk_base_keys: Set[str] = set()
        for rel_entry in disk_entries:
            base_key, is_part = _canonical_target_key(rel_entry)
            if not is_part:
                on_disk_base_keys.add(base_key)
            if not is_part and base_key in active_any:
                referenced_files.append(rel_entry)
            elif not is_part and base_key in pending_del_any:
                pending_file_object_unlinks.append(rel_entry)
            elif base_key in prep_active_any:
                active_prepared_files.append(rel_entry)
            elif base_key in obligations_any:
                recoverable_obligation_files.append(rel_entry)
            elif not (orig_root / rel_entry).exists():
                transient_concurrent_files.append(rel_entry)
            elif base_key not in all_known_pre and base_key in all_known_post:
                transient_concurrent_files.append(rel_entry)
            else:
                untracked_historical_orphans.append(rel_entry)

        missing_referenced = sorted(
            key
            for key in (pre_active & post_active)
            if key not in on_disk_base_keys
        )

        return {
            "dry_run": True,
            "persistence_mode": (
                "surrealdb"
                if self.backend is not None
                else "in_memory_non_persistent"
            ),
            "total_physical_files": len(disk_entries),
            "referenced_by_file_object": referenced_files,
            "pending_file_object_unlink": pending_file_object_unlinks,
            "active_prepared_originals": active_prepared_files,
            "recoverable_unlink_obligations": recoverable_obligation_files,
            "transient_concurrent_activity": transient_concurrent_files,
            "untracked_historical_orphans": untracked_historical_orphans,
            "missing_referenced_originals": missing_referenced,
        }

    def authorized_document_ids(
        self,
        *,
        user_id: str,
        library_ids: Optional[List[str]] = None,
        folder_id: Optional[str] = None,
        include_subfolders: bool = True,
        document_ids: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        require_indexable: bool = True,
        token_scopes: Optional[Set[str]] = None,
    ) -> List[str]:
        """Resolve no backend a lista exata de documentos legíveis e não-excluídos pelo usuário."""
        allowed_folders: Optional[Set[str]] = None
        if folder_id:
            allowed_folders = {folder_id}
            if include_subfolders:
                added = True
                while added:
                    added = False
                    for fid, f in self.folders.items():
                        if f.parent_id in allowed_folders and fid not in allowed_folders:
                            allowed_folders.add(fid)
                            added = True

        result: List[str] = []
        lib_filter = set(library_ids) if library_ids else None
        doc_filter = set(document_ids) if document_ids else None
        tag_filter = set(tags) if tags else None

        for doc_id, doc in list(self.documents.items()):
            if doc.deleted_at is not None or doc.status == DocumentStatus.PENDING_DELETE:
                continue
            if doc.quarantine_status != QuarantineStatus.APPROVED:
                continue
            if doc.status == DocumentStatus.QUARANTINED:
                continue
            if lib_filter is not None and doc.library_id not in lib_filter:
                continue
            if allowed_folders is not None and doc.folder_id not in allowed_folders:
                continue
            if doc_filter is not None and doc_id not in doc_filter:
                continue
            if tag_filter is not None and not tag_filter.issubset(set(doc.tags)):
                continue

            try:
                node = self.document_node(doc_id)
                if require_indexable and not self.effective_privacy_policy(doc_id).indexing_allowed:
                    continue
            except (KeyError, ValueError) as exc:
                self.audit.record(
                    action="integrity.inconsistent_record",
                    resource_type="document",
                    resource_id=doc_id,
                    outcome="denied",
                    actor_id=user_id,
                    reason=str(exc),
                )
                continue

            if self.pdp.evaluate(
                user_id,
                PermissionCatalog.DOCUMENTS_READ,
                node,
                token_scopes=token_scopes,
            ).allowed:
                result.append(doc_id)
        return result
