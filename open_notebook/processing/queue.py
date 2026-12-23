"""Fila persistente de processamento com idempotência, prioridades e semáforo de GPU."""

from __future__ import annotations

import asyncio
import hashlib
import os
import shlex
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    List,
    MutableMapping,
    Optional,
    Set,
    Tuple,
)
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.database.state_store import (
    DistributedLeaseLock,
    DistributedLockConflictError,
    PersistentModelMap,
    SurrealBackend,
    SurrealTransactionError,
    _prepare_payload,
    to_record_id,
    validate_single_record,
)


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    COMPLETED_WITH_WARNINGS = "completed_with_warnings"
    ERROR = "error"
    CANCELLED = "cancelled"
    BLOCKED_BY_SECURITY = "blocked_by_security"


class ProcessingJob(BaseModel):
    id: str = Field(default_factory=lambda: f"processing_job:{uuid4().hex}")
    job_type: str
    document_id: str
    document_version_id: Optional[str] = None
    actor_id: str
    idempotency_key: str
    priority: int = 5  # 1 = mais alta, 10 = mais baixa
    status: JobStatus = JobStatus.PENDING
    progress_pct: float = 0.0
    attempts: int = 0
    max_attempts: int = 3
    worker_id: Optional[str] = None
    claim_token: Optional[str] = None
    fencing_token: int = 0
    lease_until: Optional[datetime] = None
    payload: Dict[str, Any] = Field(default_factory=dict)
    result: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    operation_revision: int = 0
    restore_epoch: int = 1
    pause_reason: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class GpuLeaseLostError(RuntimeError):
    """Lease exclusivo de GPU perdido ou revogado durante a execução."""


class JobOwnershipError(RuntimeError):
    """Worker perdeu titularidade, claim_token ou fencing_token da tarefa."""


class JobAdmissionBlockedError(RuntimeError):
    """Admissão de novo job bloqueada por manutenção/draining/quiesce/authority."""


class QueueAuthorityUnavailableError(RuntimeError):
    """Estado operacional de autoridade ausente/inválido (fail-closed)."""


class JobAdmissionIndeterminateError(RuntimeError):
    """Admissão sem confirmação confiável (ex.: resposta perdida após possível commit).

    O chamador não pode tratar este erro como rejeição definitiva nem apagar o
    documento/versão/arquivo; a reconciliação idempotente decide o estado posterior.
    """


class JobAdmissionConflictError(RuntimeError):
    """Chave/identidade de admissão já pertence a outro documento ou versão."""


UPLOAD_MEDIA_FORMATS: FrozenSet[str] = frozenset(
    {"mp3", "wav", "ogg", "flac", "aac", "m4a", "mp4", "mkv", "webm", "avi", "mov"}
)


def build_upload_admission_request(
    *,
    document_id: str,
    document_version_id: Optional[str],
    document_format: str,
    library_id: str,
    actor_id: str,
) -> Dict[str, Any]:
    """Monta os parâmetros determinísticos da admissão original do upload."""
    clean_format = str(document_format or "").strip().lower()
    job_type = "transcribe_media" if clean_format in UPLOAD_MEDIA_FORMATS else "ingest_document"
    idempotency_key = f"{job_type}:{document_id}:{document_version_id or 'v1'}"
    return {
        "job_type": job_type,
        "document_id": document_id,
        "document_version_id": document_version_id,
        "actor_id": actor_id,
        "idempotency_key": idempotency_key,
        "payload": {"library_id": library_id, "format": clean_format},
    }


def upload_recovery_command(
    *, document_id: str, document_version_id: Optional[str]
) -> str:
    """Comando operacional autorizado que retoma a admissão sem reupload."""
    parts = [
        "python",
        "-m",
        "open_notebook.cli.maintenance",
        "resume-upload",
        "--document-id",
        str(document_id),
    ]
    if document_version_id:
        parts.extend(["--version-id", str(document_version_id)])
    return " ".join(shlex.quote(part) for part in parts)


def upload_exhausted_recovery_command(
    *,
    document_id: str,
    library_id: str,
    document_version_id: Optional[str] = None,
    expected_epoch: Optional[int] = None,
    expected_operation_revision: Optional[int] = None,
    actor_id: Optional[str] = None,
    reason: str = "recover_restored_exhausted_upload",
) -> str:
    """Comando operacional autorizado para recuperar upload com job histórico esgotado."""
    parts = [
        "python",
        "-m",
        "open_notebook.cli.maintenance",
        "recover-restored-upload",
        "--document-id",
        str(document_id),
        "--library-id",
        str(library_id),
    ]
    if document_version_id:
        parts.extend(["--version-id", str(document_version_id)])
    if expected_epoch is not None:
        parts.extend(["--expected-epoch", str(expected_epoch)])
    if expected_operation_revision is not None:
        parts.extend(["--expected-operation-revision", str(expected_operation_revision)])
    if actor_id:
        parts.extend(["--actor-id", str(actor_id)])
    parts.extend(["--reason", str(reason or "recover_restored_exhausted_upload")])
    return " ".join(shlex.quote(part) for part in parts)


class GPUConcurrencyController:
    """Controlador de acesso exclusivo à GPU NVIDIA T1000 (4 GB VRAM) entre processos do BucketOWS.

    Nota: coordena processos internos do BucketOWS via SurrealDB (`gpu_lease:t1000`);
    não fornece exclusividade física contra containers de outros projetos no host.
    """

    def __init__(
        self,
        max_gpu_tasks: int = 1,
        *,
        backend: Optional[SurrealBackend] = None,
        lease_ttl_seconds: int = 120,
        wait_timeout_seconds: float = 120.0,
        renew_interval_seconds: Optional[float] = None,
    ) -> None:
        self.max_gpu_tasks = max(1, max_gpu_tasks)
        self._semaphore = asyncio.Semaphore(self.max_gpu_tasks)
        self.active_task_label: Optional[str] = None
        self.backend = backend
        self.lease_ttl_seconds = max(15, lease_ttl_seconds)
        self.wait_timeout_seconds = wait_timeout_seconds
        self.renew_interval_seconds = (
            renew_interval_seconds
            if renew_interval_seconds is not None
            else max(5.0, self.lease_ttl_seconds / 3.0)
        )

    @asynccontextmanager
    async def hold_exclusive(self, label: str):
        async with self._semaphore:
            holder_id = f"{os.getpid()}:{uuid4().hex[:8]}"
            lease_acquired = False
            lease_lost_event = asyncio.Event()
            if self.backend is not None:
                lease_acquired = await asyncio.to_thread(
                    self.backend.acquire_gpu_lease,
                    holder_id=holder_id,
                    label=label,
                    ttl_seconds=self.lease_ttl_seconds,
                    wait_timeout=self.wait_timeout_seconds,
                )
                if not lease_acquired:
                    raise TimeoutError(
                        "Tempo limite excedido aguardando exclusividade da GPU compartilhada."
                    )

            async def _renew_loop() -> None:
                while lease_acquired and self.backend is not None:
                    await asyncio.sleep(self.renew_interval_seconds)
                    try:
                        ok = await asyncio.to_thread(
                            self.backend.renew_gpu_lease,
                            holder_id,
                            ttl_seconds=self.lease_ttl_seconds,
                        )
                        if not ok:
                            lease_lost_event.set()
                            return
                    except Exception:
                        lease_lost_event.set()
                        return

            renew_task = asyncio.create_task(_renew_loop()) if (lease_acquired and self.backend is not None) else None
            self.active_task_label = label
            try:
                yield lease_lost_event
            finally:
                if renew_task is not None:
                    renew_task.cancel()
                    try:
                        await renew_task
                    except asyncio.CancelledError:
                        pass
                self.active_task_label = None
                if lease_acquired and self.backend is not None:
                    try:
                        await asyncio.to_thread(self.backend.release_gpu_lease, holder_id)
                    except Exception:
                        pass

    async def run_exclusive(self, label: str, coro_fn):
        async with self.hold_exclusive(label) as lease_lost_event:
            coro_task = asyncio.create_task(coro_fn())
            loss_task = asyncio.create_task(lease_lost_event.wait())
            try:
                done, pending = await asyncio.wait(
                    {coro_task, loss_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                    try:
                        await p
                    except BaseException:
                        pass
                if loss_task in done and lease_lost_event.is_set() and coro_task not in done:
                    raise GpuLeaseLostError(
                        "Lease de GPU perdido durante a execução; tarefa abortada por segurança."
                    )
                return await coro_task
            finally:
                for task in (coro_task, loss_task):
                    if not task.done():
                        task.cancel()
                    try:
                        await task
                    except BaseException:
                        pass


class ProcessingQueue:
    """Fila persistente compartilhada (API/Worker/Transcriber) com leases e idempotência."""

    def __init__(self, backend: Optional[SurrealBackend] = None) -> None:
        self.backend = backend
        self._mem_lock = threading.RLock()
        self.jobs: MutableMapping[str, ProcessingJob] = PersistentModelMap(
            table="processing_job", model_cls=ProcessingJob, backend=backend
        )
        self.idempotency_index: Dict[str, str] = {}

    @staticmethod
    def _now_iso(now: Optional[datetime] = None) -> str:
        return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%f+00:00"
        )

    @staticmethod
    def _runtime_authority_sql() -> str:
        """Lê a autoridade runtime com compatibilidade efetiva para schema 38.

        Em schema >= 39 a linha ``system_state:runtime`` é obrigatória (fail-closed).
        Em schema 38, que não possui essa linha, usa os valores sintetizados equivalentes
        a ``read_system_state`` (revisão 0 / epoch 1), sem exigir DDL posterior.
        """
        return """
LET $schema_v = ((SELECT VALUE version FROM _sbl_migrations ORDER BY version DESC LIMIT 1)[0] ?? 0);
LET $rt_rows = (SELECT operation_revision, restore_epoch FROM system_state:runtime LIMIT 1);
IF array::len($rt_rows) > 1 OR (array::len($rt_rows) == 0 AND $schema_v >= 39) {
    THROW "QUEUE_AUTHORITY_UNAVAILABLE";
};
LET $rt = IF array::len($rt_rows) == 1 THEN $rt_rows
    ELSE [{ operation_revision: 0, restore_epoch: 1 }] END;
"""

    @staticmethod
    def _authority_gate_sql(job_expr: str) -> str:
        """Fragmento SQL transacional de autoridade operacional (normal|draining-finish)."""
        return (
            ProcessingQueue._runtime_authority_sql()
            + f"""
LET $mt = (SELECT state, details FROM system_state:maintenance LIMIT 1);
IF array::len($rt) != 1 OR array::len($mt) != 1 {{ THROW "QUEUE_AUTHORITY_UNAVAILABLE"; }};
IF (({job_expr}.restore_epoch ?? 1) != ($rt[0].restore_epoch ?? 1)) {{ THROW "JOB_RESTORE_EPOCH_MISMATCH"; }};
LET $drain_deadline = ($mt[0].details.drain_deadline_at ?? NONE);
LET $drain_in_time = IF $drain_deadline == NONE OR $drain_deadline == ''
    THEN false
    ELSE type::datetime($drain_deadline) >= time::now() END;
LET $maint_ok = IF ($mt[0].state ?? 'unknown') == 'normal' THEN
    (($schema_v < 39) OR (({job_expr}.operation_revision ?? 0) == ($rt[0].operation_revision ?? 0)))
  ELSE IF ($mt[0].state ?? 'unknown') == 'draining' THEN
    ((($schema_v < 39) OR (({job_expr}.operation_revision ?? 0) < ($rt[0].operation_revision ?? 0)))
      AND $drain_in_time)
  ELSE false END;
IF $maint_ok != true {{ THROW "JOB_OPERATION_AUTHORITY_LOST"; }};
"""
        )

    def _handle_authority_marker(self, exc: SurrealTransactionError) -> None:
        if exc.has_marker("QUEUE_AUTHORITY_UNAVAILABLE"):
            raise QueueAuthorityUnavailableError(str(exc)) from exc
        if exc.has_marker("JOB_RESTORE_EPOCH_MISMATCH"):
            raise JobOwnershipError(
                "Job pertence a linha temporal de restore anterior (restore_epoch obsoleto)."
            ) from exc
        if exc.has_marker("JOB_OPERATION_AUTHORITY_LOST"):
            raise JobOwnershipError(
                "Publicação/alteração rejeitada pela autoridade operacional vigente."
            ) from exc

    def _find_by_idempotency(self, idempotency_key: str) -> Optional[ProcessingJob]:
        if self.backend is not None:
            row = self.backend.find_one("processing_job", "idempotency_key", idempotency_key)
            return ProcessingJob.model_validate(row) if row else None
        existing_id = self.idempotency_index.get(idempotency_key)
        return self.jobs.get(existing_id) if existing_id else None

    def has_job_for_upload(
        self,
        *,
        document_id: str,
        document_version_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> bool:
        """Verifica se já existe intenção de processamento para o upload informado."""
        if self.backend is not None:
            clauses = ["document_id = $doc"]
            params: Dict[str, Any] = {"doc": document_id}
            if document_version_id:
                clauses.append("document_version_id = $ver")
                params["ver"] = document_version_id
            if idempotency_key:
                clauses.append("idempotency_key = $idem")
                params["idem"] = idempotency_key
            rows = self.backend.query(
                f"SELECT id FROM processing_job WHERE {' OR '.join(clauses)} LIMIT 1;",
                params,
            )
            return bool(rows)
        with self._mem_lock:
            for job in self.jobs.values():
                if job.document_id == document_id:
                    return True
                if document_version_id and job.document_version_id == document_version_id:
                    return True
                if idempotency_key and job.idempotency_key == idempotency_key:
                    return True
        return False

    @staticmethod
    def _job_restore_epoch(job: ProcessingJob) -> int:
        return 1 if job.restore_epoch is None else int(job.restore_epoch)

    def _read_runtime_restore_epoch(self) -> int:
        if self.backend is None:
            return 1
        mig_rows = self.backend.query(
            "SELECT version FROM _sbl_migrations ORDER BY version DESC LIMIT 1;"
        )
        try:
            schema_v = int((mig_rows[0] or {}).get("version") or 0) if mig_rows else 0
        except (TypeError, ValueError, AttributeError):
            schema_v = 0
        rt_row = self.backend.get_by_id("system_state:runtime", table="system_state")
        if rt_row is None:
            if schema_v >= 39:
                raise QueueAuthorityUnavailableError(
                    "Estado operacional de autoridade (system_state:runtime) ausente ou inválido."
                )
            return 1
        raw_epoch = rt_row.get("restore_epoch")
        if raw_epoch is None:
            if schema_v >= 39:
                raise QueueAuthorityUnavailableError(
                    "restore_epoch ausente em system_state:runtime no schema 39+."
                )
            return 1
        try:
            return int(raw_epoch)
        except (TypeError, ValueError) as exc:
            raise QueueAuthorityUnavailableError(
                "restore_epoch inválido em system_state:runtime."
            ) from exc

    @classmethod
    def _historical_epoch_error(
        cls,
        job: ProcessingJob,
        current_epoch: int,
        *,
        library_id: Optional[str] = None,
        current_revision: Optional[int] = None,
    ) -> JobAdmissionBlockedError:
        job_epoch = cls._job_restore_epoch(job)
        relation = "anterior ao" if job_epoch < current_epoch else "divergente do"
        reconcilable = (
            job.status == JobStatus.PENDING
            or (job.status == JobStatus.ERROR and int(job.attempts) < int(job.max_attempts))
        )
        if reconcilable:
            return JobAdmissionBlockedError(
                f"Job histórico '{job.id}' (status={job.status.value}, "
                f"attempts={job.attempts}/{job.max_attempts}, restore_epoch={job_epoch}) "
                f"pertence a restore_epoch {relation} atual ({current_epoch}) e permanece protegido "
                "pela autoridade de restore; encaminhe ao procedimento "
                "'python -m open_notebook.cli.maintenance reconcile-restored' "
                "após validação do estado restaurado."
            )
        if job.status == JobStatus.ERROR and int(job.attempts) >= int(job.max_attempts):
            lib_arg = str(
                library_id
                or (job.payload.get("library_id") if isinstance(job.payload, dict) else "")
                or "<library_id>"
            )
            cmd = upload_exhausted_recovery_command(
                document_id=str(job.document_id),
                library_id=lib_arg,
                document_version_id=job.document_version_id,
                expected_epoch=current_epoch,
                expected_operation_revision=current_revision,
            )
            return JobAdmissionBlockedError(
                f"Job histórico '{job.id}' (status={job.status.value}, "
                f"attempts={job.attempts}/{job.max_attempts}, restore_epoch={job_epoch}) "
                f"pertence a restore_epoch {relation} atual ({current_epoch}) e está com "
                "tentativas esgotadas; preservando o histórico, utilize exclusivamente o fluxo "
                f"autorizado e rastreável: '{cmd}' autenticando o operador "
                "(--username/--password-stdin, --session-token-stdin ou "
                "--api-token-stdin) e informando --expected-operation-revision vigente."
            )
        return JobAdmissionBlockedError(
            f"Job histórico '{job.id}' (status={job.status.value}, "
            f"attempts={job.attempts}/{job.max_attempts}, restore_epoch={job_epoch}) "
            f"pertence a restore_epoch {relation} atual ({current_epoch}) e possui estado "
            "definitivo incompatível com reconciliação ou retomada automática."
        )

    @staticmethod
    def _upload_job_matches(
        job: ProcessingJob,
        *,
        document_id: str,
        document_version_id: Optional[str],
    ) -> bool:
        if str(job.document_id) != str(document_id):
            return False
        if document_version_id and str(job.document_version_id or "") != str(document_version_id):
            return False
        return True

    def reconcile_upload_admission(
        self,
        *,
        job_type: str,
        document_id: str,
        document_version_id: Optional[str],
        actor_id: str,
        idempotency_key: str,
        payload: Optional[Dict[str, Any]] = None,
        validate_document_in_tx: bool = True,
    ) -> ProcessingJob:
        """Reconciliação idempotente de upload cuja admissão teve resultado indeterminado.

        Retorna o job já persistido para a mesma chave de idempotência no
        ``restore_epoch`` atual ou executa a admissão atômica normal. Jobs de
        ``restore_epoch`` anterior/divergente (de qualquer status) permanecem protegidos
        pela autoridade de restore e exigem ``reconcile-restored``. Jobs legítimos da
        mesma versão com outra ``idempotency_key`` (ex.: reindexação) são preservados e
        nunca reutilizados nem removidos por esta reconciliação.
        """
        if self.backend is not None:
            current_epoch = self._read_runtime_restore_epoch()
            existing = self._find_by_idempotency(idempotency_key)
            if existing is not None:
                if not self._upload_job_matches(
                    existing,
                    document_id=document_id,
                    document_version_id=document_version_id,
                ):
                    raise JobAdmissionConflictError(
                        "Chave de idempotência existente pertence a outro documento/versão; "
                        "retomada recusada sem reutilizar job incorreto."
                    )
                if self._job_restore_epoch(existing) != current_epoch:
                    raise self._historical_epoch_error(existing, current_epoch)
                if ":restored_recovery:" in idempotency_key and existing.status in (
                    JobStatus.ERROR, JobStatus.CANCELLED, JobStatus.BLOCKED_BY_SECURITY
                ):
                    raise JobAdmissionBlockedError(
                        "Recuperação terminal preservada; utilize recover-restored-upload."
                    )
                if existing.status not in (JobStatus.ERROR, JobStatus.CANCELLED):
                    if not (
                        validate_document_in_tx
                        and existing.status
                        in (JobStatus.PENDING, JobStatus.RUNNING, JobStatus.PAUSED)
                    ):
                        return existing
        else:
            with self._mem_lock:
                existing = self._find_by_idempotency(idempotency_key)
                if existing is not None:
                    if not self._upload_job_matches(
                        existing,
                        document_id=document_id,
                        document_version_id=document_version_id,
                    ):
                        raise JobAdmissionConflictError(
                            "Chave de idempotência existente pertence a outro documento/versão; "
                            "retomada recusada sem reutilizar job incorreto."
                        )
                    if self._job_restore_epoch(existing) != 1:
                        raise self._historical_epoch_error(existing, 1)
                    if existing.status not in (JobStatus.ERROR, JobStatus.CANCELLED):
                        return existing
        try:
            return self.enqueue(
                job_type=job_type,
                document_id=document_id,
                document_version_id=document_version_id,
                actor_id=actor_id,
                idempotency_key=idempotency_key,
                payload=payload,
                validate_document_in_tx=validate_document_in_tx,
            )
        except JobAdmissionIndeterminateError:
            # Corrida entre retomadas concorrentes: se a outra transação confirmou o
            # job idempotente no epoch vigente, reconcilia devolvendo o mesmo job.
            current_epoch = (
                self._read_runtime_restore_epoch() if self.backend is not None else 1
            )
            for attempt in range(4):
                try:
                    existing = self._find_by_idempotency(idempotency_key)
                except Exception:
                    existing = None
                if existing is not None:
                    if not self._upload_job_matches(
                        existing,
                        document_id=document_id,
                        document_version_id=document_version_id,
                    ):
                        raise JobAdmissionConflictError(
                            "Chave de idempotência existente pertence a outro documento/versão; "
                            "retomada recusada sem reutilizar job incorreto."
                        )
                    if self._job_restore_epoch(existing) != current_epoch:
                        raise self._historical_epoch_error(existing, current_epoch)
                    if ":restored_recovery:" in idempotency_key and existing.status in (
                        JobStatus.ERROR, JobStatus.CANCELLED, JobStatus.BLOCKED_BY_SECURITY
                    ):
                        raise JobAdmissionBlockedError(
                            "Recuperação terminal preservada; utilize recover-restored-upload."
                        )
                    if existing.status not in (JobStatus.ERROR, JobStatus.CANCELLED):
                        return existing
                if attempt < 3:
                    time.sleep(0.02 * (attempt + 1))
            raise

    def resume_upload_document(
        self,
        *,
        document_id: str,
        version_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retoma operacionalmente a admissão de um upload persistido sem reupload.

        Valida documento, biblioteca, versão atual, arquivo (no Python e dentro da
        transação no SurrealDB), recusa jobs históricos de ``restore_epoch`` anterior
        e atualiza condicionalmente ``Document.status`` de ``FAILED`` para ``QUEUED``
        somente após admissão confirmada sem sobrescrever conclusões concorrentes.
        """
        from open_notebook.vault.library import (
            Document,
            DocumentStatus,
            DocumentVersion,
            QuarantineStatus,
        )

        if self.backend is None:
            raise RuntimeError(
                "Retomada operacional de upload exige backend SurrealDB persistente."
            )
        doc_token = str(document_id or "").strip()
        if not doc_token:
            raise ValueError("--document-id é obrigatório.")
        try:
            doc_rid = to_record_id("document", doc_token)
            canonical_doc_id = str(doc_rid)
        except ValueError as exc:
            raise ValueError(f"document_id inválido: {exc}") from exc
        doc_row = self.backend.get_by_id(canonical_doc_id, table="document")
        if not doc_row:
            raise RuntimeError(f"Documento '{doc_token}' inexistente; retomada recusada.")
        doc = Document.model_validate(doc_row)
        if doc.deleted_at is not None or doc.status in (
            DocumentStatus.TRASHED,
            DocumentStatus.PENDING_DELETE,
            DocumentStatus.QUARANTINED,
        ):
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' não elegível para retomada "
                f"(status={doc.status.value}, deleted_at={doc.deleted_at})."
            )
        if doc.quarantine_status != QuarantineStatus.APPROVED:
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' não elegível: quarentena "
                f"'{doc.quarantine_status.value}' não aprovada."
            )
        if doc.status not in (
            DocumentStatus.QUEUED,
            DocumentStatus.READY,
            DocumentStatus.FAILED,
            DocumentStatus.PROCESSING,
        ):
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' em estado não elegível para retomada: "
                f"'{doc.status.value}'."
            )
        current_version_token = str(doc.current_version_id or "").strip()
        if not current_version_token:
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' não possui versão atual para retomada."
            )
        requested_version = str(version_id or "").strip() or current_version_token
        try:
            ver_rid = to_record_id("document_version", requested_version)
            canonical_version_id = str(ver_rid)
            canonical_current_version = str(
                to_record_id("document_version", current_version_token)
            )
        except ValueError as exc:
            raise ValueError(f"version_id inválido: {exc}") from exc
        ver_row = self.backend.get_by_id(canonical_version_id, table="document_version")
        if not ver_row:
            raise RuntimeError(
                f"Versão '{requested_version}' inexistente; retomada recusada."
            )
        version = DocumentVersion.model_validate(ver_row)
        try:
            version_doc_id = str(to_record_id("document", str(version.document_id)))
        except ValueError as exc:
            raise RuntimeError(
                f"Versão '{canonical_version_id}' possui documento inválido: {exc}"
            ) from exc
        if version_doc_id != canonical_doc_id:
            raise RuntimeError(
                f"Versão '{canonical_version_id}' não pertence ao documento "
                f"'{canonical_doc_id}'."
            )
        if canonical_version_id != canonical_current_version:
            raise RuntimeError(
                f"Versão '{canonical_version_id}' não é a versão atual "
                f"('{canonical_current_version}') do documento '{canonical_doc_id}'."
            )
        try:
            library_row = self.backend.get_by_id(str(doc.library_id), table="library")
        except Exception as exc:
            raise RuntimeError(
                f"Não foi possível validar a biblioteca '{doc.library_id}' do documento: {exc}"
            ) from exc
        if not library_row:
            raise RuntimeError(
                f"Biblioteca '{doc.library_id}' do documento '{canonical_doc_id}' inexistente."
            )
        try:
            file_row = self.backend.get_by_id(str(version.file_object_id), table="file_object")
        except Exception as exc:
            raise RuntimeError(
                f"Não foi possível validar o arquivo da versão '{canonical_version_id}': {exc}"
            ) from exc
        if not file_row:
            raise RuntimeError(
                f"Arquivo '{version.file_object_id}' da versão '{canonical_version_id}' inexistente."
            )
        try:
            ref_count = int(file_row.get("ref_count") or 0)
        except (TypeError, ValueError):
            ref_count = 0
        if str(file_row.get("quarantine_status") or "") != QuarantineStatus.APPROVED.value or ref_count < 1:
            raise RuntimeError(
                f"Arquivo '{version.file_object_id}' não elegível para retomada "
                f"(ref_count={ref_count}, quarantine_status={file_row.get('quarantine_status')})."
            )
        spec = build_upload_admission_request(
            document_id=canonical_doc_id,
            document_version_id=canonical_version_id,
            document_format=doc.format,
            library_id=str(doc.library_id),
            actor_id=str(version.created_by or doc.owner_id),
        )
        cur_epoch = self._read_runtime_restore_epoch()
        recovery_prefix = f"{spec['idempotency_key']}:restored_recovery:{cur_epoch}:"
        existing_jobs = self._list_current_epoch_recovery_jobs(
            recovery_prefix=recovery_prefix,
            current_epoch=cur_epoch,
            document_id=canonical_doc_id,
            document_version_id=canonical_version_id,
        )
        existing_recovery = existing_jobs[-1] if existing_jobs else None
        if existing_recovery is not None:
            terminal_failure = existing_recovery.status in (
                JobStatus.ERROR,
                JobStatus.CANCELLED,
                JobStatus.BLOCKED_BY_SECURITY,
            )
            if not terminal_failure:
                reused_job = self.reconcile_upload_admission(
                    job_type=spec["job_type"],
                    document_id=canonical_doc_id,
                    document_version_id=canonical_version_id,
                    actor_id=existing_recovery.actor_id,
                    idempotency_key=existing_recovery.idempotency_key,
                    payload=dict(existing_recovery.payload or spec["payload"]),
                    validate_document_in_tx=True,
                )
                return {
                    "operation_id": existing_recovery.idempotency_key,
                    "document_id": canonical_doc_id,
                    "document_version_id": canonical_version_id,
                    "version_id": canonical_version_id,
                    "idempotency_key": existing_recovery.idempotency_key,
                    "job_id": reused_job.id,
                    "job_status": reused_job.status.value,
                    "job_type": reused_job.job_type,
                    "actor_id": reused_job.actor_id,
                    "restore_epoch": self._job_restore_epoch(reused_job),
                    "operation_revision": int(reused_job.operation_revision or 0),
                    "reused_existing_job": True,
                    "recovery_command": upload_recovery_command(
                        document_id=canonical_doc_id,
                        document_version_id=canonical_version_id,
                    ),
                }
            raise JobAdmissionBlockedError(
                "Sucessor de restore terminal preservado; execute "
                "python -m open_notebook.cli.maintenance recover-restored-upload "
                "com operador autenticado e autorização vigente."
            )
        existing_before = self._find_by_idempotency(spec["idempotency_key"])
        if existing_before is not None and self._job_restore_epoch(existing_before) != cur_epoch:
            rt_row = self.backend.get_by_id("system_state:runtime", table="system_state")
            cur_rev: Optional[int] = None
            if isinstance(rt_row, dict) and rt_row.get("operation_revision") is not None:
                try:
                    cur_rev = int(rt_row["operation_revision"])
                except (TypeError, ValueError):
                    cur_rev = None
            raise self._historical_epoch_error(
                existing_before,
                cur_epoch,
                library_id=str(doc.library_id),
                current_revision=cur_rev,
            )
        job = self.reconcile_upload_admission(**spec, validate_document_in_tx=True)
        return {
            "operation_id": spec["idempotency_key"],
            "document_id": canonical_doc_id,
            "document_version_id": canonical_version_id,
            "version_id": canonical_version_id,
            "idempotency_key": spec["idempotency_key"],
            "job_id": job.id,
            "job_status": job.status.value,
            "job_type": job.job_type,
            "actor_id": job.actor_id,
            "restore_epoch": self._job_restore_epoch(job),
            "operation_revision": int(job.operation_revision or 0),
            "reused_existing_job": bool(
                existing_before is not None and existing_before.id == job.id
            ),
            "recovery_command": upload_recovery_command(
                document_id=canonical_doc_id,
                document_version_id=canonical_version_id,
            ),
        }

    @staticmethod
    def _recovery_generation_from_key(key: str, base: str) -> Optional[int]:
        if key == base:
            return 1
        prefix = f"{base}:g"
        if key.startswith(prefix):
            suffix = key[len(prefix) :]
            if suffix.isdigit():
                return int(suffix)
        return None

    def _list_recovery_jobs_for_base(
        self,
        *,
        base: str,
        current_epoch: int,
        document_id: str,
        document_version_id: Optional[str],
    ) -> List[Tuple[int, ProcessingJob]]:
        """Lista gerações de recuperação do epoch atual em ordem determinística."""
        if self.backend is None:
            return []
        rows = self.backend.query(
            """
            SELECT * FROM processing_job
            WHERE string::starts_with(idempotency_key ?? '', $base)
              AND (restore_epoch ?? 1) = $epoch;
            """,
            {"base": base, "epoch": int(current_epoch)},
        )
        found: List[Tuple[int, ProcessingJob]] = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            try:
                candidate = ProcessingJob.model_validate(row)
            except Exception:
                continue
            generation = self._recovery_generation_from_key(
                candidate.idempotency_key, base
            )
            if generation is None:
                continue
            if not self._upload_job_matches(
                candidate,
                document_id=document_id,
                document_version_id=document_version_id,
            ):
                continue
            found.append((generation, candidate))
        found.sort(key=lambda item: (item[0], item[1].created_at, item[1].id))
        return found

    def _list_current_epoch_recovery_jobs(
        self,
        *,
        recovery_prefix: str,
        current_epoch: int,
        document_id: str,
        document_version_id: Optional[str],
    ) -> List[ProcessingJob]:
        """Localiza sucessores de recuperação do epoch atual, inclusive terminais."""
        if self.backend is None:
            return []
        rows = self.backend.query(
            """
            SELECT * FROM processing_job
            WHERE (restore_epoch ?? 1) = $epoch
              AND string::starts_with(idempotency_key ?? '', $prefix);
            """,
            {"epoch": int(current_epoch), "prefix": recovery_prefix},
        )
        ranked: List[Tuple[int, ProcessingJob]] = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            try:
                candidate = ProcessingJob.model_validate(row)
            except Exception:
                continue
            if not self._upload_job_matches(
                candidate,
                document_id=document_id,
                document_version_id=document_version_id,
            ):
                continue
            old_job_id = ""
            if isinstance(candidate.payload, dict):
                old_job_id = str(candidate.payload.get("recovered_from_job_id") or "")
            base = f"{recovery_prefix}{old_job_id}" if old_job_id else ""
            generation = (
                self._recovery_generation_from_key(candidate.idempotency_key, base)
                if base
                else None
            )
            if generation is None:
                # Compatibilidade com chaves de recuperação legadas (geração 1).
                generation = 1
            ranked.append((generation, candidate))
        ranked.sort(key=lambda item: (item[0], item[1].created_at, item[1].id))
        return [job for _gen, job in ranked]

    def _find_current_epoch_recovery_job(
        self,
        *,
        recovery_prefix: str,
        current_epoch: int,
        document_id: str,
        document_version_id: str,
    ) -> Optional[ProcessingJob]:
        jobs = self._list_current_epoch_recovery_jobs(
            recovery_prefix=recovery_prefix,
            current_epoch=current_epoch,
            document_id=document_id,
            document_version_id=document_version_id,
        )
        return jobs[-1] if jobs else None

    def recover_restored_exhausted_upload(
        self,
        *,
        document_id: str,
        library_id: str,
        actor_id: str,
        version_id: Optional[str] = None,
        expected_restore_epoch: int,
        expected_operation_revision: int,
        reason: str = "recover_restored_exhausted_upload",
        pdp: Optional[Any] = None,
        token_scopes: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        """Recupera de forma autorizada e idempotente upload cujo job histórico esgotou tentativas.

        Preserva o histórico imutável do job esgotado de ``restore_epoch`` anterior,
        valida isolamento (usuário, biblioteca, documento e versão atual), exige estado
        ``normal`` sem backup ativo e cria um novo job rastreável no epoch vigente
        incrementando ``operation_revision`` sob CAS.
        """
        from open_notebook.auth.models import PermissionCatalog, ScopeType
        from open_notebook.auth.rbac import PolicyDecisionPoint, ResourceNode
        from open_notebook.database.maintenance import MaintenanceStateConflict
        from open_notebook.database.state_store import _prepare_payload
        from open_notebook.security.audit import AuditLogger
        from open_notebook.vault.library import (
            Document,
            DocumentStatus,
            DocumentVersion,
            Library,
            LibraryKind,
            QuarantineStatus,
        )

        if self.backend is None:
            raise RuntimeError(
                "Recuperação autorizada de upload histórico exige backend SurrealDB persistente."
            )
        clean_actor = str(actor_id or "").strip()
        if not clean_actor or clean_actor.startswith("system:"):
            raise PermissionError(
                "Identidade autenticada (user:<id> ou service_account:<id>) é obrigatória "
                "para recuperar upload histórico."
            )
        clean_reason = str(reason or "").strip()[:300]
        if not clean_reason:
            raise ValueError("--reason obrigatório para registrar trilha de auditoria.")
        doc_token = str(document_id or "").strip()
        lib_token = str(library_id or "").strip()
        if not doc_token or not lib_token:
            raise ValueError("--document-id e --library-id são obrigatórios.")
        try:
            doc_rid = to_record_id("document", doc_token)
            lib_rid = to_record_id("library", lib_token)
            if clean_actor.startswith("service_account:"):
                actor_rid = to_record_id("service_account", clean_actor)
                is_service_account = True
            else:
                actor_rid = to_record_id("user", clean_actor)
                is_service_account = False
            canonical_doc_id = str(doc_rid)
            canonical_lib_id = str(lib_rid)
            canonical_actor_id = str(actor_rid)
        except ValueError as exc:
            raise ValueError(f"Identificador inválido: {exc}") from exc

        doc_row = self.backend.get_by_id(canonical_doc_id, table="document")
        if not doc_row:
            raise RuntimeError(f"Documento '{doc_token}' inexistente; recuperação recusada.")
        doc = Document.model_validate(doc_row)
        if doc.deleted_at is not None or doc.status in (
            DocumentStatus.TRASHED,
            DocumentStatus.PENDING_DELETE,
            DocumentStatus.QUARANTINED,
        ):
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' não elegível para recuperação "
                f"(status={doc.status.value}, deleted_at={doc.deleted_at})."
            )
        if doc.quarantine_status != QuarantineStatus.APPROVED:
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' não elegível: quarentena "
                f"'{doc.quarantine_status.value}' não aprovada."
            )
        if doc.status not in (
            DocumentStatus.QUEUED,
            DocumentStatus.READY,
            DocumentStatus.FAILED,
            DocumentStatus.PROCESSING,
        ):
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' em estado não elegível: '{doc.status.value}'."
            )
        doc_lib_canonical = str(to_record_id("library", str(doc.library_id)))
        if doc_lib_canonical != canonical_lib_id:
            raise ValueError(
                f"Biblioteca '{canonical_lib_id}' não corresponde à biblioteca "
                f"'{doc_lib_canonical}' do documento '{canonical_doc_id}'."
            )
        lib_row = self.backend.get_by_id(canonical_lib_id, table="library")
        if not lib_row:
            raise RuntimeError(f"Biblioteca '{canonical_lib_id}' inexistente.")
        lib = Library.model_validate(lib_row)
        if lib.deleted_at is not None:
            raise RuntimeError(f"Biblioteca '{canonical_lib_id}' foi removida.")

        current_version_token = str(doc.current_version_id or "").strip()
        if not current_version_token:
            raise RuntimeError(
                f"Documento '{canonical_doc_id}' não possui versão atual."
            )
        requested_version = str(version_id or "").strip() or current_version_token
        try:
            ver_rid = to_record_id("document_version", requested_version)
            canonical_version_id = str(ver_rid)
            canonical_current_version = str(
                to_record_id("document_version", current_version_token)
            )
        except ValueError as exc:
            raise ValueError(f"version_id inválido: {exc}") from exc
        if canonical_version_id != canonical_current_version:
            raise ValueError(
                f"Versão '{canonical_version_id}' não é a versão atual "
                f"('{canonical_current_version}') do documento '{canonical_doc_id}'."
            )
        ver_row = self.backend.get_by_id(canonical_version_id, table="document_version")
        if not ver_row:
            raise RuntimeError(f"Versão '{canonical_version_id}' inexistente.")
        version = DocumentVersion.model_validate(ver_row)
        if str(to_record_id("document", str(version.document_id))) != canonical_doc_id:
            raise ValueError(
                f"Versão '{canonical_version_id}' não pertence ao documento '{canonical_doc_id}'."
            )
        file_row = self.backend.get_by_id(str(version.file_object_id), table="file_object")
        if not file_row:
            raise RuntimeError(
                f"Arquivo '{version.file_object_id}' da versão '{canonical_version_id}' inexistente."
            )
        try:
            ref_count = int(file_row.get("ref_count") or 0)
        except (TypeError, ValueError):
            ref_count = 0
        if (
            str(file_row.get("quarantine_status") or "") != QuarantineStatus.APPROVED.value
            or ref_count < 1
        ):
            raise RuntimeError(
                f"Arquivo '{version.file_object_id}' não elegível para recuperação "
                f"(ref_count={ref_count}, quarantine_status={file_row.get('quarantine_status')})."
            )

        # Garante que apenas contas ativas existentes no banco possam autorizar a operação.
        # Evita contorno por usuário desativado/removido ou conta sintética fora do PDP.
        if is_service_account:
            svc_row = self.backend.get_by_id(canonical_actor_id, table="service_account")
            if not svc_row or not bool(svc_row.get("active")):
                raise PermissionError(
                    f"Conta de serviço '{canonical_actor_id}' inexistente ou desativada."
                )
        else:
            user_row = self.backend.get_by_id(canonical_actor_id, table="user")
            if (
                not user_row
                or str(user_row.get("status") or "") != "active"
                or user_row.get("deleted_at") is not None
            ):
                raise PermissionError(
                    f"Operador '{canonical_actor_id}' inexistente, suspenso ou desativado."
                )

        # Avaliação RBAC estrita (usuário ativo + biblioteca + diretórios ancestrais + documento)
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        expected_folders: List[Dict[str, Any]] = []
        cursor_folder = doc.folder_id
        visited_folders: Set[str] = set()
        while cursor_folder:
            if cursor_folder in visited_folders:
                raise RuntimeError("Ciclo detectado na hierarquia de diretórios do documento.")
            visited_folders.add(cursor_folder)
            f_row = self.backend.get_by_id(str(cursor_folder), table="folder")
            if not f_row or f_row.get("deleted_at") is not None:
                raise RuntimeError(f"Diretório ancestral '{cursor_folder}' indisponível.")
            folder_canonical = str(
                to_record_id("folder", str(f_row.get("id") or cursor_folder))
            )
            parent_raw = f_row.get("parent_id")
            parent_canonical = (
                str(to_record_id("folder", str(parent_raw))) if parent_raw else ""
            )
            folder_library = str(
                to_record_id("library", str(f_row.get("library_id") or lib.id))
            )
            folder_inherit = bool(f_row.get("inherit_permissions", True))
            ancestors.append((ScopeType.FOLDER, folder_canonical, folder_inherit))
            expected_folders.append(
                {
                    "id": folder_canonical,
                    "parent": parent_canonical,
                    "library_id": folder_library,
                    "inherit": folder_inherit,
                }
            )
            cursor_folder = parent_raw if parent_raw else None
        ancestors.append((ScopeType.LIBRARY, lib.id, True))
        expected_doc_folder = (
            str(to_record_id("folder", str(doc.folder_id))) if doc.folder_id else ""
        )
        expected_doc_owner = str(doc.owner_id)
        expected_doc_inherit = bool(doc.inherit_permissions)
        expected_lib_kind = (
            lib.kind.value if isinstance(lib.kind, LibraryKind) else str(lib.kind)
        )
        doc_node = ResourceNode(
            scope_type=ScopeType.DOCUMENT,
            scope_id=doc.id,
            inherit_permissions=doc.inherit_permissions,
            owner_id=doc.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=ancestors,
        )
        effective_pdp = pdp or PolicyDecisionPoint(backend=self.backend)
        if is_service_account and getattr(effective_pdp, "_service_accounts", None) is None:
            raise PermissionError(
                "Recuperação por conta de serviço exige catálogo de contas de serviço validado."
            )
        expected_policy_revision = effective_pdp.current_policy_revision()
        decision = effective_pdp.evaluate(
            canonical_actor_id,
            PermissionCatalog.DOCUMENTS_REPROCESS,
            doc_node,
            token_scopes=token_scopes,
        )
        if not decision.allowed:
            AuditLogger(backend=self.backend).record(
                action="authz.denied.restore.upload.recover_exhausted",
                resource_type="document",
                resource_id=canonical_doc_id,
                outcome="denied",
                actor_id=canonical_actor_id,
                reason=decision.reason,
                details={
                    "library_id": canonical_lib_id,
                    "version_id": canonical_version_id,
                },
            )
            raise PermissionError(decision.reason)

        base_spec = build_upload_admission_request(
            document_id=canonical_doc_id,
            document_version_id=canonical_version_id,
            document_format=doc.format,
            library_id=canonical_lib_id,
            actor_id=canonical_actor_id,
        )
        base_idem = str(base_spec["idempotency_key"])
        old_job = self._find_by_idempotency(base_idem)
        if old_job is None:
            raise JobAdmissionBlockedError(
                f"Nenhum job histórico de upload encontrado para a operação '{base_idem}'."
            )
        cur_epoch = self._read_runtime_restore_epoch()
        if int(expected_restore_epoch) != cur_epoch:
            raise MaintenanceStateConflict(
                f"restore_epoch esperado ({expected_restore_epoch}) diverge do atual ({cur_epoch}); "
                "reavalie o estado operacional antes de executar."
            )
        old_epoch = self._job_restore_epoch(old_job)
        if old_epoch >= cur_epoch:
            raise JobAdmissionBlockedError(
                f"Job '{old_job.id}' já pertence ao restore_epoch atual ({old_epoch}); "
                "utilize resume-upload em vez de recover-restored-upload."
            )
        if not (
            old_job.status == JobStatus.ERROR
            and int(old_job.attempts) >= int(old_job.max_attempts)
        ):
            raise JobAdmissionBlockedError(
                f"Job histórico '{old_job.id}' (status={old_job.status.value}, "
                f"attempts={old_job.attempts}/{old_job.max_attempts}) não está em estado "
                "error com tentativas esgotadas."
            )

        recovery_base = f"{base_idem}:restored_recovery:{cur_epoch}:{old_job.id}"
        prior_recoveries = self._list_recovery_jobs_for_base(
            base=recovery_base,
            current_epoch=cur_epoch,
            document_id=canonical_doc_id,
            document_version_id=canonical_version_id,
        )
        active_recoveries = [
            (gen, job)
            for gen, job in prior_recoveries
            if job.status in (JobStatus.PENDING, JobStatus.RUNNING, JobStatus.PAUSED)
        ]
        if len(active_recoveries) > 1:
            raise MaintenanceStateConflict(
                "Há mais de uma recuperação ativa para a mesma origem; investigação obrigatória."
            )
        completed_recoveries = [
            (gen, job) for gen, job in prior_recoveries
            if job.status in (JobStatus.COMPLETED, JobStatus.COMPLETED_WITH_WARNINGS)
        ]
        latest_recovery = prior_recoveries[-1][1] if prior_recoveries else None
        reuse_recovery: Optional[ProcessingJob] = None
        reused_generation = 0
        if active_recoveries:
            reused_generation, reuse_recovery = active_recoveries[0]
        elif completed_recoveries:
            reused_generation, reuse_recovery = completed_recoveries[-1]
        max_generation = max(
            (gen for gen, _job in prior_recoveries), default=0
        )
        next_generation = max_generation + 1
        allow_create = reuse_recovery is None
        if reuse_recovery is not None:
            rec_idem = reuse_recovery.idempotency_key
            previous_recovery_job_id = None
            recovery_generation = reused_generation
        else:
            rec_idem = (
                recovery_base
                if next_generation == 1
                else f"{recovery_base}:g{next_generation}"
            )
            previous_recovery_job_id = latest_recovery.id if latest_recovery else None
            recovery_generation = next_generation
        new_job = ProcessingJob(
            job_type=str(base_spec["job_type"]),
            document_id=canonical_doc_id,
            document_version_id=canonical_version_id,
            actor_id=canonical_actor_id,
            idempotency_key=rec_idem,
            priority=5,
            max_attempts=max(1, int(old_job.max_attempts)),
            payload={
                **dict(base_spec["payload"]),
                "recovered_from_job_id": old_job.id,
                "recovered_from_epoch": old_epoch,
                "recovered_from_actor_id": old_job.actor_id,
                "recovered_by": canonical_actor_id,
                "recovery_reason": clean_reason,
                "recovery_generation": int(recovery_generation),
                **(
                    {"previous_recovery_job_id": previous_recovery_job_id}
                    if previous_recovery_job_id
                    else {}
                ),
            },
        )
        rec_rid = to_record_id("processing_job", new_job.id)
        rec_data = _prepare_payload("processing_job", new_job.model_dump(mode="python"))
        now = datetime.now(timezone.utc)
        audit_sql, audit_params = AuditLogger.build_outbox_upsert(
            outbox_id=f"recover-restored-upload-{uuid4().hex}",
            action="restore.upload.recover_exhausted",
            resource_type="document",
            resource_id=canonical_doc_id,
            outcome="success",
            actor_id=canonical_actor_id,
            reason=clean_reason,
            details={
                "library_id": canonical_lib_id,
                "document_version_id": canonical_version_id,
                "old_job_id": old_job.id,
                "old_restore_epoch": old_epoch,
                "old_attempts": int(old_job.attempts),
                "old_max_attempts": int(old_job.max_attempts),
                "recovery_idempotency_key": rec_idem,
                "recovery_generation": int(recovery_generation),
                "previous_recovery_job_id": previous_recovery_job_id,
                "expected_operation_revision": int(expected_operation_revision),
                "expected_policy_revision": int(expected_policy_revision),
            },
            occurred_at=now,
        )

        hierarchy_params: Dict[str, Any] = {
            "expected_doc_folder": expected_doc_folder,
            "expected_doc_owner": expected_doc_owner,
            "expected_doc_inherit": expected_doc_inherit,
            "expected_lib_kind": expected_lib_kind,
            "expected_anc_count": len(expected_folders),
        }
        ancestor_conditions: List[str] = []
        for idx, folder_expected in enumerate(expected_folders):
            hierarchy_params[f"anc{idx}_id"] = to_record_id(
                "folder", folder_expected["id"]
            )
            hierarchy_params[f"anc{idx}_parent"] = folder_expected["parent"]
            hierarchy_params[f"anc{idx}_lib"] = folder_expected["library_id"]
            hierarchy_params[f"anc{idx}_inherit"] = bool(folder_expected["inherit"])
            ancestor_conditions.append(
                f"(id = $anc{idx}_id"
                f" AND string::concat(parent_id ?? '') = $anc{idx}_parent"
                f" AND string::concat(library_id ?? '') = $anc{idx}_lib"
                f" AND (inherit_permissions ?? true) = $anc{idx}_inherit"
                " AND deleted_at = NONE)"
            )
        hierarchy_sql = """
IF string::concat($d.folder_id ?? '') != $expected_doc_folder
   OR ($d.inherit_permissions ?? true) != $expected_doc_inherit
   OR string::concat($d.owner_id ?? '') != $expected_doc_owner {
    THROW "RECOVER_HIERARCHY_CHANGED";
};
LET $libs = (SELECT id, deleted_at, kind FROM $lrid LIMIT 1);
IF array::len($libs) != 1 OR $libs[0].deleted_at != NONE { THROW "ADMISSION_LIBRARY_NOT_FOUND"; };
IF string::concat($libs[0].kind ?? '') != $expected_lib_kind {
    THROW "RECOVER_HIERARCHY_CHANGED";
};
"""
        if ancestor_conditions:
            hierarchy_sql += (
                "LET $anc_matches = (SELECT count() AS c FROM folder WHERE "
                + " OR ".join(ancestor_conditions)
                + " GROUP ALL);\n"
                "LET $anc_count = IF array::len($anc_matches) > 0 "
                "THEN ($anc_matches[0].c ?? 0) ELSE 0 END;\n"
                "IF $anc_count != $expected_anc_count { THROW \"RECOVER_HIERARCHY_CHANGED\"; };\n"
            )

        actor_guard_sql = (
            """
LET $actor_rows = (SELECT id, active, library_ids, scopes FROM $actor_rid LIMIT 1);
IF array::len($actor_rows) != 1 OR ($actor_rows[0].active ?? false) != true {
    THROW "RECOVER_ACTOR_INACTIVE";
};
IF NOT ($lib_id_str IN ($actor_rows[0].library_ids ?? []))
   OR NOT ('documents.reprocess' IN ($actor_rows[0].scopes ?? [])) {
    THROW "RECOVER_ACTOR_SCOPE_CHANGED";
};
"""
            if is_service_account
            else """
LET $actor_rows = (SELECT id, status, deleted_at FROM $actor_rid LIMIT 1);
IF array::len($actor_rows) != 1 OR ($actor_rows[0].status ?? '') != 'active' OR $actor_rows[0].deleted_at != NONE {
    THROW "RECOVER_ACTOR_INACTIVE";
};
"""
        )

        tx_sql = (
            "BEGIN TRANSACTION;\n"
            + self._runtime_authority_sql()
            + """
LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
IF array::len($rt) != 1 OR array::len($mt) != 1 { THROW "QUEUE_AUTHORITY_UNAVAILABLE"; };
IF ($mt[0].state ?? 'unknown') != 'normal' { THROW "RECOVER_REQUIRES_NORMAL"; };
LET $pols = (SELECT version FROM system_state:policy LIMIT 1);
IF array::len($pols) != 1 OR ($pols[0].version ?? -1) != $expected_policy_rev {
    THROW "RECOVER_POLICY_CHANGED";
};
IF array::len($bl) == 1
   AND (($bl[0].lock_state ?? 'released') IN ['active', 'pending'])
   AND ($bl[0].expires_at ?? NONE) != NONE
   AND $bl[0].expires_at > time::now()
{ THROW "RECOVER_BLOCKED_BACKUP"; };
LET $epoch = ($rt[0].restore_epoch ?? 1);
IF $epoch != $expected_epoch { THROW "RECOVER_EPOCH_CHANGED"; };
IF ($rt[0].operation_revision ?? 0) != $expected_revision { THROW "RECOVER_REVISION_CHANGED"; };
"""
            + actor_guard_sql
            + """
LET $docs = (SELECT * FROM $drid LIMIT 1);
IF array::len($docs) != 1 { THROW "ADMISSION_DOC_NOT_FOUND"; };
LET $d = $docs[0];
IF $d.deleted_at != NONE
   OR (($d.status ?? '') IN ['trashed', 'pending_delete', 'quarantined'])
   OR (($d.quarantine_status ?? '') != 'approved')
   OR NOT (($d.status ?? '') IN ['queued', 'ready', 'failed', 'processing']) {
    THROW "ADMISSION_DOC_NOT_ELIGIBLE";
};
IF string::concat($d.library_id ?? '') != $lib_id_str { THROW "RECOVER_LIBRARY_MISMATCH"; };
"""
            + hierarchy_sql
            + """
LET $vers = (SELECT * FROM $vrid LIMIT 1);
IF array::len($vers) != 1 { THROW "ADMISSION_VERSION_NOT_FOUND"; };
LET $v = $vers[0];
IF string::concat($v.document_id ?? '') != string::concat($drid) {
    THROW "ADMISSION_VERSION_MISMATCH";
};
IF string::concat($d.current_version_id ?? '') != string::concat($vrid) {
    THROW "ADMISSION_VERSION_NOT_CURRENT";
};
LET $fobjs = (SELECT ref_count, quarantine_status FROM file_object WHERE id = $v.file_object_id LIMIT 1);
IF array::len($fobjs) != 1
   OR (($fobjs[0].quarantine_status ?? '') != 'approved')
   OR (($fobjs[0].ref_count ?? 0) < 1) {
    THROW "ADMISSION_FILE_INVALID";
};

LET $old_jobs = (SELECT * FROM processing_job WHERE idempotency_key = $base_idem LIMIT 1);
IF array::len($old_jobs) != 1 { THROW "RECOVER_HISTORICAL_JOB_MISSING"; };
LET $old = $old_jobs[0];
IF (string::concat($old.document_id ?? '') != $doc_id_str AND string::concat($old.document_id ?? '') != $raw_doc_id)
   OR (string::concat($old.document_version_id ?? '') != $ver_id_str AND string::concat($old.document_version_id ?? '') != $raw_ver_id) {
    THROW "ADMISSION_IDEMPOTENCY_CONFLICT";
};
IF ($old.restore_epoch ?? 1) >= $epoch { THROW "RECOVER_NOT_HISTORICAL_EPOCH"; };
IF ($old.status ?? '') != 'error' OR ($old.attempts ?? 0) < ($old.max_attempts ?? 1) {
    THROW "RECOVER_JOB_NOT_EXHAUSTED";
};

LET $recovery_lock = (SELECT * FROM $recovery_lock_rid LIMIT 1);
IF array::len($recovery_lock) != 1
   OR $recovery_lock[0].lock_state != 'active'
   OR $recovery_lock[0].owner_token != $recovery_lock_owner
   OR $recovery_lock[0].fencing_token != $recovery_lock_fence
   OR $recovery_lock[0].expires_at <= time::now() {
    THROW "RECOVER_LOCK_LOST";
};
LET $fenced_lock = (UPDATE $recovery_lock_rid SET version = (version ?? 0) + 1
    WHERE lock_state = 'active' AND owner_token = $recovery_lock_owner
      AND fencing_token = $recovery_lock_fence AND expires_at > time::now() RETURN AFTER);
IF array::len($fenced_lock) != 1 { THROW "RECOVER_LOCK_LOST"; };
IF string::concat($old.id) != $expected_old_job_id {
    THROW "RECOVER_HISTORICAL_JOB_MISSING";
};
LET $existing_rec = (SELECT * FROM processing_job WHERE idempotency_key = $rec_idem LIMIT 1);
LET $tx_out = IF array::len($existing_rec) == 1 THEN {
    LET $cur_rec = $existing_rec[0];
    IF ($cur_rec.status ?? '') IN ['error', 'cancelled', 'blocked_by_security'] {
        THROW "RECOVER_TERMINAL_CHANGED";
    };
    IF string::concat($cur_rec.document_id ?? '') != $doc_id_str
       OR string::concat($cur_rec.document_version_id ?? '') != $ver_id_str
       OR ($cur_rec.restore_epoch ?? 1) != $epoch {
        THROW "ADMISSION_IDEMPOTENCY_CONFLICT";
    };
    IF ($cur_rec.status IN ['pending', 'running', 'paused']) {
        UPDATE $drid SET status = 'queued', updated_at = $now
        WHERE status = 'failed'
          AND string::concat(current_version_id ?? '') = $ver_id_str
          AND deleted_at = NONE;
    };
    RETURN {
        reused: true,
        job_id: string::concat($cur_rec.id),
        old_job_id: string::concat($old.id),
        operation_revision: ($rt[0].operation_revision ?? 0),
        restore_epoch: $epoch
    };
} ELSE {
    IF $allow_create != true {
        THROW "RECOVER_EXISTING_MISSING";
    };
    LET $prior_rec = (
        SELECT id, status, idempotency_key FROM processing_job
        WHERE (idempotency_key = $recovery_base
          OR string::starts_with(idempotency_key ?? '', string::concat($recovery_base, ':g')))
          AND (restore_epoch ?? 1) = $epoch
    );
    IF array::len($prior_rec) != $expected_prior_count {
        THROW "RECOVER_TERMINAL_CHANGED";
    };
    LET $blocking_rec = (SELECT id FROM processing_job
        WHERE (idempotency_key = $recovery_base
          OR string::starts_with(idempotency_key ?? '', string::concat($recovery_base, ':g')))
          AND (restore_epoch ?? 1) = $epoch
          AND status IN ['pending', 'running', 'paused', 'completed', 'completed_with_warnings']);
    IF array::len($blocking_rec) > 0 {
        THROW "RECOVER_ACTIVE_RECOVERY_EXISTS";
    };
    LET $new_rev = (($rt[0].operation_revision ?? 0) + 1);
    UPSERT $rec_rid CONTENT $rec_data;
    LET $inserted = (UPDATE $rec_rid SET
        operation_revision = $new_rev,
        restore_epoch = $epoch,
        updated_at = $now
      RETURN AFTER);
    IF array::len($inserted) != 1 { THROW "ADMISSION_WRITE_FAILED"; };
    UPDATE $drid SET status = 'queued', updated_at = $now
    WHERE status = 'failed'
      AND string::concat(current_version_id ?? '') = $ver_id_str
      AND deleted_at = NONE;
    UPSERT system_state:runtime SET key = 'runtime', state = 'normal',
        operation_revision = $new_rev, restore_epoch = $epoch,
        version = (version ?? 0) + 1, updated_at = $now;
    UPDATE processing_job SET operation_revision = $new_rev, updated_at = $now
    WHERE status = 'running'
      AND (restore_epoch ?? 1) = $epoch
      AND (operation_revision ?? 0) = $expected_revision
      AND (operation_revision ?? 0) != $new_rev;
    """
            + audit_sql
            + """
    RETURN {
        reused: false,
        job_id: string::concat($inserted[0].id),
        old_job_id: string::concat($old.id),
        operation_revision: $new_rev,
        restore_epoch: $epoch
    };
} END;
COMMIT TRANSACTION;
RETURN $tx_out;
"""
        )
        tx_params: Dict[str, Any] = {
            "expected_epoch": int(expected_restore_epoch),
            "expected_revision": int(expected_operation_revision),
            "expected_policy_rev": int(expected_policy_revision),
            "actor_rid": actor_rid,
            "drid": doc_rid,
            "lrid": lib_rid,
            "vrid": ver_rid,
            "lib_id_str": canonical_lib_id,
            "doc_id_str": canonical_doc_id,
            "raw_doc_id": str(doc.id),
            "ver_id_str": canonical_version_id,
            "raw_ver_id": str(version.id),
            "base_idem": base_idem,
            "rec_idem": rec_idem,
            "rec_rid": rec_rid,
            "rec_data": rec_data,
            "recovery_base": recovery_base,
            "allow_create": bool(allow_create),
            "expected_prior_count": len(prior_recoveries),
            "expected_old_job_id": old_job.id,
            "now": now,
            **hierarchy_params,
            **audit_params,
        }
        recovery_lock = DistributedLeaseLock(
            backend=self.backend,
            table="backup_lock",
            record_key="upload_recovery_" + hashlib.sha256(recovery_base.encode()).hexdigest(),
        )
        holder = f"upload-recovery-{uuid4().hex}"
        result: Any = None
        for attempt in range(4):
            try:
                lease = recovery_lock.acquire(holder=holder, ttl_seconds=120)
            except DistributedLockConflictError as exc:
                raise MaintenanceStateConflict(
                    "Recuperação concorrente em andamento; consulte a revisão vigente e repita."
                ) from exc
            try:
                tx_params.update(
                    recovery_lock_rid=recovery_lock.rid,
                    recovery_lock_owner=lease.owner_token,
                    recovery_lock_fence=lease.fencing_token,
                )
                result = self.backend.run_transaction(tx_sql, tx_params)
                break
            except SurrealTransactionError as exc:
                if exc.has_marker("QUEUE_AUTHORITY_UNAVAILABLE"):
                    raise QueueAuthorityUnavailableError(str(exc)) from exc
                if exc.has_marker("RECOVER_REQUIRES_NORMAL"):
                    raise MaintenanceStateConflict(
                        "Recuperação explícita de upload histórico exige maintenance_state=normal."
                    ) from exc
                if exc.has_marker("RECOVER_ACTOR_INACTIVE"):
                    raise PermissionError(
                        f"Operador '{canonical_actor_id}' inexistente, suspenso ou desativado."
                    ) from exc
                if exc.has_marker("RECOVER_ACTOR_SCOPE_CHANGED"):
                    raise PermissionError(
                        "Escopo/bibliotecas da conta de serviço divergiram da decisão PDP autorizada; reavalie e repita."
                    ) from exc
                if exc.has_marker("RECOVER_HIERARCHY_CHANGED"):
                    raise PermissionError(
                        "Biblioteca, pasta ou cadeia de ancestrais do documento divergiu da decisão PDP autorizada; reavalie e repita."
                    ) from exc
                if exc.has_marker("RECOVER_POLICY_CHANGED"):
                    raise MaintenanceStateConflict(
                        "Política RBAC alterada concorrentemente; reautorize e repita."
                    ) from exc
                if (
                    exc.has_marker("RECOVER_TERMINAL_CHANGED")
                    or exc.has_marker("RECOVER_ACTIVE_RECOVERY_EXISTS")
                    or exc.has_marker("RECOVER_EXISTING_MISSING")
                    or exc.has_marker("RECOVER_LOCK_LOST")
                ):
                    raise MaintenanceStateConflict(
                        "Estado de recuperação alterado concorrentemente; releia e repita."
                    ) from exc
                if exc.has_marker("RECOVER_BLOCKED_BACKUP"):
                    raise MaintenanceStateConflict(
                        "Backup/quiesce ativo: recuperação bloqueada durante janela de backup."
                    ) from exc
                if exc.has_marker("RECOVER_EPOCH_CHANGED"):
                    raise MaintenanceStateConflict(
                        "restore_epoch alterado concorrentemente; reavalie o estado operacional."
                    ) from exc
                if exc.has_marker("RECOVER_REVISION_CHANGED"):
                    raise MaintenanceStateConflict(
                        "operation_revision alterada concorrentemente; reavalie antes de repetir."
                    ) from exc
                if exc.has_marker("RECOVER_LIBRARY_MISMATCH"):
                    raise ValueError(
                        f"Biblioteca '{canonical_lib_id}' não corresponde à biblioteca do documento '{canonical_doc_id}'."
                    ) from exc
                if exc.has_marker("ADMISSION_VERSION_NOT_CURRENT"):
                    raise ValueError(
                        f"Versão '{canonical_version_id}' não é a versão atual do documento '{canonical_doc_id}'."
                    ) from exc
                if (
                    exc.has_marker("RECOVER_HISTORICAL_JOB_MISSING")
                    or exc.has_marker("RECOVER_NOT_HISTORICAL_EPOCH")
                    or exc.has_marker("RECOVER_JOB_NOT_EXHAUSTED")
                ):
                    raise JobAdmissionBlockedError(str(exc)) from exc
                conflict_message = str(exc).lower()
                if any(
                    tok in conflict_message
                    for tok in (
                        "read or write conflict",
                        "can be retried",
                        "transaction conflict",
                        "serialization",
                        "deadlock",
                    )
                ):
                    if attempt < 3:
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    raise MaintenanceStateConflict(
                        "Conflito concorrente persistente na recuperação; reavalie e repita."
                    ) from exc
                raise
            except Exception:
                # Resultado de transporte indeterminado: confirma se a transação
                # efetivamente persistiu a recuperação antes de propagar a falha.
                confirmed: Optional[ProcessingJob] = None
                try:
                    found_row = self.backend.find_one(
                        "processing_job", "idempotency_key", rec_idem
                    )
                    if isinstance(found_row, dict):
                        candidate_confirmed = ProcessingJob.model_validate(found_row)
                        if (
                            candidate_confirmed.idempotency_key == rec_idem
                            and self._upload_job_matches(
                                candidate_confirmed,
                                document_id=canonical_doc_id,
                                document_version_id=canonical_version_id,
                            )
                            and self._job_restore_epoch(candidate_confirmed) == cur_epoch
                        ):
                            confirmed = candidate_confirmed
                except Exception:
                    confirmed = None
                if confirmed is None:
                    raise
                return {
                    "document_id": canonical_doc_id,
                    "library_id": canonical_lib_id,
                    "document_version_id": canonical_version_id,
                    "old_job_id": old_job.id,
                    "old_job_status": old_job.status.value,
                    "old_restore_epoch": old_epoch,
                    "job_id": confirmed.id,
                    "job_status": confirmed.status.value,
                    "idempotency_key": rec_idem,
                    "actor_id": confirmed.actor_id,
                    "restore_epoch": self._job_restore_epoch(confirmed),
                    "operation_revision": int(confirmed.operation_revision or 0),
                    "reused_existing_job": bool(confirmed.id != new_job.id),
                    "recovery_generation": int(recovery_generation),
                    "previous_recovery_job_id": previous_recovery_job_id,
                }
            finally:
                try:
                    recovery_lock.release(
                        holder=holder,
                        owner_token=lease.owner_token,
                        fencing_token=lease.fencing_token,
                    )
                except Exception:
                    pass
        payload_out = result[0] if result and isinstance(result[0], dict) else {}
        recovered_job_id = str(payload_out.get("job_id") or rec_rid)
        stored = self.jobs.get(recovered_job_id)
        if stored is None:
            raise JobAdmissionIndeterminateError(
                "Recuperação criada, mas confirmação do novo job falhou."
            )
        return {
            "document_id": canonical_doc_id,
            "library_id": canonical_lib_id,
            "document_version_id": canonical_version_id,
            "old_job_id": str(payload_out.get("old_job_id") or old_job.id),
            "old_job_status": old_job.status.value,
            "old_restore_epoch": old_epoch,
            "job_id": stored.id,
            "job_status": stored.status.value,
            "idempotency_key": rec_idem,
            "actor_id": stored.actor_id,
            "restore_epoch": int(payload_out.get("restore_epoch") or cur_epoch),
            "operation_revision": int(payload_out.get("operation_revision") or 0),
            "reused_existing_job": bool(payload_out.get("reused")),
            "recovery_generation": int(recovery_generation),
            "previous_recovery_job_id": previous_recovery_job_id,
        }

    def enqueue(
        self,
        *,
        job_type: str,
        document_id: str,
        actor_id: str,
        idempotency_key: str,
        priority: int = 5,
        document_version_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        validate_document_in_tx: bool = False,
    ) -> ProcessingJob:
        if self.backend is None and ":restored_recovery:" in idempotency_key:
            raise JobAdmissionBlockedError("Recuperação de restore exige admissão autorizada persistente.")
        job = ProcessingJob(
            job_type=job_type,
            document_id=document_id,
            document_version_id=document_version_id,
            actor_id=actor_id,
            idempotency_key=idempotency_key,
            priority=priority,
            payload=payload or {},
        )
        if self.backend is not None:
            rid = to_record_id("processing_job", job.id)
            data = _prepare_payload("processing_job", job.model_dump(mode="python"))
            try:
                drid = to_record_id("document", document_id)
                canonical_doc_str = str(drid)
            except ValueError as exc:
                if validate_document_in_tx:
                    raise ValueError(f"document_id inválido: {exc}") from exc
                drid = None
                canonical_doc_str = str(document_id)

            canonical_ver_str = str(document_version_id or "").strip()
            vrid = None
            if canonical_ver_str:
                try:
                    vrid = to_record_id("document_version", canonical_ver_str)
                    canonical_ver_str = str(vrid)
                except ValueError as exc:
                    if validate_document_in_tx:
                        raise ValueError(f"version_id inválido: {exc}") from exc
                    vrid = None
            elif validate_document_in_tx:
                raise RuntimeError(
                    "Versão do documento obrigatória para validação transacional da admissão."
                )

            doc_validation_sql = ""
            if validate_document_in_tx:
                doc_validation_sql = """
IF $drid == NONE OR $vrid == NONE { THROW "ADMISSION_DOC_NOT_FOUND"; };
LET $docs = (SELECT * FROM $drid LIMIT 1);
IF array::len($docs) != 1 { THROW "ADMISSION_DOC_NOT_FOUND"; };
LET $d = $docs[0];
IF $d.deleted_at != NONE
   OR (($d.status ?? '') IN ['trashed', 'pending_delete', 'quarantined'])
   OR (($d.quarantine_status ?? '') != 'approved')
   OR NOT (($d.status ?? '') IN ['queued', 'ready', 'failed', 'processing']) {
    THROW "ADMISSION_DOC_NOT_ELIGIBLE";
};
LET $vers = (SELECT * FROM $vrid LIMIT 1);
IF array::len($vers) != 1 { THROW "ADMISSION_VERSION_NOT_FOUND"; };
LET $v = $vers[0];
IF string::concat($v.document_id ?? '') != string::concat($drid) {
    THROW "ADMISSION_VERSION_MISMATCH";
};
IF string::concat($d.current_version_id ?? '') != string::concat($vrid) {
    THROW "ADMISSION_VERSION_NOT_CURRENT";
};
LET $libs = (SELECT id FROM library WHERE id = $d.library_id LIMIT 1);
IF array::len($libs) != 1 { THROW "ADMISSION_LIBRARY_NOT_FOUND"; };
LET $fobjs = (SELECT ref_count, quarantine_status FROM file_object WHERE id = $v.file_object_id LIMIT 1);
IF array::len($fobjs) != 1
   OR (($fobjs[0].quarantine_status ?? '') != 'approved')
   OR (($fobjs[0].ref_count ?? 0) < 1) {
    THROW "ADMISSION_FILE_INVALID";
};
"""

            tx_sql = (
                "BEGIN TRANSACTION;\n"
                + self._runtime_authority_sql()
                + """
LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
IF array::len($rt) != 1 OR array::len($mt) != 1 { THROW "QUEUE_AUTHORITY_UNAVAILABLE"; };
IF ($mt[0].state ?? 'unknown') != 'normal' { THROW "ADMISSION_BLOCKED_MAINTENANCE"; };
IF array::len($bl) == 1
   AND (($bl[0].lock_state ?? 'released') IN ['active', 'pending'])
   AND ($bl[0].expires_at ?? NONE) != NONE
   AND $bl[0].expires_at > time::now()
{ THROW "ADMISSION_BLOCKED_BACKUP"; };
LET $cur_epoch = ($rt[0].restore_epoch ?? 1);
LET $cur_rev = ($rt[0].operation_revision ?? 0);
LET $idem_jobs = (SELECT * FROM processing_job WHERE idempotency_key = $idem LIMIT 5);
IF array::len($idem_jobs) > 0 {
    LET $ej = $idem_jobs[0];
    IF (string::concat($ej.document_id ?? '') != $doc_id_str AND string::concat($ej.document_id ?? '') != $raw_doc_id)
       OR ($doc_ver_str != '' AND string::concat($ej.document_version_id ?? '') != $doc_ver_str AND string::concat($ej.document_version_id ?? '') != $raw_ver_id) {
        THROW "ADMISSION_IDEMPOTENCY_CONFLICT";
    };
    IF ($ej.restore_epoch ?? 1) != $cur_epoch {
        THROW "ADMISSION_BLOCKED_HISTORICAL_EPOCH";
    };
};
IF string::contains($idem, ':restored_recovery:') {
    IF array::len($idem_jobs) != 1 OR
       NOT ($idem_jobs[0].status IN ['pending', 'running', 'paused', 'completed', 'completed_with_warnings']) {
        THROW "RECOVER_REQUIRES_AUTHORIZED_ADMISSION";
    };
};
"""
                + doc_validation_sql
                + """
LET $active_candidates = (
    SELECT * FROM processing_job
    WHERE idempotency_key = $idem
      AND NOT (status IN ['error', 'cancelled'])
    LIMIT 1
);
LET $tx_out = IF array::len($active_candidates) == 1 THEN {
    LET $existing_active = $active_candidates[0];
    IF $drid != NONE AND $doc_ver_str != '' AND ($existing_active.status IN ['pending', 'running', 'paused']) {
        UPDATE $drid SET status = 'queued', updated_at = $now
        WHERE status = 'failed'
          AND (string::concat(current_version_id ?? '') = $doc_ver_str OR string::concat(current_version_id ?? '') = $raw_ver_id)
          AND deleted_at = NONE;
    };
    RETURN {
        job_id: string::concat($existing_active.id),
        reused: true,
        operation_revision: ($existing_active.operation_revision ?? $cur_rev),
        restore_epoch: ($existing_active.restore_epoch ?? $cur_epoch)
    };
} ELSE {
    IF string::contains($idem, ':restored_recovery:') {
        THROW "RECOVER_REQUIRES_AUTHORIZED_ADMISSION";
    };
    LET $replaceable_ids = (
        SELECT VALUE id FROM processing_job
        WHERE idempotency_key = $idem
          AND status IN ['error', 'cancelled']
    );
    IF array::len($replaceable_ids) > 0 {
        DELETE $replaceable_ids;
    };
    UPSERT $rid CONTENT $data;
    LET $inserted = (UPDATE $rid SET
        operation_revision = $cur_rev,
        restore_epoch = $cur_epoch,
        updated_at = $now
      RETURN AFTER);
    IF array::len($inserted) != 1 { THROW "ADMISSION_WRITE_FAILED"; };
    IF $drid != NONE AND $doc_ver_str != '' {
        UPDATE $drid SET status = 'queued', updated_at = $now
        WHERE status = 'failed'
          AND (string::concat(current_version_id ?? '') = $doc_ver_str OR string::concat(current_version_id ?? '') = $raw_ver_id)
          AND deleted_at = NONE;
    };
    IF array::len($rt_rows) == 1 {
        UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
    };
    RETURN {
        job_id: string::concat($inserted[0].id),
        reused: false,
        operation_revision: $cur_rev,
        restore_epoch: $cur_epoch
    };
} END;
COMMIT TRANSACTION;
RETURN $tx_out;
"""
            )
            tx_params: Dict[str, Any] = {
                "rid": rid,
                "data": data,
                "now": datetime.now(timezone.utc),
                "idem": idempotency_key,
                "drid": drid,
                "vrid": vrid,
                "doc_id_str": canonical_doc_str,
                "raw_doc_id": str(document_id),
                "doc_ver_str": canonical_ver_str,
                "raw_ver_id": str(document_version_id or ""),
            }
            result: Any = None
            transaction_completed = False
            for attempt in range(6):
                try:
                    result = self.backend.run_transaction(tx_sql, tx_params)
                    transaction_completed = True
                    break
                except SurrealTransactionError as exc:
                    if exc.has_marker("ADMISSION_BLOCKED_MAINTENANCE"):
                        raise JobAdmissionBlockedError(
                            "Admissão de novo job bloqueada: sistema em manutenção/draining."
                        ) from exc
                    if exc.has_marker("ADMISSION_BLOCKED_BACKUP"):
                        raise JobAdmissionBlockedError(
                            "Admissão de novo job bloqueada: janela de backup/quiesce ativa."
                        ) from exc
                    if exc.has_marker("RECOVER_REQUIRES_AUTHORIZED_ADMISSION"):
                        raise JobAdmissionBlockedError(
                            "Recuperação de restore exige recover-restored-upload autorizado."
                        ) from exc
                    if exc.has_marker("ADMISSION_BLOCKED_HISTORICAL_EPOCH"):
                        existing_hist = self._find_by_idempotency(idempotency_key)
                        if existing_hist is not None:
                            cur_epoch = self._read_runtime_restore_epoch()
                            lib_id = (
                                str(payload.get("library_id"))
                                if isinstance(payload, dict) and payload.get("library_id")
                                else None
                            )
                            rt_row = self.backend.get_by_id(
                                "system_state:runtime", table="system_state"
                            )
                            cur_rev = (
                                int(rt_row["operation_revision"])
                                if isinstance(rt_row, dict)
                                and rt_row.get("operation_revision") is not None
                                else None
                            )
                            raise self._historical_epoch_error(
                                existing_hist,
                                cur_epoch,
                                library_id=lib_id,
                                current_revision=cur_rev,
                            ) from exc
                        raise JobAdmissionBlockedError(
                            "Job histórico pertence a restore_epoch anterior e permanece protegido "
                            "pela autoridade de restore; utilize 'python -m open_notebook.cli.maintenance reconcile-restored' "
                            "(ou 'recover-restored-upload' se o job estiver com tentativas esgotadas)."
                        ) from exc
                    if exc.has_marker("ADMISSION_IDEMPOTENCY_CONFLICT"):
                        raise JobAdmissionConflictError(
                            "Chave de idempotência existente pertence a outro documento/versão; "
                            "retomada recusada sem reutilizar job incorreto."
                        ) from exc
                    if exc.has_marker("ADMISSION_DOC_NOT_FOUND"):
                        raise RuntimeError(
                            f"Documento '{document_id}' inexistente; admissão recusada."
                        ) from exc
                    if exc.has_marker("ADMISSION_DOC_NOT_ELIGIBLE"):
                        raise RuntimeError(
                            f"Documento '{document_id}' não elegível para processamento/retomada."
                        ) from exc
                    if exc.has_marker("ADMISSION_VERSION_NOT_FOUND"):
                        raise RuntimeError(
                            f"Versão '{document_version_id}' inexistente; admissão recusada."
                        ) from exc
                    if exc.has_marker("ADMISSION_VERSION_MISMATCH"):
                        raise RuntimeError(
                            f"Versão '{document_version_id}' não pertence ao documento '{document_id}'."
                        ) from exc
                    if exc.has_marker("ADMISSION_VERSION_NOT_CURRENT"):
                        raise RuntimeError(
                            f"Versão '{document_version_id}' não é a versão atual do documento '{document_id}'."
                        ) from exc
                    if exc.has_marker("ADMISSION_LIBRARY_NOT_FOUND"):
                        raise RuntimeError(
                            f"Biblioteca do documento '{document_id}' inexistente; admissão recusada."
                        ) from exc
                    if exc.has_marker("ADMISSION_FILE_INVALID"):
                        raise RuntimeError(
                            f"Arquivo da versão '{document_version_id}' não elegível ou removido."
                        ) from exc
                    if exc.has_marker("QUEUE_AUTHORITY_UNAVAILABLE"):
                        raise QueueAuthorityUnavailableError(str(exc)) from exc
                    if attempt < 5 and (
                        exc.has_marker("read or write conflict")
                        or exc.has_marker("can be retried")
                        or exc.has_marker("failed transaction")
                    ):
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    raise JobAdmissionIndeterminateError(
                        "Admissão de job não confirmada; resultado indeterminado."
                    ) from exc
                except Exception as exc:
                    raise JobAdmissionIndeterminateError(
                        "Falha de comunicação durante admissão de job; resultado indeterminado."
                    ) from exc
            if not transaction_completed:
                raise JobAdmissionIndeterminateError(
                    "Conflito concorrente persistente: admissão de job não confirmada."
                )
            payload_result = result[0] if result and isinstance(result[0], dict) else {}
            confirmed_job_id = str(payload_result.get("job_id") or job.id)
            try:
                stored = self.jobs.get(confirmed_job_id)
            except Exception as exc:
                raise JobAdmissionIndeterminateError(
                    "Falha ao confirmar job após admissão; resultado indeterminado."
                ) from exc
            if stored is None:
                raise JobAdmissionIndeterminateError(
                    "Job não confirmado após transação de admissão; resultado indeterminado."
                )
            if isinstance(payload_result.get("operation_revision"), int):
                stored.operation_revision = int(payload_result["operation_revision"])
            if isinstance(payload_result.get("restore_epoch"), int):
                stored.restore_epoch = int(payload_result["restore_epoch"])
            return stored

        with self._mem_lock:
            existing = self._find_by_idempotency(idempotency_key)
            if existing is not None:
                if not self._upload_job_matches(
                    existing,
                    document_id=document_id,
                    document_version_id=document_version_id,
                ):
                    raise JobAdmissionConflictError(
                        "Chave de idempotência existente pertence a outro documento/versão."
                    )
                if self._job_restore_epoch(existing) != 1:
                    raise self._historical_epoch_error(existing, 1)
                if existing.status not in (JobStatus.ERROR, JobStatus.CANCELLED):
                    return existing
                self.jobs.pop(existing.id, None)
            self.jobs[job.id] = job
            self.idempotency_index[idempotency_key] = job.id
            return job

    def claim_next_job(
        self,
        *,
        worker_id: str = "local-worker",
        job_types: Optional[Iterable[str]] = None,
        lease_seconds: int = 180,
    ) -> Optional[ProcessingJob]:
        allowed_types = list(job_types) if job_types is not None else None
        now = datetime.now(timezone.utc)
        lease_until = now + timedelta(seconds=lease_seconds)

        if self.backend is not None:
            # Primeiro recupera leases expirados antes de disputar novo job
            self.recover_interrupted_on_startup()
            runtime_row = self.backend.get_by_id("system_state:runtime", table="system_state")
            try:
                current_epoch = int((runtime_row or {}).get("restore_epoch") or 1)
            except (TypeError, ValueError):
                current_epoch = -1
            if allowed_types is not None:
                rows = self.backend.query(
                    """
                    SELECT id, priority, created_at FROM processing_job
                    WHERE status = 'pending' AND job_type IN $types
                      AND (restore_epoch ?? 1) = $epoch
                    ORDER BY priority ASC, created_at ASC
                    LIMIT 5;
                    """,
                    {"types": allowed_types, "epoch": current_epoch},
                )
            else:
                rows = self.backend.query(
                    """
                    SELECT id, priority, created_at FROM processing_job
                    WHERE status = 'pending'
                      AND (restore_epoch ?? 1) = $epoch
                    ORDER BY priority ASC, created_at ASC
                    LIMIT 5;
                    """,
                    {"epoch": current_epoch},
                )
            claim_sql = (
                "BEGIN TRANSACTION;\n"
                + self._runtime_authority_sql()
                + """
LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
LET $bl = (SELECT lock_state, expires_at FROM backup_lock:singleton LIMIT 1);
IF array::len($rt) != 1 OR array::len($mt) != 1 { THROW "CLAIM_STATE_UNAVAILABLE"; };
IF ($mt[0].state ?? 'unknown') != 'normal' { THROW "CLAIM_BLOCKED_MAINTENANCE"; };
IF array::len($bl) == 1
   AND (($bl[0].lock_state ?? 'released') IN ['active', 'pending'])
   AND ($bl[0].expires_at ?? NONE) != NONE
   AND $bl[0].expires_at > time::now()
{ THROW "CLAIM_BLOCKED_BACKUP"; };
LET $job = (SELECT restore_epoch FROM $rid LIMIT 1);
IF array::len($job) != 1 OR (($job[0].restore_epoch ?? 1) != ($rt[0].restore_epoch ?? 1)) {
    THROW "CLAIM_EPOCH_MISMATCH";
};
LET $updated = (UPDATE $rid SET
    status = 'running',
    worker_id = $wid,
    claim_token = $ctok,
    fencing_token = (fencing_token ?? 0) + 1,
    lease_until = $lease,
    attempts = (attempts ?? 0) + 1,
    operation_revision = ($rt[0].operation_revision ?? 0),
    restore_epoch = ($rt[0].restore_epoch ?? 1),
    pause_reason = NONE,
    updated_at = $now
  WHERE status = 'pending'
    AND (restore_epoch ?? 1) = ($rt[0].restore_epoch ?? 1)
  RETURN AFTER);
IF array::len($updated) != 1 { THROW "JOB_CLAIM_CONFLICT"; };
IF array::len($rt_rows) == 1 {
    UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
};
COMMIT TRANSACTION;
RETURN {job: $updated[0]};
"""
            )
            for row in rows:
                jid = str(row.get("id", ""))
                if not jid:
                    continue
                for _attempt in range(4):
                    ctok = uuid4().hex
                    try:
                        tx_result = self.backend.run_transaction(
                            claim_sql,
                            {
                                "rid": to_record_id("processing_job", jid),
                                "wid": worker_id,
                                "ctok": ctok,
                                "lease": lease_until,
                                "now": now,
                            },
                        )
                    except SurrealTransactionError as exc:
                        if (
                            exc.has_marker("CLAIM_BLOCKED_MAINTENANCE")
                            or exc.has_marker("CLAIM_BLOCKED_BACKUP")
                            or exc.has_marker("CLAIM_EPOCH_MISMATCH")
                            or exc.has_marker("CLAIM_STATE_UNAVAILABLE")
                            or exc.has_marker("QUEUE_AUTHORITY_UNAVAILABLE")
                        ):
                            return None
                        if exc.has_marker("JOB_CLAIM_CONFLICT") or exc.has_marker(
                            "read or write conflict"
                        ) or exc.has_marker("can be retried"):
                            continue
                        return None
                    payload = tx_result[0] if tx_result and isinstance(tx_result[0], dict) else {}
                    job_row = payload.get("job")
                    if not isinstance(job_row, dict):
                        continue
                    claimed = validate_single_record(
                        [job_row],
                        expected_id=jid if ":" in jid else f"processing_job:{jid}",
                        required_fields={
                            "status": "running",
                            "worker_id": worker_id,
                            "claim_token": ctok,
                        },
                    )
                    if claimed is None:
                        continue
                    # Em engines sem abort transacional (memory) confirma a titularidade estável
                    # após a janela mínima: duas disputas não podem retornar o mesmo job.
                    if getattr(self.backend, "is_memory_engine", False):
                        time.sleep(0.012)
                    verified = self.backend.get_by_id(jid, table="processing_job")
                    if not (
                        verified
                        and verified.get("status") == "running"
                        and verified.get("worker_id") == worker_id
                        and verified.get("claim_token") == ctok
                        and int(verified.get("fencing_token") or 0)
                        == int(claimed.get("fencing_token") or 0)
                    ):
                        return None
                    return ProcessingJob.model_validate(verified)
            return None

        candidates = [
            j
            for j in self.jobs.values()
            if j.status == JobStatus.PENDING
            and (allowed_types is None or j.job_type in allowed_types)
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda j: (j.priority, j.created_at))
        job = candidates[0]
        job.status = JobStatus.RUNNING
        job.worker_id = worker_id
        job.claim_token = uuid4().hex
        job.fencing_token += 1
        job.lease_until = lease_until
        job.attempts += 1
        job.updated_at = now
        self.jobs[job.id] = job.model_copy(deep=True)
        return job.model_copy(deep=True)

    def next_pending(self) -> Optional[ProcessingJob]:
        return self.claim_next_job(worker_id="api-inline")

    def verify_ownership(
        self,
        job_id: str,
        worker_id: str,
        *,
        claim_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> ProcessingJob:
        """Confirma titularidade ativa e lease válido antes de publicar resultados finais."""
        now = datetime.now(timezone.utc)
        job = self.jobs.get(job_id)
        if not job:
            raise JobOwnershipError(f"Tarefa {job_id} não encontrada ao validar titularidade.")
        if job.status != JobStatus.RUNNING or job.worker_id != worker_id:
            raise JobOwnershipError(
                f"Worker '{worker_id}' perdeu titularidade da tarefa {job_id} (status={job.status.value}, holder={job.worker_id})."
            )
        if claim_token is not None and job.claim_token != claim_token:
            raise JobOwnershipError(f"Claim token inválido ou obsoleto para tarefa {job_id}.")
        if fencing_token is not None and int(job.fencing_token) != int(fencing_token):
            raise JobOwnershipError(f"Fencing token inválido ou obsoleto para tarefa {job_id}.")
        if job.lease_until is None or job.lease_until <= now:
            raise JobOwnershipError(f"Lease expirado para tarefa {job_id}.")
        return job

    def heartbeat(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: int = 180,
        *,
        claim_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> Optional[ProcessingJob]:
        now = datetime.now(timezone.utc)
        lease_until = now + timedelta(seconds=lease_seconds)
        if self.backend is not None:
            where_parts = [
                "status = 'running'",
                "worker_id = $wid",
                "(lease_until = NONE OR lease_until > $now)",
            ]
            params: Dict[str, Any] = {
                "rid": to_record_id("processing_job", job_id),
                "lease": lease_until,
                "now": now,
                "wid": worker_id,
            }
            if claim_token is not None:
                where_parts.append("claim_token = $ctok")
                params["ctok"] = claim_token
            if fencing_token is not None:
                where_parts.append("fencing_token = $fence")
                params["fence"] = int(fencing_token)
            params["now_iso"] = self._now_iso(now)
            sql = (
                "BEGIN TRANSACTION;\n"
                "LET $jobs = (SELECT operation_revision, restore_epoch, status, worker_id, claim_token, fencing_token FROM $rid LIMIT 1);\n"
                'IF array::len($jobs) != 1 { THROW "HEARTBEAT_OWNERSHIP_LOST"; };\n'
                + self._authority_gate_sql("$jobs[0]")
                + f"""
LET $updated = (UPDATE $rid SET lease_until = $lease, updated_at = $now
  WHERE {' AND '.join(where_parts)}
  RETURN AFTER);
IF array::len($updated) != 1 {{ THROW "HEARTBEAT_OWNERSHIP_LOST"; }};
COMMIT TRANSACTION;
RETURN {{job: $updated[0]}};
"""
            )
            try:
                tx_result = self.backend.run_transaction(sql, params)
            except SurrealTransactionError:
                return None
            payload = tx_result[0] if tx_result and isinstance(tx_result[0], dict) else {}
            job_row = payload.get("job")
            if not isinstance(job_row, dict):
                return None
            expected_id = job_id if ":" in job_id else f"processing_job:{job_id}"
            req: Dict[str, Any] = {"status": "running", "worker_id": worker_id}
            if claim_token is not None:
                req["claim_token"] = claim_token
            row = validate_single_record([job_row], expected_id=expected_id, required_fields=req)
            return ProcessingJob.model_validate(row) if row else None
        job = self.jobs.get(job_id)
        if (
            job
            and job.status == JobStatus.RUNNING
            and job.worker_id == worker_id
            and (claim_token is None or job.claim_token == claim_token)
            and (fencing_token is None or int(job.fencing_token) == int(fencing_token))
            and (job.lease_until is None or job.lease_until > now)
        ):
            job.lease_until = lease_until
            job.updated_at = now
            self.jobs[job.id] = job
            return job
        return None

    def complete(
        self,
        job_id: str,
        result: Optional[Dict[str, Any]] = None,
        warnings: bool = False,
        *,
        worker_id: Optional[str] = None,
        claim_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> ProcessingJob:
        now = datetime.now(timezone.utc)
        target_status = (
            JobStatus.COMPLETED_WITH_WARNINGS.value if warnings else JobStatus.COMPLETED.value
        )
        if self.backend is not None:
            rid = to_record_id("processing_job", job_id)
            has_ownership = (
                worker_id is not None or claim_token is not None or fencing_token is not None
            )
            params: Dict[str, Any] = {
                "rid": rid,
                "st": target_status,
                "res": result or {},
                "now": now,
                "now_iso": self._now_iso(now),
            }
            if has_ownership:
                where_parts = [
                    "status = 'running'",
                    "(lease_until = NONE OR lease_until > $now)",
                ]
                if worker_id is not None:
                    where_parts.append("worker_id = $wid")
                    params["wid"] = worker_id
                if claim_token is not None:
                    where_parts.append("claim_token = $ctok")
                    params["ctok"] = claim_token
                if fencing_token is not None:
                    where_parts.append("fencing_token = $fence")
                    params["fence"] = int(fencing_token)
                sql = (
                    "BEGIN TRANSACTION;\n"
                    "LET $jobs = (SELECT operation_revision, restore_epoch FROM $rid LIMIT 1);\n"
                    'IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };\n'
                    + self._authority_gate_sql("$jobs[0]")
                    + f"""
LET $updated = (UPDATE $rid SET
    status = $st, progress_pct = 100.0, result = $res,
    worker_id = NONE, claim_token = NONE, lease_until = NONE, updated_at = $now
  WHERE {' AND '.join(where_parts)}
  RETURN AFTER);
IF array::len($updated) != 1 {{ THROW "JOB_OWNERSHIP_LOST"; }};
UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{job: $updated[0]}};
"""
                )
                try:
                    tx_result = self.backend.run_transaction(sql, params)
                except SurrealTransactionError as exc:
                    self._handle_authority_marker(exc)
                    raise JobOwnershipError(
                        f"Conflito ao concluir tarefa {job_id}: titularidade, lease, autoridade ou estado alterado."
                    ) from exc
                payload = tx_result[0] if tx_result and isinstance(tx_result[0], dict) else {}
                row = payload.get("job")
                if not isinstance(row, dict):
                    raise JobOwnershipError(
                        f"Conflito ao concluir tarefa {job_id}: resposta de transação inválida."
                    )
                return ProcessingJob.model_validate(row)
            rows = self.backend.query_with_retry(
                """
                UPDATE $rid SET
                    status = $st,
                    progress_pct = 100.0,
                    result = $res,
                    worker_id = NONE,
                    claim_token = NONE,
                    lease_until = NONE,
                    updated_at = $now
                WHERE status IN ['pending', 'running']
                RETURN AFTER;
                """,
                params,
            )
            expected_id = job_id if ":" in job_id else f"processing_job:{job_id}"
            row = validate_single_record(rows, expected_id=expected_id, required_fields={"status": target_status})
            if row is None:
                raise JobOwnershipError(f"Conflito ao concluir tarefa {job_id}: titularidade, lease ou estado alterado.")
            return ProcessingJob.model_validate(row)

        with self._mem_lock:
            job = self.jobs[job_id]
            has_ownership = (
                worker_id is not None or claim_token is not None or fencing_token is not None
            )
            if has_ownership:
                if job.status != JobStatus.RUNNING:
                    raise JobOwnershipError(f"Tarefa {job_id} não está em execução ({job.status.value}).")
                if job.lease_until is not None and job.lease_until <= now:
                    raise JobOwnershipError(f"Lease expirado ao concluir tarefa {job_id}.")
            if worker_id is not None and job.worker_id != worker_id:
                raise JobOwnershipError(f"Worker '{worker_id}' não detém a tarefa {job_id}.")
            if claim_token is not None and job.claim_token != claim_token:
                raise JobOwnershipError(f"Claim token divergente ao concluir tarefa {job_id}.")
            if fencing_token is not None and int(job.fencing_token) != int(fencing_token):
                raise JobOwnershipError(f"Fencing token divergente ao concluir tarefa {job_id}.")
            job.status = JobStatus.COMPLETED_WITH_WARNINGS if warnings else JobStatus.COMPLETED
            job.progress_pct = 100.0
            job.result = result or {}
            job.worker_id = None
            job.claim_token = None
            job.lease_until = None
            job.updated_at = now
            self.jobs[job.id] = job
            return job

    def fail(
        self,
        job_id: str,
        error_message: str,
        *,
        security_block: bool = False,
        worker_id: Optional[str] = None,
        claim_token: Optional[str] = None,
        fencing_token: Optional[int] = None,
    ) -> ProcessingJob:
        now = datetime.now(timezone.utc)
        err = error_message[:500]
        if self.backend is not None:
            rid = to_record_id("processing_job", job_id)
            has_ownership = (
                worker_id is not None or claim_token is not None or fencing_token is not None
            )
            params: Dict[str, Any] = {
                "rid": rid,
                "err": err,
                "sec": security_block,
                "now": now,
                "now_iso": self._now_iso(now),
            }
            if has_ownership:
                where_parts = [
                    "status = 'running'",
                    "(lease_until = NONE OR lease_until > $now)",
                ]
                if worker_id is not None:
                    where_parts.append("worker_id = $wid")
                    params["wid"] = worker_id
                if claim_token is not None:
                    where_parts.append("claim_token = $ctok")
                    params["ctok"] = claim_token
                if fencing_token is not None:
                    where_parts.append("fencing_token = $fence")
                    params["fence"] = int(fencing_token)
                sql = (
                    "BEGIN TRANSACTION;\n"
                    "LET $jobs = (SELECT operation_revision, restore_epoch FROM $rid LIMIT 1);\n"
                    'IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };\n'
                    + self._authority_gate_sql("$jobs[0]")
                    + f"""
LET $updated = (UPDATE $rid SET
    error_message = $err,
    status = IF $sec THEN 'blocked_by_security' ELSE IF attempts < max_attempts THEN 'pending' ELSE 'error' END,
    pause_reason = NONE,
    worker_id = NONE, claim_token = NONE, lease_until = NONE, updated_at = $now
  WHERE {' AND '.join(where_parts)}
  RETURN AFTER);
IF array::len($updated) != 1 {{ THROW "JOB_OWNERSHIP_LOST"; }};
UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {{job: $updated[0]}};
"""
                )
                try:
                    tx_result = self.backend.run_transaction(sql, params)
                except SurrealTransactionError as exc:
                    self._handle_authority_marker(exc)
                    raise JobOwnershipError(
                        f"Falha rejeitada por perda ou expiração de titularidade da tarefa {job_id}."
                    ) from exc
                payload = tx_result[0] if tx_result and isinstance(tx_result[0], dict) else {}
                row = payload.get("job")
                if not isinstance(row, dict):
                    raise JobOwnershipError(
                        f"Falha rejeitada por resposta inválida da tarefa {job_id}."
                    )
                return ProcessingJob.model_validate(row)
            rows = self.backend.query_with_retry(
                """
                UPDATE $rid SET
                    error_message = $err,
                    status = IF $sec THEN 'blocked_by_security' ELSE IF attempts < max_attempts THEN 'pending' ELSE 'error' END,
                    worker_id = NONE,
                    claim_token = NONE,
                    lease_until = NONE,
                    updated_at = $now
                WHERE status IN ['pending', 'running']
                RETURN AFTER;
                """,
                params,
            )
            expected_id = job_id if ":" in job_id else f"processing_job:{job_id}"
            row = validate_single_record(rows, expected_id=expected_id)
            if row is not None:
                return ProcessingJob.model_validate(row)
            return self.jobs[job_id]

        with self._mem_lock:
            job = self.jobs[job_id]
            has_ownership = (
                worker_id is not None or claim_token is not None or fencing_token is not None
            )
            if has_ownership:
                if job.status != JobStatus.RUNNING:
                    raise JobOwnershipError(f"Tarefa {job_id} não está em execução ({job.status.value}).")
                if job.lease_until is not None and job.lease_until <= now:
                    raise JobOwnershipError(f"Lease expirado ao falhar tarefa {job_id}.")
            if worker_id is not None and job.worker_id != worker_id:
                raise JobOwnershipError(f"Worker '{worker_id}' não detém a tarefa {job_id}.")
            if claim_token is not None and job.claim_token != claim_token:
                raise JobOwnershipError(f"Claim token divergente para tarefa {job_id}.")
            if fencing_token is not None and int(job.fencing_token) != int(fencing_token):
                raise JobOwnershipError(f"Fencing token divergente para tarefa {job_id}.")
            job.error_message = err
            if security_block:
                job.status = JobStatus.BLOCKED_BY_SECURITY
            elif job.attempts < job.max_attempts:
                job.status = JobStatus.PENDING
            else:
                job.status = JobStatus.ERROR
            job.worker_id = None
            job.claim_token = None
            job.lease_until = None
            job.updated_at = now
            self.jobs[job.id] = job
            return job

    def publish_and_complete(
        self,
        *,
        job_id: str,
        document_id: str,
        worker_id: str,
        claim_token: str,
        fencing_token: int,
        generation_id: str,
        library_service: Any,
        result: Optional[Dict[str, Any]] = None,
        warnings: bool = False,
        cleanup_chunks: bool = False,
        rag_engine: Optional[Any] = None,
        transcript: Optional[Any] = None,
        transcriber_service: Optional[Any] = None,
    ) -> ProcessingJob:
        """Ativa resultados isolados, marca documento `ready` e conclui o job atomicamente."""
        now = datetime.now(timezone.utc)
        target_status = (
            JobStatus.COMPLETED_WITH_WARNINGS.value if warnings else JobStatus.COMPLETED.value
        )
        if self.backend is not None:
            from open_notebook.database.state_store import _prepare_payload

            jrid = to_record_id("processing_job", job_id)
            drid = to_record_id("document", document_id)
            params: Dict[str, Any] = {
                "jrid": jrid,
                "drid": drid,
                "wid": worker_id,
                "ctok": claim_token,
                "fence": int(fencing_token),
                "gen_id": generation_id,
                "st": target_status,
                "res": result or {},
                "now": now,
                "now_iso": self._now_iso(now),
            }
            stmts = [
                "BEGIN TRANSACTION;",
                "LET $jobs = (SELECT * FROM $jrid WHERE status = 'running' AND worker_id = $wid AND claim_token = $ctok AND fencing_token = $fence AND (lease_until = NONE OR lease_until > time::now()));",
                'IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };',
                self._authority_gate_sql("$jobs[0]").strip(),
                "LET $docs = (SELECT id FROM $drid WHERE deleted_at = NONE);",
                'IF array::len($docs) != 1 { THROW "DOCUMENT_NOT_FOUND"; };',
            ]
            if transcript is not None:
                trid = to_record_id("transcript", transcript.id)
                tr_data = _prepare_payload("transcript", transcript.model_dump(mode="python"))
                params["trid"] = trid
                params["tr_data"] = tr_data
                stmts.append("DELETE FROM transcript WHERE document_id = $drid AND id != $trid;")
                stmts.append("UPSERT $trid CONTENT $tr_data;")
                stmts.append(
                    "DELETE FROM transcript_segment WHERE document_id = $drid AND generation_id != $gen_id;"
                )
            if cleanup_chunks:
                stmts.append(
                    "DELETE FROM extracted_chunk WHERE document_id = $drid AND generation_id != $gen_id;"
                )
            stmts.extend(
                [
                    "UPDATE $drid SET status = 'ready', active_generation_id = $gen_id, last_fencing_token = $fence, updated_at = $now;",
                    "UPDATE $jrid SET status = $st, progress_pct = 100.0, result = $res, worker_id = NONE, claim_token = NONE, lease_until = NONE, updated_at = $now;",
                    "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = $now;",
                    "UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();",
                    "COMMIT TRANSACTION;",
                ]
            )
            for attempt in range(6):
                try:
                    self.backend.run_transaction("\n".join(stmts), params)
                    break
                except SurrealTransactionError as exc:
                    self._handle_authority_marker(exc)
                    if exc.has_marker("DOCUMENT_NOT_FOUND"):
                        raise
                    if attempt < 5 and (
                        exc.has_marker("read or write conflict")
                        or exc.has_marker("can be retried")
                    ):
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    if exc.has_marker("JOB_OWNERSHIP_LOST") or exc.has_marker(
                        "read or write conflict"
                    ) or exc.has_marker("can be retried"):
                        try:
                            self.verify_ownership(
                                job_id,
                                worker_id,
                                claim_token=claim_token,
                                fencing_token=fencing_token,
                            )
                        except JobOwnershipError:
                            if exc.has_marker("JOB_OWNERSHIP_LOST"):
                                raise JobOwnershipError(
                                    f"Titularidade ou lease perdido durante publicação atômica de {job_id}."
                                ) from exc
                            raise
                        if exc.has_marker("JOB_OWNERSHIP_LOST"):
                            raise JobOwnershipError(
                                f"Titularidade ou lease perdido durante publicação atômica de {job_id}."
                            ) from exc
                        raise
                    raise
            if rag_engine is not None:
                # A época compartilhada já foi incrementada atomicamente dentro da transação acima.
                rag_engine.invalidate_cache(bump_epoch=False)
            updated = self.jobs.get(job_id)
            if updated is None:
                raise JobOwnershipError(f"Job {job_id} ausente após publicação.")
            return updated

        with self._mem_lock:
            from open_notebook.vault.library import DocumentStatus

            job = self.jobs[job_id]
            if job.status != JobStatus.RUNNING:
                raise JobOwnershipError(f"Tarefa {job_id} não está em execução ({job.status.value}).")
            if job.worker_id != worker_id or job.claim_token != claim_token or int(job.fencing_token) != int(fencing_token):
                raise JobOwnershipError(f"Titularidade inválida ao publicar tarefa {job_id}.")
            if job.lease_until is not None and job.lease_until <= now:
                raise JobOwnershipError(f"Lease expirado ao publicar tarefa {job_id}.")
            doc = library_service.documents.get(document_id)
            if not doc or doc.deleted_at is not None:
                raise KeyError(f"Documento {document_id} não encontrado ou removido.")

            prev_doc = doc.model_copy(deep=True)
            doc_updated = doc.model_copy(
                update={
                    "status": DocumentStatus.READY,
                    "active_generation_id": generation_id,
                    "last_fencing_token": int(fencing_token),
                    "updated_at": now,
                }
            )
            try:
                library_service.documents[doc.id] = doc_updated
                if transcriber_service is not None:
                    transcriber_service.activate_staged_transcript(document_id, generation_id)
                if rag_engine is not None and cleanup_chunks:
                    rag_engine.activate_staged_chunks(document_id, generation_id)
            except Exception:
                # Restaura estado anterior do documento mantendo job em RUNNING para recuperação
                try:
                    library_service.documents[doc.id] = prev_doc
                except Exception:
                    pass
                raise

            job.status = JobStatus.COMPLETED_WITH_WARNINGS if warnings else JobStatus.COMPLETED
            job.progress_pct = 100.0
            job.result = result or {}
            job.worker_id = None
            job.claim_token = None
            job.lease_until = None
            job.updated_at = now
            self.jobs[job.id] = job
            if rag_engine is not None:
                rag_engine.invalidate_cache(bump_epoch=True)
            return job

    def quarantine_and_fail(
        self,
        *,
        job_id: str,
        document_id: str,
        reason: str,
        worker_id: str,
        claim_token: str,
        fencing_token: int,
        library_service: Any,
    ) -> ProcessingJob:
        """Marca documento em quarentena e bloqueia o job atomicamente sob verificação do claim."""
        now = datetime.now(timezone.utc)
        err = reason[:500]
        if self.backend is not None:
            jrid = to_record_id("processing_job", job_id)
            drid = to_record_id("document", document_id)
            sql = (
                "BEGIN TRANSACTION;\n"
                "LET $jobs = (SELECT * FROM $jrid WHERE status = 'running' AND worker_id = $wid AND claim_token = $ctok AND fencing_token = $fence AND (lease_until = NONE OR lease_until > time::now()));\n"
                'IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };\n'
                + self._authority_gate_sql("$jobs[0]")
                + """
UPDATE $drid SET status = 'quarantined', quarantine_reason = $reason, updated_at = $now;
UPDATE $jrid SET error_message = $reason, status = 'blocked_by_security', worker_id = NONE, claim_token = NONE, lease_until = NONE, updated_at = $now;
UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
"""
            )
            for attempt in range(6):
                try:
                    self.backend.run_transaction(
                        sql,
                        {
                            "jrid": jrid,
                            "drid": drid,
                            "wid": worker_id,
                            "ctok": claim_token,
                            "fence": int(fencing_token),
                            "reason": err,
                            "now": now,
                            "now_iso": self._now_iso(now),
                        },
                    )
                    break
                except SurrealTransactionError as exc:
                    self._handle_authority_marker(exc)
                    if attempt < 5 and (
                        exc.has_marker("read or write conflict")
                        or exc.has_marker("can be retried")
                    ):
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    if exc.has_marker("JOB_OWNERSHIP_LOST"):
                        self.verify_ownership(
                            job_id,
                            worker_id,
                            claim_token=claim_token,
                            fencing_token=fencing_token,
                        )
                        raise JobOwnershipError(
                            f"Titularidade perdida ao colocar {document_id} em quarentena."
                        ) from exc
                    raise
            updated = self.jobs.get(job_id)
            if updated is None:
                raise JobOwnershipError(f"Job {job_id} ausente após quarentena.")
            return updated

        with self._mem_lock:
            from open_notebook.vault.library import DocumentStatus

            job = self.jobs[job_id]
            if job.status != JobStatus.RUNNING or job.worker_id != worker_id or job.claim_token != claim_token or int(job.fencing_token) != int(fencing_token):
                raise JobOwnershipError(f"Titularidade inválida ao colocar {document_id} em quarentena.")
            if job.lease_until is not None and job.lease_until <= now:
                raise JobOwnershipError(f"Lease expirado ao colocar {document_id} em quarentena.")
            doc = library_service.documents.get(document_id)
            if doc:
                doc_updated = doc.model_copy(
                    update={
                        "status": DocumentStatus.QUARANTINED,
                        "quarantine_reason": err,
                        "updated_at": now,
                    }
                )
                library_service.documents[doc.id] = doc_updated
            job.error_message = err
            job.status = JobStatus.BLOCKED_BY_SECURITY
            job.worker_id = None
            job.claim_token = None
            job.lease_until = None
            job.updated_at = now
            self.jobs[job.id] = job
            return job

    def cancel_owned(
        self,
        job_id: str,
        *,
        worker_id: str,
        claim_token: str,
        fencing_token: int,
    ) -> ProcessingJob:
        """Cancela uma tarefa somente pelo worker titular (claim/fence válidos)."""
        now = datetime.now(timezone.utc)
        if self.backend is not None:
            sql = (
                "BEGIN TRANSACTION;\n"
                "LET $jobs = (SELECT operation_revision, restore_epoch FROM $rid LIMIT 1);\n"
                'IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };\n'
                + self._authority_gate_sql("$jobs[0]")
                + """
LET $updated = (UPDATE $rid SET
    status = 'cancelled', worker_id = NONE, claim_token = NONE, lease_until = NONE, updated_at = $now
  WHERE status = 'running' AND worker_id = $wid AND claim_token = $ctok AND fencing_token = $fence
    AND (lease_until = NONE OR lease_until > $now)
  RETURN AFTER);
IF array::len($updated) != 1 { THROW "JOB_OWNERSHIP_LOST"; };
UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
COMMIT TRANSACTION;
RETURN {job: $updated[0]};
"""
            )
            try:
                result = self.backend.run_transaction(
                    sql,
                    {
                        "rid": to_record_id("processing_job", job_id),
                        "wid": worker_id,
                        "ctok": claim_token,
                        "fence": int(fencing_token),
                        "now": now,
                        "now_iso": self._now_iso(now),
                    },
                )
            except SurrealTransactionError as exc:
                self._handle_authority_marker(exc)
                raise JobOwnershipError(
                    f"Cancelamento rejeitado: titularidade perdida para {job_id}."
                ) from exc
            payload = result[0] if result and isinstance(result[0], dict) else {}
            row = payload.get("job")
            if not isinstance(row, dict):
                raise JobOwnershipError(f"Cancelamento não confirmado para {job_id}.")
            return ProcessingJob.model_validate(row)
        with self._mem_lock:
            job = self.jobs[job_id]
            if (
                job.status != JobStatus.RUNNING
                or job.worker_id != worker_id
                or job.claim_token != claim_token
                or int(job.fencing_token) != int(fencing_token)
                or (job.lease_until is not None and job.lease_until <= now)
            ):
                raise JobOwnershipError(
                    f"Cancelamento rejeitado: titularidade inválida para {job_id}."
                )
            job.status = JobStatus.CANCELLED
            job.worker_id = None
            job.claim_token = None
            job.lease_until = None
            job.updated_at = now
            self.jobs[job.id] = job
            return job

    def cancel(self, job_id: str) -> ProcessingJob:
        """Cancelamento administrativo explícito (não usar como worker sem ownership)."""
        now = datetime.now(timezone.utc)
        if self.backend is not None:
            rows = self.backend.query_with_retry(
                """
                UPDATE $rid SET
                    status = 'cancelled',
                    worker_id = NONE,
                    claim_token = NONE,
                    lease_until = NONE,
                    updated_at = $now
                WHERE status NOT IN ['completed', 'completed_with_warnings']
                RETURN AFTER;
                """,
                {"rid": to_record_id("processing_job", job_id), "now": now},
            )
            if not rows:
                raise ValueError("Não é possível cancelar tarefa já concluída.")
            return ProcessingJob.model_validate(rows[0])

        job = self.jobs[job_id]
        if job.status in (JobStatus.COMPLETED, JobStatus.COMPLETED_WITH_WARNINGS):
            raise ValueError("Não é possível cancelar tarefa já concluída.")
        job.status = JobStatus.CANCELLED
        job.worker_id = None
        job.lease_until = None
        job.updated_at = now
        self.jobs[job.id] = job
        return job

    def recover_interrupted_on_startup(self, *, only_expired_leases: bool = False) -> int:
        """Reenfileira tarefas presas em 'running' respeitando autoridade e max_attempts.

        Em estado operacional diferente de ``normal`` a recuperação não revive jobs
        (permanecem preservados para tratamento explícito após a janela de manutenção).
        Jobs de ``restore_epoch`` anterior nunca são reexecutados automaticamente.
        """
        now = datetime.now(timezone.utc)
        if self.backend is not None:
            lease_clause = (
                "(lease_until = NONE OR lease_until <= $now)"
                if only_expired_leases
                else "(lease_until = NONE OR lease_until <= $now OR worker_id = NONE)"
            )
            # Evita transação de escrita (e contenção na autoridade runtime) quando não há job a recuperar.
            try:
                pending_recovery = self.backend.query(
                    f"SELECT id FROM processing_job WHERE status = 'running' AND {lease_clause} LIMIT 1;",
                    {"now": now},
                )
            except Exception:
                pending_recovery = [{"id": "unknown"}]
            if not pending_recovery:
                return 0
            sql = (
                "BEGIN TRANSACTION;\n"
                + self._runtime_authority_sql()
                + f"""
LET $mt = (SELECT state FROM system_state:maintenance LIMIT 1);
IF array::len($rt) != 1 OR array::len($mt) != 1 {{ THROW "QUEUE_AUTHORITY_UNAVAILABLE"; }};
IF ($mt[0].state ?? 'unknown') != 'normal' {{ THROW "QUEUE_RECOVERY_DEFERRED"; }};
LET $updated = (UPDATE processing_job SET
    status = IF attempts < max_attempts THEN 'pending' ELSE 'error' END,
    error_message = IF attempts < max_attempts THEN 'recovered_after_lease_expiry' ELSE 'max_attempts_exceeded' END,
    pause_reason = NONE,
    worker_id = NONE,
    claim_token = NONE,
    lease_until = NONE,
    updated_at = $now
  WHERE status = 'running'
    AND (restore_epoch ?? 1) = ($rt[0].restore_epoch ?? 1)
    AND {lease_clause}
  RETURN AFTER);
IF array::len($rt_rows) == 1 {{
    UPDATE system_state:runtime SET version = (version ?? 0) + 1, updated_at = time::now();
}};
COMMIT TRANSACTION;
RETURN {{recovered: array::len($updated)}};
"""
            )
            result: Any = None
            for attempt in range(6):
                try:
                    result = self.backend.run_transaction(
                        sql,
                        {"now": now, "now_iso": self._now_iso(now)},
                    )
                    break
                except SurrealTransactionError as exc:
                    if exc.has_marker("QUEUE_AUTHORITY_UNAVAILABLE"):
                        raise QueueAuthorityUnavailableError(str(exc)) from exc
                    if exc.has_marker("QUEUE_RECOVERY_DEFERRED"):
                        return 0
                    if attempt < 5 and (
                        exc.has_marker("read or write conflict")
                        or exc.has_marker("can be retried")
                        or exc.has_marker("failed transaction")
                    ):
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    if exc.has_marker("read or write conflict") or exc.has_marker(
                        "can be retried"
                    ) or exc.has_marker("failed transaction"):
                        return 0
                    raise
            payload = result[0] if result and isinstance(result[0], dict) else {}
            try:
                return int(payload.get("recovered") or 0)
            except (TypeError, ValueError):
                return 0

        recovered = 0
        for job in list(self.jobs.values()):
            if job.status == JobStatus.RUNNING:
                if only_expired_leases and job.lease_until and job.lease_until > now:
                    continue
                job.status = (
                    JobStatus.PENDING if job.attempts < job.max_attempts else JobStatus.ERROR
                )
                job.error_message = (
                    "recovered_after_lease_expiry"
                    if job.attempts < job.max_attempts
                    else "max_attempts_exceeded"
                )
                job.pause_reason = None
                job.worker_id = None
                job.claim_token = None
                job.lease_until = None
                job.updated_at = now
                self.jobs[job.id] = job
                recovered += 1
        return recovered

    def list_jobs(
        self,
        *,
        status: Optional[JobStatus] = None,
        limit: Optional[int] = 200,
        offset: int = 0,
        job_type: Optional[str] = None,
        document_id: Optional[str] = None,
        search: Optional[str] = None,
        order: str = "created_desc",
    ) -> List[ProcessingJob]:
        """Lista tarefas com filtros e paginação real (não usa página como total global)."""
        if self.backend is not None:
            where: List[str] = []
            params: Dict[str, Any] = {}
            if status is not None:
                where.append("status = $st")
                params["st"] = status.value
            if job_type:
                where.append("job_type = $jt")
                params["jt"] = job_type
            if document_id:
                where.append("document_id = $did")
                params["did"] = document_id
            if search:
                where.append(
                    "(string::contains(string::lowercase(job_type), $q) OR "
                    "string::contains(string::lowercase(document_id), $q) OR "
                    "string::contains(string::lowercase(worker_id ?? ''), $q))"
                )
                params["q"] = search.strip().lower()
            order_sql = {
                "created_asc": "created_at ASC",
                "created_desc": "created_at DESC",
                "priority_asc": "priority ASC, created_at ASC",
                "updated_desc": "updated_at DESC",
            }.get(order, "created_at DESC")
            limit_sql = "LIMIT $lim START $off" if limit is not None else ""
            if limit is not None:
                params["lim"] = int(limit)
                params["off"] = max(0, int(offset))
            sql = f"SELECT * FROM processing_job {'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY {order_sql} {limit_sql};"
            rows = self.backend.query(sql, params)
            return [ProcessingJob.model_validate(r) for r in rows]
        items = list(self.jobs.values())
        if status is not None:
            items = [j for j in items if j.status == status]
        if job_type:
            items = [j for j in items if j.job_type == job_type]
        if document_id:
            items = [j for j in items if j.document_id == document_id]
        if search:
            q = search.strip().lower()
            items = [
                j
                for j in items
                if q in j.job_type.lower()
                or q in j.document_id.lower()
                or q in (j.worker_id or "").lower()
            ]
        if order == "created_asc":
            items.sort(key=lambda j: j.created_at)
        elif order == "priority_asc":
            items.sort(key=lambda j: (j.priority, j.created_at))
        elif order == "updated_desc":
            items.sort(key=lambda j: j.updated_at, reverse=True)
        else:
            items.sort(key=lambda j: j.created_at, reverse=True)
        if limit is None:
            return items[max(0, int(offset)) :]
        start = max(0, int(offset))
        return items[start : start + int(limit)]

    def list_running_jobs(self) -> List[ProcessingJob]:
        """Retorna apenas jobs em execução (status='running') — usado pela sonda de workers.

        No backend persistente filtra no banco (sem carregar o histórico) e sem limite arbitrário.
        """
        if self.backend is not None:
            rows = self.backend.query(
                "SELECT * FROM processing_job WHERE status = 'running' ORDER BY created_at ASC;"
            )
            return [ProcessingJob.model_validate(r) for r in (rows or [])]
        return [j for j in self.jobs.values() if j.status == JobStatus.RUNNING]

    def count_jobs(
        self,
        *,
        status: Optional[JobStatus] = None,
        job_type: Optional[str] = None,
        document_id: Optional[str] = None,
        search: Optional[str] = None,
    ) -> int:
        """Contagem real (aggregation no banco) com os mesmos filtros da listagem."""
        if self.backend is not None:
            where: List[str] = []
            params: Dict[str, Any] = {}
            if status is not None:
                where.append("status = $st")
                params["st"] = status.value
            if job_type:
                where.append("job_type = $jt")
                params["jt"] = job_type
            if document_id:
                where.append("document_id = $did")
                params["did"] = document_id
            if search:
                where.append(
                    "(string::contains(string::lowercase(job_type), $q) OR "
                    "string::contains(string::lowercase(document_id), $q) OR "
                    "string::contains(string::lowercase(worker_id ?? ''), $q))"
                )
                params["q"] = search.strip().lower()
            clauses = f"WHERE {' AND '.join(where)} " if where else ""
            rows = self.backend.query(
                f"SELECT count() AS total FROM processing_job {clauses}GROUP ALL;", params
            )
            if rows and isinstance(rows[0], dict):
                return int(rows[0].get("total") or 0)
            return 0
        return len(
            self.list_jobs(
                status=status,
                limit=None,
                job_type=job_type,
                document_id=document_id,
                search=search,
            )
        )

    def count_jobs_by_status(self) -> Dict[str, int]:
        """Agregação por estado oficial (JobStatus), sem o limite de página de 200."""
        counts: Dict[str, int] = {s.value: 0 for s in JobStatus}
        if self.backend is not None:
            rows = self.backend.query(
                "SELECT status, count() AS total FROM processing_job GROUP BY status;"
            )
            for row in rows or []:
                if not isinstance(row, dict):
                    continue
                st = row.get("status")
                if isinstance(st, str) and st in counts:
                    try:
                        counts[st] = int(row.get("total") or 0)
                    except (TypeError, ValueError):
                        continue
            return counts
        for job in self.jobs.values():
            key = job.status.value if isinstance(job.status, JobStatus) else str(job.status)
            if key in counts:
                counts[key] += 1
        return counts
