"""Fila persistente de processamento com idempotência, prioridades e semáforo de GPU."""

from __future__ import annotations

import asyncio
import os
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, MutableMapping, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.database.state_store import (
    PersistentModelMap,
    SurrealBackend,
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
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class GpuLeaseLostError(RuntimeError):
    """Lease exclusivo de GPU perdido ou revogado durante a execução."""


class JobOwnershipError(RuntimeError):
    """Worker perdeu titularidade, claim_token ou fencing_token da tarefa."""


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

    def _find_by_idempotency(self, idempotency_key: str) -> Optional[ProcessingJob]:
        if self.backend is not None:
            row = self.backend.find_one("processing_job", "idempotency_key", idempotency_key)
            return ProcessingJob.model_validate(row) if row else None
        existing_id = self.idempotency_index.get(idempotency_key)
        return self.jobs.get(existing_id) if existing_id else None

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
    ) -> ProcessingJob:
        existing = self._find_by_idempotency(idempotency_key)
        if existing is not None:
            if existing.status not in (JobStatus.ERROR, JobStatus.CANCELLED):
                return existing
            # Permite reprocessamento após falha/cancelamento mantendo unicidade no índice
            if self.backend is not None:
                self.backend.delete_by_id(existing.id, table="processing_job")

        job = ProcessingJob(
            job_type=job_type,
            document_id=document_id,
            document_version_id=document_version_id,
            actor_id=actor_id,
            idempotency_key=idempotency_key,
            priority=priority,
            payload=payload or {},
        )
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
            if allowed_types is not None:
                rows = self.backend.query(
                    """
                    SELECT id, priority, created_at FROM processing_job
                    WHERE status = 'pending' AND job_type IN $types
                    ORDER BY priority ASC, created_at ASC
                    LIMIT 5;
                    """,
                    {"types": allowed_types},
                )
            else:
                rows = self.backend.query(
                    """
                    SELECT id, priority, created_at FROM processing_job
                    WHERE status = 'pending'
                    ORDER BY priority ASC, created_at ASC
                    LIMIT 5;
                    """
                )
            for row in rows:
                jid = str(row.get("id", ""))
                if not jid:
                    continue
                ctok = uuid4().hex
                try:
                    updated = self.backend.query_with_retry(
                        """
                        UPDATE $rid SET
                            status = 'running',
                            worker_id = $wid,
                            claim_token = $ctok,
                            fencing_token += 1,
                            lease_until = $lease,
                            attempts += 1,
                            updated_at = $now
                        WHERE status = 'pending'
                        RETURN AFTER;
                        """,
                        {
                            "rid": to_record_id("processing_job", jid),
                            "wid": worker_id,
                            "ctok": ctok,
                            "lease": lease_until,
                            "now": now,
                        },
                        max_retries=6,
                    )
                except Exception:
                    continue
                claimed = validate_single_record(
                    updated,
                    expected_id=jid if ":" in jid else f"processing_job:{jid}",
                    required_fields={"status": "running", "worker_id": worker_id, "claim_token": ctok},
                )
                if claimed is None:
                    continue
                # Em engines sem abort transacional (memory), confirma titularidade após estabilização mínima
                if getattr(self.backend, "is_memory_engine", False):
                    time.sleep(0.012)
                verified = self.backend.get_by_id(jid, table="processing_job")
                if (
                    verified
                    and verified.get("status") == "running"
                    and verified.get("worker_id") == worker_id
                    and verified.get("claim_token") == ctok
                ):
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
            rows = self.backend.query_with_retry(
                f"""
                UPDATE $rid SET lease_until = $lease, updated_at = $now
                WHERE {' AND '.join(where_parts)}
                RETURN AFTER;
                """,
                params,
            )
            expected_id = job_id if ":" in job_id else f"processing_job:{job_id}"
            req: Dict[str, Any] = {"status": "running", "worker_id": worker_id}
            if claim_token is not None:
                req["claim_token"] = claim_token
            row = validate_single_record(rows, expected_id=expected_id, required_fields=req)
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
            if worker_id is not None or claim_token is not None or fencing_token is not None:
                where_parts = [
                    "status = 'running'",
                    "(lease_until = NONE OR lease_until > time::now())",
                ]
            else:
                where_parts = ["status IN ['pending', 'running']"]
            params: Dict[str, Any] = {
                "rid": rid,
                "st": target_status,
                "res": result or {},
                "now": now,
            }
            if worker_id is not None:
                where_parts.append("worker_id = $wid")
                params["wid"] = worker_id
            if claim_token is not None:
                where_parts.append("claim_token = $ctok")
                params["ctok"] = claim_token
            if fencing_token is not None:
                where_parts.append("fencing_token = $fence")
                params["fence"] = int(fencing_token)
            rows = self.backend.query_with_retry(
                f"""
                UPDATE $rid SET
                    status = $st,
                    progress_pct = 100.0,
                    result = $res,
                    worker_id = NONE,
                    claim_token = NONE,
                    lease_until = NONE,
                    updated_at = $now
                WHERE {' AND '.join(where_parts)}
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
            if worker_id is not None or claim_token is not None or fencing_token is not None:
                where_parts = [
                    "status = 'running'",
                    "(lease_until = NONE OR lease_until > time::now())",
                ]
            else:
                where_parts = ["status IN ['pending', 'running']"]
            params: Dict[str, Any] = {
                "rid": to_record_id("processing_job", job_id),
                "err": err,
                "sec": security_block,
                "now": now,
            }
            if worker_id is not None:
                where_parts.append("worker_id = $wid")
                params["wid"] = worker_id
            if claim_token is not None:
                where_parts.append("claim_token = $ctok")
                params["ctok"] = claim_token
            if fencing_token is not None:
                where_parts.append("fencing_token = $fence")
                params["fence"] = int(fencing_token)
            rows = self.backend.query_with_retry(
                f"""
                UPDATE $rid SET
                    error_message = $err,
                    status = IF $sec THEN 'blocked_by_security' ELSE IF attempts < max_attempts THEN 'pending' ELSE 'error' END,
                    worker_id = NONE,
                    claim_token = NONE,
                    lease_until = NONE,
                    updated_at = $now
                WHERE {' AND '.join(where_parts)}
                RETURN AFTER;
                """,
                params,
            )
            expected_id = job_id if ":" in job_id else f"processing_job:{job_id}"
            row = validate_single_record(rows, expected_id=expected_id)
            if row is not None:
                return ProcessingJob.model_validate(row)
            if worker_id is not None or claim_token is not None or fencing_token is not None:
                raise JobOwnershipError(
                    f"Falha rejeitada por perda ou expiração de titularidade da tarefa {job_id}."
                )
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
            }
            stmts = [
                "BEGIN TRANSACTION;",
                "LET $jobs = (SELECT * FROM $jrid WHERE status = 'running' AND worker_id = $wid AND claim_token = $ctok AND fencing_token = $fence AND (lease_until = NONE OR lease_until > time::now()));",
                'IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };',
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
                    "COMMIT TRANSACTION;",
                ]
            )
            try:
                self.backend.query_with_retry("\n".join(stmts), params)
            except Exception as exc:
                err_txt = str(exc)
                if "JOB_OWNERSHIP_LOST" in err_txt or "failed transaction" in err_txt.lower():
                    self.verify_ownership(
                        job_id,
                        worker_id,
                        claim_token=claim_token,
                        fencing_token=fencing_token,
                    )
                    if "JOB_OWNERSHIP_LOST" in err_txt:
                        raise JobOwnershipError(
                            f"Titularidade ou lease perdido durante publicação atômica de {job_id}."
                        ) from exc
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
            try:
                self.backend.query_with_retry(
                    """
                    BEGIN TRANSACTION;
                    LET $jobs = (SELECT * FROM $jrid WHERE status = 'running' AND worker_id = $wid AND claim_token = $ctok AND fencing_token = $fence AND (lease_until = NONE OR lease_until > time::now()));
                    IF array::len($jobs) != 1 { THROW "JOB_OWNERSHIP_LOST"; };
                    UPDATE $drid SET status = 'quarantined', quarantine_reason = $reason, updated_at = $now;
                    UPDATE $jrid SET error_message = $reason, status = 'blocked_by_security', worker_id = NONE, claim_token = NONE, lease_until = NONE, updated_at = $now;
                    COMMIT TRANSACTION;
                    """,
                    {
                        "jrid": jrid,
                        "drid": drid,
                        "wid": worker_id,
                        "ctok": claim_token,
                        "fence": int(fencing_token),
                        "reason": err,
                        "now": now,
                    },
                )
            except Exception as exc:
                err_txt = str(exc)
                if "JOB_OWNERSHIP_LOST" in err_txt or "failed transaction" in err_txt.lower():
                    self.verify_ownership(
                        job_id,
                        worker_id,
                        claim_token=claim_token,
                        fencing_token=fencing_token,
                    )
                    if "JOB_OWNERSHIP_LOST" in err_txt:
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

    def cancel(self, job_id: str) -> ProcessingJob:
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
        """Reenfileira tarefas presas em 'running' (por reinício inesperado ou lease expirado)."""
        now = datetime.now(timezone.utc)
        if self.backend is not None:
            if only_expired_leases:
                rows = self.backend.query_with_retry(
                    """
                    UPDATE processing_job SET
                        status = 'pending',
                        worker_id = NONE,
                        claim_token = NONE,
                        lease_until = NONE,
                        updated_at = $now
                    WHERE status = 'running' AND (lease_until = NONE OR lease_until <= $now)
                    RETURN AFTER;
                    """,
                    {"now": now},
                )
            else:
                rows = self.backend.query_with_retry(
                    """
                    UPDATE processing_job SET
                        status = 'pending',
                        worker_id = NONE,
                        claim_token = NONE,
                        lease_until = NONE,
                        updated_at = $now
                    WHERE status = 'running' AND (lease_until = NONE OR lease_until <= $now OR worker_id = NONE)
                    RETURN AFTER;
                    """,
                    {"now": now},
                )
            return len(rows)

        recovered = 0
        for job in list(self.jobs.values()):
            if job.status == JobStatus.RUNNING:
                if only_expired_leases and job.lease_until and job.lease_until > now:
                    continue
                job.status = JobStatus.PENDING
                job.worker_id = None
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
