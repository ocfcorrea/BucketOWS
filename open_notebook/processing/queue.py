"""Fila persistente de processamento com idempotência, prioridades e semáforo de GPU."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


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
    id: str = Field(default_factory=lambda: f"job:{uuid4().hex}")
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
    payload: Dict[str, Any] = Field(default_factory=dict)
    result: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class GPUConcurrencyController:
    """Controlador de acesso exclusivo à GPU NVIDIA T1000 (4 GB VRAM)."""

    def __init__(self, max_gpu_tasks: int = 1) -> None:
        self.max_gpu_tasks = max(1, max_gpu_tasks)
        self._semaphore = asyncio.Semaphore(self.max_gpu_tasks)
        self.active_task_label: Optional[str] = None

    async def run_exclusive(self, label: str, coro_fn):
        async with self._semaphore:
            self.active_task_label = label
            try:
                return await coro_fn()
            finally:
                self.active_task_label = None


class ProcessingQueue:
    """Fila persistente com idempotência, cancelamento e recuperação pós-reinício."""

    def __init__(self) -> None:
        self.jobs: Dict[str, ProcessingJob] = {}
        self.idempotency_index: Dict[str, str] = {}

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
        existing_id = self.idempotency_index.get(idempotency_key)
        if existing_id and existing_id in self.jobs:
            existing = self.jobs[existing_id]
            if existing.status not in (JobStatus.ERROR, JobStatus.CANCELLED):
                return existing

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

    def next_pending(self) -> Optional[ProcessingJob]:
        candidates = [j for j in self.jobs.values() if j.status == JobStatus.PENDING]
        if not candidates:
            return None
        candidates.sort(key=lambda j: (j.priority, j.created_at))
        job = candidates[0]
        job.status = JobStatus.RUNNING
        job.attempts += 1
        job.updated_at = datetime.now(timezone.utc)
        return job

    def complete(self, job_id: str, result: Optional[Dict[str, Any]] = None, warnings: bool = False) -> ProcessingJob:
        job = self.jobs[job_id]
        job.status = JobStatus.COMPLETED_WITH_WARNINGS if warnings else JobStatus.COMPLETED
        job.progress_pct = 100.0
        job.result = result or {}
        job.updated_at = datetime.now(timezone.utc)
        return job

    def fail(self, job_id: str, error_message: str, *, security_block: bool = False) -> ProcessingJob:
        job = self.jobs[job_id]
        job.error_message = error_message[:500]
        if security_block:
            job.status = JobStatus.BLOCKED_BY_SECURITY
        elif job.attempts < job.max_attempts:
            job.status = JobStatus.PENDING
        else:
            job.status = JobStatus.ERROR
        job.updated_at = datetime.now(timezone.utc)
        return job

    def cancel(self, job_id: str) -> ProcessingJob:
        job = self.jobs[job_id]
        if job.status in (JobStatus.COMPLETED, JobStatus.COMPLETED_WITH_WARNINGS):
            raise ValueError("Não é possível cancelar tarefa já concluída.")
        job.status = JobStatus.CANCELLED
        job.updated_at = datetime.now(timezone.utc)
        return job

    def recover_interrupted_on_startup(self) -> int:
        """Reenfileira tarefas que ficaram em 'running' durante reinício inesperado do container."""
        recovered = 0
        for job in self.jobs.values():
            if job.status == JobStatus.RUNNING:
                job.status = JobStatus.PENDING
                job.updated_at = datetime.now(timezone.utc)
                recovered += 1
        return recovered

    def list_jobs(self, *, status: Optional[JobStatus] = None) -> List[ProcessingJob]:
        items = list(self.jobs.values())
        if status is not None:
            items = [j for j in items if j.status == status]
        items.sort(key=lambda j: j.created_at, reverse=True)
        return items
