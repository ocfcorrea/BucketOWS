"""Worker dedicado `bucketows-transcriber` (FFmpeg + Faster Whisper) conectado à fila SurrealDB."""

from __future__ import annotations

import asyncio
import os
import signal
import socket
from datetime import datetime, timezone
from typing import Any, List, Optional

from loguru import logger

from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database.state_store import SurrealBackend, build_backend_from_env
from open_notebook.processing.chunk_helpers import chunk_segments, embed_texts_ollama
from open_notebook.processing.extractors import ExtractedSegment
from open_notebook.processing.queue import GPUConcurrencyController, ProcessingQueue
from open_notebook.rag.engine import IndexedChunk, IsolatedRAGEngine
from open_notebook.security.audit import AuditLogger
from open_notebook.transcriber.service import TranscriberService
from open_notebook.vault.library import DocumentStatus, LibraryService
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import VaultStorage


class BucketOWSTranscriberWorker:
    """Executor dedicado de transcrição assíncrona com timestamps e indexação RAG."""

    def __init__(self, backend: Optional[SurrealBackend] = None) -> None:
        self.backend = backend or build_backend_from_env(require_for_prod=True)
        if self.backend is None:
            raise RuntimeError("SURREAL_URL obrigatório para iniciar bucketows-transcriber.")
        self.worker_id = f"transcriber:{socket.gethostname()}:{os.getpid()}"
        self.audit = AuditLogger(backend=self.backend)
        self.pdp = PolicyDecisionPoint(backend=self.backend)
        self.storage = VaultStorage()
        self.quarantine = QuarantinePipeline()
        self.library = LibraryService(
            pdp=self.pdp,
            storage=self.storage,
            quarantine=self.quarantine,
            audit=self.audit,
            backend=self.backend,
        )
        self.queue = ProcessingQueue(backend=self.backend)
        self.gpu = GPUConcurrencyController(
            max_gpu_tasks=int(os.environ.get("GPU_CONCURRENCY", "1")),
            backend=self.backend,
        )
        self.transcriber = TranscriberService(backend=self.backend)
        self.rag = IsolatedRAGEngine(self.library, backend=self.backend)
        self.ollama_url = (
            os.environ.get("OLLAMA_URL")
            or os.environ.get("OLLAMA_BASE_URL")
            or os.environ.get("OLLAMA_API_BASE")
            or "http://bucketows-ollama:11434"
        ).strip()
        self.embedding_model = (
            os.environ.get("OLLAMA_EMBEDDING_MODEL")
            or os.environ.get("DEFAULT_EMBEDDING_MODEL")
            or "embeddinggemma"
        ).strip()

    def _is_backup_quiesce_active(self) -> bool:
        if self.backend is None:
            return False
        try:
            row = self.backend.get_by_id("backup_lock:singleton", table="backup_lock")
            if row:
                state = str(row.get("lock_state") or "released")
                raw_until = row.get("expires_at")
                if state not in ("active", "pending") or not raw_until:
                    return False
                until = (
                    datetime.fromisoformat(str(raw_until).replace("Z", "+00:00"))
                    if not isinstance(raw_until, datetime)
                    else raw_until
                )
                if until.tzinfo is None:
                    until = until.replace(tzinfo=timezone.utc)
                return until > datetime.now(timezone.utc)
            legacy = self.backend.get_by_id("system_flag:singleton")
            if not legacy:
                return False
            raw_until = legacy.get("backup_quiesce_until")
            if not raw_until:
                return False
            until = (
                datetime.fromisoformat(str(raw_until).replace("Z", "+00:00"))
                if not isinstance(raw_until, datetime)
                else raw_until
            )
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
            return until > datetime.now(timezone.utc)
        except Exception as exc:
            logger.warning("Erro ao consultar estado de backup_lock no transcriber (falha segura): {}", exc)
            return True

    async def process_one_job(self) -> bool:
        if await asyncio.to_thread(self._is_backup_quiesce_active):
            return False
        job = await asyncio.to_thread(
            self.queue.claim_next_job,
            worker_id=self.worker_id,
            job_types=("transcribe_media",),
            lease_seconds=600,
        )
        if job is None:
            return False

        logger.info("Transcriber {} iniciou job {} ({})", self.worker_id, job.id, job.document_id)
        try:
            doc = self.library.documents.get(job.document_id)
            if not doc:
                raise KeyError(f"Documento {job.document_id} não encontrado.")
            if doc.deleted_at is not None:
                self.queue.cancel(job.id)
                return True

            ver_id = job.document_version_id or doc.current_version_id
            if not ver_id:
                raise ValueError("Mídia sem versão associada.")
            ver = self.library.versions.get(ver_id)
            if not ver:
                raise KeyError(f"Versão {ver_id} não encontrada.")
            fobj = self.library.file_objects_by_id.get(ver.file_object_id)
            if not fobj:
                raise KeyError(f"Arquivo físico {ver.file_object_id} não encontrado.")

            doc.status = DocumentStatus.PROCESSING
            doc.updated_at = datetime.now(timezone.utc)
            self.library.documents[doc.id] = doc

            self.storage.verify_original_integrity(fobj.storage_key, fobj.sha256)
            media_path = self.storage.resolve_safe_path("originals", fobj.storage_key)

            doc_id = doc.id
            resolved_ver_id = ver.id
            language = (job.payload or {}).get("language")

            async def _run_stt():
                return await asyncio.to_thread(
                    self.transcriber.transcribe_media,
                    document_id=doc_id,
                    document_version_id=resolved_ver_id,
                    media_path=media_path,
                    language=language,
                )

            if self.transcriber.device.lower() != "cpu":
                transcript = await self.gpu.run_exclusive(f"whisper:{doc.id}", _run_stt)
            else:
                transcript = await _run_stt()

            extracted = [
                ExtractedSegment(
                    order=seg.segment_index,
                    content=seg.text,
                    start_ms=seg.start_ms,
                    end_ms=seg.end_ms,
                )
                for seg in transcript.segments
                if seg.text.strip()
            ]
            chunks_seg = chunk_segments(extracted)
            policy = self.library.effective_privacy_policy(doc.id)
            warnings = False
            embeddings: List[Optional[List[float]]] = [None] * len(chunks_seg)
            if chunks_seg and policy.indexing_allowed and self.ollama_url:
                try:
                    embeddings = await embed_texts_ollama(
                        [c.content for c in chunks_seg],
                        base_url=self.ollama_url,
                        model=self.embedding_model,
                        gpu_controller=self.gpu,
                    )
                except Exception as exc:
                    warnings = True
                    logger.warning("Transcrição sem embeddings vetoriais para {}: {}", doc.id, exc)

            if chunks_seg and policy.indexing_allowed:
                indexed = [
                    IndexedChunk(
                        document_id=doc.id,
                        document_version_id=ver.id,
                        library_id=doc.library_id,
                        document_title=doc.title,
                        chunk_index=idx,
                        content=seg.content,
                        start_ms=seg.start_ms,
                        end_ms=seg.end_ms,
                        embedding=emb,
                        embedding_model=self.embedding_model,
                        embedding_dim=len(emb) if emb else None,
                    )
                    for idx, (seg, emb) in enumerate(zip(chunks_seg, embeddings))
                ]
                await asyncio.to_thread(self.rag.index_chunks, doc.id, indexed)

            doc.status = DocumentStatus.READY
            doc.updated_at = datetime.now(timezone.utc)
            self.library.documents[doc.id] = doc

            self.queue.complete(
                job.id,
                result={
                    "transcript_id": transcript.id,
                    "segments": len(transcript.segments),
                    "language": transcript.language,
                },
                warnings=warnings,
                worker_id=self.worker_id,
            )
            self.audit.record(
                action="transcriber.completed",
                resource_type="document",
                resource_id=doc.id,
                outcome="success",
                actor_id=job.actor_id,
                details={"segments": len(transcript.segments), "language": transcript.language},
            )
            return True
        except Exception as exc:
            logger.error("Erro na transcrição do job {}: {}", job.id, exc)
            failed = self.queue.fail(job.id, str(exc))
            if failed.status.value == "error":
                doc = self.library.documents.get(job.document_id)
                if doc:
                    doc.status = DocumentStatus.FAILED
                    doc.updated_at = datetime.now(timezone.utc)
                    self.library.documents[doc.id] = doc
            return True

    async def run_forever(self, *, poll_interval: float = 2.0) -> None:
        stop_event = asyncio.Event()

        def _stop(*_args: Any) -> None:
            stop_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _stop)
            except Exception:
                pass

        recovered = await asyncio.to_thread(
            self.queue.recover_interrupted_on_startup, only_expired_leases=True
        )
        if recovered:
            logger.warning("Recuperadas {} tarefa(s) de transcrição interrompida(s).", recovered)

        logger.info("Transcriber {} pronto (device={}).", self.worker_id, self.transcriber.device)
        while not stop_event.is_set():
            try:
                did_work = await self.process_one_job()
                if not did_work:
                    await asyncio.sleep(poll_interval)
            except Exception as exc:
                logger.error("Falha no loop do transcriber: {}", exc)
                await asyncio.sleep(max(2.5, poll_interval))


def main() -> None:
    worker = BucketOWSTranscriberWorker()
    asyncio.run(worker.run_forever())


if __name__ == "__main__":
    main()
