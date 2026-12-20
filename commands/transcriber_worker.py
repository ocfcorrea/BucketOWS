"""Worker dedicado `bucketows-transcriber` (FFmpeg + Faster Whisper) conectado à fila SurrealDB."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import signal
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional

from loguru import logger

from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database.state_store import SurrealBackend, build_backend_from_env
from open_notebook.processing.chunk_helpers import chunk_segments, embed_texts_ollama
from open_notebook.processing.extractors import ExtractedSegment
from open_notebook.processing.queue import (
    GPUConcurrencyController,
    JobOwnershipError,
    ProcessingQueue,
)
from open_notebook.rag.engine import IndexedChunk, IsolatedRAGEngine
from open_notebook.security.audit import AuditLogger
from open_notebook.transcriber.service import TranscriberService, Transcript
from open_notebook.vault.library import DocumentStatus, LibraryService
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import VaultStorage


def _gpu_transcribe_worker_entry(
    *,
    model_size: str,
    device: str,
    compute_type: str,
    model_path: str,
    local_files_only: bool,
    document_id: str,
    document_version_id: str,
    media_path: str,
    language: Optional[str],
    out_queue: Any,
) -> None:
    """Executa Faster Whisper em processo filho interrompível quando em modo GPU."""
    try:
        svc = TranscriberService(
            model_size=model_size,
            device=device,
            compute_type=compute_type,
            model_path=model_path,
            local_files_only=local_files_only,
            backend=None,
        )
        tr = svc.transcribe_media(
            document_id=document_id,
            document_version_id=document_version_id,
            media_path=Path(media_path),
            language=language,
            persist=False,
        )
        out_queue.put(("ok", tr.model_dump(mode="json")))
    except BaseException as exc:
        out_queue.put(("err", f"{type(exc).__name__}: {exc}"))


class BucketOWSTranscriberWorker:
    """Executor dedicado de transcrição assíncrona com timestamps e indexação RAG."""

    def __init__(self, backend: Optional[SurrealBackend] = None) -> None:
        self.backend = backend or build_backend_from_env(require_for_prod=True)
        if self.backend is None:
            raise RuntimeError("SURREAL_URL obrigatório para iniciar bucketows-transcriber.")
        self.worker_id = f"transcriber:{socket.gethostname()}:{os.getpid()}"
        self.transcriber = TranscriberService(backend=self.backend)
        if (
            self.transcriber.device.lower() != "cpu"
            and os.environ.get("WHISPER_ALLOW_EXPERIMENTAL_GPU", "false").strip().lower() != "true"
        ):
            raise RuntimeError(
                "Transcrição Whisper em GPU é experimental e permanece desabilitada por padrão "
                "(perfil aprovado: WHISPER_DEVICE=cpu e WHISPER_COMPUTE_TYPE=int8). "
                "Defina WHISPER_ALLOW_EXPERIMENTAL_GPU=true somente após homologação explícita "
                "(consulte docs/RISKS.md)."
            )
        # Validações de configuração antes de qualquer escrita/DB (preserva fail-fast).
        self.lease_seconds = max(60, int(os.environ.get("TRANSCRIBER_LEASE_SECONDS", "600")))
        self.heartbeat_interval_seconds = max(
            1.0,
            float(
                os.environ.get(
                    "WORKER_HEARTBEAT_INTERVAL_SECONDS",
                    str(min(60.0, self.lease_seconds / 3.0)),
                )
            ),
        )
        if self.heartbeat_interval_seconds >= self.lease_seconds:
            raise ValueError(
                f"WORKER_HEARTBEAT_INTERVAL_SECONDS ({self.heartbeat_interval_seconds}s) "
                f"deve ser estritamente menor que TRANSCRIBER_LEASE_SECONDS ({self.lease_seconds}s)."
            )
        self.healthcheck_file = Path(
            os.environ.get("TRANSCRIBER_HEARTBEAT_FILE", "/tmp/bucketows-transcriber.heartbeat")
        )
        from open_notebook.database.maintenance import (
            assert_schema_compatible_for_startup,
        )

        # Guarda de schema/manutenção ANTES de construir o PDP (que pode persistir sementeira
        # ou migração de papéis nativos em transação guardada).
        compat_info = assert_schema_compatible_for_startup(self.backend, environment=os.environ.get("APP_ENV"))
        if not compat_info["compatibility"]["mutations_allowed"]:
            raise RuntimeError(
                "bucketows-transcriber bloqueado: sistema em manutenção/migração ou schema incompatível "
                f"({compat_info['compatibility'].get('readiness_reason')})."
            )
        self.audit = AuditLogger(backend=self.backend)
        self.pdp = PolicyDecisionPoint(backend=self.backend)
        raw_writable = os.environ.get("BUCKETOWS_STORAGE_WRITABLE_AREAS", "").strip()
        self.storage = VaultStorage(
            writable_areas=(
                tuple(a.strip() for a in raw_writable.split(",") if a.strip())
                if raw_writable
                else ("transcripts", "tmp")
            )
        )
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

    def _touch_healthcheck(self) -> None:
        try:
            self.healthcheck_file.parent.mkdir(parents=True, exist_ok=True)
            self.healthcheck_file.write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
        except Exception:
            pass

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

    def _mutations_blocked_by_maintenance(self) -> bool:
        """Fail-closed: não reivindica/processa jobs se schema/manutenção bloquear mutações."""
        if self.backend is None or not hasattr(self.backend, "query"):
            return False
        try:
            from open_notebook.database.maintenance import (
                evaluate_compatibility,
                read_system_state,
            )

            return not bool(
                evaluate_compatibility(read_system_state(self.backend)).get("mutations_allowed")
            )
        except Exception:
            return True

    async def process_one_job(self) -> bool:
        if await asyncio.to_thread(self._is_backup_quiesce_active):
            return False
        if await asyncio.to_thread(self._mutations_blocked_by_maintenance):
            return False
        job = await asyncio.to_thread(
            self.queue.claim_next_job,
            worker_id=self.worker_id,
            job_types=("transcribe_media",),
            lease_seconds=self.lease_seconds,
        )
        if job is None:
            return False

        logger.info("Transcriber {} iniciou job {} ({})", self.worker_id, job.id, job.document_id)
        ownership_lost = asyncio.Event()

        async def _heartbeat_loop() -> None:
            while True:
                await asyncio.sleep(self.heartbeat_interval_seconds)
                try:
                    renewed = await asyncio.to_thread(
                        self.queue.heartbeat,
                        job.id,
                        self.worker_id,
                        self.lease_seconds,
                        claim_token=job.claim_token,
                        fencing_token=job.fencing_token,
                    )
                    if renewed is None:
                        ownership_lost.set()
                        return
                    self._touch_healthcheck()
                except Exception:
                    ownership_lost.set()
                    return

        hb_task = asyncio.create_task(_heartbeat_loop())
        try:
            doc = self.library.documents.get(job.document_id)
            if not doc:
                raise KeyError(f"Documento {job.document_id} não encontrado.")
            if doc.deleted_at is not None:
                self.queue.cancel_owned(
                    job.id,
                    worker_id=self.worker_id,
                    claim_token=job.claim_token or "",
                    fencing_token=job.fencing_token,
                )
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

            self.library.documents.patch(
                doc.id,
                {"status": DocumentStatus.PROCESSING.value, "updated_at": datetime.now(timezone.utc)},
                where="status IN ['queued', 'processing']",
            )
            generation_id = f"{job.id}:{job.fencing_token}:{job.claim_token or 'local'}"

            self.storage.verify_original_integrity(fobj.storage_key, fobj.sha256)
            media_path = self.storage.resolve_safe_path("originals", fobj.storage_key)

            doc_id = doc.id
            resolved_ver_id = ver.id
            language = (job.payload or {}).get("language")

            async def _run_stt_cpu():
                return await asyncio.to_thread(
                    self.transcriber.transcribe_media,
                    document_id=doc_id,
                    document_version_id=resolved_ver_id,
                    media_path=media_path,
                    language=language,
                    persist=False,
                )

            async def _run_stt_gpu_interruptible():
                ctx = multiprocessing.get_context("spawn")
                out_q = ctx.Queue(maxsize=1)
                proc = ctx.Process(
                    target=_gpu_transcribe_worker_entry,
                    kwargs={
                        "model_size": self.transcriber.model_size,
                        "device": self.transcriber.device,
                        "compute_type": self.transcriber.compute_type,
                        "model_path": self.transcriber.model_path,
                        "local_files_only": self.transcriber.local_files_only,
                        "document_id": doc_id,
                        "document_version_id": resolved_ver_id,
                        "media_path": str(media_path),
                        "language": language,
                        "out_queue": out_q,
                    },
                    daemon=True,
                )
                proc.start()
                result_item = None
                try:
                    # Drena out_q enquanto o filho está vivo para evitar deadlock no buffer do pipe
                    while True:
                        if ownership_lost.is_set():
                            raise JobOwnershipError(
                                f"Titularidade perdida durante transcrição GPU de {doc_id}."
                            )
                        try:
                            result_item = out_q.get_nowait()
                            break
                        except Exception:
                            pass
                        if not proc.is_alive():
                            break
                        await asyncio.sleep(0.05)
                    proc.join(timeout=2.0)
                    if result_item is None:
                        try:
                            result_item = out_q.get_nowait()
                        except Exception as exc:
                            raise RuntimeError(
                                "Processo filho de transcrição GPU encerrou sem resultado."
                            ) from exc
                    status, payload = result_item
                    if status != "ok":
                        raise RuntimeError(f"Erro na transcrição GPU: {payload}")
                    return Transcript.model_validate(payload)
                finally:
                    if proc.is_alive():
                        proc.terminate()
                        await asyncio.to_thread(proc.join, 3.0)
                        if proc.is_alive():
                            proc.kill()
                            await asyncio.to_thread(proc.join, 2.0)
                    try:
                        out_q.close()
                        out_q.join_thread()
                    except Exception:
                        pass

            if self.transcriber.device.lower() != "cpu":
                transcript = await self.gpu.run_exclusive(f"whisper:{doc.id}", _run_stt_gpu_interruptible)
            else:
                transcript = await _run_stt_cpu()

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

            # Barreira de fencing + extensão do lease antes de persistir transcrição/chunks ou concluir
            if ownership_lost.is_set():
                raise JobOwnershipError(f"Titularidade perdida antes de publicar transcrição de {doc.id}.")
            pub_lease = await asyncio.to_thread(
                self.queue.heartbeat,
                job.id,
                self.worker_id,
                max(self.lease_seconds, 120),
                claim_token=job.claim_token,
                fencing_token=job.fencing_token,
            )
            if pub_lease is None:
                raise JobOwnershipError(f"Titularidade expirada antes de publicar transcrição de {doc.id}.")
            await asyncio.to_thread(
                self.queue.verify_ownership,
                job.id,
                self.worker_id,
                claim_token=job.claim_token,
                fencing_token=job.fencing_token,
            )

            staged_transcript = await asyncio.to_thread(
                self.transcriber.stage_transcript_segments,
                transcript,
                generation_id=generation_id,
                fencing_token=job.fencing_token,
            )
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
                await asyncio.to_thread(
                    self.rag.stage_chunks,
                    doc.id,
                    indexed,
                    generation_id=generation_id,
                    fencing_token=job.fencing_token,
                )

            if ownership_lost.is_set():
                raise JobOwnershipError(f"Titularidade perdida durante preparação de transcrição de {doc.id}.")

            await asyncio.to_thread(
                self.queue.publish_and_complete,
                job_id=job.id,
                document_id=doc.id,
                worker_id=self.worker_id,
                claim_token=job.claim_token or "",
                fencing_token=job.fencing_token,
                generation_id=generation_id,
                library_service=self.library,
                result={
                    "transcript_id": staged_transcript.id,
                    "segments": len(staged_transcript.segments),
                    "language": staged_transcript.language,
                },
                warnings=warnings,
                cleanup_chunks=bool(chunks_seg and policy.indexing_allowed),
                rag_engine=self.rag,
                transcript=staged_transcript,
                transcriber_service=self.transcriber,
            )
            self.audit.record(
                action="transcriber.completed",
                resource_type="document",
                resource_id=doc.id,
                outcome="success",
                actor_id=job.actor_id,
                details={"segments": len(staged_transcript.segments), "language": staged_transcript.language},
            )
            return True
        except JobOwnershipError as exc:
            logger.warning("Transcriber {} abortou publicação zumbi do job {}: {}", self.worker_id, job.id, exc)
            return True
        except Exception as exc:
            logger.error("Erro na transcrição do job {}: {}", job.id, exc)
            try:
                failed = self.queue.fail(
                    job.id,
                    str(exc),
                    worker_id=self.worker_id,
                    claim_token=job.claim_token,
                    fencing_token=job.fencing_token,
                )
                if failed.status.value == "error":
                    doc = self.library.documents.get(job.document_id)
                    if doc:
                        doc.status = DocumentStatus.FAILED
                        doc.updated_at = datetime.now(timezone.utc)
                        self.library.documents[doc.id] = doc
            except JobOwnershipError:
                logger.warning("Falha de job {} ignorada pois o transcriber {} perdeu a titularidade.", job.id, self.worker_id)
            return True
        finally:
            hb_task.cancel()
            try:
                await hb_task
            except asyncio.CancelledError:
                pass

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
        self._touch_healthcheck()
        while not stop_event.is_set():
            try:
                self._touch_healthcheck()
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
