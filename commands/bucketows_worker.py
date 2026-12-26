"""Worker assíncrono compartilhado do BucketOWS (`bucketows-worker`).

Consome tarefas persistentes `processing_job` no SurrealDB com leases, extrai
texto/OCR/MOBI, gera embeddings via Ollama e indexa chunks em `extracted_chunk`.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional

import httpx
from loguru import logger

from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database.state_store import SurrealBackend, build_backend_from_env
from open_notebook.processing.extractors import (
    DRMProtectedError,
    ExtractedSegment,
    ExtractionError,
    extract_document,
)
from open_notebook.processing.queue import (
    GPUConcurrencyController,
    JobOwnershipError,
    ProcessingQueue,
)
from open_notebook.rag.engine import IndexedChunk, IsolatedRAGEngine
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import DocumentStatus, LibraryService
from open_notebook.vault.quarantine import QuarantinePipeline
from open_notebook.vault.storage import VaultStorage


def chunk_segments(
    segments: List[ExtractedSegment],
    *,
    max_chars: int = 1200,
    overlap_chars: int = 150,
) -> List[ExtractedSegment]:
    """Divide segmentos extraídos preservando página, capítulo, seção e timestamps."""
    chunks: List[ExtractedSegment] = []
    for seg in segments:
        txt = (seg.content or "").strip()
        if not txt:
            continue
        if len(txt) <= max_chars:
            chunks.append(
                ExtractedSegment(
                    order=len(chunks),
                    content=txt,
                    page_number=seg.page_number,
                    chapter=seg.chapter,
                    section=seg.section,
                    start_ms=seg.start_ms,
                    end_ms=seg.end_ms,
                )
            )
            continue
        start = 0
        step = max(200, max_chars - overlap_chars)
        while start < len(txt):
            piece = txt[start : start + max_chars].strip()
            if piece:
                chunks.append(
                    ExtractedSegment(
                        order=len(chunks),
                        content=piece,
                        page_number=seg.page_number,
                        chapter=seg.chapter,
                        section=seg.section,
                        start_ms=seg.start_ms,
                        end_ms=seg.end_ms,
                    )
                )
            if start + max_chars >= len(txt):
                break
            start += step
    return chunks


async def embed_texts_ollama(
    texts: List[str],
    *,
    base_url: str,
    model: str,
    gpu_controller: GPUConcurrencyController,
    timeout_seconds: float = 120.0,
) -> List[Optional[List[float]]]:
    """Gera embeddings em lote no Ollama sob controle distribuído de GPU."""
    if not texts:
        return []

    async def _invoke() -> List[Optional[List[float]]]:
        results: List[Optional[List[float]]] = []
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            for item in texts:
                resp = await client.post(
                    f"{base_url.rstrip('/')}/api/embed",
                    json={"model": model, "input": item},
                )
                resp.raise_for_status()
                payload = resp.json()
                embs = payload.get("embeddings") or []
                if embs and isinstance(embs[0], list):
                    results.append([float(x) for x in embs[0]])
                elif isinstance(payload.get("embedding"), list):
                    results.append([float(x) for x in payload["embedding"]])
                else:
                    results.append(None)
        return results

    return await gpu_controller.run_exclusive(f"embed:{model}", _invoke)


class BucketOWSWorker:
    """Executor persistente de ingestão documental para `bucketows-worker`."""

    def __init__(self, backend: Optional[SurrealBackend] = None) -> None:
        self.backend = backend or build_backend_from_env(require_for_prod=True)
        if self.backend is None:
            raise RuntimeError("SURREAL_URL obrigatório para iniciar bucketows-worker.")
        self.worker_id = f"worker:{socket.gethostname()}:{os.getpid()}"
        # Validações de configuração antes de qualquer escrita/DB (preserva fail-fast).
        self.lease_seconds = max(30, int(os.environ.get("WORKER_LEASE_SECONDS", "300")))
        self.heartbeat_interval_seconds = max(
            1.0,
            float(os.environ.get("WORKER_HEARTBEAT_INTERVAL_SECONDS", str(min(60.0, self.lease_seconds / 3.0)))),
        )
        if self.heartbeat_interval_seconds >= self.lease_seconds:
            raise ValueError(
                f"WORKER_HEARTBEAT_INTERVAL_SECONDS ({self.heartbeat_interval_seconds}s) "
                f"deve ser estritamente menor que WORKER_LEASE_SECONDS ({self.lease_seconds}s)."
            )
        self.healthcheck_file = Path(
            os.environ.get("WORKER_HEARTBEAT_FILE", "/tmp/bucketows-worker.heartbeat")
        )
        from open_notebook.database.maintenance import (
            assert_schema_compatible_for_startup,
        )

        # Guarda de schema/manutenção ANTES de construir o PDP (que pode persistir sementeira
        # ou migração de papéis nativos em transação guardada).
        compat_info = assert_schema_compatible_for_startup(self.backend, environment=os.environ.get("APP_ENV"))
        if not compat_info["compatibility"]["mutations_allowed"]:
            raise RuntimeError(
                "bucketows-worker bloqueado: sistema em manutenção/migração ou schema incompatível "
                f"({compat_info['compatibility'].get('readiness_reason')})."
            )
        self.audit = AuditLogger(backend=self.backend)
        self.pdp = PolicyDecisionPoint(backend=self.backend)
        raw_writable = os.environ.get("BUCKETOWS_STORAGE_WRITABLE_AREAS", "").strip()
        self.storage = VaultStorage(
            writable_areas=(
                tuple(a.strip() for a in raw_writable.split(",") if a.strip())
                if raw_writable
                else (
                    "originals",
                    "quarantine",
                    "derivatives",
                    "extracted",
                    "previews",
                    "exports",
                    "tmp",
                )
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
            or "http://bucketows-ollama:11434"
        ).strip()
        self.embedding_model = (
            os.environ.get("OLLAMA_EMBEDDING_MODEL")
            or os.environ.get("DEFAULT_EMBEDDING_MODEL")
            or "embeddinggemma"
        ).strip()
        self.require_embeddings = (
            os.environ.get("REQUIRE_EMBEDDINGS", "false").strip().lower() == "true"
        )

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
            logger.warning("Erro ao consultar estado de backup_lock (falha segura/pausa): {}", exc)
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
            job_types=("ingest_document", "reprocess_document"),
            lease_seconds=self.lease_seconds,
        )
        if job is None:
            return False

        logger.info("Worker {} assumiu tarefa {} ({})", self.worker_id, job.id, job.document_id)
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
                raise KeyError(f"Documento {job.document_id} não encontrado no banco.")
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
                raise ValueError("Documento sem versão associada.")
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
            file_path = self.storage.resolve_safe_path("originals", fobj.storage_key)

            # Revalidação antivírus no worker em thread separada para não bloquear heartbeat
            if self.quarantine.clamav_required:
                verdict = await asyncio.to_thread(
                    self.quarantine.validate_and_scan,
                    filename=doc.original_filename,
                    file_path=file_path,
                )
                if verdict.status.value != "approved":
                    await asyncio.to_thread(
                        self.queue.quarantine_and_fail,
                        job_id=job.id,
                        document_id=doc.id,
                        reason=verdict.reason,
                        worker_id=self.worker_id,
                        claim_token=job.claim_token or "",
                        fencing_token=job.fencing_token,
                        library_service=self.library,
                    )
                    return True

            policy = self.library.effective_privacy_policy(doc.id)
            raw_segments = await asyncio.to_thread(
                extract_document,
                file_path,
                doc.format,
                allow_ocr=policy.ocr_allowed,
            )
            chunks_seg = chunk_segments(raw_segments)
            if not chunks_seg:
                raise ExtractionError("Nenhum conteúdo textual extraível encontrado no documento.")

            if ownership_lost.is_set():
                raise JobOwnershipError(f"Lease perdido antes dos embeddings da tarefa {job.id}.")

            embeddings: List[Optional[List[float]]] = [None] * len(chunks_seg)
            warnings = False
            if policy.indexing_allowed and self.ollama_url:
                try:
                    embeddings = await embed_texts_ollama(
                        [s.content for s in chunks_seg],
                        base_url=self.ollama_url,
                        model=self.embedding_model,
                        gpu_controller=self.gpu,
                    )
                except Exception as exc:
                    if self.require_embeddings:
                        raise RuntimeError(
                            f"Falha ao gerar embeddings obrigatórios via Ollama ({self.embedding_model}): {exc}"
                        ) from exc
                    warnings = True
                    logger.warning(
                        "Embeddings vetoriais indisponíveis ({}); indexando apenas lexical para {}: {}",
                        self.embedding_model,
                        doc.id,
                        exc,
                    )

            indexed_chunks: List[IndexedChunk] = []
            for idx, (seg, emb) in enumerate(zip(chunks_seg, embeddings)):
                indexed_chunks.append(
                    IndexedChunk(
                        document_id=doc.id,
                        document_version_id=ver.id,
                        library_id=doc.library_id,
                        document_title=doc.title,
                        chunk_index=idx,
                        content=seg.content,
                        page_number=seg.page_number,
                        chapter=seg.chapter,
                        section=seg.section,
                        start_ms=seg.start_ms,
                        end_ms=seg.end_ms,
                        embedding=emb,
                        embedding_model=self.embedding_model,
                        embedding_dim=len(emb) if emb else None,
                    )
                )

            # Barreira de fencing + extensão do lease antes de publicar chunks ou marcar documento como pronto
            if ownership_lost.is_set():
                raise JobOwnershipError(f"Titularidade perdida antes de publicar {doc.id}.")
            pub_lease = await asyncio.to_thread(
                self.queue.heartbeat,
                job.id,
                self.worker_id,
                max(self.lease_seconds, 120),
                claim_token=job.claim_token,
                fencing_token=job.fencing_token,
            )
            if pub_lease is None:
                raise JobOwnershipError(f"Titularidade expirada antes de publicar {doc.id}.")
            await asyncio.to_thread(
                self.queue.verify_ownership,
                job.id,
                self.worker_id,
                claim_token=job.claim_token,
                fencing_token=job.fencing_token,
            )

            if policy.indexing_allowed:
                await asyncio.to_thread(
                    self.rag.stage_chunks,
                    doc.id,
                    indexed_chunks,
                    generation_id=generation_id,
                    fencing_token=job.fencing_token,
                )

            if ownership_lost.is_set():
                raise JobOwnershipError(f"Titularidade perdida durante preparação de {doc.id}.")

            # Ativação atômica de chunks/geração + documento READY + conclusão do job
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
                    "chunks_indexed": len(indexed_chunks),
                    "embedded_chunks": sum(1 for e in embeddings if e is not None),
                    "warnings": warnings,
                },
                warnings=warnings,
                cleanup_chunks=policy.indexing_allowed,
                rag_engine=self.rag,
            )
            self.audit.record(
                action="worker.document.indexed",
                resource_type="document",
                resource_id=doc.id,
                outcome="success",
                actor_id=job.actor_id,
                details={"chunks": len(indexed_chunks), "warnings": warnings},
            )
            return True

        except JobOwnershipError as exc:
            logger.warning("Worker {} abortou publicação zumbi do job {}: {}", self.worker_id, job.id, exc)
            return True
        except DRMProtectedError as exc:
            try:
                self.queue.fail(
                    job.id,
                    str(exc),
                    security_block=True,
                    worker_id=self.worker_id,
                    claim_token=job.claim_token,
                    fencing_token=job.fencing_token,
                )
                doc = self.library.documents.get(job.document_id)
                if doc:
                    doc.status = DocumentStatus.FAILED
                    doc.updated_at = datetime.now(timezone.utc)
                    self.library.documents[doc.id] = doc
            except JobOwnershipError:
                pass
            return True
        except Exception as exc:
            logger.error("Erro no processamento do job {}: {}", job.id, exc)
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
                logger.warning("Falha de job {} ignorada pois o worker {} perdeu a titularidade.", job.id, self.worker_id)
            return True
        finally:
            hb_task.cancel()
            try:
                await hb_task
            except asyncio.CancelledError:
                pass

    async def run_forever(self, *, poll_interval: float = 1.5) -> None:
        stop_event = asyncio.Event()
        thread_stop = threading.Event()

        def _stop(*_args: Any) -> None:
            stop_event.set()
            thread_stop.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _stop)
            except Exception:
                pass

        recovered = await asyncio.to_thread(
            self.queue.recover_interrupted_on_startup, only_expired_leases=True
        )
        if recovered:
            logger.warning("Recuperadas {} tarefa(s) interrompida(s) na inicialização.", recovered)

        logger.info("Worker {} pronto e aguardando tarefas persistidas...", self.worker_id)
        self._touch_healthcheck()
        next_reservation_reconciliation = 0.0
        reconcile_turn = 0
        while not stop_event.is_set():
            try:
                self._touch_healthcheck()
                did_work = await self.process_one_job()
                if not stop_event.is_set() and time.monotonic() >= next_reservation_reconciliation:
                    next_reservation_reconciliation = time.monotonic() + 60.0
                    reconcile_cycle_started = time.monotonic()
                    total_items_used = 0
                    has_backlog = False
                    had_error = False
                    if not await asyncio.to_thread(
                        self._is_backup_quiesce_active
                    ) and not await asyncio.to_thread(
                        self._mutations_blocked_by_maintenance
                    ):
                        from open_notebook.vault.library import (
                            DEFAULT_RECONCILE_BATCH_SIZE,
                            DEFAULT_RECONCILE_MAX_SECONDS,
                        )

                        rag_engine = getattr(self, "rag", None)
                        phases: list[str] = ["reservations", "unlinks"]
                        if rag_engine is not None and hasattr(
                            self.library, "reconcile_pending_rag_cleanups"
                        ):
                            phases.append("rag_cleanups")
                        start_idx = reconcile_turn % len(phases)
                        ordered_phases = phases[start_idx:] + phases[:start_idx]
                        reconcile_turn = (start_idx + 1) % len(phases)

                        for phase_idx, phase in enumerate(ordered_phases):
                            if stop_event.is_set():
                                break
                            elapsed = time.monotonic() - reconcile_cycle_started
                            rem_seconds = DEFAULT_RECONCILE_MAX_SECONDS - elapsed
                            rem_items = DEFAULT_RECONCILE_BATCH_SIZE - total_items_used
                            if rem_items <= 0 or rem_seconds < 0.05:
                                has_backlog = True
                                break

                            if phase == "reservations":
                                try:
                                    if (
                                        phase_idx == 0
                                        and rem_items == DEFAULT_RECONCILE_BATCH_SIZE
                                    ):
                                        summary = await asyncio.to_thread(
                                            self.library.reconcile_abandoned_upload_reservations,
                                            stop_event=thread_stop,
                                        )
                                    else:
                                        summary = await asyncio.to_thread(
                                            self.library.reconcile_abandoned_upload_reservations,
                                            max_items=rem_items,
                                            max_seconds=rem_seconds,
                                            stop_event=thread_stop,
                                        )
                                    if isinstance(summary, dict):
                                        total_items_used += max(
                                            0, int(summary.get("scanned", 0) or 0)
                                        )
                                        if summary.get("scanned") or summary.get("failed"):
                                            logger.info(
                                                "Reconciliação de reservas expiradas: scanned={} reconciled={} in_flight={} deleting_locked={} failed={} next_cursor={}",
                                                summary.get("scanned", 0),
                                                summary.get("reconciled", 0),
                                                summary.get("in_flight", 0),
                                                summary.get("deleting_locked", 0),
                                                summary.get("failed", 0),
                                                summary.get("next_cursor"),
                                            )
                                        if summary.get("blocked"):
                                            break
                                        if (
                                            summary.get("next_cursor") is not None
                                            or summary.get("stopped_early")
                                        ):
                                            has_backlog = True
                                except Exception as rec_exc:
                                    had_error = True
                                    logger.warning(
                                        "Falha na reconciliação limitada de reservas expiradas no worker {}: {}",
                                        self.worker_id,
                                        rec_exc,
                                    )
                            elif phase == "unlinks":
                                try:
                                    unlink_summary = await asyncio.to_thread(
                                        self.library.reconcile_pending_file_unlinks,
                                        max_items=rem_items,
                                        max_seconds=rem_seconds,
                                        stop_event=thread_stop,
                                    )
                                    if isinstance(unlink_summary, dict):
                                        total_items_used += max(
                                            0, int(unlink_summary.get("scanned", 0) or 0)
                                        )
                                        if unlink_summary.get("scanned") or unlink_summary.get(
                                            "failed"
                                        ):
                                            logger.info(
                                                "Reconciliação de obrigações físicas de limpeza: scanned={} removed={} skipped={} failed={} next_cursor={}",
                                                unlink_summary.get("scanned", 0),
                                                unlink_summary.get("removed", 0),
                                                unlink_summary.get("skipped", 0),
                                                unlink_summary.get("failed", 0),
                                                unlink_summary.get("next_cursor"),
                                            )
                                        if unlink_summary.get("blocked"):
                                            break
                                        if (
                                            unlink_summary.get("next_cursor") is not None
                                            or unlink_summary.get("stopped_early")
                                        ):
                                            has_backlog = True
                                except Exception as unlink_exc:
                                    had_error = True
                                    logger.warning(
                                        "Falha na reconciliação limitada de limpeza física no worker {}: {}",
                                        self.worker_id,
                                        unlink_exc,
                                    )
                            elif phase == "rag_cleanups" and rag_engine is not None:
                                try:
                                    rag_summary = await asyncio.to_thread(
                                        self.library.reconcile_pending_rag_cleanups,
                                        rag_engine,
                                        max_items=rem_items,
                                        max_seconds=rem_seconds,
                                        stop_event=thread_stop,
                                    )
                                    if isinstance(rag_summary, dict):
                                        total_items_used += max(
                                            0, int(rag_summary.get("scanned", 0) or 0)
                                        )
                                        if rag_summary.get("scanned") or rag_summary.get(
                                            "failed"
                                        ):
                                            logger.info(
                                                "Reconciliação de obrigações RAG pendentes: scanned={} removed={} skipped={} failed={} next_cursor={}",
                                                rag_summary.get("scanned", 0),
                                                rag_summary.get("removed", 0),
                                                rag_summary.get("skipped", 0),
                                                rag_summary.get("failed", 0),
                                                rag_summary.get("next_cursor"),
                                            )
                                        if rag_summary.get("blocked"):
                                            break
                                        if (
                                            rag_summary.get("next_cursor") is not None
                                            or rag_summary.get("stopped_early")
                                        ):
                                            has_backlog = True
                                except Exception as rag_exc:
                                    had_error = True
                                    logger.warning(
                                        "Falha na reconciliação limitada de limpeza RAG no worker {}: {}",
                                        self.worker_id,
                                        rag_exc,
                                    )

                    if has_backlog:
                        next_reservation_reconciliation = time.monotonic() + max(
                            1.0, min(5.0, poll_interval)
                        )
                    elif had_error:
                        next_reservation_reconciliation = time.monotonic() + 15.0
                if not did_work and not stop_event.is_set():
                    await asyncio.sleep(poll_interval)
            except Exception as exc:
                logger.error("Falha no loop do worker {}: {}", self.worker_id, exc)
                await asyncio.sleep(max(2.0, poll_interval))


def main() -> None:
    worker = BucketOWSWorker()
    asyncio.run(worker.run_forever())


if __name__ == "__main__":
    main()
