"""Router `/api/v1/libraries`, `/folders`, `/documents` e `/transcripts`."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Awaitable, Callable, List, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from loguru import logger
from pydantic import BaseModel, Field
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.requests import ClientDisconnect

from api.v1.runtime import (
    AuthenticatedActor,
    BucketOWSRuntime,
    get_current_actor,
    get_runtime,
    require_permission,
)
from open_notebook.auth.models import PermissionCatalog
from open_notebook.security.egress import DataClassification
from open_notebook.transcriber.service import TranscriptSegment
from open_notebook.upload_limits import (
    UPLOAD_CHUNK_SIZE_BYTES,
    get_max_upload_size_bytes,
)
from open_notebook.vault.library import (
    LibraryKind,
    PurgeAuditError,
    RagIndexCleanupError,
)
from open_notebook.vault.quarantine import QuarantineSecurityError
from open_notebook.vault.storage import (
    StorageQuotaError,
    UploadIncompleteError,
    UploadLimitExceededError,
)

router = APIRouter(tags=["v1-library"])


def _ensure_writable(rt: BucketOWSRuntime) -> None:
    if rt.is_backup_quiesce_active():
        raise HTTPException(
            status_code=503,
            detail="Sistema temporariamente em janela de backup consistente.",
            headers={"Retry-After": "5"},
        )


class LibraryCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = ""
    kind: LibraryKind = LibraryKind.PRIVATE
    classification: DataClassification = DataClassification.INTERNAL


class FolderCreateRequest(BaseModel):
    library_id: str
    parent_id: Optional[str] = None
    name: str = Field(..., min_length=1, max_length=120)
    inherit_permissions: bool = True
    classification: Optional[DataClassification] = None


class MoveDocumentRequest(BaseModel):
    target_library_id: str
    target_folder_id: Optional[str] = None
    confirm_access_expansion: bool = False


class ClassificationUpdateRequest(BaseModel):
    classification: DataClassification


class TranscriptEditRequest(BaseModel):
    language: str = "pt"
    segments: List[TranscriptSegment]


@router.get("/libraries")
async def list_libraries(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    token_scopes = actor.token_scopes
    visible = []
    for lib_id, lib in list(rt.library.libraries.items()):
        if lib.deleted_at is not None:
            continue
        try:
            node = rt.library.library_node(lib_id)
        except (KeyError, ValueError) as exc:
            rt.audit.record(
                action="integrity.inconsistent_record",
                resource_type="library",
                resource_id=lib_id,
                outcome="denied",
                actor_id=actor.actor_id,
                reason=str(exc),
            )
            continue
        if rt.pdp.evaluate(
            actor.actor_id,
            PermissionCatalog.LIBRARIES_READ,
            node,
            token_scopes=token_scopes,
        ).allowed:
            visible.append(lib.model_dump(mode="json"))
    return visible


@router.post("/libraries", status_code=201)
async def create_library(
    payload: LibraryCreateRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    try:
        lib = rt.library.create_library(
            actor_id=actor.actor_id,
            name=payload.name,
            kind=payload.kind,
            description=payload.description,
            classification=payload.classification,
            token_scopes=actor.token_scopes,
        )
        return lib.model_dump(mode="json")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/folders", status_code=201)
async def create_folder(
    payload: FolderCreateRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    try:
        folder = rt.library.create_folder(
            actor_id=actor.actor_id,
            library_id=payload.library_id,
            name=payload.name,
            parent_id=payload.parent_id,
            inherit_permissions=payload.inherit_permissions,
            classification=payload.classification,
            token_scopes=actor.token_scopes,
        )
        return folder.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/documents")
async def list_documents(
    library_id: Optional[str] = Query(default=None),
    folder_id: Optional[str] = Query(default=None),
    include_trashed: bool = Query(default=False),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    token_scopes = actor.token_scopes
    docs = []
    for doc_id, doc in list(rt.library.documents.items()):
        if not include_trashed and doc.deleted_at is not None:
            continue
        if include_trashed and doc.deleted_at is None:
            continue
        if library_id and doc.library_id != library_id:
            continue
        if folder_id and doc.folder_id != folder_id:
            continue
        try:
            node = rt.library.document_node(doc_id)
            eff_class = rt.library.effective_classification(doc_id).value
        except (KeyError, ValueError) as exc:
            rt.audit.record(
                action="integrity.inconsistent_record",
                resource_type="document",
                resource_id=doc_id,
                outcome="denied",
                actor_id=actor.actor_id,
                reason=str(exc),
            )
            continue
        if rt.pdp.evaluate(
            actor.actor_id,
            PermissionCatalog.DOCUMENTS_READ_METADATA,
            node,
            token_scopes=token_scopes,
        ).allowed:
            d = doc.model_dump(mode="json")
            d["effective_classification"] = eff_class
            docs.append(d)
    return docs


_UPLOAD_SEMAPHORES: dict[tuple[int, int], asyncio.Semaphore] = {}


def _upload_concurrency_limit() -> int:
    raw = os.environ.get("MAX_CONCURRENT_UPLOADS", "2").strip()
    try:
        value = int(raw)
    except ValueError:
        value = 2
    return max(1, min(value, 16))


def _upload_queue_timeout_seconds() -> float:
    raw = os.environ.get("UPLOAD_QUEUE_TIMEOUT_SECONDS", "30").strip()
    try:
        value = float(raw)
    except ValueError:
        value = 30.0
    return max(0.1, min(value, 600.0))


def _get_upload_semaphore() -> asyncio.Semaphore:
    key = (id(asyncio.get_running_loop()), _upload_concurrency_limit())
    semaphore = _UPLOAD_SEMAPHORES.get(key)
    if semaphore is None:
        semaphore = asyncio.Semaphore(key[1])
        _UPLOAD_SEMAPHORES[key] = semaphore
    return semaphore


def _parse_expected_size(request: Request) -> Optional[int]:
    raw = request.headers.get("content-length", "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    if value < 0:
        return None
    return value


def _parse_classification(raw: Any) -> Optional[DataClassification]:
    if raw is None:
        return None
    value = str(raw).strip()
    if not value:
        return None
    try:
        return DataClassification(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Classificação inválida: {value!r}.") from exc


async def _raw_request_chunk_reader(
    request: Request,
) -> Callable[[int], Awaitable[bytes]]:
    iterator = request.stream().__aiter__()

    async def _read(_chunk_size: int) -> bytes:
        try:
            return await iterator.__anext__()
        except StopAsyncIteration:
            return b""

    return _read


def _upload_operation_identity(
    *,
    document_id: str,
    version_id: Optional[str],
    idempotency_key: str,
    include_recovery_command: bool = True,
) -> dict[str, Any]:
    identity: dict[str, Any] = {
        "operation_id": idempotency_key,
        "document_id": document_id,
        "document_version_id": version_id,
        "version_id": version_id,
        "idempotency_key": idempotency_key,
    }
    if include_recovery_command:
        from open_notebook.processing.queue import upload_recovery_command

        identity["recovery_command"] = upload_recovery_command(
            document_id=document_id, document_version_id=version_id
        )
    return identity


def _upload_error_response(
    *,
    detail: str,
    document_id: str,
    version_id: Optional[str],
    idempotency_key: str,
    recovery_required: bool,
    extra: Optional[dict[str, Any]] = None,
    include_recovery_command: bool = True,
) -> JSONResponse:
    operation = _upload_operation_identity(
        document_id=document_id,
        version_id=version_id,
        idempotency_key=idempotency_key,
        include_recovery_command=include_recovery_command,
    )
    content: dict[str, Any] = {
        "detail": detail,
        **operation,
        "operation": operation,
        "recovery_required": recovery_required,
    }
    if extra:
        content.update(extra)
    headers = {
        "Retry-After": "5",
        "X-BucketOWS-Operation-Id": idempotency_key,
        "X-BucketOWS-Document-Id": document_id,
        "X-BucketOWS-Idempotency-Key": idempotency_key,
    }
    if version_id:
        headers["X-BucketOWS-Version-Id"] = version_id
    return JSONResponse(status_code=503, content=content, headers=headers)


async def _run_upload(
    *,
    request: Request,
    rt: BucketOWSRuntime,
    actor: AuthenticatedActor,
    library_id: str,
    folder_id: Optional[str],
    title: Optional[str],
    classification: Optional[DataClassification],
    filename: str,
    read_chunk: Callable[[int], Awaitable[bytes]],
    expected_size: Optional[int],
    close_coro: Optional[Callable[[], Awaitable[None]]] = None,
) -> dict[str, Any] | JSONResponse:
    _ensure_writable(rt)
    if rt.uploads_blocked:
        raise HTTPException(status_code=503, detail="Uploads temporariamente suspensos por emergência.")
    try:
        rt.library.prevalidate_upload(
            actor_id=actor.actor_id,
            library_id=library_id,
            folder_id=folder_id,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    max_bytes = min(get_max_upload_size_bytes(), rt.quarantine.max_upload_bytes)
    if expected_size is not None and expected_size > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=(
                f"Arquivo excede o limite máximo permitido de {max_bytes} bytes "
                f"({max_bytes // (1024 * 1024)} MiB)."
            ),
        )

    semaphore = _get_upload_semaphore()
    try:
        await asyncio.wait_for(semaphore.acquire(), timeout=_upload_queue_timeout_seconds())
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=429,
            detail="Limite de uploads simultâneos atingido; tente novamente em instantes.",
            headers={"Retry-After": "5"},
        ) from exc

    q_file = None
    try:
        q_file = await rt.storage.write_quarantine_from_stream(
            read_chunk,
            max_bytes=max_bytes,
            chunk_size=UPLOAD_CHUNK_SIZE_BYTES,
            expected_size=expected_size,
        )
        doc, verdict = await asyncio.to_thread(
            rt.library.upload_document,
            actor_id=actor.actor_id,
            library_id=library_id,
            folder_id=folder_id,
            filename=filename,
            quarantined_file=q_file,
            title=title,
            classification=classification,
            token_scopes=actor.token_scopes,
        )
    except HTTPException:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise
    except UploadLimitExceededError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except UploadIncompleteError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ClientDisconnect as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(
            status_code=400, detail="Upload interrompido antes da conclusão."
        ) from exc
    except KeyError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except QuarantineSecurityError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except StorageQuotaError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=507, detail=str(exc)) from exc
    except ValueError as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except BaseException as exc:
        if q_file:
            q_file[0].unlink(missing_ok=True)
        from open_notebook.processing.queue import build_upload_admission_request
        from open_notebook.vault.library import UploadPersistenceIndeterminateError

        if isinstance(exc, UploadPersistenceIndeterminateError):
            idem = ""
            if exc.document_id and exc.version_id:
                ext = Path(filename).suffix.lstrip(".").lower() or "txt"
                idem = str(
                    build_upload_admission_request(
                        document_id=exc.document_id,
                        document_version_id=exc.version_id,
                        document_format=ext,
                        library_id=library_id,
                        actor_id=actor.actor_id,
                    )["idempotency_key"]
                )
            document_state = str(exc.document_state or "unknown")
            if document_state == "absent":
                reconciliation_required = exc.reservation_reconciliation_required
                # Ausência confirmada: não há documento/versão para resume-upload.
                # A reserva de arquivo preservada exige reconciliação separada.
                return _upload_error_response(
                    detail=(
                        "Persistência do upload não confirmou documento nem versão "
                        "(ausência confirmada no banco). Não há documento/versão a "
                        "retomar. "
                        + ("Reserva pendente de reconciliação automática pelo Vault."
                           if reconciliation_required else "Reserva compensada.")
                    ),
                    document_id=exc.document_id,
                    version_id=exc.version_id,
                    idempotency_key=idem or f"upload:{exc.document_id}:{exc.version_id or 'pending'}",
                    recovery_required=False,
                    include_recovery_command=False,
                    extra={
                        "document_state": "absent",
                        "persisted_confirmed": False,
                        "file_object_id": exc.file_object_id,
                        "reservation_reconciliation_required": reconciliation_required,
                        "reservation_reconciliation": {
                            "required": reconciliation_required,
                            "file_object_id": exc.file_object_id,
                            "operation": "reconcile_file_object_references",
                        },
                    },
                )
            response = _upload_error_response(
                detail=(
                    str(exc) + " Confirme a existência da versão antes de executar a retomada. "
                    "Não reenvie o arquivo enquanto o resultado estiver indeterminado."
                    if document_state == "unknown" else str(exc)
                ),
                document_id=exc.document_id,
                version_id=exc.version_id,
                idempotency_key=idem or f"upload:{exc.document_id}:{exc.version_id or 'pending'}",
                recovery_required=True,
                extra={
                    "document_state": document_state,
                    "persisted_confirmed": exc.persisted_confirmed,
                    "file_object_id": exc.file_object_id,
                    "recovery_command": exc.recovery_command,
                },
            )
            # A recuperação é da operação identificada, não um retry do POST de upload.
            del response.headers["Retry-After"]
            return response
        raise
    finally:
        semaphore.release()
        if close_coro is not None:
            try:
                await close_coro()
            except Exception:
                pass

    from open_notebook.processing.queue import (
        JobAdmissionBlockedError,
        JobAdmissionIndeterminateError,
        QueueAuthorityUnavailableError,
        build_upload_admission_request,
    )
    from open_notebook.vault.library import UploadCompensationBlockedError

    def _observed_upload_state() -> str:
        try:
            return rt.library.uploaded_document_state(
                document_id=doc.id, version_id=doc.current_version_id
            )
        except Exception:
            return "unknown"

    job = None
    idempotency_key = ""
    if doc.status.value == "queued" and verdict.status.value == "approved":
        admission_spec = build_upload_admission_request(
            document_id=str(doc.id),
            document_version_id=doc.current_version_id,
            document_format=doc.format,
            library_id=library_id,
            actor_id=actor.actor_id,
        )
        idempotency_key = str(admission_spec["idempotency_key"])
        try:
            job = rt.queue.enqueue(**admission_spec)
        except (JobAdmissionBlockedError, QueueAuthorityUnavailableError):
            # Rejeição definitiva: só compensa se a transação atômica confirmar que
            # nenhum job correspondente foi persistido (coordenação com a admissão).
            try:
                rt.library.rollback_uploaded_document(
                    document_id=doc.id,
                    version_id=doc.current_version_id,
                    restored_document=None,
                    processing_queue=rt.queue,
                    idempotency_key=idempotency_key,
                )
            except Exception as rollback_exc:
                state = _observed_upload_state()
                if isinstance(rollback_exc, UploadCompensationBlockedError):
                    detail = (
                        "Admissão rejeitada; existe job de processamento correspondente "
                        "confirmado para o upload. Documento e versão preservados; "
                        f"operação '{idempotency_key}' pode ser reconciliada com resume-upload."
                    )
                    extra = {
                        "compensation_state": "confirmed_job_exists",
                        "document_state": state,
                    }
                elif state == "present":
                    detail = (
                        "Admissão rejeitada, mas a compensação teve resultado indeterminado; "
                        "verificação posterior confirmou documento e versão presentes. "
                        f"Operação '{idempotency_key}'; use resume-upload para reconciliar."
                    )
                    extra = {
                        "compensation_state": "indeterminate_verified_present",
                        "document_state": "present",
                    }
                elif state == "absent":
                    detail = (
                        "Admissão rejeitada e a compensação teve resultado indeterminado; "
                        "verificação posterior não encontrou documento nem versão. "
                        f"Operação '{idempotency_key}' não possui documento a retomar."
                    )
                    extra = {
                        "compensation_state": "indeterminate_verified_absent",
                        "document_state": "absent",
                    }
                else:
                    detail = (
                        "Admissão rejeitada e a compensação teve resultado indeterminado; "
                        "não foi possível confirmar se documento e versão foram preservados. "
                        f"Verifique o estado antes de repetir a operação '{idempotency_key}'."
                    )
                    extra = {
                        "compensation_state": "indeterminate_unverified",
                        "document_state": "unknown",
                    }
                return _upload_error_response(
                    detail=detail,
                    document_id=str(doc.id),
                    version_id=doc.current_version_id,
                    idempotency_key=idempotency_key,
                    recovery_required=state != "absent",
                    extra=extra,
                )
            return _upload_error_response(
                detail=(
                    "Upload não admitido: sistema em manutenção/backup ou autoridade "
                    "operacional indisponível; nenhum documento órfão foi mantido."
                ),
                document_id=str(doc.id),
                version_id=doc.current_version_id,
                idempotency_key=idempotency_key,
                recovery_required=False,
                extra={
                    "compensation_state": "compensated",
                    "document_state": "absent",
                },
            )
        except JobAdmissionIndeterminateError:
            # Resultado indeterminado (possível commit): preservar dados para reconciliação.
            state = _observed_upload_state()
            if state == "present":
                detail = (
                    "Admissão de processamento em estado indeterminado; verificação "
                    "posterior confirmou documento e versão preservados. "
                    f"Retome sem reupload pela operação '{idempotency_key}'."
                )
                recovery_required = True
            elif state == "absent":
                detail = (
                    "Admissão de processamento em estado indeterminado e verificação "
                    "posterior não encontrou documento nem versão; não há documento a retomar. "
                    f"Operação '{idempotency_key}'."
                )
                recovery_required = False
            else:
                detail = (
                    "Admissão de processamento em estado indeterminado; não foi possível "
                    "confirmar o estado do documento/versão. Não reenvie; verifique a "
                    f"operação '{idempotency_key}' antes de qualquer ação."
                )
                recovery_required = True
            return _upload_error_response(
                detail=detail,
                document_id=str(doc.id),
                version_id=doc.current_version_id,
                idempotency_key=idempotency_key,
                recovery_required=recovery_required,
                extra={"document_state": state},
            )
        except Exception:
            # Sem confirmação da admissão não é seguro excluir documento/versão/arquivo.
            state = _observed_upload_state()
            if state == "present":
                detail = (
                    "Falha ao confirmar a admissão do processamento; documento e versão "
                    "confirmados presentes na verificação posterior. "
                    f"Retome sem reupload pela operação '{idempotency_key}'."
                )
                recovery_required = True
            elif state == "absent":
                detail = (
                    "Falha ao confirmar a admissão e verificação posterior não encontrou "
                    f"documento nem versão; operação '{idempotency_key}'."
                )
                recovery_required = False
            else:
                detail = (
                    "Falha ao confirmar a admissão; não foi possível verificar o estado do "
                    f"documento/versão da operação '{idempotency_key}'. Não reenvie."
                )
                recovery_required = True
            return _upload_error_response(
                detail=detail,
                document_id=str(doc.id),
                version_id=doc.current_version_id,
                idempotency_key=idempotency_key,
                recovery_required=recovery_required,
                extra={"document_state": state},
            )

    return {
        "document": doc.model_dump(mode="json"),
        "quarantine": {
            "status": verdict.status.value,
            "mime_type": verdict.detected_mime,
            "engine": verdict.engine,
            "reason": verdict.reason,
        },
        "upload": {
            "bytes": q_file[2],
            "sha256": q_file[1],
        },
        "job": job.model_dump(mode="json") if job else None,
    }


async def _handle_upload_request(
    *,
    request: Request,
    actor: AuthenticatedActor,
    rt: BucketOWSRuntime,
    library_id: Optional[str],
    folder_id: Optional[str],
    title: Optional[str],
    classification: Optional[str],
    filename: Optional[str],
    force_raw: bool = False,
) -> dict[str, Any] | JSONResponse:
    content_type = (request.headers.get("content-type") or "").lower()
    is_multipart = content_type.startswith("multipart/form-data")
    if is_multipart and not force_raw:
        try:
            form = await request.form()
        except ClientDisconnect as exc:
            raise HTTPException(
                status_code=400, detail="Upload interrompido antes da conclusão."
            ) from exc
        upload = form.get("file")
        if not isinstance(upload, StarletteUploadFile):
            for value in form.values():
                if isinstance(value, StarletteUploadFile):
                    try:
                        await value.close()
                    except Exception:
                        pass
            raise HTTPException(status_code=422, detail="Arquivo obrigatório no campo multipart 'file'.")
        resolved_library_id = str(form.get("library_id") or library_id or "").strip()
        if not resolved_library_id:
            await upload.close()
            raise HTTPException(status_code=422, detail="library_id é obrigatório.")
        resolved_folder_id = (str(form.get("folder_id")) if form.get("folder_id") is not None else folder_id) or None
        resolved_title = (str(form.get("title")) if form.get("title") is not None else title) or None
        raw_classification = (
            form.get("classification") if form.get("classification") is not None else classification
        )
        upload_name = upload.filename or "documento"
        expected_size = upload.size if upload.size is not None and upload.size >= 0 else None
        try:
            return await _run_upload(
                request=request,
                rt=rt,
                actor=actor,
                library_id=resolved_library_id,
                folder_id=resolved_folder_id,
                title=resolved_title,
                classification=_parse_classification(raw_classification),
                filename=upload_name,
                read_chunk=upload.read,
                expected_size=expected_size,
                close_coro=upload.close,
            )
        except BaseException:
            try:
                await upload.close()
            except Exception:
                pass
            raise

    if is_multipart and force_raw:
        raise HTTPException(
            status_code=415, detail="Esta rota aceita apenas corpo binário bruto (application/octet-stream)."
        )
    if not library_id or not filename:
        raise HTTPException(
            status_code=422,
            detail="library_id e filename são obrigatórios para upload em streaming.",
        )
    return await _run_upload(
        request=request,
        rt=rt,
        actor=actor,
        library_id=library_id.strip(),
        folder_id=folder_id,
        title=title,
        classification=_parse_classification(classification),
        filename=filename,
        read_chunk=await _raw_request_chunk_reader(request),
        expected_size=_parse_expected_size(request),
    )


@router.post("/documents/upload", status_code=201)
async def upload_document(
    request: Request,
    library_id: Optional[str] = Query(default=None),
    folder_id: Optional[str] = Query(default=None),
    title: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    filename: Optional[str] = Query(default=None),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Upload multipart compatível e upload binário incremental em streaming."""
    return await _handle_upload_request(
        request=request,
        actor=actor,
        rt=rt,
        library_id=library_id,
        folder_id=folder_id,
        title=title,
        classification=classification,
        filename=filename,
    )


@router.post("/documents/upload/stream", status_code=201)
async def upload_document_stream(
    request: Request,
    library_id: str = Query(...),
    folder_id: Optional[str] = Query(default=None),
    title: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    filename: str = Query(...),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Upload binário bruto gravado incrementalmente em quarentena, sem buffering integral."""
    return await _handle_upload_request(
        request=request,
        actor=actor,
        rt=rt,
        library_id=library_id,
        folder_id=folder_id,
        title=title,
        classification=classification,
        filename=filename,
        force_raw=True,
    )


def _ensure_confined_original_path(file_path: Path, rt: BucketOWSRuntime) -> Path:
    """Defesa em profundidade no router HTTP: garante confinamento estrito sob `originals/`."""
    raw = Path(file_path)
    if raw.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="Acesso a link simbólico fora do cofre de originais bloqueado.",
        )
    allowed_root = os.path.realpath(str(rt.storage.subdir("originals")))
    allowed_prefix = allowed_root if allowed_root.endswith(os.sep) else f"{allowed_root}{os.sep}"
    resolved = os.path.realpath(str(raw))
    if not resolved.startswith(allowed_prefix):
        raise HTTPException(
            status_code=403,
            detail="Acesso a caminho fora do cofre de originais bloqueado.",
        )
    try:
        common = os.path.commonpath([allowed_root, resolved])
    except ValueError as exc:
        raise HTTPException(
            status_code=403,
            detail="Acesso a caminho fora do cofre de originais bloqueado.",
        ) from exc
    if (
        common != allowed_root
        or resolved == allowed_root
        or not os.path.isfile(resolved)
    ):
        raise HTTPException(
            status_code=403,
            detail="Acesso a caminho fora do cofre de originais bloqueado.",
        )
    return Path(resolved)


@router.get("/documents/{document_id}/download")
async def download_document(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        file_path, doc = await asyncio.to_thread(
            rt.library.resolve_document_file,
            actor_id=actor.actor_id,
            document_id=document_id,
            for_download=True,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    safe_file_path = _ensure_confined_original_path(file_path, rt)
    raw_name = "".join(ch for ch in (doc.original_filename or "documento") if ord(ch) >= 32 and ch != "\x7f")
    raw_name = raw_name.replace("/", "_").replace("\\", "_").replace('"', "").replace(";", "_").strip() or "documento"
    ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 else "_" for ch in raw_name) or "documento"
    encoded_utf8 = quote(raw_name, safe="")

    def _iter_file():
        with open(safe_file_path, "rb") as fh:
            while True:
                chunk = fh.read(UPLOAD_CHUNK_SIZE_BYTES)
                if not chunk:
                    break
                yield chunk

    return StreamingResponse(
        _iter_file(),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded_utf8}",
            "X-Content-Type-Options": "nosniff",
        },
    )


_STREAM_MEDIA_TYPES: dict[str, str] = {
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "ogg": "audio/ogg",
    "flac": "audio/flac",
    "aac": "audio/aac",
    "m4a": "audio/mp4",
    "mp4": "video/mp4",
    "mkv": "video/x-matroska",
    "webm": "video/webm",
    "avi": "video/x-msvideo",
    "mov": "video/quicktime",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "pdf": "application/pdf",
}


def _parse_single_range(header: str, total: int) -> Optional[tuple[int, int]]:
    """Interpreta um único Range ``bytes=start-end``/``bytes=start-``/``bytes=-suffix``.

    Retorna ``None`` para multi-range ou formato não reconhecido (servimos inteiro).
    Lança ValueError para range insatisfatível (416).
    """
    if not header or "," in header:
        return None
    spec = header.strip()
    if not spec.lower().startswith("bytes="):
        return None
    try:
        start_s, end_s = spec[6:].strip().split("-", 1)
        if start_s == "":
            suffix = int(end_s)
            if suffix <= 0:
                raise ValueError
            start = max(0, total - suffix)
            end = total - 1
        else:
            start = int(start_s)
            end = int(end_s) if end_s else total - 1
        if start < 0 or start >= total or end < start:
            raise ValueError
        end = min(end, total - 1)
        return start, end
    except ValueError:
        raise


@router.api_route("/documents/{document_id}/stream", methods=["GET", "HEAD"])
async def stream_document(
    document_id: str,
    request: Request,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Reprodução autenticada em streaming com suporte a HTTP Range (mídia grande até 2000 MiB).

    Usa permissão/Política de download (``for_download=True``) e só serve inline tipos de
    mídia/imagem da allowlist; nunca executa HTML/SVG/PDF ativo inline.
    """
    try:
        # Resolução + verificação de integridade (SHA-256) fora do event loop.
        file_path, doc = await asyncio.to_thread(
            rt.library.resolve_document_file,
            actor_id=actor.actor_id,
            document_id=document_id,
            for_download=True,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    safe_file_path = _ensure_confined_original_path(file_path, rt)
    fmt = (doc.format or "").lower()
    media_type = _STREAM_MEDIA_TYPES.get(fmt)
    if media_type is None:
        raise HTTPException(
            status_code=415,
            detail="Formato não suportado para reprodução em streaming.",
        )

    total = safe_file_path.stat().st_size
    range_header = request.headers.get("range") or request.headers.get("Range") or ""
    start, end = 0, total - 1
    status_code = 200
    if range_header:
        try:
            parsed = _parse_single_range(range_header, total)
        except ValueError:
            return Response(
                status_code=416,
                headers={"Content-Range": f"bytes */{total}", "Accept-Ranges": "bytes"},
            )
        if parsed is not None:
            start, end = parsed
            status_code = 206
    length = max(0, end - start + 1)

    def _iter_range():
        remaining = length
        with open(safe_file_path, "rb") as fh:
            fh.seek(start)
            while remaining > 0:
                chunk = fh.read(min(UPLOAD_CHUNK_SIZE_BYTES, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Content-Type": media_type,
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'; media-src 'self'; img-src 'self'",
        "Cache-Control": "private, no-store",
        "Referrer-Policy": "no-referrer",
    }
    if status_code == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{total}"

    from urllib.parse import quote as _quote

    raw_name = "".join(ch for ch in (doc.original_filename or "documento") if ord(ch) >= 32 and ch != "\x7f")
    raw_name = raw_name.replace("/", "_").replace("\\", "_").replace('"', "").strip() or "documento"
    headers["Content-Disposition"] = f"inline; filename*=UTF-8''{_quote(raw_name, safe='')}"

    if request.method == "HEAD":
        return Response(status_code=status_code, headers=headers, media_type=media_type)
    return StreamingResponse(_iter_range(), status_code=status_code, headers=headers, media_type=media_type)


@router.get("/documents/{document_id}/preview")
async def preview_document(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        file_path, doc = await asyncio.to_thread(
            rt.library.resolve_document_file,
            actor_id=actor.actor_id,
            document_id=document_id,
            for_download=False,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    fmt = (doc.format or "").lower()
    if fmt in _STREAM_MEDIA_TYPES:
        preview_kind = "video" if _STREAM_MEDIA_TYPES[fmt].startswith("video/") else (
            "audio" if _STREAM_MEDIA_TYPES[fmt].startswith("audio/") else (
                "image" if _STREAM_MEDIA_TYPES[fmt].startswith("image/") else "pdf"
            )
        )
    elif fmt in {"txt", "md", "markdown", "csv", "json", "html", "htm", "rtf", "docx", "pdf"}:
        preview_kind = "extracted"
    else:
        preview_kind = "extracted"
    return {
        "document_id": doc.id,
        "title": doc.title,
        "format": doc.format,
        "size_bytes": file_path.stat().st_size,
        "preview_kind": preview_kind,
        "stream_url": f"/api/v1/documents/{doc.id}/stream" if fmt in _STREAM_MEDIA_TYPES else None,
        "content_url": f"/api/v1/documents/{doc.id}/content",
        "classification": doc.effective_classification.value if hasattr(doc, "effective_classification") else None,
    }


@router.get("/documents/{document_id}/content")
async def preview_document_content(
    document_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Conteúdo extraído do documento (chunks ativos da geração vigente) para pré-visualização segura.

    Exige ``documents.preview`` OU ``documents.read`` no documento e nunca executa HTML/scripts.
    """
    if document_id not in rt.library.documents:
        raise HTTPException(status_code=404, detail="Documento não encontrado.")
    doc = rt.library.documents[document_id]
    if doc.deleted_at is not None or doc.status.value == "quarantined":
        raise HTTPException(status_code=409, detail="Documento indisponível (lixeira ou quarentena).")
    node = rt.library.document_node(document_id)
    decision_preview = rt.pdp.evaluate(
        actor.actor_id, PermissionCatalog.DOCUMENTS_PREVIEW, node, token_scopes=actor.token_scopes
    )
    decision_read = rt.pdp.evaluate(
        actor.actor_id, PermissionCatalog.DOCUMENTS_READ, node, token_scopes=actor.token_scopes
    )
    if not (decision_preview.allowed or decision_read.allowed):
        rt.audit.record(
            action="documents.preview_content",
            resource_type="document",
            resource_id=document_id,
            outcome="denied",
            actor_id=actor.actor_id,
        )
        raise HTTPException(status_code=403, detail="Permissão insuficiente para visualizar o conteúdo.")
    page, total = await asyncio.to_thread(
        rt.rag.document_chunks_page, document_id, limit=limit, offset=offset
    )
    rt.audit.record(
        action="documents.preview_content",
        resource_type="document",
        resource_id=document_id,
        outcome="success",
        actor_id=actor.actor_id,
    )
    return {
        "document_id": document_id,
        "title": doc.title,
        "format": doc.format,
        "status": doc.status.value,
        "total_chunks": total,
        "offset": offset,
        "limit": limit,
        "chunks": [
            {
                "chunk_index": c.chunk_index,
                "content": c.content,
                "page_number": c.page_number,
                "chapter": c.chapter,
                "section": c.section,
                "start_ms": c.start_ms,
                "end_ms": c.end_ms,
            }
            for c in page
        ],
        "text": "\n\n".join(c.content for c in page),
    }


@router.post("/documents/{document_id}/move")
async def move_document(
    document_id: str,
    payload: MoveDocumentRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    try:
        doc = rt.library.move_document(
            actor_id=actor.actor_id,
            document_id=document_id,
            target_library_id=payload.target_library_id,
            target_folder_id=payload.target_folder_id,
            all_user_ids=list(rt.auth.users.keys()),
            confirm_access_expansion=payload.confirm_access_expansion,
            token_scopes=actor.token_scopes,
        )
        rt.rag.invalidate_cache(bump_epoch=True)
        return doc.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.patch("/documents/{document_id}/classification")
async def update_classification(
    document_id: str,
    payload: ClassificationUpdateRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    try:
        doc = rt.library.change_classification(
            actor_id=actor.actor_id,
            document_id=document_id,
            new_classification=payload.classification,
            token_scopes=actor.token_scopes,
        )
        rt.rag.invalidate_cache(bump_epoch=True)
        return doc.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.delete("/documents/{document_id}")
async def trash_document(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    try:
        doc = rt.library.soft_delete_document(
            actor_id=actor.actor_id,
            document_id=document_id,
            token_scopes=actor.token_scopes,
        )
        rt.rag.invalidate_cache(bump_epoch=True)
        return doc.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/documents/{document_id}/restore")
async def restore_document(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    try:
        doc = rt.library.restore_document(
            actor_id=actor.actor_id,
            document_id=document_id,
            token_scopes=actor.token_scopes,
        )
        rt.rag.invalidate_cache(bump_epoch=True)
        return doc.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.delete("/documents/{document_id}/purge")
async def purge_document(
    document_id: str,
    confirmed: bool = Query(default=False),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    had_doc = rt.library.documents.get(document_id) is not None
    try:
        rt.library.purge_document(
            actor_id=actor.actor_id,
            document_id=document_id,
            confirmed=confirmed,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RagIndexCleanupError as chunk_err:
        try:
            close_res = rt.library.execute_post_purge_rag_cleanup(
                document_id=document_id,
                rag_engine=rt.rag,
                actor_id=actor.actor_id,
            )
        except Exception as rag_exc:
            queued = rt.library.record_pending_rag_cleanup(
                document_id=document_id,
                actor_id=actor.actor_id,
                error=rag_exc,
            )
            logger.error(
                "Falha persistente na limpeza do índice RAG após erro de chunks no purge de '{}' "
                "(reconciliação_enfileirada={}): {}",
                document_id,
                queued,
                rag_exc,
            )
            rt.audit.record(
                action="rag.index.cleanup",
                resource_type="document",
                resource_id=document_id,
                outcome="failure",
                actor_id=actor.actor_id,
                reason=(
                    "Remoção lógica e física concluídas, mas limpeza de chunks e índice RAG "
                    f"falhou (reconciliação_enfileirada={queued}): {rag_exc}"
                ),
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "message": (
                        "Documento removido lógica e fisicamente, mas a limpeza dos chunks/índice "
                        "RAG falhou e foi registrada para reconciliação."
                        if queued
                        else (
                            "Documento removido lógica e fisicamente, mas a limpeza dos chunks/índice "
                            "RAG falhou e o registro da pendência de reconciliação não pôde ser confirmado."
                        )
                    ),
                    "document_id": document_id,
                    "logical_deleted": True,
                    "physical_deleted": True,
                    "rag_index_deleted": False,
                    "rag_reconciliation_queued": queued,
                    "chunk_delete_error": (
                        f"{type(chunk_err.original_error).__name__}: {chunk_err.original_error}"
                    ),
                    "rag_cleanup_error": f"{type(rag_exc).__name__}: {rag_exc}",
                },
            ) from chunk_err
        rt.audit.record(
            action="rag.index.cleanup",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor.actor_id,
            reason="Limpeza do índice RAG recuperada imediatamente após erro inicial de chunks.",
        )
        return {
            "message": "Documento excluído definitivamente e tombstone registrado.",
            "logical_deleted": True,
            "physical_deleted": True,
            "rag_index_deleted": True,
            "reconciliation_cleared": bool(close_res.get("reconciliation_cleared", True)),
            "claim_closed": bool(close_res.get("claim_closed", True)),
            "claim_close_status": str(close_res.get("claim_close_status", "closed")),
            "obligation_recoverable": bool(close_res.get("obligation_recoverable", False)),
        }
    except PurgeAuditError as audit_err:
        rag_deleted = False
        rag_queued = False
        rag_err_str: Optional[str] = None
        try:
            rt.library.execute_post_purge_rag_cleanup(
                document_id=document_id,
                rag_engine=rt.rag,
                actor_id=actor.actor_id,
            )
            rag_deleted = True
        except Exception as rag_exc:
            rag_queued = rt.library.record_pending_rag_cleanup(
                document_id=document_id,
                actor_id=actor.actor_id,
                error=rag_exc,
            )
            rag_err_str = f"{type(rag_exc).__name__}: {rag_exc}"
            logger.error(
                "Falha na limpeza RAG após erro de auditoria pós-purge de '{}' "
                "(reconciliação_enfileirada={}): {}",
                document_id,
                rag_queued,
                rag_exc,
            )
        detail_payload: dict[str, Any] = {
            "message": (
                "Documento removido lógica e fisicamente, mas ocorreu falha ao gravar o evento de auditoria."
                if rag_deleted
                else (
                    "Documento removido lógica e fisicamente, mas falharam a gravação de auditoria "
                    "e a limpeza do índice RAG; reconciliação durável registrada."
                    if rag_queued
                    else (
                        "Documento removido lógica e fisicamente, mas falharam a gravação de auditoria "
                        "e a limpeza do índice RAG; o registro da pendência de reconciliação não pôde ser confirmado."
                    )
                )
            ),
            "document_id": document_id,
            "logical_deleted": True,
            "physical_deleted": True,
            "rag_index_deleted": rag_deleted,
            "rag_reconciliation_queued": rag_queued,
            "audit_recorded": False,
            "audit_error": (
                f"{type(audit_err.original_error).__name__}: {audit_err.original_error}"
            ),
        }
        if rag_err_str is not None:
            detail_payload["rag_cleanup_error"] = rag_err_str
        raise HTTPException(status_code=500, detail=detail_payload) from audit_err
    except Exception as orig_exc:
        if had_doc and rt.library.documents.get(document_id) is None:
            try:
                rt.library.execute_post_purge_rag_cleanup(
                    document_id=document_id,
                    rag_engine=rt.rag,
                    actor_id=actor.actor_id,
                )
            except Exception as rag_exc:
                queued = rt.library.record_pending_rag_cleanup(
                    document_id=document_id,
                    actor_id=actor.actor_id,
                    error=rag_exc,
                )
                logger.error(
                    "Falha secundária na limpeza RAG de '{}' após erro primário no purge "
                    "(orig={}: {}; reconciliação_enfileirada={}): {}",
                    document_id,
                    type(orig_exc).__name__,
                    orig_exc,
                    queued,
                    rag_exc,
                )
                rt.audit.record(
                    action="rag.index.cleanup",
                    resource_type="document",
                    resource_id=document_id,
                    outcome="failure",
                    actor_id=actor.actor_id,
                    reason=(
                        f"Falha na limpeza do índice RAG após erro primário de purge "
                        f"({type(orig_exc).__name__}: {orig_exc}; "
                        f"reconciliação_enfileirada={queued}): {rag_exc}"
                    ),
                )
                raise HTTPException(
                    status_code=500,
                    detail={
                        "message": (
                            "Documento removido logicamente com tombstone, mas falharam a "
                            "limpeza física e a limpeza do índice RAG; reconciliação durável "
                            "registrada."
                            if queued
                            else (
                                "Documento removido logicamente com tombstone, mas falharam a "
                                "limpeza física e a limpeza do índice RAG; o registro da pendência "
                                "de reconciliação não pôde ser confirmado."
                            )
                        ),
                        "document_id": document_id,
                        "logical_deleted": True,
                        "physical_deleted": False,
                        "rag_index_deleted": False,
                        "rag_reconciliation_queued": queued,
                        "original_error": f"{type(orig_exc).__name__}: {orig_exc}",
                        "rag_cleanup_error": f"{type(rag_exc).__name__}: {rag_exc}",
                    },
                ) from orig_exc
            rt.audit.record(
                action="rag.index.cleanup",
                resource_type="document",
                resource_id=document_id,
                outcome="success",
                actor_id=actor.actor_id,
                reason="Índice RAG removido após purge com falha na limpeza física.",
            )
        raise

    try:
        close_res = rt.library.execute_post_purge_rag_cleanup(
            document_id=document_id,
            rag_engine=rt.rag,
            actor_id=actor.actor_id,
        )
    except Exception as rag_exc:
        queued = rt.library.record_pending_rag_cleanup(
            document_id=document_id,
            actor_id=actor.actor_id,
            error=rag_exc,
        )
        logger.error(
            "Falha na limpeza do índice RAG após purge confirmado de '{}' "
            "(reconciliação_enfileirada={}): {}",
            document_id,
            queued,
            rag_exc,
        )
        rt.audit.record(
            action="rag.index.cleanup",
            resource_type="document",
            resource_id=document_id,
            outcome="failure",
            actor_id=actor.actor_id,
            reason=(
                "Remoção lógica e física concluídas, mas limpeza do índice RAG falhou "
                f"(reconciliação_enfileirada={queued}): {rag_exc}"
            ),
        )
        raise HTTPException(
            status_code=500,
            detail={
                "message": (
                    "Documento removido lógica e fisicamente, mas a limpeza do índice RAG "
                    "falhou e foi registrada para reconciliação."
                    if queued
                    else (
                        "Documento removido lógica e fisicamente, mas a limpeza do índice RAG "
                        "falhou e o registro da pendência de reconciliação não pôde ser confirmado."
                    )
                ),
                "document_id": document_id,
                "logical_deleted": True,
                "physical_deleted": True,
                "rag_index_deleted": False,
                "rag_reconciliation_queued": queued,
                "rag_cleanup_error": f"{type(rag_exc).__name__}: {rag_exc}",
            },
        ) from rag_exc

    return {
        "message": "Documento excluído definitivamente e tombstone registrado.",
        "logical_deleted": True,
        "physical_deleted": True,
        "rag_index_deleted": True,
        "reconciliation_cleared": bool(close_res.get("reconciliation_cleared", True)),
        "claim_closed": bool(close_res.get("claim_closed", True)),
        "claim_close_status": str(close_res.get("claim_close_status", "closed")),
        "obligation_recoverable": bool(close_res.get("obligation_recoverable", False)),
    }


@router.post("/documents/{document_id}/rag-cleanup")
async def reconcile_document_rag_cleanup(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Reexecuta limpeza autorizada do índice RAG de um documento já purgado (F13-04/F14-01..03)."""
    _ensure_writable(rt)
    try:
        result = rt.library.reconcile_document_rag_cleanup(
            actor_id=actor.actor_id,
            document_id=document_id,
            rag_engine=rt.rag,
            token_scopes=actor.token_scopes,
        )
        close_status = str(result.get("claim_close_status") or "closed")
        if result.get("reconciliation_cleared"):
            msg = "Limpeza do índice RAG concluída e obrigação encerrada; tombstone preservado."
        elif close_status == "indeterminate":
            msg = (
                "Índice RAG removido e tombstone preservado, mas a confirmação do encerramento "
                "do claim ficou indeterminada; a obrigação durável permanece recuperável."
            )
        else:
            msg = (
                "Índice RAG removido e tombstone preservado, mas o encerramento do claim não "
                "pôde ser confirmado agora; a obrigação durável permanece recuperável."
            )
        return {
            **result,
            "message": msg,
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RagIndexCleanupError as exc:
        raise HTTPException(
            status_code=500,
            detail={
                "message": str(exc),
                "document_id": exc.document_id,
                "logical_deleted": exc.logical_deleted,
                "rag_index_deleted": False,
                "rag_reconciliation_queued": exc.reconciliation_queued,
                "rag_cleanup_error": (
                    f"{type(exc.original_error).__name__}: {exc.original_error}"
                ),
            },
        ) from exc
    except RuntimeError as exc:
        if "quiesce" in str(exc).lower() or "andamento" in str(exc).lower():
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        raise


@router.get("/transcripts/{document_id}")
async def get_transcript(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if document_id not in rt.library.documents:
        raise HTTPException(status_code=404, detail="Documento não encontrado.")
    require_permission(
        rt, actor, PermissionCatalog.DOCUMENTS_READ, rt.library.document_node(document_id)
    )
    tr = rt.transcriber.transcripts_by_doc.get(document_id)
    if not tr:
        raise HTTPException(status_code=404, detail="Transcrição não disponível.")
    return {
        "transcript": tr.model_dump(mode="json"),
        "formatted_text": tr.render_formatted_text(),
    }


@router.put("/transcripts/{document_id}")
async def update_transcript(
    document_id: str,
    payload: TranscriptEditRequest,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    doc = rt.library.documents.get(document_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Documento não encontrado.")
    require_permission(
        rt, actor, PermissionCatalog.DOCUMENTS_UPDATE, rt.library.document_node(document_id)
    )
    tr = rt.transcriber.save_manual_transcript(
        document_id=document_id,
        document_version_id=doc.current_version_id or "v1",
        segments=payload.segments,
        language=payload.language,
    )
    return tr.model_dump(mode="json")


@router.get("/transcripts/{document_id}/export")
async def export_transcript(
    document_id: str,
    fmt: str = Query(default="srt", pattern="^(txt|md|srt|vtt)$"),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    if document_id not in rt.library.documents:
        raise HTTPException(status_code=404, detail="Documento não encontrado.")
    require_permission(
        rt, actor, PermissionCatalog.DOCUMENTS_EXPORT, rt.library.document_node(document_id)
    )
    tr = rt.transcriber.transcripts_by_doc.get(document_id)
    if not tr:
        raise HTTPException(status_code=404, detail="Transcrição não encontrada.")
    return Response(content=tr.export(fmt), media_type="text/plain; charset=utf-8")  # type: ignore[arg-type]
