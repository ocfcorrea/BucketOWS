"""Router `/api/v1/libraries`, `/folders`, `/documents` e `/transcripts`."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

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
from open_notebook.vault.library import LibraryKind
from open_notebook.vault.quarantine import QuarantineSecurityError
from open_notebook.vault.storage import StorageQuotaError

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
    visible = []
    for lib_id, lib in rt.library.libraries.items():
        if lib.deleted_at is not None:
            continue
        if rt.pdp.evaluate(actor.actor_id, PermissionCatalog.LIBRARIES_READ, rt.library.library_node(lib_id)).allowed:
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
    docs = []
    for doc_id, doc in rt.library.documents.items():
        if not include_trashed and doc.deleted_at is not None:
            continue
        if include_trashed and doc.deleted_at is None:
            continue
        if library_id and doc.library_id != library_id:
            continue
        if folder_id and doc.folder_id != folder_id:
            continue
        if rt.pdp.evaluate(actor.actor_id, PermissionCatalog.DOCUMENTS_READ_METADATA, rt.library.document_node(doc_id)).allowed:
            d = doc.model_dump(mode="json")
            d["effective_classification"] = rt.library.effective_classification(doc_id).value
            docs.append(d)
    return docs


@router.post("/documents/upload", status_code=201)
async def upload_document(
    library_id: str = Form(...),
    folder_id: Optional[str] = Form(default=None),
    title: Optional[str] = Form(default=None),
    classification: Optional[DataClassification] = Form(default=None),
    file: UploadFile = File(...),
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    _ensure_writable(rt)
    if not rt.uploads_blocked:
        raw = await file.read()
    else:
        raise HTTPException(status_code=503, detail="Uploads temporariamente suspensos por emergência.")
    try:
        doc, verdict = rt.library.upload_document(
            actor_id=actor.actor_id,
            library_id=library_id,
            folder_id=folder_id,
            filename=file.filename or "documento",
            content=raw,
            title=title,
            classification=classification,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except QuarantineSecurityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except StorageQuotaError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc

    job = None
    if doc.status.value == "queued":
        media_formats = {"mp3", "wav", "ogg", "flac", "aac", "m4a", "mp4", "mkv", "webm", "avi", "mov"}
        jtype = "transcribe_media" if doc.format.lower() in media_formats else "ingest_document"
        job = rt.queue.enqueue(
            job_type=jtype,
            document_id=doc.id,
            document_version_id=doc.current_version_id,
            actor_id=actor.actor_id,
            idempotency_key=f"{jtype}:{doc.id}:{doc.current_version_id or 'v1'}",
            payload={"library_id": library_id, "format": doc.format},
        )

    return {
        "document": doc.model_dump(mode="json"),
        "quarantine": {
            "status": verdict.status.value,
            "mime_type": verdict.detected_mime,
            "engine": verdict.engine,
            "reason": verdict.reason,
        },
        "job": job.model_dump(mode="json") if job else None,
    }


@router.get("/documents/{document_id}/download")
async def download_document(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        data, doc = rt.library.read_document_bytes(
            actor_id=actor.actor_id, document_id=document_id, for_download=True
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    safe_name = doc.original_filename.replace('"', "")
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/documents/{document_id}/preview")
async def preview_document(
    document_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        data, doc = rt.library.read_document_bytes(
            actor_id=actor.actor_id, document_id=document_id, for_download=False
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    return {
        "document_id": doc.id,
        "title": doc.title,
        "format": doc.format,
        "size_bytes": len(data),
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
        )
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
        )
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
        doc = rt.library.soft_delete_document(actor_id=actor.actor_id, document_id=document_id)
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
        doc = rt.library.restore_document(actor_id=actor.actor_id, document_id=document_id)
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
    try:
        rt.library.purge_document(
            actor_id=actor.actor_id, document_id=document_id, confirmed=confirmed
        )
        rt.rag.remove_document_index(document_id)
        return {"message": "Documento excluído definitivamente e tombstone registrado."}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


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
