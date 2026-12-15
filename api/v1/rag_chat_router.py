"""Router `/api/v1/search`, `/api/v1/chats` e `/api/v1/mcp` (RAG isolado + chat servidor + MCP read-only)."""

from __future__ import annotations

import json
import os
from contextlib import aclosing
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from api.v1.runtime import (
    AuthenticatedActor,
    BucketOWSRuntime,
    get_current_actor,
    get_runtime,
    require_permission,
)
from open_notebook.auth.models import PermissionCatalog
from open_notebook.security.egress import EgressPolicyViolation

router = APIRouter(tags=["v1-rag-chat"])


async def _try_query_embedding(rt: BucketOWSRuntime, text: str) -> Optional[List[float]]:
    ollama_url = (
        os.environ.get("OLLAMA_URL")
        or os.environ.get("OLLAMA_BASE_URL")
        or os.environ.get("OLLAMA_API_BASE")
        or ""
    ).strip()
    if not ollama_url or os.environ.get("OLLAMA_EMBED_ON_SEARCH", "true").lower() == "false":
        return None
    embed_model = (
        os.environ.get("OLLAMA_EMBEDDING_MODEL")
        or os.environ.get("DEFAULT_EMBEDDING_MODEL")
        or "embeddinggemma"
    ).strip()
    try:
        return await rt.rag.embed_query_ollama(text, base_url=ollama_url, model=embed_model)
    except Exception:
        return None


class SearchV1Request(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    library_ids: Optional[List[str]] = None
    folder_id: Optional[str] = None
    include_subfolders: bool = True
    document_ids: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    limit: int = Field(default=10, ge=1, le=50)
    require_external_compatible: bool = False


class CreateChatV1Request(BaseModel):
    title: str = Field(default="Nova conversa", max_length=200)
    library_ids: Optional[List[str]] = None
    folder_id: Optional[str] = None
    document_ids: Optional[List[str]] = None
    mode: Literal["library_only", "extended_knowledge"] = "library_only"


class ExecuteChatV1Request(BaseModel):
    session_id: str
    question: str = Field(..., min_length=1, max_length=8000)
    credential_id: Optional[str] = None
    model: Optional[str] = None
    user_approved_external: bool = False


@router.post("/search")
async def search_v1(
    payload: SearchV1Request,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.AI_SEARCH)
    epoch = actor.user.permission_epoch if actor.user else 1
    query_embedding = await _try_query_embedding(rt, payload.query)
    hits = rt.rag.search(
        user_id=actor.actor_id,
        permission_epoch=epoch,
        query=payload.query,
        query_embedding=query_embedding,
        library_ids=payload.library_ids,
        folder_id=payload.folder_id,
        include_subfolders=payload.include_subfolders,
        document_ids=payload.document_ids,
        tags=payload.tags,
        limit=payload.limit,
        require_external_compatible=payload.require_external_compatible,
        token_scopes=actor.token_scopes,
    )
    return {
        "total": len(hits),
        "embedding_used": query_embedding is not None,
        "hits": [h.model_dump(mode="json") for h in hits],
    }


@router.post("/chats", status_code=201)
async def create_chat_v1(
    payload: CreateChatV1Request,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        sess = rt.chat.create_session(
            actor_id=actor.actor_id,
            title=payload.title,
            library_ids=payload.library_ids,
            folder_id=payload.folder_id,
            document_ids=payload.document_ids,
            mode=payload.mode,
            token_scopes=actor.token_scopes,
        )
        return sess.model_dump(mode="json")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/chats")
async def list_chats_v1(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    require_permission(rt, actor, PermissionCatalog.CHATS_READ_OWN)
    return [
        s.model_dump(mode="json")
        for s in rt.chat.sessions.values()
        if s.owner_id == actor.actor_id or actor.actor_id in s.shared_with_user_ids
    ]


@router.get("/chats/{session_id}/messages")
async def get_chat_messages_v1(
    session_id: str,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    try:
        msgs = rt.chat.get_session_messages(
            actor_id=actor.actor_id,
            session_id=session_id,
            token_scopes=actor.token_scopes,
        )
        return [m.model_dump(mode="json") for m in msgs]
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/chats/execute")
async def execute_chat_v1(
    payload: ExecuteChatV1Request,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Monta contexto exclusivamente no servidor e aplica EgressPolicyGuard antes de chamar IA."""
    require_permission(rt, actor, PermissionCatalog.AI_CHAT_LOCAL)
    epoch = actor.user.permission_epoch if actor.user else 1
    query_embedding = await _try_query_embedding(rt, payload.question)
    try:
        hits, grounded_prompt = rt.chat.build_server_context(
            actor_id=actor.actor_id,
            permission_epoch=epoch,
            session_id=payload.session_id,
            question=payload.question,
            query_embedding=query_embedding,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    cfg = None
    if payload.credential_id:
        cred = rt.ai_client.credentials.get(payload.credential_id)
        if not cred:
            raise HTTPException(status_code=404, detail="Credencial de IA não encontrada.")
        norm_prov = cred.provider.strip().lower()
        if norm_prov in ("local_whisper", "local_embeddings"):
            raise HTTPException(status_code=400, detail=f"Provedor '{norm_prov}' não suporta chat.")
        cred_is_local = norm_prov == "ollama"
        if not cred_is_local:
            require_permission(rt, actor, PermissionCatalog.AI_CHAT_EXTERNAL)
        # RG05-016: revalida classificação e política efetivas no momento do envio
        classes = [rt.library.effective_classification(h.document_id) for h in hits]
        ext_allowed = all(
            rt.library.effective_privacy_policy(h.document_id).external_query_allowed
            for h in hits
        )
        try:
            cfg, dlp_res = rt.ai_client.resolve_isolated_config(
                credential_id=payload.credential_id,
                model=(
                    payload.model
                    or (cred.models[0] if cred.models else None)
                    or os.environ.get("DEFAULT_CHAT_MODEL")
                    or "gemma4:e2b-it-qat"
                ),
                user_id=actor.actor_id,
                library_ids=sorted({h.library_id for h in hits}),
                classifications=classes,
                resource_external_allowed=ext_allowed,
                user_approved_transfer=payload.user_approved_external,
                payload_text=grounded_prompt,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        provider_used = cfg.provider
        model_used = cfg.model
        base_url = cfg.base_url or (
            os.environ.get("OLLAMA_URL")
            or os.environ.get("OLLAMA_BASE_URL")
            or os.environ.get("OLLAMA_API_BASE")
            or "http://bucketows-ollama:11434"
        )
        if dlp_res.redacted_text:
            grounded_prompt = dlp_res.redacted_text
    else:
        provider_used = "ollama"
        model_used = (
            payload.model
            or os.environ.get("DEFAULT_CHAT_MODEL")
            or "gemma4:e2b-it-qat"
        )
        base_url = (
            os.environ.get("OLLAMA_URL")
            or os.environ.get("OLLAMA_BASE_URL")
            or os.environ.get("OLLAMA_API_BASE")
            or "http://bucketows-ollama:11434"
        )

    has_grounded_evidence = any(
        h.lexical_score > 0.0 or h.vector_score >= 0.35 for h in hits
    )
    if (not hits or not has_grounded_evidence) and rt.chat.sessions[payload.session_id].mode == "library_only":
        hits = []
        answer_text = (
            "As fontes autorizadas selecionadas não contêm evidências suficientes para "
            "responder a esta pergunta."
        )
    else:
        if provider_used == "ollama":
            try:
                answer_text = await rt.ai_client.call_ollama_chat(
                    base_url=base_url,
                    model=model_used,
                    prompt=grounded_prompt,
                    user_id=actor.actor_id,
                )
            except Exception as exc:
                # Nunca realiza fallback silencioso para provedor externo
                raise HTTPException(
                    status_code=503,
                    detail=f"Serviço local Ollama indisponível ({type(exc).__name__}). "
                    "Nenhum fallback externo automático foi executado.",
                ) from exc
        else:
            if cfg is None:
                raise HTTPException(status_code=400, detail="Configuração do provedor ausente.")
            try:
                answer_text = await rt.ai_client.execute_external_chat(
                    cfg,
                    prompt=grounded_prompt,
                    user_id=actor.actor_id,
                )
            except EgressPolicyViolation as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except Exception as exc:
                raise HTTPException(
                    status_code=502,
                    detail=f"Falha ao consultar provedor externo '{provider_used}' via gateway: {exc}",
                ) from exc

    u_msg, a_msg = rt.chat.record_turn(
        actor_id=actor.actor_id,
        session_id=payload.session_id,
        question=payload.question,
        answer=answer_text,
        hits=hits,
        provider_used=provider_used,
        model_used=model_used,
        token_scopes=actor.token_scopes,
    )
    return {
        "user_message": u_msg.model_dump(mode="json"),
        "assistant_message": a_msg.model_dump(mode="json"),
    }


def _sse_event(data: Dict[str, Any]) -> str:
    return f"data: {json.dumps(data, ensure_ascii=False)}\n\n"


@router.post("/chats/execute/stream")
async def execute_chat_stream_v1(
    payload: ExecuteChatV1Request,
    request: Request,
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Streaming SSE autenticado na API v1 com cancelamento real, citações e persistência."""
    require_permission(rt, actor, PermissionCatalog.AI_CHAT_LOCAL)
    epoch = actor.user.permission_epoch if actor.user else 1
    query_embedding = await _try_query_embedding(rt, payload.question)
    try:
        hits, grounded_prompt = rt.chat.build_server_context(
            actor_id=actor.actor_id,
            permission_epoch=epoch,
            session_id=payload.session_id,
            question=payload.question,
            query_embedding=query_embedding,
            token_scopes=actor.token_scopes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    cfg = None
    if payload.credential_id:
        cred = rt.ai_client.credentials.get(payload.credential_id)
        if not cred:
            raise HTTPException(status_code=404, detail="Credencial de IA não encontrada.")
        norm_prov = cred.provider.strip().lower()
        if norm_prov in ("local_whisper", "local_embeddings"):
            raise HTTPException(status_code=400, detail=f"Provedor '{norm_prov}' não suporta chat.")
        cred_is_local = norm_prov == "ollama"
        if not cred_is_local:
            require_permission(rt, actor, PermissionCatalog.AI_CHAT_EXTERNAL)
        classes = [rt.library.effective_classification(h.document_id) for h in hits]
        ext_allowed = all(
            rt.library.effective_privacy_policy(h.document_id).external_query_allowed
            for h in hits
        )
        try:
            cfg, dlp_res = rt.ai_client.resolve_isolated_config(
                credential_id=payload.credential_id,
                model=(
                    payload.model
                    or (cred.models[0] if cred.models else None)
                    or os.environ.get("DEFAULT_CHAT_MODEL")
                    or "gemma4:e2b-it-qat"
                ),
                user_id=actor.actor_id,
                library_ids=sorted({h.library_id for h in hits}),
                classifications=classes,
                resource_external_allowed=ext_allowed,
                user_approved_transfer=payload.user_approved_external,
                payload_text=grounded_prompt,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        provider_used = cfg.provider
        model_used = cfg.model
        base_url = cfg.base_url or (
            os.environ.get("OLLAMA_URL")
            or os.environ.get("OLLAMA_BASE_URL")
            or os.environ.get("OLLAMA_API_BASE")
            or "http://bucketows-ollama:11434"
        )
        if dlp_res.redacted_text:
            grounded_prompt = dlp_res.redacted_text
    else:
        provider_used = "ollama"
        model_used = (
            payload.model
            or os.environ.get("DEFAULT_CHAT_MODEL")
            or "gemma4:e2b-it-qat"
        )
        base_url = (
            os.environ.get("OLLAMA_URL")
            or os.environ.get("OLLAMA_BASE_URL")
            or os.environ.get("OLLAMA_API_BASE")
            or "http://bucketows-ollama:11434"
        )

    async def event_generator():
        nonlocal hits, grounded_prompt
        has_grounded_evidence = any(
            h.lexical_score > 0.0 or h.vector_score >= 0.35 for h in hits
        )
        is_library_only = rt.chat.sessions[payload.session_id].mode == "library_only"
        insufficient_evidence = (not hits or not has_grounded_evidence) and is_library_only
        if insufficient_evidence:
            hits = []

        yield _sse_event(
            {
                "type": "metadata",
                "session_id": payload.session_id,
                "provider": provider_used,
                "model": model_used,
                "embedding_used": query_embedding is not None,
                "citations": [h.model_dump(mode="json") for h in hits],
            }
        )

        collected: List[str] = []
        if insufficient_evidence:
            no_ev = (
                "As fontes autorizadas selecionadas não contêm evidências suficientes para "
                "responder a esta pergunta."
            )
            collected.append(no_ev)
            yield _sse_event({"type": "token", "delta": no_ev})
        elif provider_used == "ollama":
            try:
                async with aclosing(
                    rt.ai_client.stream_ollama_chat(
                        base_url=base_url,
                        model=model_used,
                        prompt=grounded_prompt,
                        user_id=actor.actor_id,
                    )
                ) as stream_it:
                    async for delta in stream_it:
                        if await request.is_disconnected():
                            return
                        collected.append(delta)
                        yield _sse_event({"type": "token", "delta": delta})
            except Exception as exc:
                yield _sse_event(
                    {
                        "type": "error",
                        "status": 503,
                        "detail": f"Serviço local Ollama indisponível ou interrompido ({type(exc).__name__}).",
                    }
                )
                return
        else:
            if cfg is None or not payload.credential_id:
                yield _sse_event({"type": "error", "status": 400, "detail": "Configuração do provedor ausente."})
                return
            try:
                # Revalidação estrita no ponto de envio para bloquear reclassificação concorrente (RG05.2 1.8)
                live_classes = [rt.library.effective_classification(h.document_id) for h in hits]
                live_ext_allowed = all(
                    rt.library.effective_privacy_policy(h.document_id).external_query_allowed
                    for h in hits
                )
                cfg_live, dlp_live = rt.ai_client.resolve_isolated_config(
                    credential_id=payload.credential_id,
                    model=model_used,
                    user_id=actor.actor_id,
                    library_ids=sorted({h.library_id for h in hits}),
                    classifications=live_classes,
                    resource_external_allowed=live_ext_allowed,
                    user_approved_transfer=payload.user_approved_external,
                    payload_text=grounded_prompt,
                )
                prompt_to_send = dlp_live.redacted_text or grounded_prompt
                ans = await rt.ai_client.execute_external_chat(
                    cfg_live,
                    prompt=prompt_to_send,
                    user_id=actor.actor_id,
                )
                collected.append(ans)
                yield _sse_event({"type": "token", "delta": ans})
            except PermissionError as exc:
                yield _sse_event({"type": "error", "status": 403, "detail": str(exc)})
                return
            except Exception as exc:
                yield _sse_event({"type": "error", "status": 502, "detail": str(exc)})
                return

        answer_text = "".join(collected)
        if not answer_text.strip():
            yield _sse_event(
                {
                    "type": "error",
                    "status": 502,
                    "detail": "Modelo encerrou geração sem produzir conteúdo útil.",
                }
            )
            return

        try:
            u_msg, a_msg = rt.chat.record_turn(
                actor_id=actor.actor_id,
                session_id=payload.session_id,
                question=payload.question,
                answer=answer_text,
                hits=hits,
                provider_used=provider_used,
                model_used=model_used,
                token_scopes=actor.token_scopes,
            )
        except Exception as exc:
            yield _sse_event(
                {
                    "type": "error",
                    "status": 500,
                    "detail": f"Falha ao persistir turno da conversa; a resposta não foi salva ({type(exc).__name__}).",
                }
            )
            return
        yield _sse_event(
            {
                "type": "done",
                "user_message": u_msg.model_dump(mode="json"),
                "assistant_message": a_msg.model_dump(mode="json"),
            }
        )

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream; charset=utf-8",
        headers={
            "Cache-Control": "no-store, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/mcp/tools")
async def list_mcp_readonly_tools(
    actor: AuthenticatedActor = Depends(get_current_actor),
    rt: BucketOWSRuntime = Depends(get_runtime),
):
    """Lista ferramentas MCP somente leitura autorizadas ao ator (Seção 88)."""
    require_permission(rt, actor, PermissionCatalog.MCP_ACCESS)
    return {
        "mode": "read_only",
        "tools": [
            {"name": "list_authorized_libraries", "description": "Lista bibliotecas autorizadas ao usuário."},
            {"name": "search_documents", "description": "Pesquisa híbrida em documentos autorizados."},
            {"name": "get_document_metadata", "description": "Consulta metadados de documento autorizado."},
            {"name": "get_transcript", "description": "Consulta transcrição com timestamps."},
        ],
    }
