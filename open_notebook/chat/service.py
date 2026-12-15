"""Persistência segura de conversas e citações (DEC-032), substituindo SQLite global."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Literal, MutableMapping, Optional, Set
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.auth.models import PermissionCatalog
from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.database.state_store import (
    PersistentModelMap,
    SurrealBackend,
    to_record_id,
)
from open_notebook.rag.engine import IsolatedRAGEngine, SearchHit
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import LibraryService


class ChatCitationRecord(BaseModel):
    chunk_id: str
    document_id: str
    document_title: str
    page_number: Optional[int] = None
    chapter: Optional[str] = None
    section: Optional[str] = None
    start_ms: Optional[int] = None
    end_ms: Optional[int] = None


class ChatMessageRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"bucket_chat_message:{uuid4().hex}")
    session_id: str
    role: Literal["user", "assistant"]
    content: str
    citations: List[ChatCitationRecord] = Field(default_factory=list)
    source_document_ids: List[str] = Field(default_factory=list)
    provider_used: str = "ollama"
    model_used: str = "gemma4:e2b-it-qat"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ChatSessionRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"bucket_chat_session:{uuid4().hex}")
    owner_id: str
    title: str
    scope_library_ids: List[str] = Field(default_factory=list)
    scope_folder_id: Optional[str] = None
    scope_document_ids: List[str] = Field(default_factory=list)
    mode: Literal["library_only", "extended_knowledge"] = "library_only"
    shared_with_user_ids: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IsolatedChatService:
    """Gerencia sessões de chat isoladas por usuário; contexto sempre montado no servidor."""

    def __init__(
        self,
        *,
        pdp: PolicyDecisionPoint,
        library_service: LibraryService,
        rag: IsolatedRAGEngine,
        audit: AuditLogger,
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        self.pdp = pdp
        self.library_service = library_service
        self.rag = rag
        self.audit = audit
        self.backend = backend
        self.sessions: MutableMapping[str, ChatSessionRecord] = PersistentModelMap(
            table="bucket_chat_session", model_cls=ChatSessionRecord, backend=backend
        )
        self.messages: Dict[str, List[ChatMessageRecord]] = {}

    def create_session(
        self,
        *,
        actor_id: str,
        title: str,
        library_ids: Optional[List[str]] = None,
        folder_id: Optional[str] = None,
        document_ids: Optional[List[str]] = None,
        mode: Literal["library_only", "extended_knowledge"] = "library_only",
        token_scopes: Optional[Set[str]] = None,
    ) -> ChatSessionRecord:
        if not self.pdp.evaluate(
            actor_id, PermissionCatalog.CHATS_CREATE, token_scopes=token_scopes
        ).allowed:
            raise PermissionError("Sem permissão para criar conversas.")
        sess = ChatSessionRecord(
            owner_id=actor_id,
            title=title.strip() or "Nova conversa",
            scope_library_ids=library_ids or [],
            scope_folder_id=folder_id,
            scope_document_ids=document_ids or [],
            mode=mode,
        )
        self.sessions[sess.id] = sess
        if self.backend is None:
            self.messages[sess.id] = []
        return sess

    def _can_read_session(
        self,
        actor_id: str,
        sess: ChatSessionRecord,
        *,
        token_scopes: Optional[Set[str]] = None,
    ) -> bool:
        if sess.owner_id == actor_id:
            return self.pdp.evaluate(
                actor_id, PermissionCatalog.CHATS_READ_OWN, token_scopes=token_scopes
            ).allowed
        if actor_id in sess.shared_with_user_ids:
            return self.pdp.evaluate(
                actor_id, PermissionCatalog.CHATS_READ_SHARED, token_scopes=token_scopes
            ).allowed
        return False

    def get_session_messages(
        self,
        *,
        actor_id: str,
        session_id: str,
        token_scopes: Optional[Set[str]] = None,
    ) -> List[ChatMessageRecord]:
        """Retorna mensagens aplicando revalidação contra revogação posterior de documentos (Seção 47)."""
        sess = self.sessions.get(session_id)
        if not sess:
            raise KeyError("Conversa não encontrada.")
        if not self._can_read_session(actor_id, sess, token_scopes=token_scopes):
            raise PermissionError("Acesso negado à conversa.")

        allowed_now = set(
            self.library_service.authorized_document_ids(
                user_id=actor_id,
                require_indexable=False,
                token_scopes=token_scopes,
            )
        )
        if self.backend is not None:
            rows = self.backend.query(
                "SELECT * FROM bucket_chat_message WHERE session_id = $sid ORDER BY created_at ASC;",
                {"sid": to_record_id("bucket_chat_session", session_id)},
            )
            raw_messages = [ChatMessageRecord.model_validate(r) for r in rows]
        else:
            raw_messages = self.messages.get(session_id, [])

        filtered: List[ChatMessageRecord] = []
        for msg in raw_messages:
            if msg.role == "assistant" and msg.source_document_ids:
                if not set(msg.source_document_ids).issubset(allowed_now):
                    # Impede contorno de revogação através de histórico antigo
                    redacted_msg = msg.model_copy(
                        update={
                            "content": "[Conteúdo ocultado: seu acesso a uma ou mais fontes referenciadas foi revogado.]",
                            "citations": [],
                        }
                    )
                    filtered.append(redacted_msg)
                    continue
            filtered.append(msg)
        return filtered

    def build_server_context(
        self,
        *,
        actor_id: str,
        permission_epoch: int,
        session_id: str,
        question: str,
        query_embedding: Optional[List[float]] = None,
        require_external_compatible: bool = False,
        token_scopes: Optional[Set[str]] = None,
    ) -> tuple[List[SearchHit], str]:
        """Resolve fontes e constrói o prompt estritamente no backend (ignora qualquer contexto do cliente)."""
        sess = self.sessions.get(session_id)
        if not sess:
            raise KeyError("Conversa não encontrada.")
        if sess.owner_id != actor_id:
            raise PermissionError("Apenas o proprietário pode enviar mensagens nesta conversa.")

        hits = self.rag.search(
            user_id=actor_id,
            permission_epoch=permission_epoch,
            query=question,
            query_embedding=query_embedding,
            library_ids=sess.scope_library_ids or None,
            folder_id=sess.scope_folder_id,
            document_ids=sess.scope_document_ids or None,
            require_external_compatible=require_external_compatible,
            token_scopes=token_scopes,
        )
        prompt = self.rag.build_grounded_prompt(question=question, hits=hits, mode=sess.mode)
        return hits, prompt

    def record_turn(
        self,
        *,
        actor_id: str,
        session_id: str,
        question: str,
        answer: str,
        hits: List[SearchHit],
        provider_used: str = "ollama",
        model_used: str = "gemma4:e2b-it-qat",
        token_scopes: Optional[Set[str]] = None,
    ) -> tuple[ChatMessageRecord, ChatMessageRecord]:
        sess = self.sessions[session_id]
        if sess.owner_id != actor_id:
            raise PermissionError("Sem permissão nesta conversa.")
        if actor_id.startswith("service_account:") and not self.pdp.evaluate(
            actor_id, PermissionCatalog.AI_CHAT_LOCAL, token_scopes=token_scopes
        ).allowed:
            raise PermissionError("Token de serviço sem escopo de chat autorizado.")

        validation = self.rag.verify_citations(answer, hits)
        hits_by_id = {h.chunk_id: h for h in hits}
        citations = [
            ChatCitationRecord(
                chunk_id=cid,
                document_id=hits_by_id[cid].document_id,
                document_title=hits_by_id[cid].document_title,
                page_number=hits_by_id[cid].page_number,
                chapter=hits_by_id[cid].chapter,
                section=hits_by_id[cid].section,
                start_ms=hits_by_id[cid].start_ms,
                end_ms=hits_by_id[cid].end_ms,
            )
            for cid in validation.valid_citations
            if cid in hits_by_id
        ]

        u_msg = ChatMessageRecord(session_id=session_id, role="user", content=question)
        a_msg = ChatMessageRecord(
            session_id=session_id,
            role="assistant",
            content=answer,
            citations=citations,
            source_document_ids=sorted({h.document_id for h in hits}),
            provider_used=provider_used,
            model_used=model_used,
        )
        if self.backend is not None:
            from open_notebook.database.state_store import (
                _prepare_payload,
                to_record_id,
            )

            now = datetime.now(timezone.utc)
            sess_updated = sess.model_copy(update={"updated_at": now})
            urid = to_record_id("bucket_chat_message", u_msg.id)
            arid = to_record_id("bucket_chat_message", a_msg.id)
            srid = to_record_id("bucket_chat_session", sess.id)
            udata = _prepare_payload("bucket_chat_message", u_msg.model_dump(mode="python"))
            adata = _prepare_payload("bucket_chat_message", a_msg.model_dump(mode="python"))
            sdata = _prepare_payload("bucket_chat_session", sess_updated.model_dump(mode="python"))
            self.backend.query_with_retry(
                """
                BEGIN TRANSACTION;
                UPSERT $urid CONTENT $udata;
                UPSERT $arid CONTENT $adata;
                UPSERT $srid CONTENT $sdata;
                COMMIT TRANSACTION;
                """,
                {
                    "urid": urid,
                    "udata": udata,
                    "arid": arid,
                    "adata": adata,
                    "srid": srid,
                    "sdata": sdata,
                },
            )
            sess.updated_at = now
        else:
            self.messages.setdefault(session_id, []).extend([u_msg, a_msg])
            sess.updated_at = datetime.now(timezone.utc)
            self.sessions[sess.id] = sess
        return u_msg, a_msg
