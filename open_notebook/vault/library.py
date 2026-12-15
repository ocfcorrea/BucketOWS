"""Serviço de Bibliotecas, Diretórios, Documentos, Versões, Classificação e Lixeira."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Literal, MutableMapping, Optional, Set, Tuple
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.auth.models import PermissionCatalog, ScopeType
from open_notebook.auth.rbac import PolicyDecisionPoint, ResourceNode
from open_notebook.database.state_store import (
    PersistentModelList,
    PersistentModelMap,
    SurrealBackend,
)
from open_notebook.security.audit import AuditLogger
from open_notebook.security.egress import DataClassification
from open_notebook.vault.quarantine import (
    QuarantinePipeline,
    QuarantineStatus,
    ScanVerdict,
)
from open_notebook.vault.storage import StoredFileMetadata, VaultStorage


class LibraryKind(str, Enum):
    PRIVATE = "private"
    SHARED = "shared"
    GROUP = "group"
    RESTRICTED = "restricted"


class DocumentStatus(str, Enum):
    QUARANTINED = "quarantined"
    QUEUED = "queued"
    PROCESSING = "processing"
    READY = "ready"
    FAILED = "failed"
    TRASHED = "trashed"
    PENDING_DELETE = "pending_delete"


class VaultIntegrityError(ValueError):
    """Violação de invariante estrutural entre biblioteca, diretório, documento ou arquivo."""


class PrivacyPolicy(BaseModel):
    local_only: bool = True
    external_query_allowed: bool = False
    download_allowed: bool = True
    export_allowed: bool = True
    sharing_allowed: bool = False
    indexing_allowed: bool = True
    ocr_allowed: bool = True
    transcription_allowed: bool = True
    summary_allowed: bool = True
    retention_days: Optional[int] = None

    @classmethod
    def most_restrictive(cls, policies: List["PrivacyPolicy"]) -> "PrivacyPolicy":
        if not policies:
            return cls()
        return cls(
            local_only=any(p.local_only for p in policies),
            external_query_allowed=all(p.external_query_allowed for p in policies)
            and not any(p.local_only for p in policies),
            download_allowed=all(p.download_allowed for p in policies),
            export_allowed=all(p.export_allowed for p in policies),
            sharing_allowed=all(p.sharing_allowed for p in policies),
            indexing_allowed=all(p.indexing_allowed for p in policies),
            ocr_allowed=all(p.ocr_allowed for p in policies),
            transcription_allowed=all(p.transcription_allowed for p in policies),
            summary_allowed=all(p.summary_allowed for p in policies),
        )


class Library(BaseModel):
    id: str = Field(default_factory=lambda: f"library:{uuid4().hex}")
    name: str
    description: str = ""
    kind: LibraryKind = LibraryKind.PRIVATE
    owner_id: str
    classification: DataClassification = DataClassification.INTERNAL
    privacy_policy: PrivacyPolicy = Field(default_factory=PrivacyPolicy)
    deleted_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Folder(BaseModel):
    id: str = Field(default_factory=lambda: f"folder:{uuid4().hex}")
    library_id: str
    parent_id: Optional[str] = None
    name: str
    owner_id: str
    inherit_permissions: bool = True
    classification: Optional[DataClassification] = None
    privacy_policy: Optional[PrivacyPolicy] = None
    deleted_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DocumentVersion(BaseModel):
    id: str = Field(default_factory=lambda: f"document_version:{uuid4().hex}")
    document_id: str
    version_number: int
    file_object_id: str
    sha256: str
    size_bytes: int
    mime_type: str
    created_by: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Document(BaseModel):
    id: str = Field(default_factory=lambda: f"document:{uuid4().hex}")
    library_id: str
    folder_id: Optional[str] = None
    title: str
    original_filename: str
    format: str
    owner_id: str
    classification: Optional[DataClassification] = None
    privacy_policy: Optional[PrivacyPolicy] = None
    inherit_permissions: bool = True
    current_version_id: Optional[str] = None
    version_ids: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    collections: List[str] = Field(default_factory=list)
    is_favorite_by: Set[str] = Field(default_factory=set)
    status: DocumentStatus = DocumentStatus.QUARANTINED
    quarantine_status: QuarantineStatus = QuarantineStatus.RECEIVED
    quarantine_reason: Optional[str] = None
    deleted_at: Optional[datetime] = None
    purge_after: Optional[datetime] = None
    active_generation_id: Optional[str] = None
    last_fencing_token: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DeletionTombstone(BaseModel):
    id: str = Field(default_factory=lambda: f"deletion_tombstone:{uuid4().hex}")
    target_type: Literal["document", "folder", "library"]
    target_id: str
    deleted_by: str
    deleted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    reason: str = "purge"


class LibraryService:
    """Camada de domínio segura para Bibliotecas, Diretórios, Upload, Versões e Lixeira."""

    TRASH_RETENTION_DAYS = 30

    def __init__(
        self,
        *,
        pdp: PolicyDecisionPoint,
        storage: VaultStorage,
        quarantine: QuarantinePipeline,
        audit: AuditLogger,
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        self.pdp = pdp
        self.storage = storage
        self.quarantine = quarantine
        self.audit = audit
        self.backend = backend
        self._file_ref_lock = threading.RLock()

        self.libraries: MutableMapping[str, Library] = PersistentModelMap(
            table="library", model_cls=Library, backend=backend
        )
        self.folders: MutableMapping[str, Folder] = PersistentModelMap(
            table="folder", model_cls=Folder, backend=backend
        )
        self.documents: PersistentModelMap[Document] = PersistentModelMap(
            table="document", model_cls=Document, backend=backend
        )
        self.versions: MutableMapping[str, DocumentVersion] = PersistentModelMap(
            table="document_version", model_cls=DocumentVersion, backend=backend
        )
        self.file_objects_by_id: MutableMapping[str, StoredFileMetadata] = PersistentModelMap(
            table="file_object", model_cls=StoredFileMetadata, backend=backend
        )
        self.file_objects_by_sha: MutableMapping[str, StoredFileMetadata] = PersistentModelMap(
            table="file_object",
            model_cls=StoredFileMetadata,
            backend=backend,
            lookup_field="sha256",
            key_extractor=lambda f: f.sha256,
        )
        self.tombstones: PersistentModelList[DeletionTombstone] = PersistentModelList(
            table="deletion_tombstone",
            model_cls=DeletionTombstone,
            backend=backend,
            order_by="deleted_at",
        )

    def _require(
        self,
        user_id: str,
        permission: str,
        node: Optional[ResourceNode] = None,
        *,
        token_scopes: Optional[Set[str]] = None,
    ) -> None:
        decision = self.pdp.evaluate(user_id, permission, node, token_scopes=token_scopes)
        if not decision.allowed:
            self.audit.record(
                action=f"authz.denied.{permission}",
                resource_type=node.scope_type.value if node else "system",
                resource_id=node.scope_id if node else None,
                outcome="denied",
                actor_id=user_id,
                reason=decision.reason,
            )
            raise PermissionError(decision.reason)

    def library_node(self, library_id: str) -> ResourceNode:
        lib = self.libraries.get(library_id)
        if not lib or lib.deleted_at is not None:
            raise KeyError("Biblioteca não encontrada ou removida.")
        return ResourceNode(
            scope_type=ScopeType.LIBRARY,
            scope_id=lib.id,
            inherit_permissions=True,
            owner_id=lib.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=[],
        )

    def folder_node(self, folder_id: str) -> ResourceNode:
        folder = self.folders.get(folder_id)
        if not folder or folder.deleted_at is not None:
            raise KeyError("Diretório não encontrado ou removido.")
        lib = self.libraries.get(folder.library_id)
        if not lib or lib.deleted_at is not None:
            raise VaultIntegrityError(
                f"Invariante violada: diretório '{folder_id}' referencia biblioteca inexistente ou removida '{folder.library_id}'."
            )
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        cursor = folder.parent_id
        visited: Set[str] = {folder.id}
        while cursor:
            if cursor in visited:
                raise VaultIntegrityError(
                    f"Ciclo detectado na árvore de diretórios envolvendo '{cursor}'."
                )
            visited.add(cursor)
            parent = self.folders.get(cursor)
            if not parent or parent.deleted_at is not None:
                raise VaultIntegrityError(
                    f"Invariante violada: diretório '{folder.id}' aponta para ancestral inexistente '{cursor}'."
                )
            if parent.library_id != folder.library_id:
                raise VaultIntegrityError(
                    f"Invariante violada: diretório ancestral '{parent.id}' pertence à biblioteca '{parent.library_id}' != '{folder.library_id}'."
                )
            ancestors.append((ScopeType.FOLDER, parent.id, parent.inherit_permissions))
            cursor = parent.parent_id
        ancestors.append((ScopeType.LIBRARY, lib.id, True))
        return ResourceNode(
            scope_type=ScopeType.FOLDER,
            scope_id=folder.id,
            inherit_permissions=folder.inherit_permissions,
            owner_id=folder.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=ancestors,
        )

    def document_node(self, document_id: str) -> ResourceNode:
        doc = self.documents.get(document_id)
        if not doc:
            raise KeyError("Documento não encontrado.")
        lib = self.libraries.get(doc.library_id)
        if not lib or lib.deleted_at is not None:
            raise VaultIntegrityError(
                f"Invariante violada: documento '{document_id}' referencia biblioteca inexistente '{doc.library_id}'."
            )
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        if doc.folder_id:
            if doc.folder_id not in self.folders:
                raise VaultIntegrityError(
                    f"Invariante violada: documento '{document_id}' referencia diretório inexistente '{doc.folder_id}'."
                )
            folder = self.folders[doc.folder_id]
            if folder.library_id != doc.library_id:
                raise VaultIntegrityError(
                    f"Invariante violada: diretório '{doc.folder_id}' pertence à biblioteca '{folder.library_id}', mas documento indica '{doc.library_id}'."
                )
            f_node = self.folder_node(doc.folder_id)
            ancestors.append((ScopeType.FOLDER, f_node.scope_id, f_node.inherit_permissions))
            ancestors.extend(f_node.ancestors)
        else:
            ancestors.append((ScopeType.LIBRARY, lib.id, True))
        return ResourceNode(
            scope_type=ScopeType.DOCUMENT,
            scope_id=doc.id,
            inherit_permissions=doc.inherit_permissions,
            owner_id=doc.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=ancestors,
        )

    def effective_classification(self, document_id: str) -> DataClassification:
        doc = self.documents[document_id]
        lib = self.libraries[doc.library_id]
        classes: List[DataClassification] = [lib.classification]
        cursor = doc.folder_id
        while cursor and cursor in self.folders:
            folder = self.folders[cursor]
            if folder.classification is not None:
                classes.append(folder.classification)
            cursor = folder.parent_id
        if doc.classification is not None:
            classes.append(doc.classification)
        return DataClassification.most_restrictive(classes)

    def effective_privacy_policy(self, document_id: str) -> PrivacyPolicy:
        doc = self.documents[document_id]
        lib = self.libraries[doc.library_id]
        policies: List[PrivacyPolicy] = [lib.privacy_policy]
        cursor = doc.folder_id
        while cursor and cursor in self.folders:
            folder = self.folders[cursor]
            if folder.privacy_policy is not None:
                policies.append(folder.privacy_policy)
            cursor = folder.parent_id
        if doc.privacy_policy is not None:
            policies.append(doc.privacy_policy)
        eff = PrivacyPolicy.most_restrictive(policies)
        if self.effective_classification(document_id) == DataClassification.RESTRICTED:
            eff.local_only = True
            eff.external_query_allowed = False
        return eff

    def create_library(
        self,
        *,
        actor_id: str,
        name: str,
        kind: LibraryKind = LibraryKind.PRIVATE,
        description: str = "",
        classification: DataClassification = DataClassification.INTERNAL,
    ) -> Library:
        self._require(actor_id, PermissionCatalog.LIBRARIES_CREATE)
        lib = Library(
            name=name.strip(),
            description=description.strip(),
            kind=kind,
            owner_id=actor_id,
            classification=classification,
        )
        self.libraries[lib.id] = lib
        self.audit.record(
            action="libraries.create",
            resource_type="library",
            resource_id=lib.id,
            outcome="success",
            actor_id=actor_id,
            details={"kind": kind.value, "classification": classification.value},
        )
        return lib

    def create_folder(
        self,
        *,
        actor_id: str,
        library_id: str,
        name: str,
        parent_id: Optional[str] = None,
        inherit_permissions: bool = True,
        classification: Optional[DataClassification] = None,
    ) -> Folder:
        lib = self.libraries.get(library_id)
        if not lib or lib.deleted_at is not None:
            raise KeyError("Biblioteca não encontrada.")
        if parent_id:
            parent = self.folders.get(parent_id)
            if not parent or parent.deleted_at is not None:
                raise KeyError("Diretório pai não encontrado.")
            if parent.library_id != library_id:
                raise ValueError("Diretório pai pertence a outra biblioteca.")
            target_node = self.folder_node(parent_id)
        else:
            target_node = self.library_node(library_id)
        self._require(actor_id, PermissionCatalog.FOLDERS_CREATE, target_node)
        folder = Folder(
            library_id=library_id,
            parent_id=parent_id,
            name=name.strip(),
            owner_id=actor_id,
            inherit_permissions=inherit_permissions,
            classification=classification,
        )
        self.folders[folder.id] = folder
        self.audit.record(
            action="folders.create",
            resource_type="folder",
            resource_id=folder.id,
            outcome="success",
            actor_id=actor_id,
        )
        return folder

    def prevalidate_upload(
        self,
        *,
        actor_id: str,
        library_id: str,
        folder_id: Optional[str] = None,
        existing_document_id: Optional[str] = None,
        token_scopes: Optional[Set[str]] = None,
    ) -> Optional[Document]:
        """Valida autorização e invariantes estruturais antes de qualquer escrita em disco."""
        lib = self.libraries.get(library_id)
        if not lib or lib.deleted_at is not None:
            raise KeyError("Biblioteca não encontrada.")
        if folder_id:
            folder = self.folders.get(folder_id)
            if not folder or folder.deleted_at is not None:
                raise KeyError("Diretório não encontrado.")
            if folder.library_id != library_id:
                raise ValueError("Diretório informado não pertence à biblioteca selecionada.")
            target_node = self.folder_node(folder_id)
        else:
            target_node = self.library_node(library_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_UPLOAD, target_node, token_scopes=token_scopes)

        if existing_document_id:
            existing_doc = self.documents.get(existing_document_id)
            if not existing_doc or existing_doc.deleted_at is not None:
                raise KeyError("Documento existente para nova versão não encontrado ou excluído.")
            if existing_doc.library_id != library_id or existing_doc.folder_id != folder_id:
                raise ValueError(
                    "Nova versão deve corresponder exatamente à biblioteca e ao diretório do documento."
                )
            self._require(
                actor_id,
                PermissionCatalog.DOCUMENTS_MANAGE_VERSIONS,
                self.document_node(existing_doc.id),
                token_scopes=token_scopes,
            )
            return existing_doc
        return None

    def upload_document(
        self,
        *,
        actor_id: str,
        library_id: str,
        filename: str,
        content: Optional[bytes] = None,
        quarantined_file: Optional[Tuple[Path, str, int]] = None,
        title: Optional[str] = None,
        folder_id: Optional[str] = None,
        classification: Optional[DataClassification] = None,
        tags: Optional[List[str]] = None,
        existing_document_id: Optional[str] = None,
        token_scopes: Optional[Set[str]] = None,
    ) -> Tuple[Document, ScanVerdict]:
        self.prevalidate_upload(
            actor_id=actor_id,
            library_id=library_id,
            folder_id=folder_id,
            existing_document_id=existing_document_id,
            token_scopes=token_scopes,
        )

        if quarantined_file is not None:
            q_path, sha256, content_size = quarantined_file
        elif content is not None:
            q_path, sha256 = self.storage.write_quarantine_atomic(content)
            content_size = len(content)
        else:
            raise ValueError("Conteúdo ou arquivo em quarentena obrigatório para upload.")
        try:
            verdict = self.quarantine.validate_and_scan(filename=filename, file_path=q_path)
        except Exception:
            q_path.unlink(missing_ok=True)
            raise

        ext = Path(filename).suffix.lower().lstrip(".")
        if verdict.status != QuarantineStatus.APPROVED:
            # Retém arquivo em quarentena ou descarta se malicioso
            if verdict.status == QuarantineStatus.SUSPICIOUS:
                q_path.unlink(missing_ok=True)
            doc = Document(
                library_id=library_id,
                folder_id=folder_id,
                title=(title or Path(filename).stem).strip(),
                original_filename=Path(filename).name,
                format=ext,
                owner_id=actor_id,
                classification=classification,
                tags=tags or [],
                status=DocumentStatus.QUARANTINED,
                quarantine_status=verdict.status,
                quarantine_reason=verdict.reason,
            )
            self.documents[doc.id] = doc
            self.audit.record(
                action="documents.upload.quarantined",
                resource_type="document",
                resource_id=doc.id,
                outcome="denied" if verdict.status == QuarantineStatus.SUSPICIOUS else "success",
                actor_id=actor_id,
                reason=verdict.reason,
            )
            return doc, verdict

        # Deduplicação segura por SHA-256 sem vazar existência para outros usuários
        with self._file_ref_lock:
            existing_obj = self.file_objects_by_sha.get(sha256)
            if existing_obj is not None:
                q_path.unlink(missing_ok=True)
                if self.backend is not None:
                    from open_notebook.database.state_store import (
                        _normalize_from_surreal,
                        to_record_id,
                    )

                    rows = self.backend.query_with_retry(
                        "UPDATE $rid SET ref_count += 1 RETURN AFTER;",
                        {"rid": to_record_id("file_object", existing_obj.id)},
                    )
                    if rows and isinstance(rows[0], dict):
                        file_obj = StoredFileMetadata.model_validate(_normalize_from_surreal(rows[0]))
                    else:
                        existing_obj.ref_count += 1
                        file_obj = existing_obj
                else:
                    existing_obj.ref_count += 1
                    self.file_objects_by_id[existing_obj.id] = existing_obj
                    file_obj = existing_obj
            else:
                storage_key, _ = self.storage.promote_to_original(q_path, sha256)
                file_obj = StoredFileMetadata(
                    sha256=sha256,
                    storage_key=storage_key,
                    size_bytes=content_size,
                    mime_type=verdict.detected_mime,
                    ref_count=1,
                )
                self.file_objects_by_id[file_obj.id] = file_obj
                if self.backend is None:
                    self.file_objects_by_sha[sha256] = file_obj

        if existing_document_id:
            doc = self.documents[existing_document_id]
            self._require(actor_id, PermissionCatalog.DOCUMENTS_MANAGE_VERSIONS, self.document_node(doc.id))
            next_num = len(doc.version_ids) + 1
        else:
            doc = Document(
                library_id=library_id,
                folder_id=folder_id,
                title=(title or Path(filename).stem).strip(),
                original_filename=Path(filename).name,
                format=ext,
                owner_id=actor_id,
                classification=classification,
                tags=tags or [],
                status=DocumentStatus.QUEUED,
                quarantine_status=QuarantineStatus.APPROVED,
                quarantine_reason=verdict.reason,
            )
            next_num = 1
            self.documents[doc.id] = doc

        ver = DocumentVersion(
            document_id=doc.id,
            version_number=next_num,
            file_object_id=file_obj.id,
            sha256=sha256,
            size_bytes=content_size,
            mime_type=verdict.detected_mime,
            created_by=actor_id,
        )
        self.versions[ver.id] = ver
        doc.version_ids.append(ver.id)
        doc.current_version_id = ver.id
        doc.updated_at = datetime.now(timezone.utc)
        self.documents[doc.id] = doc

        self.audit.record(
            action="documents.upload",
            resource_type="document",
            resource_id=doc.id,
            outcome="success",
            actor_id=actor_id,
            details={"sha256": sha256, "version": next_num},
        )
        return doc, verdict

    def read_document_bytes(
        self,
        *,
        actor_id: str,
        document_id: str,
        for_download: bool = False,
        token_scopes: Optional[Set[str]] = None,
    ) -> Tuple[bytes, Document]:
        if document_id not in self.documents:
            raise KeyError("Documento não encontrado.")
        doc = self.documents[document_id]
        if doc.deleted_at is not None or doc.status == DocumentStatus.QUARANTINED:
            raise PermissionError("Documento indisponível (em quarentena ou na lixeira).")

        perm = PermissionCatalog.DOCUMENTS_DOWNLOAD if for_download else PermissionCatalog.DOCUMENTS_PREVIEW
        self._require(actor_id, perm, self.document_node(document_id), token_scopes=token_scopes)

        policy = self.effective_privacy_policy(document_id)
        if for_download and not policy.download_allowed:
            raise PermissionError("Política de privacidade do documento bloqueia downloads.")

        ver = self.versions[doc.current_version_id or ""]
        file_obj = self.file_objects_by_id[ver.file_object_id]
        self.storage.verify_original_integrity(file_obj.storage_key, file_obj.sha256)
        path = self.storage.resolve_safe_path("originals", file_obj.storage_key)

        self.audit.record(
            action="documents.download" if for_download else "documents.preview",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )
        return path.read_bytes(), doc

    def change_classification(
        self,
        *,
        actor_id: str,
        document_id: str,
        new_classification: DataClassification,
    ) -> Document:
        doc = self.documents[document_id]
        self._require(actor_id, PermissionCatalog.DOCUMENTS_MANAGE_ACCESS, self.document_node(document_id))
        old = self.effective_classification(document_id)
        now = datetime.now(timezone.utc)
        updated = self.documents.patch(
            document_id,
            {"classification": new_classification.value, "updated_at": now},
        )
        if updated is not None:
            doc = updated
        else:
            doc.classification = new_classification
            doc.updated_at = now
            self.documents[doc.id] = doc
        self.audit.record(
            action="documents.classification.change",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
            details={"old": old.value, "new": new_classification.value},
        )
        return doc

    def _resolve_user_universe(self, caller_user_ids: Optional[List[str]] = None) -> List[str]:
        """Determina no backend todos os usuários relevantes antes de avaliar expansão de acesso."""
        uids: Set[str] = set(caller_user_ids or [])
        for assn in self.pdp.assignments:
            if assn.subject_type == "user":
                uids.add(assn.subject_id)
        for rule in self.pdp.rules:
            if rule.subject_type == "user":
                uids.add(rule.subject_id)
        for grp in self.pdp.groups.values():
            uids.update(grp.member_user_ids)
        for lib in self.libraries.values():
            uids.add(lib.owner_id)
        for f in self.folders.values():
            uids.add(f.owner_id)
        for d in self.documents.values():
            uids.add(d.owner_id)
        return sorted(uid for uid in uids if uid)

    def move_document(
        self,
        *,
        actor_id: str,
        document_id: str,
        target_library_id: str,
        target_folder_id: Optional[str] = None,
        all_user_ids: Optional[List[str]] = None,
        confirm_access_expansion: bool = False,
    ) -> Document:
        doc = self.documents.get(document_id)
        if not doc or doc.deleted_at is not None or doc.status == DocumentStatus.PENDING_DELETE:
            raise KeyError("Documento foi excluído ou não está disponível para movimentação.")
        src_node = self.document_node(document_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_MOVE, src_node)

        target_lib = self.libraries.get(target_library_id)
        if not target_lib or target_lib.deleted_at is not None:
            raise KeyError("Biblioteca de destino não encontrada.")
        if target_folder_id:
            target_folder = self.folders.get(target_folder_id)
            if not target_folder or target_folder.deleted_at is not None:
                raise KeyError("Diretório de destino não encontrado.")
            if target_folder.library_id != target_library_id:
                raise ValueError("Diretório de destino não pertence à biblioteca de destino.")
            dst_node = self.folder_node(target_folder_id)
        else:
            dst_node = self.library_node(target_library_id)

        self._require(actor_id, PermissionCatalog.DOCUMENTS_UPLOAD, dst_node)

        evaluated_users = [
            uid for uid in self._resolve_user_universe(all_user_ids) if uid != actor_id
        ]
        if evaluated_users:
            impact = self.pdp.simulate_move_impact(
                user_ids=evaluated_users, source_node=src_node, destination_node=dst_node
            )
            if impact["gained_access"] and not confirm_access_expansion:
                raise PermissionError(
                    "Movimentação amplia o acesso a outros usuários e exige confirmação explícita."
                )

        now = datetime.now(timezone.utc)
        updated = self.documents.patch(
            document_id,
            {
                "library_id": target_library_id,
                "folder_id": target_folder_id,
                "updated_at": now,
            },
            where="deleted_at = NONE",
        )
        if updated is None:
            raise KeyError("Documento foi excluído ou não está mais disponível para movimentação.")
        doc = updated
        self.audit.record(
            action="documents.move",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
            details={"target_library": target_library_id, "target_folder": target_folder_id},
        )
        return doc

    def soft_delete_document(self, *, actor_id: str, document_id: str) -> Document:
        doc = self.documents[document_id]
        self._require(actor_id, PermissionCatalog.DOCUMENTS_DELETE, self.document_node(document_id))
        now = datetime.now(timezone.utc)
        purge_at = now + timedelta(days=self.TRASH_RETENTION_DAYS)
        updated = self.documents.patch(
            document_id,
            {
                "deleted_at": now,
                "purge_after": purge_at,
                "status": DocumentStatus.TRASHED.value,
                "updated_at": now,
            },
        )
        if updated is not None:
            doc = updated
        else:
            doc.deleted_at = now
            doc.purge_after = purge_at
            doc.status = DocumentStatus.TRASHED
            self.documents[doc.id] = doc
        self.audit.record(
            action="documents.trash",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )
        return doc

    def restore_document(self, *, actor_id: str, document_id: str) -> Document:
        doc = self.documents.get(document_id)
        if not doc:
            raise KeyError("Documento não encontrado.")
        if doc.status == DocumentStatus.PENDING_DELETE:
            raise ValueError("Documento em processo de exclusão definitiva não pode ser restaurado.")
        self._require(actor_id, PermissionCatalog.DOCUMENTS_RESTORE, self.document_node(document_id))
        restored_status = (
            DocumentStatus.READY
            if doc.quarantine_status == QuarantineStatus.APPROVED
            else DocumentStatus.QUARANTINED
        )
        now = datetime.now(timezone.utc)
        updated = self.documents.patch(
            document_id,
            {
                "deleted_at": None,
                "purge_after": None,
                "status": restored_status.value,
                "updated_at": now,
            },
        )
        if updated is not None:
            doc = updated
        else:
            doc.deleted_at = None
            doc.purge_after = None
            doc.status = restored_status
            doc.updated_at = now
            self.documents[doc.id] = doc
        self.audit.record(
            action="documents.restore",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )
        return doc

    def cleanup_pending_unlinks(self) -> int:
        """Executa limpeza durável de arquivos físicos marcados como `pending_delete` sem versões ativas."""
        removed = 0
        referenced_ids = {v.file_object_id for v in self.versions.values()}
        for fobj in list(self.file_objects_by_id.values()):
            if fobj.quarantine_status != QuarantineStatus.PENDING_DELETE:
                continue
            if int(fobj.ref_count) > 0 or fobj.id in referenced_ids:
                continue
            self.storage.delete_original_if_unreferenced(fobj.storage_key, 0)
            self.file_objects_by_id.pop(fobj.id, None)
            if self.backend is None:
                self.file_objects_by_sha.pop(fobj.sha256, None)
            removed += 1
        return removed

    def purge_document(self, *, actor_id: str, document_id: str, confirmed: bool = False) -> None:
        if not confirmed:
            raise ValueError("Exclusão definitiva exige confirmação explícita.")
        doc = self.documents.get(document_id)
        if not doc:
            raise KeyError("Documento não encontrado.")
        node = self.document_node(document_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_PURGE, node)

        with self._file_ref_lock:
            now = datetime.now(timezone.utc)
            # Marca estado pending_delete e tombstone antes da remoção para tolerar reinicializações
            self.documents.patch(
                document_id,
                {"status": DocumentStatus.PENDING_DELETE.value, "updated_at": now},
            )
            doc.status = DocumentStatus.PENDING_DELETE
            if not any(
                t.target_type == "document" and t.target_id == document_id
                for t in self.tombstones
            ):
                self.tombstones.append(
                    DeletionTombstone(
                        target_type="document", target_id=document_id, deleted_by=actor_id
                    )
                )

            # Drena eventuais limpezas físicas pendentes de tentativas anteriores interrompidas
            self.cleanup_pending_unlinks()

            for ver_id in list(doc.version_ids):
                ver = self.versions.get(ver_id)
                if not ver:
                    continue
                fobj = self.file_objects_by_id.get(ver.file_object_id)
                if fobj:
                    if self.backend is not None:
                        from open_notebook.database.state_store import (
                            to_record_id,
                        )

                        vrid = to_record_id("document_version", ver_id)
                        frid = to_record_id("file_object", fobj.id)
                        try:
                            self.backend.query_with_retry(
                                """
                                BEGIN TRANSACTION;
                                LET $dv = (DELETE $vrid RETURN BEFORE);
                                IF array::len($dv) == 1 {
                                    LET $fo = (
                                        UPDATE $frid SET
                                            ref_count = math::max([0, ref_count - 1]),
                                            quarantine_status = IF ref_count <= 1 THEN 'pending_delete' ELSE quarantine_status END
                                        WHERE ref_count >= 1
                                        RETURN AFTER
                                    );
                                    IF array::len($fo) != 1 {
                                        THROW "REF_COUNT_INVALID";
                                    };
                                };
                                COMMIT TRANSACTION;
                                """,
                                {"vrid": vrid, "frid": frid},
                            )
                        except Exception as exc:
                            self.audit.record(
                                action="documents.purge.integrity_abort",
                                resource_type="file_object",
                                resource_id=fobj.id,
                                outcome="denied",
                                actor_id=actor_id,
                                reason=f"Abortado por falha atômica ao remover versão e decrementar ref_count: {exc}",
                            )
                            raise RuntimeError(
                                "Exclusão física abortada (fail-closed): não foi possível confirmar ref_count no banco."
                            ) from exc
                    else:
                        if fobj.ref_count < 1:
                            raise RuntimeError(
                                "Exclusão física abortada (fail-closed): ref_count inválido no registro de arquivo."
                            )
                        # Atualiza file_object e remove versão de forma consistente em memória
                        if ver_id in self.versions:
                            fobj.ref_count -= 1
                            if fobj.ref_count == 0:
                                fobj.quarantine_status = QuarantineStatus.PENDING_DELETE
                            self.file_objects_by_id[fobj.id] = fobj
                            self.versions.pop(ver_id, None)
                else:
                    self.versions.pop(ver_id, None)

            # Remove metadado do documento antes de executar a fila durável de unlink físico
            self.documents.pop(document_id, None)
            self.cleanup_pending_unlinks()

            self.audit.record(
                action="documents.purge",
                resource_type="document",
                resource_id=document_id,
                outcome="success",
                actor_id=actor_id,
            )

    def diagnose_integrity(self) -> Dict[str, Any]:
        """Diagnóstico administrativo somente leitura das invariantes de bibliotecas, diretórios, documentos e arquivos."""
        folders_without_library: List[str] = []
        folders_invalid_parent: List[str] = []
        folders_circular: List[str] = []
        for fid, folder in list(self.folders.items()):
            lib = self.libraries.get(folder.library_id)
            if not lib or lib.deleted_at is not None:
                folders_without_library.append(fid)
                continue
            cursor = folder.parent_id
            visited: Set[str] = {fid}
            while cursor:
                if cursor in visited:
                    folders_circular.append(fid)
                    break
                visited.add(cursor)
                parent = self.folders.get(cursor)
                if not parent or parent.deleted_at is not None or parent.library_id != folder.library_id:
                    folders_invalid_parent.append(fid)
                    break
                cursor = parent.parent_id

        docs_without_library: List[str] = []
        docs_missing_folder: List[str] = []
        docs_folder_lib_mismatch: List[str] = []
        for did, doc in list(self.documents.items()):
            lib = self.libraries.get(doc.library_id)
            if not lib or lib.deleted_at is not None:
                docs_without_library.append(did)
                continue
            if doc.folder_id:
                doc_folder = self.folders.get(doc.folder_id)
                if not doc_folder or doc_folder.deleted_at is not None:
                    docs_missing_folder.append(did)
                elif doc_folder.library_id != doc.library_id:
                    docs_folder_lib_mismatch.append(did)

        orphan_versions: List[str] = []
        missing_file_objects: List[str] = []
        ref_counts: Dict[str, int] = {}
        for vid, ver in list(self.versions.items()):
            if ver.document_id not in self.documents:
                orphan_versions.append(vid)
            if ver.file_object_id not in self.file_objects_by_id:
                missing_file_objects.append(ver.file_object_id)
            else:
                ref_counts[ver.file_object_id] = ref_counts.get(ver.file_object_id, 0) + 1

        ref_count_mismatches: List[Dict[str, Any]] = []
        for fobj_id, fobj in list(self.file_objects_by_id.items()):
            expected = ref_counts.get(fobj_id, 0)
            if fobj.ref_count != expected:
                ref_count_mismatches.append(
                    {"file_object_id": fobj_id, "recorded_ref_count": fobj.ref_count, "actual_refs": expected}
                )

        issues_total = (
            len(folders_without_library)
            + len(folders_invalid_parent)
            + len(folders_circular)
            + len(docs_without_library)
            + len(docs_missing_folder)
            + len(docs_folder_lib_mismatch)
            + len(orphan_versions)
            + len(missing_file_objects)
            + len(ref_count_mismatches)
        )
        return {
            "healthy": issues_total == 0,
            "issues_total": issues_total,
            "folders_without_library": sorted(folders_without_library),
            "folders_invalid_parent_or_mismatch": sorted(folders_invalid_parent),
            "folders_circular_chain": sorted(folders_circular),
            "documents_without_library": sorted(docs_without_library),
            "documents_missing_folder": sorted(docs_missing_folder),
            "documents_folder_library_mismatch": sorted(docs_folder_lib_mismatch),
            "orphan_versions": sorted(orphan_versions),
            "missing_file_objects": sorted(set(missing_file_objects)),
            "file_ref_count_mismatches": ref_count_mismatches,
        }

    def authorized_document_ids(
        self,
        *,
        user_id: str,
        library_ids: Optional[List[str]] = None,
        folder_id: Optional[str] = None,
        include_subfolders: bool = True,
        document_ids: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        require_indexable: bool = True,
        token_scopes: Optional[Set[str]] = None,
    ) -> List[str]:
        """Resolve no backend a lista exata de documentos legíveis e não-excluídos pelo usuário."""
        allowed_folders: Optional[Set[str]] = None
        if folder_id:
            allowed_folders = {folder_id}
            if include_subfolders:
                added = True
                while added:
                    added = False
                    for fid, f in self.folders.items():
                        if f.parent_id in allowed_folders and fid not in allowed_folders:
                            allowed_folders.add(fid)
                            added = True

        result: List[str] = []
        lib_filter = set(library_ids) if library_ids else None
        doc_filter = set(document_ids) if document_ids else None
        tag_filter = set(tags) if tags else None

        for doc_id, doc in list(self.documents.items()):
            if doc.deleted_at is not None or doc.status == DocumentStatus.PENDING_DELETE:
                continue
            if doc.quarantine_status != QuarantineStatus.APPROVED:
                continue
            if doc.status == DocumentStatus.QUARANTINED:
                continue
            if lib_filter is not None and doc.library_id not in lib_filter:
                continue
            if allowed_folders is not None and doc.folder_id not in allowed_folders:
                continue
            if doc_filter is not None and doc_id not in doc_filter:
                continue
            if tag_filter is not None and not tag_filter.issubset(set(doc.tags)):
                continue

            try:
                node = self.document_node(doc_id)
                if require_indexable and not self.effective_privacy_policy(doc_id).indexing_allowed:
                    continue
            except (KeyError, ValueError) as exc:
                self.audit.record(
                    action="integrity.inconsistent_record",
                    resource_type="document",
                    resource_id=doc_id,
                    outcome="denied",
                    actor_id=user_id,
                    reason=str(exc),
                )
                continue

            if self.pdp.evaluate(
                user_id,
                PermissionCatalog.DOCUMENTS_READ,
                node,
                token_scopes=token_scopes,
            ).allowed:
                result.append(doc_id)
        return result
