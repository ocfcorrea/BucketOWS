"""Serviço de Bibliotecas, Diretórios, Documentos, Versões, Classificação e Lixeira."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import List, Literal, MutableMapping, Optional, Set, Tuple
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

    def _require(self, user_id: str, permission: str, node: Optional[ResourceNode] = None) -> None:
        decision = self.pdp.evaluate(user_id, permission, node)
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
        lib = self.libraries[library_id]
        return ResourceNode(
            scope_type=ScopeType.LIBRARY,
            scope_id=lib.id,
            inherit_permissions=True,
            owner_id=lib.owner_id,
            is_private_library=(lib.kind == LibraryKind.PRIVATE),
            ancestors=[],
        )

    def folder_node(self, folder_id: str) -> ResourceNode:
        folder = self.folders[folder_id]
        lib = self.libraries[folder.library_id]
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        cursor = folder.parent_id
        visited: Set[str] = {folder.id}
        while cursor:
            if cursor in visited:
                break
            visited.add(cursor)
            parent = self.folders[cursor]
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
        doc = self.documents[document_id]
        lib = self.libraries[doc.library_id]
        ancestors: List[Tuple[ScopeType, str, bool]] = []
        if doc.folder_id and doc.folder_id in self.folders:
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
        if library_id not in self.libraries:
            raise KeyError("Biblioteca não encontrada.")
        target_node = (
            self.folder_node(parent_id) if parent_id else self.library_node(library_id)
        )
        self._require(actor_id, PermissionCatalog.FOLDERS_CREATE, target_node)
        if parent_id and self.folders[parent_id].library_id != library_id:
            raise ValueError("Diretório pai pertence a outra biblioteca.")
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

    def upload_document(
        self,
        *,
        actor_id: str,
        library_id: str,
        filename: str,
        content: bytes,
        title: Optional[str] = None,
        folder_id: Optional[str] = None,
        classification: Optional[DataClassification] = None,
        tags: Optional[List[str]] = None,
        existing_document_id: Optional[str] = None,
    ) -> Tuple[Document, ScanVerdict]:
        if library_id not in self.libraries:
            raise KeyError("Biblioteca não encontrada.")
        target_node = (
            self.folder_node(folder_id) if folder_id else self.library_node(library_id)
        )
        self._require(actor_id, PermissionCatalog.DOCUMENTS_UPLOAD, target_node)

        q_path, sha256 = self.storage.write_quarantine_atomic(content)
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
                size_bytes=len(content),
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
            size_bytes=len(content),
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

    def read_document_bytes(self, *, actor_id: str, document_id: str, for_download: bool = False) -> Tuple[bytes, Document]:
        if document_id not in self.documents:
            raise KeyError("Documento não encontrado.")
        doc = self.documents[document_id]
        if doc.deleted_at is not None or doc.status == DocumentStatus.QUARANTINED:
            raise PermissionError("Documento indisponível (em quarentena ou na lixeira).")

        perm = PermissionCatalog.DOCUMENTS_DOWNLOAD if for_download else PermissionCatalog.DOCUMENTS_PREVIEW
        self._require(actor_id, perm, self.document_node(document_id))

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
        doc = self.documents[document_id]
        src_node = self.document_node(document_id)
        self._require(actor_id, PermissionCatalog.DOCUMENTS_MOVE, src_node)
        dst_node = (
            self.folder_node(target_folder_id)
            if target_folder_id
            else self.library_node(target_library_id)
        )
        self._require(actor_id, PermissionCatalog.DOCUMENTS_UPLOAD, dst_node)

        if all_user_ids:
            impact = self.pdp.simulate_move_impact(
                user_ids=all_user_ids, source_node=src_node, destination_node=dst_node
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
        doc = self.documents[document_id]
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

    def purge_document(self, *, actor_id: str, document_id: str, confirmed: bool = False) -> None:
        if not confirmed:
            raise ValueError("Exclusão definitiva exige confirmação explícita.")
        doc = self.documents[document_id]
        self._require(actor_id, PermissionCatalog.DOCUMENTS_PURGE, self.document_node(document_id))

        for ver_id in list(doc.version_ids):
            ver = self.versions.pop(ver_id, None)
            if not ver:
                continue
            fobj = self.file_objects_by_id.get(ver.file_object_id)
            if fobj:
                if self.backend is not None:
                    from open_notebook.database.state_store import to_record_id

                    rows = self.backend.query(
                        "UPDATE $rid SET ref_count -= 1 RETURN AFTER;",
                        {"rid": to_record_id("file_object", fobj.id)},
                    )
                    new_rc = int(rows[0].get("ref_count", 0)) if rows else 0
                else:
                    fobj.ref_count -= 1
                    new_rc = fobj.ref_count
                if new_rc <= 0:
                    self.storage.delete_original_if_unreferenced(fobj.storage_key, new_rc)
                    self.file_objects_by_id.pop(fobj.id, None)
                    if self.backend is None:
                        self.file_objects_by_sha.pop(fobj.sha256, None)
                elif self.backend is None:
                    self.file_objects_by_id[fobj.id] = fobj

        self.documents.pop(document_id, None)
        self.tombstones.append(
            DeletionTombstone(
                target_type="document", target_id=document_id, deleted_by=actor_id
            )
        )
        self.audit.record(
            action="documents.purge",
            resource_type="document",
            resource_id=document_id,
            outcome="success",
            actor_id=actor_id,
        )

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

        for doc_id, doc in self.documents.items():
            if doc.deleted_at is not None:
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
            if require_indexable and not self.effective_privacy_policy(doc_id).indexing_allowed:
                continue

            node = self.document_node(doc_id)
            if self.pdp.evaluate(user_id, PermissionCatalog.DOCUMENTS_READ, node).allowed:
                result.append(doc_id)
        return result
