"""Módulo Vault: Armazenamento seguro, Quarentena/ClamAV, Bibliotecas, Versões e Lixeira."""

from open_notebook.vault.library import (
    DeletionTombstone,
    Document,
    DocumentStatus,
    DocumentVersion,
    Folder,
    Library,
    LibraryKind,
    LibraryService,
    PrivacyPolicy,
)
from open_notebook.vault.quarantine import (
    ALLOWED_EXTENSIONS,
    ClamAVClient,
    ClamAVScanError,
    QuarantinePipeline,
    QuarantineSecurityError,
    QuarantineStatus,
    ScanVerdict,
)
from open_notebook.vault.storage import (
    DiskStatus,
    IntegrityMismatchError,
    StorageQuotaError,
    StoredFileMetadata,
    UploadIncompleteError,
    UploadLimitExceededError,
    VaultStorage,
)

__all__ = [
    "ALLOWED_EXTENSIONS",
    "ClamAVClient",
    "ClamAVScanError",
    "DeletionTombstone",
    "DiskStatus",
    "Document",
    "DocumentStatus",
    "DocumentVersion",
    "Folder",
    "IntegrityMismatchError",
    "Library",
    "LibraryKind",
    "LibraryService",
    "PrivacyPolicy",
    "QuarantinePipeline",
    "QuarantineSecurityError",
    "QuarantineStatus",
    "ScanVerdict",
    "StorageQuotaError",
    "StoredFileMetadata",
    "UploadIncompleteError",
    "UploadLimitExceededError",
    "VaultStorage",
]
