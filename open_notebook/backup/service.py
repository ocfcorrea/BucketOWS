"""Coordenação de Backup 3-2-1, Manifestos SHA-256 e Restauração Segura (Módulo L)."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Literal, MutableMapping, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.auth.service import AuthService
from open_notebook.database.state_store import (
    PersistentModelList,
    PersistentModelMap,
    SurrealBackend,
)
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import DeletionTombstone, LibraryService


class BackupManifest(BaseModel):
    backup_id: str = Field(default_factory=lambda: f"backup_record:{uuid4().hex}")
    snapshot_id: str = ""
    status: str = "completed"
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    app_version: str = "1.0.0-bucketows"
    schema_version: int = 36
    key_id: str = "k1"
    database_dump_sha256: str
    file_hashes: Dict[str, str] = Field(default_factory=dict)
    document_count: int = 0
    user_count: int = 0
    encrypted: bool = True
    manifest_sha256: str = ""

    @property
    def id(self) -> str:
        return self.backup_id

    def compute_manifest_hash(self) -> str:
        payload = self.model_dump(exclude={"manifest_sha256", "snapshot_id", "status"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class RestoreExecution(BaseModel):
    id: str = Field(default_factory=lambda: f"restore_execution:{uuid4().hex}")
    backup_id: str
    status: Literal["verified_isolated", "promoted", "failed"]
    sessions_invalidated: int = 0
    tombstones_reapplied: int = 0
    integrity_ok: bool = False
    executed_by: str
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class BackupService:
    """Gerencia criação de manifestos consistentes, verificação e pós-restauração segura."""

    def __init__(
        self,
        *,
        library_service: LibraryService,
        auth_service: AuthService,
        audit: AuditLogger,
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        self.library_service = library_service
        self.auth_service = auth_service
        self.audit = audit
        self.backend = backend
        self.manifests: MutableMapping[str, BackupManifest] = PersistentModelMap(
            table="backup_record",
            model_cls=BackupManifest,
            backend=backend,
            key_extractor=lambda b: b.backup_id,
            id_extractor=lambda b: b.backup_id,
        )
        self.restores: PersistentModelList[RestoreExecution] = PersistentModelList(
            table="restore_execution",
            model_cls=RestoreExecution,
            backend=backend,
            order_by="executed_at",
        )
        self.last_tested_restore_at: Optional[datetime] = None

    def create_consistent_manifest(
        self,
        *,
        actor_id: str,
        database_snapshot_bytes: bytes,
    ) -> BackupManifest:
        db_sha = hashlib.sha256(database_snapshot_bytes).hexdigest()
        file_hashes: Dict[str, str] = {}
        for fobj in self.library_service.file_objects_by_id.values():
            self.library_service.storage.verify_original_integrity(fobj.storage_key, fobj.sha256)
            file_hashes[fobj.storage_key] = fobj.sha256

        manifest = BackupManifest(
            database_dump_sha256=db_sha,
            file_hashes=file_hashes,
            document_count=len(self.library_service.documents),
            user_count=len(self.auth_service.users),
        )
        manifest.snapshot_id = manifest.backup_id
        manifest.manifest_sha256 = manifest.compute_manifest_hash()
        self.manifests[manifest.backup_id] = manifest
        self.audit.record(
            action="backup.manifest.create",
            resource_type="backup",
            resource_id=manifest.backup_id,
            outcome="success",
            actor_id=actor_id,
            details={"files": len(file_hashes), "docs": manifest.document_count},
        )
        return manifest

    def verify_manifest(self, manifest: BackupManifest, restored_root: Optional[Path] = None) -> bool:
        if manifest.manifest_sha256 != manifest.compute_manifest_hash():
            return False
        if restored_root is not None:
            for rel_key, expected_sha in manifest.file_hashes.items():
                candidate = (restored_root / rel_key).resolve()
                if not candidate.exists():
                    return False
                digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
                if digest != expected_sha:
                    return False
        return True

    def execute_post_restore_hardening(
        self,
        *,
        actor_id: str,
        backup_id: str,
        manifest: BackupManifest,
        tombstones: List[DeletionTombstone],
        isolated_test: bool = True,
    ) -> RestoreExecution:
        """Valida integridade, invalida sessões restauradas e reaplica tombstones (Seção 77 & 80)."""
        ok = self.verify_manifest(manifest)
        if not ok:
            exec_rec = RestoreExecution(
                backup_id=backup_id,
                status="failed",
                integrity_ok=False,
                executed_by=actor_id,
            )
            self.restores.append(exec_rec)
            raise ValueError("Falha na verificação de integridade do manifesto de backup.")

        # Invalida todas as sessões restauradas para evitar reutilização pós-rollback
        invalidated = 0
        for uid in list(self.auth_service.users.keys()):
            invalidated += self.auth_service.revoke_all_user_sessions(
                uid, reason="backup_restore", actor_id=actor_id
            )

        # Reaplica exclusões definitivas registradas após o snapshot
        reapplied = 0
        for tomb in tombstones:
            if tomb.target_type == "document" and tomb.target_id in self.library_service.documents:
                self.library_service.documents.pop(tomb.target_id, None)
                reapplied += 1

        now = datetime.now(timezone.utc)
        if isolated_test:
            self.last_tested_restore_at = now
        exec_rec = RestoreExecution(
            backup_id=backup_id,
            status="verified_isolated" if isolated_test else "promoted",
            sessions_invalidated=invalidated,
            tombstones_reapplied=reapplied,
            integrity_ok=True,
            executed_by=actor_id,
            executed_at=now,
        )
        self.restores.append(exec_rec)
        self.audit.record(
            action="backup.restore",
            resource_type="backup",
            resource_id=backup_id,
            outcome="success",
            actor_id=actor_id,
            details={
                "isolated_test": isolated_test,
                "sessions_invalidated": invalidated,
                "tombstones_reapplied": reapplied,
            },
        )
        return exec_rec

    def evaluate_backup_health(
        self,
        *,
        manifests_dir: Optional[Path] = None,
        max_age_hours: int = 36,
    ) -> Dict[str, object]:
        """Avalia frescor de snapshots Restic confirmados em disco (fail-closed contra manifestos sem confirmação)."""
        resolved_dir = manifests_dir or Path(
            os.environ.get("BACKUP_MANIFESTS_DIR", "/backup/manifests")
        )
        disk_manifests: List[Dict[str, object]] = []
        latest_confirmed_ts: Optional[datetime] = None
        latest_integrity_verified_at: Optional[datetime] = None
        latest_restore_tested_at: Optional[datetime] = self.last_tested_restore_at
        latest_attempt_status: Optional[str] = None
        latest_attempt_at: Optional[str] = None
        latest_attempt_failed = False
        repository_available: Optional[bool] = None
        unverified_legacy_count = 0
        confirmed_snapshot_count = 0
        integrity_verified_count = 0

        def _parse_stamp(stamp_str: str) -> Optional[datetime]:
            if not stamp_str:
                return None
            if stamp_str.endswith("Z") and "T" in stamp_str and "-" not in stamp_str:
                return datetime.strptime(stamp_str, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            dt = datetime.fromisoformat(stamp_str.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

        if resolved_dir.exists() and resolved_dir.is_dir():
            status_file = resolved_dir / ".backup_status.json"
            if status_file.exists():
                try:
                    st_data = json.loads(status_file.read_text(encoding="utf-8"))
                    latest_attempt_status = str(st_data.get("stage") or st_data.get("status") or "")
                    latest_attempt_at = str(st_data.get("timestamp_utc") or "")
                    st_status = str(st_data.get("status") or "").lower()
                    latest_attempt_failed = st_status == "failed" or latest_attempt_status.startswith("failed")
                    if latest_attempt_status == "repository_unavailable":
                        repository_available = False
                    elif st_status == "success":
                        repository_available = True
                except Exception:
                    pass
            for mf in sorted(resolved_dir.glob("manifest-*.json")):
                try:
                    data = json.loads(mf.read_text(encoding="utf-8"))
                    stamp_str = str(data.get("timestamp_utc") or "")
                    dt = _parse_stamp(stamp_str)
                    consistent = bool(data.get("consistent"))
                    raw_confirmed = data.get("restic_snapshot_confirmed")
                    # FIX-05 (fail-closed): manifesto antigo sem `restic_snapshot_confirmed` explícito
                    # NÃO é tratado como confirmado até verificação real pelo serviço de backup.
                    unverified_legacy = raw_confirmed is None
                    snapshot_confirmed = consistent and (raw_confirmed is True)
                    integrity_verified = snapshot_confirmed and bool(data.get("integrity_verified"))
                    restore_tested = snapshot_confirmed and bool(data.get("restore_tested"))
                    if unverified_legacy:
                        unverified_legacy_count += 1
                    if snapshot_confirmed:
                        confirmed_snapshot_count += 1
                    if integrity_verified:
                        integrity_verified_count += 1

                    raw_stage = str(data.get("stage") or "").strip()
                    if not raw_stage:
                        if restore_tested:
                            stage = "restore_tested"
                        elif integrity_verified:
                            stage = "integrity_verified"
                        elif snapshot_confirmed:
                            stage = "snapshot_confirmed"
                        elif unverified_legacy:
                            stage = "manifest_created_unconfirmed"
                        else:
                            stage = "manifest_created"
                    else:
                        stage = raw_stage

                    if dt is not None and snapshot_confirmed:
                        if latest_confirmed_ts is None or dt > latest_confirmed_ts:
                            latest_confirmed_ts = dt
                        if integrity_verified and (
                            latest_integrity_verified_at is None or dt > latest_integrity_verified_at
                        ):
                            latest_integrity_verified_at = dt
                        if restore_tested and (
                            latest_restore_tested_at is None or dt > latest_restore_tested_at
                        ):
                            latest_restore_tested_at = dt
                    disk_manifests.append(
                        {
                            "file": mf.name,
                            "timestamp_utc": stamp_str,
                            "stage": stage,
                            "consistent": consistent,
                            "restic_snapshot_confirmed": snapshot_confirmed,
                            "restic_snapshot_id": data.get("restic_snapshot_id"),
                            "unverified_legacy_manifest": unverified_legacy,
                            "integrity_verified": integrity_verified,
                            "restore_tested": restore_tested,
                            "quiesce_coordinated": bool(data.get("quiesce_coordinated")),
                            "vault_originals_count": int(data.get("vault_originals_count") or 0),
                        }
                    )
                except Exception:
                    continue

        backup_enabled = os.environ.get("BACKUP_ENABLED", "false").strip().lower() == "true"
        stale = False
        if backup_enabled:
            if latest_confirmed_ts is None:
                stale = True
            else:
                age_hours = (datetime.now(timezone.utc) - latest_confirmed_ts).total_seconds() / 3600.0
                stale = age_hours > max(1, max_age_hours)

        return {
            "backup_enabled": backup_enabled,
            "manifests_dir": str(resolved_dir),
            "disk_manifest_count": len(disk_manifests),
            "confirmed_snapshot_count": confirmed_snapshot_count,
            "integrity_verified_count": integrity_verified_count,
            "unverified_legacy_count": unverified_legacy_count,
            "latest_disk_manifest": disk_manifests[-1] if disk_manifests else None,
            "latest_backup_at": latest_confirmed_ts.isoformat() if latest_confirmed_ts else None,
            "latest_snapshot_confirmed_at": (
                latest_confirmed_ts.isoformat() if latest_confirmed_ts else None
            ),
            "latest_integrity_verified_at": (
                latest_integrity_verified_at.isoformat() if latest_integrity_verified_at else None
            ),
            "last_tested_restore_at": (
                latest_restore_tested_at.isoformat() if latest_restore_tested_at else None
            ),
            "latest_attempt_status": latest_attempt_status,
            "latest_attempt_at": latest_attempt_at,
            "latest_attempt_failed": latest_attempt_failed,
            "repository_available": repository_available,
            "backup_stale": stale,
            "max_age_hours": max_age_hours,
        }
