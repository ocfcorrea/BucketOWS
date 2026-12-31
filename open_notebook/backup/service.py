"""Coordenação de Backup 3-2-1, Manifestos SHA-256 e Restauração Segura (Módulo L)."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar, Dict, List, Literal, MutableMapping, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.auth.service import AuthService
from open_notebook.database.state_store import (
    PersistentModelList,
    PersistentModelMap,
    SurrealBackend,
    SurrealTransactionError,
    to_record_id,
)
from open_notebook.security.audit import AuditLogger
from open_notebook.vault.library import DeletionTombstone, LibraryService


class BackupNotQuiescedError(RuntimeError):
    """Backup consistente recusado: quiescência efetiva não comprovada."""


class BackupManifest(BaseModel):
    backup_id: str = Field(default_factory=lambda: f"backup_record:{uuid4().hex}")
    snapshot_id: str = ""
    status: str = "completed"
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    app_version: str = "1.0.0-bucketows"
    schema_version: int = 40
    key_id: str = "k1"
    database_dump_sha256: str
    file_hashes: Dict[str, str] = Field(default_factory=dict)
    document_count: int = 0
    user_count: int = 0
    encrypted: bool = True
    consistent: bool = False
    quiesce_coordinated: bool = False
    quiesce_fencing_token: Optional[int] = None
    restore_epoch: int = 1
    manifest_sha256: str = ""

    @property
    def id(self) -> str:
        return self.backup_id

    #: Versão 1: payload histórico (schema <= 38) sem os campos de quiescência/epoch.
    #: Versão 2: schema >= 39 inclui consistent/quiesce_*/restore_epoch no hash.
    MANIFEST_HASH_LEGACY: ClassVar[int] = 1
    MANIFEST_HASH_CURRENT: ClassVar[int] = 2
    LEGACY_SCHEMA_MAX: ClassVar[int] = 38
    LEGACY_EXCLUDED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "consistent",
            "quiesce_coordinated",
            "quiesce_fencing_token",
            "restore_epoch",
        }
    )

    def manifest_canonicalization_version(self) -> int:
        """Mantém o payload histórico exato para manifestos anteriores ao schema 39."""
        try:
            schema_version = int(self.schema_version or 0)
        except (TypeError, ValueError):
            schema_version = 0
        if schema_version <= self.LEGACY_SCHEMA_MAX:
            return self.MANIFEST_HASH_LEGACY
        return self.MANIFEST_HASH_CURRENT

    def compute_manifest_hash(self, *, version: Optional[int] = None) -> str:
        canonical_version = (
            self.manifest_canonicalization_version() if version is None else int(version)
        )
        exclude = {"manifest_sha256", "snapshot_id", "status"}
        if canonical_version == self.MANIFEST_HASH_LEGACY:
            exclude |= set(self.LEGACY_EXCLUDED_FIELDS)
        payload = self.model_dump(exclude=exclude)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class RestoreExecution(BaseModel):
    id: str = Field(default_factory=lambda: f"restore_execution:{uuid4().hex}")
    backup_id: str
    status: Literal["verified_isolated", "promoted", "failed"]
    sessions_invalidated: int = 0
    tombstones_reapplied: int = 0
    integrity_ok: bool = False
    restore_epoch: int = 1
    previous_restore_epoch: Optional[int] = None
    maintenance_state: str = "normal"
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

    def _verified_quiesce_state(self) -> Dict[str, object]:
        """Confirma trava de backup ativa + ausência de writers/jobs e operações físicas do Vault."""
        if self.backend is None:
            if (
                self.library_service is not None
                and self.library_service.inflight_physical_ops_count() > 0
            ):
                raise BackupNotQuiescedError(
                    "Backup recusado: há operação(ões) física(s) do Vault em andamento."
                )
            return {"verified": True, "fencing_token": None, "restore_epoch": 1}
        row = self.backend.get_by_id("backup_lock:singleton", table="backup_lock")
        if not row:
            raise BackupNotQuiescedError(
                "Backup consistente requer trava de quiesce ativa (backup_lock ausente)."
            )
        state = str(row.get("lock_state") or "released")
        expires_raw = row.get("expires_at")
        if state not in ("active", "pending") or not expires_raw:
            raise BackupNotQuiescedError(
                "Backup consistente requer quiesce ativo e não expirado."
            )
        expires = (
            expires_raw
            if isinstance(expires_raw, datetime)
            else datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
        )
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc):
            raise BackupNotQuiescedError("Trava de quiesce expirada; backup recusado.")
        running = self.backend.query(
            "SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL;"
        )
        running_count = int(running[0].get("total") or 0) if running and isinstance(running[0], dict) else 0
        if running_count > 0:
            raise BackupNotQuiescedError(
                f"Backup recusado: {running_count} job(s) em execução durante a janela de quiesce."
            )
        vault_ops_rows = self.backend.query(
            """
            RETURN {
                file_object_deleting: (
                    SELECT count() AS total FROM file_object
                    WHERE quarantine_status = 'deleting'
                      AND delete_claim_token != NONE
                      AND delete_claim_expires_at != NONE
                      AND delete_claim_expires_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                physical_unlink_inflight: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'physical_unlink_inflight'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                replaced_original_deleting: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'replaced_original_deleting'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                prepared_original_deleting: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'prepared_original_deleting'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                prepared_original_publishing: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'prepared_original_active'
                      AND lease_until != NONE
                      AND lease_until > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                rag_index_cleaning: (
                    SELECT count() AS total FROM system_state
                    WHERE state = 'rag_index_cleaning'
                      AND owner != NONE
                      AND finished_at != NONE
                      AND finished_at > time::now()
                    GROUP ALL
                )[0].total ?? 0,
                expired_rag_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'rag_index_cleaning'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                ),
                expired_prep_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'prepared_original_deleting'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                ),
                pending_prep_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'prepared_original_pending_unlink'
                       OR (
                           state = 'prepared_original_active'
                           AND lease_until != NONE
                           AND lease_until <= time::now()
                       )
                ),
                expired_phys_unlink_keys: (
                    SELECT VALUE (details.os_lock_key ?? key) FROM system_state
                    WHERE state = 'physical_unlink_inflight'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                ),
                expired_repdel_keys: (
                    SELECT VALUE key FROM system_state
                    WHERE state = 'replaced_original_deleting'
                      AND owner != NONE
                      AND (finished_at == NONE OR finished_at <= time::now())
                )
            };
            """
        )
        if not vault_ops_rows or not isinstance(vault_ops_rows[0], dict):
            raise BackupNotQuiescedError(
                "Backup recusado: falha ao consultar operações físicas do Vault em andamento (fail-closed)."
            )
        from open_notebook.vault.library import finalize_vault_inflight_ops_counts

        storage = getattr(self.library_service, "storage", None)
        local_inflight = (
            self.library_service.inflight_physical_ops_count()
            if self.library_service is not None
            else 0
        )
        vo_counts = finalize_vault_inflight_ops_counts(
            vault_ops_rows[0],
            storage=storage,
            local_inflight=local_inflight,
            fail_closed_error_cls=BackupNotQuiescedError,
            include_totals=False,
        )
        vo_total = max(sum(vo_counts.values()), local_inflight)
        if vo_total > 0:
            vo_counts["local_inflight_ops"] = local_inflight
            raise BackupNotQuiescedError(
                f"Backup recusado: {vo_total} operação(ões) física(s) do Vault em andamento "
                f"durante a janela de quiesce ({vo_counts})."
            )
        runtime = self.backend.get_by_id("system_state:runtime", table="system_state")
        if not runtime:
            raise BackupNotQuiescedError(
                "Backup recusado: autoridade operacional runtime ausente (fail-closed)."
            )
        try:
            return {
                "verified": True,
                "fencing_token": int(row.get("fencing_token") or 0),
                "restore_epoch": int(runtime.get("restore_epoch") or 1),
            }
        except (TypeError, ValueError) as exc:
            raise BackupNotQuiescedError("Metadados de quiesce/runtime inválidos.") from exc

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

        quiesce = self._verified_quiesce_state()
        if not quiesce.get("verified"):
            raise BackupNotQuiescedError("Quiescência não comprovada; manifesto não será consistente.")
        raw_fence = quiesce.get("fencing_token")
        raw_epoch = quiesce.get("restore_epoch")
        manifest = BackupManifest(
            database_dump_sha256=db_sha,
            file_hashes=file_hashes,
            document_count=len(self.library_service.documents),
            user_count=len(self.auth_service.users),
            consistent=bool(quiesce.get("verified")),
            quiesce_coordinated=bool(quiesce.get("verified")),
            quiesce_fencing_token=int(raw_fence) if isinstance(raw_fence, int) else None,
            restore_epoch=int(raw_epoch) if isinstance(raw_epoch, int) else 1,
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
            details={
                "files": len(file_hashes),
                "docs": manifest.document_count,
                "consistent": manifest.consistent,
                "quiesce_coordinated": manifest.quiesce_coordinated,
            },
        )
        return manifest

    def verify_manifest(self, manifest: BackupManifest, restored_root: Optional[Path] = None) -> bool:
        # Verifica somente pela canonicalização canônica da versão do próprio manifesto,
        # nunca recalculando hashes históricos com os campos novos do schema 39+.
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

        now = datetime.now(timezone.utc)
        restore_epoch = 1
        previous_epoch: Optional[int] = None
        maintenance_state = "normal"
        invalidated = 0
        reapplied = 0
        if self.backend is not None:
            operation_id = f"restore:{uuid4().hex[:12]}"
            tomb_ids = [
                to_record_id("document", tomb.target_id)
                for tomb in tombstones
                if tomb.target_type == "document"
            ]
            delete_stmt = (
                "LET $removed_docs = (DELETE FROM document WHERE id IN $tomb_ids RETURN BEFORE);"
                if tomb_ids
                else "LET $removed_docs = [];"
            )
            tx_sql = f"""
BEGIN TRANSACTION;
LET $rt = (SELECT restore_epoch, operation_revision FROM system_state:runtime LIMIT 1);
IF array::len($rt) != 1 {{ THROW "RESTORE_AUTHORITY_UNAVAILABLE"; }};
LET $prev_epoch = ($rt[0].restore_epoch ?? 1);
LET $new_epoch = $prev_epoch + 1;
{delete_stmt}
UPSERT system_state:runtime SET key = 'runtime', state = 'normal',
    restore_epoch = $new_epoch,
    operation_revision = (($rt[0].operation_revision ?? 0) + 1),
    version = (version ?? 0) + 1,
    updated_at = time::now();
UPSERT system_state:maintenance SET key = 'maintenance', state = 'maintenance',
    details = {{ reason: 'restore_validation_required', operation_id: $op_id, operation_type: 'restore',
                 previous_restore_epoch: $prev_epoch, restore_epoch: $new_epoch }},
    updated_at = time::now(), version = (version ?? 0) + 1;
UPSERT system_state:policy SET key = 'policy', state = 'normal',
    version = (version ?? 0) + 1, updated_at = time::now();
UPSERT system_setting:permission_epoch SET key = 'permission_epoch',
    int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();
LET $revoked = (UPDATE user_session SET revoked = true, revoked_reason = 'backup_restore'
    WHERE revoked = false RETURN BEFORE);
COMMIT TRANSACTION;
RETURN {{restore_epoch: $new_epoch, previous_restore_epoch: $prev_epoch,
         revoked_sessions: array::len($revoked), tombstones_reapplied: array::len($removed_docs)}};
"""
            try:
                result = self.backend.run_transaction(
                    tx_sql,
                    {"op_id": operation_id, "tomb_ids": tomb_ids},
                )
            except SurrealTransactionError as exc:
                raise BackupNotQuiescedError(
                    f"Falha na transação de endurecimento pós-restore: {exc}"
                ) from exc
            payload = result[0] if result and isinstance(result[0], dict) else {}
            restore_epoch = int(payload.get("restore_epoch") or 1)
            prev_raw = payload.get("previous_restore_epoch")
            previous_epoch = int(prev_raw) if isinstance(prev_raw, int) else None
            invalidated = int(payload.get("revoked_sessions") or 0)
            reapplied = int(payload.get("tombstones_reapplied") or 0)
            maintenance_state = "maintenance"
        else:
            # Memória: preserva o contrato de invalidação/reaplicação sem banco persistente.
            for uid in list(self.auth_service.users.keys()):
                invalidated += self.auth_service.revoke_all_user_sessions(
                    uid, reason="backup_restore", actor_id=actor_id
                )
            previous_epoch = restore_epoch
            restore_epoch += 1
            for tomb in tombstones:
                if tomb.target_type == "document" and tomb.target_id in self.library_service.documents:
                    self.library_service.documents.pop(tomb.target_id, None)
                    reapplied += 1

        if isolated_test:
            self.last_tested_restore_at = now
        exec_rec = RestoreExecution(
            backup_id=backup_id,
            status="verified_isolated" if isolated_test else "promoted",
            sessions_invalidated=invalidated,
            tombstones_reapplied=reapplied,
            integrity_ok=True,
            restore_epoch=restore_epoch,
            previous_restore_epoch=previous_epoch,
            maintenance_state=maintenance_state,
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
        unquiesced_manifest_count = 0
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
                    raw_quiesce = data.get("quiesce_coordinated")
                    quiesce_ok = raw_quiesce is not False
                    # FIX-05/FINAL-02 (fail-closed): manifesto sem confirmação Restic explícita
                    # ou com quiesce_coordinated=false não é classificado como consistente.
                    unverified_legacy = raw_confirmed is None
                    if raw_quiesce is False:
                        unquiesced_manifest_count += 1
                    snapshot_confirmed = consistent and quiesce_ok and (raw_confirmed is True)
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
                            "consistency_guaranteed": snapshot_confirmed,
                            "unquiesced": raw_quiesce is False,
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
            "unquiesced_manifest_count": unquiesced_manifest_count,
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
