"""Estresse direcionado CR37-REMEDIATION-03 (opt-in `BUCKETOWS_RUN_STRESS=1`).

Executa em SurrealDB v2.7.0 real (Memory/RocksDB):
1. Reservas concorrentes do mesmo SHA-256 em 4 clientes independentes por rodada;
2. Lease expirado com tentativa tardia de persistência concorrente à reconciliação,
   garantindo que nenhum documento/versão referencie bytes removidos.
"""

from __future__ import annotations

import hashlib
import os
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.vault.library import (
    Document,
    DocumentStatus,
    DocumentVersion,
    LibraryKind,
    QuarantineStatus,
    UploadLeaseLostError,
)

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_URL = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
INT_PASSWORD = "int_root_password_change"
_RUN_STRESS = os.environ.get("BUCKETOWS_RUN_STRESS") == "1"


def _reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _RUN_STRESS or not _reachable(),
    reason="Defina BUCKETOWS_RUN_STRESS=1 com SurrealDB ativo na porta 18000.",
)


def _env(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_URL)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SURREAL_AUTH_SCOPE", "root")
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-cr3703-stress-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-cr3703-stress-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")


def _backend(database: str) -> SurrealBackend:
    return SurrealBackend(
        url=SURREAL_URL,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
        auth_scope="root",
    )


def _runtime(storage_root: str, database: str) -> BucketOWSRuntime:
    return BucketOWSRuntime(
        storage_root=storage_root,
        backend=_backend(database),
        persist=True,
    )


@pytest.mark.asyncio
async def test_cr37_03_stress_reservation_concurrent_same_sha_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_sres_{uuid.uuid4().hex[:8]}"
    try:
        _env(db, monkeypatch)
        mgr = AsyncMigrationManager()
        if await mgr.needs_migration():
            await mgr.run_migration_up()
        shared_vault = str((tmp_path / f"vault_sres_{uuid.uuid4().hex[:8]}").resolve())
        rt_owner = _runtime(shared_vault, db)
        sup = rt_owner.auth.create_user(
            username=f"cr3703_sres_{db[-6:]}",
            full_name="Superadmin Stress Reserve",
            password="FraseCR3703StressSegura2026!",
        )
        rt_owner.pdp.assign_role(
            RoleAssignment(
                subject_type="user",
                subject_id=sup.id,
                role_id="role:superadmin",
                granted_by=sup.id,
            ),
            actor_is_superadmin=True,
        )
        lib = rt_owner.library.create_library(
            actor_id=sup.id,
            name=f"LibStressRes_{db[-6:]}",
            kind=LibraryKind.PRIVATE,
        )
        workers = [_runtime(shared_vault, db) for _ in range(4)]
        assert all(w.backend is not None for w in workers)
        owner_backend = rt_owner.backend
        assert owner_backend is not None

        for round_idx in range(25):
            content = f"cr3703-stress-res-{round_idx}-{uuid.uuid4().hex}".encode(
                "utf-8"
            )
            sha = hashlib.sha256(content).hexdigest()
            barrier = threading.Barrier(4)
            errors: list[BaseException] = []
            docs: list[Any] = []
            lock = threading.Lock()

            def _upload(worker: BucketOWSRuntime, idx: int) -> None:
                try:
                    barrier.wait(timeout=20)
                    doc, _ = worker.library.upload_document(
                        actor_id=sup.id,
                        library_id=lib.id,
                        filename=f"stress_res_{round_idx}_{idx}.txt",
                        content=content,
                    )
                    with lock:
                        docs.append(doc)
                except BaseException as exc:  # pragma: no cover - diagnóstico
                    with lock:
                        errors.append(exc)

            threads = [
                threading.Thread(target=_upload, args=(workers[i], i))
                for i in range(4)
            ]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=30)
            assert errors == [], f"rodada {round_idx}: {errors}"
            assert len(docs) == 4
            rows = owner_backend.query(
                "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha}
            )
            assert len(rows) == 1, f"rodada {round_idx}: file_object duplicado/ausente"
            frid = to_record_id("file_object", str(rows[0]["id"]))
            assert int(rows[0]["ref_count"]) == 4
            versions = owner_backend.query(
                """
                SELECT id FROM document_version
                WHERE file_object_id = $frid
                   OR string::concat(file_object_id ?? '') = string::concat($frid);
                """,
                {"frid": frid},
            )
            assert len(versions) == 4
            physical = rt_owner.storage.resolve_safe_path(
                "originals", str(rows[0]["storage_key"])
            )
            assert physical.exists()
            assert rt_owner.storage.compute_sha256(physical) == sha
            leases = owner_backend.query(
                """
                SELECT id FROM system_state
                WHERE value = string::concat($frid)
                  AND state IN ['upload_reserved', 'upload_committed'];
                """,
                {"frid": frid},
            )
            assert not leases
    finally:
        _env(db, monkeypatch)
        from open_notebook.database.repository import repo_query

        try:
            await repo_query(f"REMOVE DATABASE IF EXISTS `{db}`;")
        except Exception:
            pass


@pytest.mark.asyncio
async def test_cr37_03_stress_expired_lease_blocks_late_persist_under_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_slease_{uuid.uuid4().hex[:8]}"
    try:
        _env(db, monkeypatch)
        mgr = AsyncMigrationManager()
        if await mgr.needs_migration():
            await mgr.run_migration_up()
        rt = _runtime(
            str((tmp_path / f"vault_slease_{uuid.uuid4().hex[:8]}").resolve()), db
        )
        backend = rt.backend
        assert backend is not None
        sup = rt.auth.create_user(
            username=f"cr3703_slease_{db[-6:]}",
            full_name="Superadmin Stress Lease",
            password="FraseCR3703StressSegura2026!",
        )
        rt.pdp.assign_role(
            RoleAssignment(
                subject_type="user",
                subject_id=sup.id,
                role_id="role:superadmin",
                granted_by=sup.id,
            ),
            actor_is_superadmin=True,
        )
        lib = rt.library.create_library(
            actor_id=sup.id,
            name=f"LibStressLease_{db[-6:]}",
            kind=LibraryKind.PRIVATE,
        )

        for _round in range(25):
            content = f"cr3703-stress-lease-{uuid.uuid4().hex}".encode("utf-8")
            sha = hashlib.sha256(content).hexdigest()
            q_path, _ = rt.storage.write_quarantine_atomic(content)
            lease_id = f"upload_lease_{uuid.uuid4().hex}"
            fobj = rt.library._reserve_or_promote_file_object(
                q_path=q_path,
                sha256=sha,
                content_size=len(content),
                mime_type="text/plain",
                lease_id=lease_id,
            )
            backend.query(
                "UPDATE $lrid SET finished_at = time::now() - 1s;",
                {"lrid": to_record_id("system_state", lease_id)},
            )
            doc = Document(
                library_id=lib.id,
                title=f"lease-{uuid.uuid4().hex[:6]}",
                original_filename="lease.txt",
                format="txt",
                owner_id=sup.id,
                status=DocumentStatus.QUEUED,
                quarantine_status=QuarantineStatus.APPROVED,
            )
            ver = DocumentVersion(
                document_id=doc.id,
                version_number=1,
                file_object_id=fobj.id,
                sha256=sha,
                size_bytes=len(content),
                mime_type="text/plain",
                created_by=sup.id,
            )
            doc.version_ids = [ver.id]
            doc.current_version_id = ver.id
            now = datetime.now(timezone.utc)

            def _late_persist() -> None:
                rt.library._persist_new_document_version_atomic(
                    backend,
                    doc=doc,
                    version=ver,
                    now=now,
                    lease_id=lease_id,
                )

            def _reconcile_and_clean() -> dict[str, Any]:
                rec = rt.library.reconcile_file_object_references(fobj.id)
                rt.library.cleanup_pending_unlinks()
                return rec

            with ThreadPoolExecutor(max_workers=2) as pool:
                persist_future = pool.submit(_late_persist)
                reconcile_future = pool.submit(_reconcile_and_clean)
                rec = reconcile_future.result(timeout=20)
                with pytest.raises(UploadLeaseLostError):
                    persist_future.result(timeout=20)
            assert rec["status"] in ("ok", "upload_in_flight")
            if rec["status"] == "ok":
                assert rec["actual_refs"] == 0
            assert backend.get_by_id(doc.id, table="document") is None
            assert backend.get_by_id(ver.id, table="document_version") is None
            # Garante limpeza mesmo se a reconciliação ocorreu após o persist falhar.
            rt.library.reconcile_file_object_references(fobj.id)
            rt.library.cleanup_pending_unlinks()
            assert backend.get_by_id(fobj.id, table="file_object") is None
            physical = rt.storage.resolve_safe_path("originals", fobj.storage_key)
            assert not physical.exists()
    finally:
        _env(db, monkeypatch)
        from open_notebook.database.repository import repo_query

        try:
            await repo_query(f"REMOVE DATABASE IF EXISTS `{db}`;")
        except Exception:
            pass
