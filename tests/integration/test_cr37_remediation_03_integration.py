"""Regressões CR37-REMEDIATION-03 em SurrealDB v2.7.0 real (Memory/RocksDB).

Cobre invariantes de fencing/idempotência do Vault, preservação de `deleting`,
resposta perdida após commit, expiração/renovação de lease, hierarquia PDP
vinculada à transação e gerações de recuperação de uploads históricos.
"""

from __future__ import annotations

import hashlib
import os
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.maintenance import (
    MaintenanceStateConflict,
    read_system_state,
)
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.processing.queue import build_upload_admission_request
from open_notebook.vault.library import (
    LibraryKind,
    UploadLeaseLostError,
)

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_URL = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
INT_PASSWORD = "int_root_password_change"
_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


if _REQUIRE_INT and not _surreal_reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _surreal_reachable(),
    reason="SurrealDB de integração não está ativo.",
)


def _backend(database: str) -> SurrealBackend:
    return SurrealBackend(
        url=SURREAL_URL,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
        auth_scope="root",
    )


def _env_for_db(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_URL)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SURREAL_AUTH_SCOPE", "root")
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-cr3703-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-cr3703-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")


async def _prepare_db(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_for_db(database, monkeypatch)
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()


async def _drop_db(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_for_db(database, monkeypatch)
    from open_notebook.database.repository import repo_query

    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS `{database}`;")
    except Exception:
        pass


def _runtime(tmp_path: Path, database: str, tag: str) -> BucketOWSRuntime:
    return BucketOWSRuntime(
        storage_root=str((tmp_path / f"vault_cr3703_{tag}_{uuid.uuid4().hex[:8]}").resolve()),
        backend=_backend(database),
        persist=True,
    )


def _setup(rt: BucketOWSRuntime, suffix: str) -> tuple[Any, Any]:
    sup = rt.auth.create_user(
        username=f"cr3703_sup_{suffix}",
        full_name="Superadmin CR37-03",
        password="FraseCR3703Segura2026!",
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
        name=f"LibCR3703_{suffix}",
        kind=LibraryKind.PRIVATE,
    )
    return sup, lib


@pytest.mark.asyncio
async def test_cr37_03_vault_lease_expiry_blocks_late_persistence_and_renewal_fences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_lease_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, "lease")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        content = f"conteudo-lease-expirado-{uuid.uuid4().hex}".encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()

        entered = threading.Event()
        release = threading.Event()
        orig_renew = rt.library._renew_upload_lease

        def _paused_renew(
            file_object_id: str, lease_id: str | None, **kwargs: Any
        ) -> bool:
            entered.set()
            assert release.wait(timeout=15.0)
            return orig_renew(file_object_id, lease_id, **kwargs)

        monkeypatch.setattr(rt.library, "_renew_upload_lease", _paused_renew)

        def _upload() -> Any:
            return rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename="lease_expirado.txt",
                content=content,
            )

        docs_before = len(backend.query("SELECT id FROM document;") or [])
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(_upload)
            assert entered.wait(timeout=15.0), "upload não chegou à renovação do lease"
            fobj_rows = backend.query(
                "SELECT * FROM file_object WHERE sha256 = $sha LIMIT 1;", {"sha": sha}
            )
            assert len(fobj_rows) == 1
            fobj_id = str(fobj_rows[0]["id"])
            frid = to_record_id("file_object", fobj_id)
            lease_rows = backend.query(
                """
                SELECT * FROM system_state
                WHERE state = 'upload_reserved'
                  AND value = string::concat($frid)
                LIMIT 1;
                """,
                {"frid": frid},
            )
            assert len(lease_rows) == 1
            lease_id = str(lease_rows[0]["key"])
            assert lease_rows[0]["owner"] == lease_id
            assert lease_rows[0]["value"] == fobj_id
            lrid = to_record_id("system_state", lease_id)
            prior_version = int(lease_rows[0]["version"])
            prior_until = lease_rows[0]["finished_at"]

            # Renovação por titular ativo estende validade sem ampliar TTL cegamente.
            assert orig_renew(fobj_id, lease_id, lease_seconds=180) is True
            renewed = backend.get_by_id(lease_id, table="system_state")
            assert renewed is not None
            assert int(renewed["version"]) == prior_version + 1
            assert renewed["finished_at"] != prior_until
            assert renewed["state"] == "upload_reserved"

            # Expiração: renovação e persistência tardia não recuperam autoridade.
            backend.query(
                "UPDATE $lrid SET finished_at = time::now() - 1s, version = (version ?? 1) + 1;",
                {"lrid": lrid},
            )
            with pytest.raises(UploadLeaseLostError):
                orig_renew(fobj_id, lease_id)
            rt.library.reconcile_abandoned_upload_reservations()
            assert backend.get_by_id(lease_id, table="system_state") is None
            fobj_after = backend.get_by_id(fobj_id, table="file_object")
            assert fobj_after is not None
            assert int(fobj_after["ref_count"]) == 0
            assert fobj_after["quarantine_status"] == "pending_delete"
            storage_key = str(fobj_after["storage_key"])
            physical = rt.storage.resolve_safe_path("originals", storage_key)
            assert physical.exists()
            assert rt.library.cleanup_pending_unlinks() >= 1
            assert not physical.exists()
            assert backend.get_by_id(fobj_id, table="file_object") is None

            release.set()
            with pytest.raises(UploadLeaseLostError):
                future.result(timeout=15.0)

        assert len(backend.query("SELECT id FROM document;") or []) == docs_before
        assert not backend.query(
            "SELECT * FROM document_version WHERE file_object_id = $frid;",
            {"frid": frid},
        )
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_03_vault_reservation_idempotent_by_lease_lost_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_res_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, "reserve")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        # 1. Ramo APPROVED: commit da reserva + resposta perdida não incrementa de novo.
        content_a = b"cr3703-approved-idempotente"
        sha_a = hashlib.sha256(content_a).hexdigest()
        doc1, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="approved_base.txt",
            content=content_a,
        )
        fobj_row = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha LIMIT 1;", {"sha": sha_a}
        )
        assert len(fobj_row) == 1
        fobj_id = str(fobj_row[0]["id"])
        assert int(fobj_row[0]["ref_count"]) == 1

        orig_run_tx = backend.run_transaction
        fired = {"approved": False, "pending": False}

        def _lost_response_tx(sql: str, params: Any = None) -> Any:
            if (
                not fired["approved"]
                and "ref_count = ref_count + 1" in sql
                and "CREATE $lrid SET" in sql
            ):
                fired["approved"] = True
                orig_run_tx(sql, params)
                raise ConnectionError("connection lost after approved reserve commit")
            if (
                not fired["pending"]
                and "quarantine_status = 'pending_delete'" in sql
                and "CREATE $lrid SET" in sql
                and "UPDATE $rid SET" in sql
            ):
                fired["pending"] = True
                orig_run_tx(sql, params)
                raise ConnectionError("connection lost after pending_delete reserve commit")
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lost_response_tx)
        doc2, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="approved_retry.txt",
            content=content_a,
        )
        assert fired["approved"] is True
        assert int(backend.get_by_id(fobj_id, table="file_object")["ref_count"]) == 2
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc1.id, for_download=True
            )[0]
            == content_a
        )
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc2.id, for_download=True
            )[0]
            == content_a
        )
        assert (
            len(
                backend.query(
                    "SELECT * FROM document_version WHERE file_object_id = $frid;",
                    {"frid": to_record_id("file_object", fobj_id)},
                )
                or []
            )
            == 2
        )

        # 2. Ramo PENDING_DELETE: promoção confirmada + resposta perdida não duplica ref_count.
        content_b = b"cr3703-pending-delete-idempotente"
        sha_b = hashlib.sha256(content_b).hexdigest()
        doc_pd, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="pending_base.txt",
            content=content_b,
        )
        fobj_pd_row = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha LIMIT 1;", {"sha": sha_b}
        )
        assert len(fobj_pd_row) == 1
        fobj_pd_id = str(fobj_pd_row[0]["id"])
        orig_cleanup = rt.library.cleanup_pending_unlinks
        monkeypatch.setattr(rt.library, "cleanup_pending_unlinks", lambda **_kw: 0)
        rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_pd.id)
        rt.library.purge_document(
            actor_id=sup.id, document_id=doc_pd.id, confirmed=True
        )
        monkeypatch.setattr(rt.library, "cleanup_pending_unlinks", orig_cleanup)
        pd_row = backend.get_by_id(fobj_pd_id, table="file_object")
        assert pd_row is not None
        assert pd_row["quarantine_status"] == "pending_delete"
        assert int(pd_row["ref_count"]) == 0
        old_phys = rt.storage.resolve_safe_path("originals", str(pd_row["storage_key"]))
        assert old_phys.exists()

        doc_res, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="pending_retry.txt",
            content=content_b,
        )
        assert fired["pending"] is True
        final_pd = backend.get_by_id(fobj_pd_id, table="file_object")
        assert final_pd is not None
        assert final_pd["quarantine_status"] == "approved"
        assert int(final_pd["ref_count"]) == 1
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc_res.id, for_download=True
            )[0]
            == content_b
        )
        active_leases = backend.query(
            """
            SELECT * FROM system_state
            WHERE state = 'upload_reserved'
              AND value = string::concat($frid);
            """,
            {"frid": to_record_id("file_object", fobj_pd_id)},
        )
        assert not active_leases
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_03_vault_reconcile_preserves_deleting_and_reupload_new_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_del_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, "deleting")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        content = b"cr3703-deleting-preservado"
        sha = hashlib.sha256(content).hexdigest()
        doc, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="deleting_base.txt",
            content=content,
        )
        fobj_row = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha LIMIT 1;", {"sha": sha}
        )
        assert len(fobj_row) == 1
        fobj_id = str(fobj_row[0]["id"])
        old_key = str(fobj_row[0]["storage_key"])

        orig_cleanup = rt.library.cleanup_pending_unlinks
        monkeypatch.setattr(rt.library, "cleanup_pending_unlinks", lambda **_kw: 0)
        rt.library.soft_delete_document(actor_id=sup.id, document_id=doc.id)
        rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)
        monkeypatch.setattr(rt.library, "cleanup_pending_unlinks", orig_cleanup)

        # Claim `deleting` já expirado (unlink antigo ainda pode retomar).
        backend.query(
            """
            UPDATE $frid SET
                quarantine_status = 'deleting',
                ref_count = 0,
                delete_claim_token = 'del:antigo',
                delete_claim_expires_at = time::now() - 1s,
                version = (version ?? 1) + 1;
            """,
            {"frid": to_record_id("file_object", fobj_id)},
        )
        rec = rt.library.reconcile_file_object_references(fobj_id)
        assert rec["status"] == "deleting_locked"
        assert rec["reconciled"] is False
        preserved = backend.get_by_id(fobj_id, table="file_object")
        assert preserved is not None
        assert preserved["quarantine_status"] == "deleting"
        assert preserved["delete_claim_token"] == "del:antigo"
        assert str(preserved["storage_key"]) == old_key

        # Novo upload em `deleting` usa storage_key novo e sobrevive ao unlink antigo.
        new_doc, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="deleting_reupload.txt",
            content=content,
        )
        after = backend.get_by_id(fobj_id, table="file_object")
        assert after is not None
        assert after["quarantine_status"] == "approved"
        assert int(after["ref_count"]) == 1
        new_key = str(after["storage_key"])
        assert new_key != old_key
        old_phys = rt.storage.resolve_safe_path("originals", old_key)
        new_phys = rt.storage.resolve_safe_path("originals", new_key)
        assert new_phys.exists()
        rt.storage.delete_original_if_unreferenced(old_key, 0)
        assert not old_phys.exists()
        assert new_phys.exists()
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=new_doc.id, for_download=True
            )[0]
            == content
        )
        assert rt.library.cleanup_pending_unlinks() == 0
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_03_vault_new_upload_lost_response_after_commit_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_lost_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, "lost")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        content = b"cr3703-lost-response-after-upload-commit"
        sha = hashlib.sha256(content).hexdigest()
        orig_run_tx = backend.run_transaction
        fired = {"done": False}

        def _lost_once(sql: str, params: Any = None) -> Any:
            if (
                not fired["done"]
                and "state = 'upload_committed'" in sql
                and "UPLOAD_RECORD_INCOMPLETE" in sql
            ):
                fired["done"] = True
                orig_run_tx(sql, params)
                raise ConnectionError("connection lost after upload persistence commit")
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lost_once)
        doc, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="lost_after_commit.txt",
            content=content,
        )
        assert fired["done"] is True
        assert len(backend.query("SELECT id FROM document;") or []) == 1
        versions = backend.query(
            "SELECT * FROM document_version WHERE document_id = $doc;",
            {"doc": to_record_id("document", doc.id)},
        )
        assert len(versions) == 1
        fobj_rows = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha}
        )
        assert len(fobj_rows) == 1
        assert int(fobj_rows[0]["ref_count"]) == 1
        fobj_id = str(fobj_rows[0]["id"])
        assert not backend.query(
            """
            SELECT * FROM system_state
            WHERE value = string::concat($frid)
              AND state IN ['upload_reserved', 'upload_committed'];
            """,
            {"frid": to_record_id("file_object", fobj_id)},
        )
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc.id, for_download=True
            )[0]
            == content
        )
    finally:
        await _drop_db(db, monkeypatch)


def _prepare_recovery_case(
    rt: BucketOWSRuntime,
    backend: SurrealBackend,
    sup: Any,
    lib: Any,
) -> tuple[Any, str, Any, Any, Any]:
    f_parent = rt.library.create_folder(
        actor_id=sup.id, library_id=lib.id, name=f"P_{uuid.uuid4().hex[:4]}"
    )
    f_child = rt.library.create_folder(
        actor_id=sup.id,
        library_id=lib.id,
        name=f"C_{uuid.uuid4().hex[:4]}",
        parent_id=f_parent.id,
    )
    f_other = rt.library.create_folder(
        actor_id=sup.id, library_id=lib.id, name=f"O_{uuid.uuid4().hex[:4]}"
    )
    content = f"cr3703-hierarquia-{uuid.uuid4().hex}".encode("utf-8")
    doc, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        folder_id=f_child.id,
        filename="hierarquia.txt",
        content=content,
    )
    spec = build_upload_admission_request(
        document_id=doc.id,
        document_version_id=doc.current_version_id,
        document_format=doc.format,
        library_id=lib.id,
        actor_id=sup.id,
    )
    old_job = rt.queue.enqueue(**spec)
    backend.query(
        """
        UPDATE $rid SET
            status = 'error', attempts = 3, max_attempts = 3,
            restore_epoch = 1, error_message = 'exausto_hierarquia';
        UPDATE $drid SET status = 'failed';
        UPDATE system_state:runtime SET
            restore_epoch = 3, operation_revision = 10,
            version = (version ?? 0) + 1;
        """,
        {
            "rid": to_record_id("processing_job", old_job.id),
            "drid": to_record_id("document", doc.id),
        },
    )
    return doc, content.decode("utf-8"), f_parent, f_child, f_other


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mutation", "expected_exc"),
    [
        ("doc_folder", PermissionError),
        ("ancestor_reparent", PermissionError),
        ("ancestor_inherit", PermissionError),
        ("folder_deleted", PermissionError),
        ("doc_library", ValueError),
        ("doc_owner", PermissionError),
        ("policy", MaintenanceStateConflict),
        ("authority_revision", MaintenanceStateConflict),
        ("authority_epoch", MaintenanceStateConflict),
        ("actor_disabled", PermissionError),
    ],
)
async def test_cr37_03_queue_recovery_binds_pdp_hierarchy_and_authority_in_tx(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
    expected_exc: type[Exception],
) -> None:
    db = f"bucketows_cr3703_hier_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, f"hier_{mutation}")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        lib_b = rt.library.create_library(
            actor_id=sup.id, name=f"LibB_{db[-6:]}", kind=LibraryKind.PRIVATE
        )
        other_user = rt.auth.create_user(
            username=f"cr3703_other_{db[-6:]}",
            full_name="Outro Owner",
            password="FraseCR3703Segura2026!",
        )
        doc, _content, f_parent, f_child, f_other = _prepare_recovery_case(
            rt, backend, sup, lib
        )
        applied = {"done": False}
        orig_run_tx = backend.run_transaction

        def _mutate_before_recover_tx(sql: str, params: Any = None) -> Any:
            if (
                not applied["done"]
                and "RECOVER_HIERARCHY_CHANGED" in sql
                and "RECOVER_REVISION_CHANGED" in sql
            ):
                applied["done"] = True
                if mutation == "doc_folder":
                    backend.query(
                        "UPDATE $drid SET folder_id = $folder;",
                        {
                            "drid": to_record_id("document", doc.id),
                            "folder": to_record_id("folder", f_other.id),
                        },
                    )
                elif mutation == "ancestor_reparent":
                    backend.query(
                        "UPDATE $frid SET parent_id = $parent;",
                        {
                            "frid": to_record_id("folder", f_parent.id),
                            "parent": to_record_id("folder", f_other.id),
                        },
                    )
                elif mutation == "ancestor_inherit":
                    backend.query(
                        "UPDATE $frid SET inherit_permissions = false;",
                        {"frid": to_record_id("folder", f_parent.id)},
                    )
                elif mutation == "folder_deleted":
                    backend.query(
                        "UPDATE $frid SET deleted_at = time::now();",
                        {"frid": to_record_id("folder", f_child.id)},
                    )
                elif mutation == "doc_library":
                    backend.query(
                        "UPDATE $drid SET library_id = $lib;",
                        {
                            "drid": to_record_id("document", doc.id),
                            "lib": to_record_id("library", lib_b.id),
                        },
                    )
                elif mutation == "doc_owner":
                    backend.query(
                        "UPDATE $drid SET owner_id = $uid;",
                        {
                            "drid": to_record_id("document", doc.id),
                            "uid": to_record_id("user", other_user.id),
                        },
                    )
                elif mutation == "policy":
                    backend.query(
                        "UPDATE system_state:policy SET version = (version ?? 0) + 1;"
                    )
                elif mutation == "authority_revision":
                    backend.query(
                        "UPDATE system_state:runtime SET operation_revision = (operation_revision ?? 0) + 1;"
                    )
                elif mutation == "authority_epoch":
                    backend.query(
                        "UPDATE system_state:runtime SET restore_epoch = (restore_epoch ?? 1) + 1;"
                    )
                elif mutation == "actor_disabled":
                    backend.query(
                        "UPDATE $uid SET status = 'disabled';",
                        {"uid": to_record_id("user", sup.id)},
                    )
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _mutate_before_recover_tx)
        with pytest.raises(expected_exc):
            rt.queue.recover_restored_exhausted_upload(
                document_id=doc.id,
                library_id=lib.id,
                version_id=doc.current_version_id,
                expected_restore_epoch=3,
                expected_operation_revision=10,
                actor_id=sup.id,
                reason=f"mutacao_{mutation}",
                pdp=rt.pdp,
            )
        assert applied["done"] is True
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 1
        old_row = backend.query(
            "SELECT * FROM processing_job WHERE restore_epoch = 1 LIMIT 1;"
        )
        assert old_row
        assert old_row[0]["status"] == "error"
        assert int(old_row[0]["attempts"]) == 3
        assert old_row[0]["error_message"] == "exausto_hierarquia"
        if mutation in ("policy",):
            assert read_system_state(backend)["operation_revision"] == 10
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_03_queue_recovery_generations_preserve_history_and_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_hist_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, "hist")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        doc, _content, _fp, _fc, _fo = _prepare_recovery_case(rt, backend, sup, lib)

        def _outbox_count() -> int:
            row = backend.query(
                "SELECT count() AS c FROM audit_outbox WHERE action = 'restore.upload.recover_exhausted' GROUP ALL;"
            )
            return int(row[0]["c"]) if row else 0

        def _recover(expected_rev: int) -> dict[str, Any]:
            return rt.queue.recover_restored_exhausted_upload(
                document_id=doc.id,
                library_id=lib.id,
                version_id=doc.current_version_id,
                expected_restore_epoch=3,
                expected_operation_revision=expected_rev,
                actor_id=sup.id,
                reason="recuperacao_geracao_teste",
                pdp=rt.pdp,
            )

        res1 = _recover(10)
        job1 = res1["job_id"]
        assert res1["reused_existing_job"] is False
        assert res1["operation_revision"] == 11
        assert res1["recovery_generation"] == 1
        assert _outbox_count() == 1
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 2

        # Sucessor falhou (tentativas esgotadas): nova geração concorrente cria 1 job.
        backend.query(
            """
            UPDATE $j1 SET status = 'error', attempts = 3, max_attempts = 3,
                error_message = 'falha_sucessor_1';
            UPDATE $drid SET status = 'failed';
            """,
            {
                "j1": to_record_id("processing_job", job1),
                "drid": to_record_id("document", doc.id),
            },
        )

        def _race(_idx: int) -> str:
            try:
                res = _recover(11)
                return f"ok|{res['job_id']}|{res['recovery_generation']}"
            except MaintenanceStateConflict:
                return "conflict"

        with ThreadPoolExecutor(max_workers=4) as pool:
            race = list(pool.map(_race, range(4)))
        winners = [r for r in race if r.startswith("ok|")]
        assert len(winners) == 1, race
        assert race.count("conflict") == 3
        _, job2, gen2 = winners[0].split("|")
        assert job2 != job1 and int(gen2) == 2
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 3
        assert _outbox_count() == 2
        j1_row = backend.get_by_id(job1, table="processing_job")
        assert j1_row is not None
        assert j1_row["status"] == "error"
        assert j1_row["error_message"] == "falha_sucessor_1"

        # Sucessor cancelado: nova geração preserva os anteriores.
        backend.query(
            """
            UPDATE $j2 SET status = 'cancelled', attempts = 1,
                error_message = 'cancelado_sucessor_2';
            UPDATE $drid SET status = 'failed';
            """,
            {
                "j2": to_record_id("processing_job", job2),
                "drid": to_record_id("document", doc.id),
            },
        )
        res3 = _recover(12)
        job3 = res3["job_id"]
        assert job3 not in (job1, job2)
        assert res3["recovery_generation"] == 3
        assert res3["operation_revision"] == 13
        assert res3["reused_existing_job"] is False
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 4
        assert _outbox_count() == 3
        j2_row = backend.get_by_id(job2, table="processing_job")
        assert j2_row is not None and j2_row["status"] == "cancelled"

        # Reexecução idempotente com sucessor ativo/concluído não duplica nem reativa.
        res3_reuse = _recover(13)
        assert res3_reuse["job_id"] == job3
        assert res3_reuse["reused_existing_job"] is True
        assert res3_reuse["operation_revision"] == 13
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 4
        assert _outbox_count() == 3
        backend.query(
            "UPDATE $j3 SET status = 'completed', progress_pct = 100.0;",
            {"j3": to_record_id("processing_job", job3)},
        )
        res3_done = _recover(13)
        assert res3_done["job_id"] == job3
        assert res3_done["reused_existing_job"] is True
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 4

        # resume-upload recusa sucessor terminal; recuperacao autorizada cria nova geracao.
        backend.query(
            """
            UPDATE $j3 SET status = 'error', attempts = 3, max_attempts = 3,
                error_message = 'falha_sucessor_3';
            UPDATE $drid SET status = 'failed';
            """,
            {
                "j3": to_record_id("processing_job", job3),
                "drid": to_record_id("document", doc.id),
            },
        )
        from open_notebook.processing.queue import JobAdmissionBlockedError

        with pytest.raises(JobAdmissionBlockedError, match="recover-restored-upload"):
            rt.queue.resume_upload_document(document_id=doc.id, version_id=doc.current_version_id)
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 4

        # A observou g3 terminal; B cria g4 antes de A prosseguir. A não cria g5.
        list_current = rt.queue._list_current_epoch_recovery_jobs
        concurrent: dict[str, Any] = {}

        def _interleave_recovery(**kwargs: Any) -> Any:
            snapshot = list_current(**kwargs)
            concurrent.update(_recover(13))
            return snapshot

        with monkeypatch.context() as race_fault:
            race_fault.setattr(rt.queue, "_list_current_epoch_recovery_jobs", _interleave_recovery)
            with pytest.raises(JobAdmissionBlockedError, match="recover-restored-upload"):
                rt.queue.resume_upload_document(document_id=doc.id, version_id=doc.current_version_id)
        resumed = concurrent
        job4 = resumed["job_id"]
        assert job4 != job3
        assert resumed["job_status"] == "pending"
        assert resumed["reused_existing_job"] is False
        assert resumed["recovery_generation"] == 4
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 5
        assert _outbox_count() == 4
        resumed2 = rt.queue.resume_upload_document(
            document_id=doc.id, version_id=doc.current_version_id
        )
        assert resumed2["job_id"] == job4
        assert resumed2["reused_existing_job"] is True
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 5
        # Cancelamento entre a leitura de resume-upload e a admissão genérica.
        original_run_tx = backend.run_transaction
        def _cancel_before_admission(sql: str, params: Any = None) -> Any:
            if "ADMISSION_IDEMPOTENCY_CONFLICT" in sql and "RECOVER_HIERARCHY_CHANGED" not in sql:
                backend.query(
                    "UPDATE $job SET status = 'cancelled', error_message = 'corrida';",
                    {"job": to_record_id("processing_job", job4)},
                )
            return original_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _cancel_before_admission)
        with pytest.raises(JobAdmissionBlockedError, match="recover-restored-upload"):
            rt.queue.resume_upload_document(document_id=doc.id, version_id=doc.current_version_id)
        monkeypatch.setattr(backend, "run_transaction", original_run_tx)
        assert backend.get_by_id(job4, table="processing_job")["status"] == "cancelled"
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 5
        old_jobs = backend.query(
            "SELECT id, status, restore_epoch FROM processing_job WHERE restore_epoch = 1;"
        )
        assert len(old_jobs) == 1
        assert old_jobs[0]["status"] == "error"
        assert int(old_jobs[0]["restore_epoch"]) == 1
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_03_queue_recovery_lost_response_after_commit_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3703_qlost_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, "qlost")
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        doc, _content, _fp, _fc, _fo = _prepare_recovery_case(rt, backend, sup, lib)
        orig_run_tx = backend.run_transaction
        fired = {"done": False}

        def _lose_after_commit(sql: str, params: Any = None) -> Any:
            if (
                not fired["done"]
                and "RECOVER_HIERARCHY_CHANGED" in sql
                and "RECOVER_REVISION_CHANGED" in sql
            ):
                fired["done"] = True
                orig_run_tx(sql, params)
                raise ConnectionError("connection lost after recovery commit")
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lose_after_commit)
        res = rt.queue.recover_restored_exhausted_upload(
            document_id=doc.id,
            library_id=lib.id,
            version_id=doc.current_version_id,
            expected_restore_epoch=3,
            expected_operation_revision=10,
            actor_id=sup.id,
            reason="resposta_perdida_pos_commit",
            pdp=rt.pdp,
        )
        assert fired["done"] is True
        assert res["recovery_generation"] == 1
        assert res["operation_revision"] == 11
        assert res["reused_existing_job"] is False
        jobs = backend.query("SELECT id, status FROM processing_job;")
        assert len(jobs) == 2
        replay = rt.queue.recover_restored_exhausted_upload(
            document_id=doc.id,
            library_id=lib.id,
            version_id=doc.current_version_id,
            expected_restore_epoch=3,
            expected_operation_revision=11,
            actor_id=sup.id,
            reason="replay_idempotente",
            pdp=rt.pdp,
        )
        assert replay["job_id"] == res["job_id"]
        assert replay["reused_existing_job"] is True
        assert read_system_state(backend)["operation_revision"] == 11
        assert len(backend.query("SELECT id FROM processing_job;") or []) == 2
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_04_cli_authenticates_runtime_mfa_with_provider_key_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    import io
    import sys

    import pyotp

    from open_notebook.cli.maintenance import _authenticate_cli_operator

    db = f"bucketows_cr3704_mfa_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        key_id_file = tmp_path / "key_id"
        key_id_file.write_text("k2\n", encoding="utf-8")
        monkeypatch.setenv("SECRET_PROVIDER", "environment")
        monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID_FILE", str(key_id_file))
        monkeypatch.delenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID", raising=False)
        rt = _runtime(tmp_path, db, "mfa")
        backend = rt.backend
        assert backend is not None
        sup, _lib = _setup(rt, db[-6:])
        raw, encrypted, _uri = rt.auth.totp.enroll(sup.username)
        rt.auth.users.patch(sup.id, {"totp_secret_encrypted": encrypted, "mfa_enabled": True})
        monkeypatch.setattr(sys, "stdin", io.StringIO("FraseCR3703Segura2026!\n"))
        auth, actor, scopes, session = _authenticate_cli_operator(
            backend, argparse.Namespace(username=sup.username, password_stdin=True,
                                        totp_code=pyotp.TOTP(raw).now())
        )
        assert actor == sup.id and scopes is None and session is not None
        assert rt.keyring.active_key_id == auth.cipher.keyring.active_key_id == "k2"
        auth.revoke_session_by_id(session[0], session[1], actor_id=actor)
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
@pytest.mark.parametrize("ciphertext_key", ["k2", "k0"])
async def test_cr37_05_runtime_and_cli_login_with_legacy_openbao_mfa(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ciphertext_key: str
) -> None:
    import argparse
    import io
    import json
    import sys

    import httpx
    import pyotp

    from open_notebook.auth.service import AuthenticationFailure
    from open_notebook.cli.maintenance import _authenticate_cli_operator
    from open_notebook.security.secrets import (
        OpenBaoSecretProvider,
        SecretConfigurationError,
    )

    legacy = json.loads(
        (Path(__file__).parents[1] / "fixtures/cr37_legacy_crypto.json").read_text(encoding="utf-8")
    )
    db = f"bucketows_cr3705_mfa_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        backend = _backend(db)
        previous = json.dumps({"k0": legacy["historical_secret"]})
        monkeypatch.setenv("SECRET_PROVIDER", "openbao")
        monkeypatch.setenv("OPENBAO_ADDR", "https://openbao.invalid")
        monkeypatch.setenv("OPENBAO_TOKEN", "token-ficticio-cr37-05")
        monkeypatch.setenv("OPENBAO_ALLOW_ENV_FALLBACK", "false")
        monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID", "k2")
        monkeypatch.setenv("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS", previous)
        values = {
            "OPEN_NOTEBOOK_ENCRYPTION_KEY": legacy["active_secret"],
            "SESSION_SECRET": "sessao-ficticia-cr37-05-0123456789",
        }

        def mock_client(_provider: OpenBaoSecretProvider) -> httpx.Client:
            return httpx.Client(transport=httpx.MockTransport(
                lambda _request: httpx.Response(200, json={"data": {"data": values}})
            ), follow_redirects=False)

        monkeypatch.setattr(OpenBaoSecretProvider, "_make_client", mock_client)
        users_before = backend.query("SELECT id FROM user;")
        with pytest.raises(SecretConfigurationError, match="OPEN_NOTEBOOK_ENCRYPTION_KEY_ID"):
            BucketOWSRuntime(storage_root=str(tmp_path / "blocked"), backend=backend, persist=True)
        assert backend.query("SELECT id FROM user;") == users_before

        values.update({"OPEN_NOTEBOOK_ENCRYPTION_KEY_ID": "k2",
                       "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS": previous})
        rt = BucketOWSRuntime(storage_root=str(tmp_path / "compatible"), backend=backend, persist=True)
        password = "SenhaSinteticaCR3705Segura!"
        user = rt.auth.create_user(username=legacy["username"], full_name="Operador legado", password=password)
        ciphertext = legacy["ciphertexts"][ciphertext_key]
        rt.auth.users.patch(user.id, {"totp_secret_encrypted": ciphertext, "mfa_enabled": True})

        with pytest.raises(AuthenticationFailure, match="MFA"):
            rt.auth.login_local(username=user.username, password=password)
        code = pyotp.TOTP(legacy["totp_secret"]).now()
        authenticated, _raw, session = rt.auth.login_local(
            username=user.username, password=password, totp_code=code,
        )
        assert authenticated.id == user.id
        rt.auth.revoke_session_by_id(user.id, session.id, actor_id=user.id)
        monkeypatch.setattr(sys, "stdin", io.StringIO(password + "\n"))
        cli_auth, actor, scopes, temp_session = _authenticate_cli_operator(
            backend, argparse.Namespace(username=user.username, password_stdin=True,
                                        totp_code=pyotp.TOTP(legacy["totp_secret"]).now())
        )
        assert actor == user.id and scopes is None and temp_session is not None
        assert rt.keyring.active_key_id == cli_auth.cipher.keyring.active_key_id == "k2"
        assert set(rt.keyring.keys) == {"k0", "k2"}
        assert rt.auth.users[user.id].totp_secret_encrypted == ciphertext
        cli_auth.revoke_session_by_id(temp_session[0], temp_session[1], actor_id=actor)
    finally:
        await _drop_db(db, monkeypatch)


def _lock_rid(sha256: str) -> Any:
    return to_record_id("backup_lock", f"file_sha_{sha256[:32]}")


def _iso_dt(value: Any) -> datetime:
    return value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))


@pytest.mark.asyncio
async def test_cr37_09_vault_slow_copy_same_sha_concurrent_uploads_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3709_slow_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        vault_root = tmp_path / f"vault_cr3709_slow_{uuid.uuid4().hex[:8]}"
        rt_a = BucketOWSRuntime(
            storage_root=str(vault_root), backend=_backend(db), persist=True
        )
        backend = rt_a.backend
        assert backend is not None
        sup, lib = _setup(rt_a, db[-6:])
        rt_b = BucketOWSRuntime(
            storage_root=str(vault_root), backend=_backend(db), persist=True
        )
        content = f"conteudo-copia-lenta-dedup-{uuid.uuid4().hex}".encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        entered = threading.Event()
        release = threading.Event()
        orig_copy = rt_a.storage.copy_quarantine_to_original
        calls = {"n": 0}

        def _slow_copy(q_path: Path, expected_sha: str) -> tuple[str, Path]:
            if calls["n"] == 0:
                calls["n"] += 1
                entered.set()
                assert release.wait(timeout=15.0)
            return orig_copy(q_path, expected_sha)

        monkeypatch.setattr(rt_a.storage, "copy_quarantine_to_original", _slow_copy)

        def _upload(rt: BucketOWSRuntime, filename: str) -> Any:
            return rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename=filename,
                content=content,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(_upload, rt_a, "lento_a.txt")
            assert entered.wait(timeout=10.0)
            fut_b = pool.submit(_upload, rt_b, "lento_b.txt")
            # A cópia física lenta de A está fora da trava: B conclui sem esperar por ela.
            doc_b, _ = fut_b.result(timeout=15.0)
            assert not fut_a.done()
            release.set()
            doc_a, _ = fut_a.result(timeout=20.0)

        assert doc_a.id != doc_b.id
        rows = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha}
        )
        assert len(rows) == 1
        fobj = rows[0]
        fobj_id = str(fobj["id"])
        assert fobj["quarantine_status"] == "approved"
        assert int(fobj["ref_count"]) == 2
        phys = rt_a.storage.resolve_safe_path("originals", str(fobj["storage_key"]))
        assert phys.exists() and rt_a.storage.compute_sha256(phys) == sha
        originals = sorted(
            p.resolve()
            for p in rt_a.storage.subdir("originals").rglob("*")
            if p.is_file()
        )
        assert originals == [phys.resolve()]
        assert list(rt_a.storage.subdir("quarantine").iterdir()) == []
        versions = backend.query(
            "SELECT id, document_id, file_object_id FROM document_version WHERE file_object_id = $frid;",
            {"frid": to_record_id("file_object", fobj_id)},
        )
        assert len(versions) == 2
        for doc in (doc_a, doc_b):
            data, _ = rt_a.library.read_document_bytes(
                actor_id=sup.id, document_id=doc.id, for_download=True
            )
            assert data == content
        leases = backend.query(
            "SELECT * FROM system_state WHERE state IN ['upload_reserved', 'upload_committed'];"
        )
        assert leases == []
        lock_row = backend.get_by_id(f"backup_lock:file_sha_{sha[:32]}", table="backup_lock")
        assert lock_row is not None and lock_row["lock_state"] == "released"
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_09_vault_sha_guard_ttl_renewal_expiry_and_fencing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3709_guard_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        vault_root = tmp_path / f"vault_cr3709_guard_{uuid.uuid4().hex[:8]}"
        rt_a = BucketOWSRuntime(
            storage_root=str(vault_root), backend=_backend(db), persist=True
        )
        backend = rt_a.backend
        assert backend is not None
        _setup(rt_a, db[-6:])
        rt_b = BucketOWSRuntime(
            storage_root=str(vault_root), backend=_backend(db), persist=True
        )
        sha = hashlib.sha256(f"guard-ttl-{uuid.uuid4().hex}".encode("utf-8")).hexdigest()
        lock_id = f"backup_lock:file_sha_{sha[:32]}"

        ctx_a = rt_a.library._file_sha_distributed_guard(sha)
        lease_a = ctx_a.__enter__()
        assert lease_a is not None
        exited_a = False
        try:
            row = backend.get_by_id(lock_id, table="backup_lock")
            assert row is not None and row["lock_state"] == "active"
            ttl = (_iso_dt(row["expires_at"]) - _iso_dt(row["acquired_at"])).total_seconds()
            assert 12.0 <= ttl <= 18.0
            old_version = int(row["version"])
            old_exp = _iso_dt(row["expires_at"])
            old_fence = int(row["fencing_token"])

            # Renovação explícita antes de mutações estende a validade sem trocar fencing.
            lease_a.ensure_owned()
            renewed = backend.get_by_id(lock_id, table="backup_lock")
            assert renewed is not None
            assert int(renewed["version"]) == old_version + 1
            assert _iso_dt(renewed["expires_at"]) > old_exp
            assert int(renewed["fencing_token"]) == old_fence

            # Operação além dos 15s: lease expira e B assume com fencing superior.
            backend.query(
                "UPDATE $rid SET expires_at = time::now() - 1s, version = (version ?? 1) + 1;",
                {"rid": _lock_rid(sha)},
            )
            ctx_b = rt_b.library._file_sha_distributed_guard(sha)
            lease_b = ctx_b.__enter__()
            assert lease_b is not None
            try:
                row_b = backend.get_by_id(lock_id, table="backup_lock")
                assert row_b is not None and row_b["lock_state"] == "active"
                assert int(row_b["fencing_token"]) == old_fence + 1
                new_owner = row_b["owner_token"]
                assert new_owner and new_owner != renewed["owner_token"]
                with pytest.raises(UploadLeaseLostError):
                    lease_a.ensure_owned()

                # A liberação tardia de A não pode limpar a trava ativa de B.
                ctx_a.__exit__(None, None, None)
                exited_a = True
                still_b = backend.get_by_id(lock_id, table="backup_lock")
                assert still_b is not None and still_b["lock_state"] == "active"
                assert still_b["owner_token"] == new_owner
                assert int(still_b["fencing_token"]) == old_fence + 1
                lease_b.ensure_owned()
            finally:
                ctx_b.__exit__(None, None, None)
            final_row = backend.get_by_id(lock_id, table="backup_lock")
            assert final_row is not None and final_row["lock_state"] == "released"
        finally:
            if not exited_a:
                ctx_a.__exit__(None, None, None)
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_cr37_09_vault_stale_sha_guard_upload_fails_closed_and_cleans_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_cr3709_stale_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        vault_root = tmp_path / f"vault_cr3709_stale_{uuid.uuid4().hex[:8]}"
        rt_a = BucketOWSRuntime(
            storage_root=str(vault_root), backend=_backend(db), persist=True
        )
        backend = rt_a.backend
        assert backend is not None
        sup, lib = _setup(rt_a, db[-6:])
        rt_b = BucketOWSRuntime(
            storage_root=str(vault_root), backend=_backend(db), persist=True
        )
        content = f"conteudo-autoridade-perdida-{uuid.uuid4().hex}".encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        entered = threading.Event()
        release = threading.Event()
        original_reserve = rt_a.library._reserve_or_promote_file_object_surreal

        def _paused_reserve(**kwargs: Any) -> Any:
            entered.set()
            assert release.wait(timeout=15.0)
            return original_reserve(**kwargs)

        monkeypatch.setattr(
            rt_a.library, "_reserve_or_promote_file_object_surreal", _paused_reserve
        )

        def _upload_a() -> Any:
            return rt_a.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename="stale_a.txt",
                content=content,
            )

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut_a = pool.submit(_upload_a)
            assert entered.wait(timeout=10.0)
            active_lock = backend.get_by_id(
                f"backup_lock:file_sha_{sha[:32]}", table="backup_lock"
            )
            assert active_lock is not None and active_lock["lock_state"] == "active"
            # Simula operação acima do TTL de 15s; B assume a trava expirada.
            backend.query(
                "UPDATE $rid SET expires_at = time::now() - 1s, version = (version ?? 1) + 1;",
                {"rid": _lock_rid(sha)},
            )
            doc_b, _ = rt_b.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename="sobrevivente_b.txt",
                content=content,
            )
            release.set()
            with pytest.raises(UploadLeaseLostError):
                fut_a.result(timeout=20.0)

        rows = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha}
        )
        assert len(rows) == 1
        fobj = rows[0]
        assert fobj["quarantine_status"] == "approved"
        assert int(fobj["ref_count"]) == 1
        phys = rt_a.storage.resolve_safe_path("originals", str(fobj["storage_key"]))
        assert phys.exists() and rt_a.storage.compute_sha256(phys) == sha
        originals = sorted(
            p.resolve()
            for p in rt_a.storage.subdir("originals").rglob("*")
            if p.is_file()
        )
        assert originals == [phys.resolve()]
        assert list(rt_a.storage.subdir("quarantine").iterdir()) == []
        docs = backend.query(
            "SELECT id FROM document WHERE library_id = $lid;",
            {"lid": to_record_id("library", lib.id)},
        )
        assert [str(row["id"]) for row in docs] == [doc_b.id]
        versions = backend.query(
            "SELECT id, document_id, file_object_id FROM document_version WHERE file_object_id = $frid;",
            {"frid": to_record_id("file_object", str(fobj["id"]))},
        )
        assert len(versions) == 1 and str(versions[0]["document_id"]) == doc_b.id
        leases = backend.query(
            "SELECT * FROM system_state WHERE state IN ['upload_reserved', 'upload_committed'];"
        )
        assert leases == []
        lock_row = backend.get_by_id(
            f"backup_lock:file_sha_{sha[:32]}", table="backup_lock"
        )
        assert lock_row is not None and lock_row["lock_state"] == "released"
        data, _ = rt_b.library.read_document_bytes(
            actor_id=sup.id, document_id=doc_b.id, for_download=True
        )
        assert data == content
    finally:
        await _drop_db(db, monkeypatch)
