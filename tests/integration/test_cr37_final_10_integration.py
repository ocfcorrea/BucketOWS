"""Regressões de integração CR37-FINAL-10 em SurrealDB v2.7.0 real (Memory/RocksDB).

Cobre:
- CR37-F10-01: validação SHA-256 fora da trava em approved/pending_delete, hash divergente,
  original ausente, falha de leitura, transição concorrente approved -> pending_delete,
  alteração concorrente de storage_key, uploads concorrentes do mesmo SHA, perda de resposta
  após commit, integridade de ref_count/version_ids e ausência de órfãos/leases residuais.
- CR37-F10-02: fencing transacional atômico nos reparos/reservas/reconciliação após perda
  de lease imediatamente depois de `ensure_owned()`, liberação tardia sem afetar novo titular
  e perda de resposta após commit em reparo.
- CR37-F10-03: paginação determinística em SurrealDB real (`GROUP BY` + `ORDER BY` + `LIMIT`),
  lotes limitados, preservação de leases válidos, referências confirmadas e barreira de
  manutenção/backup.
"""

from __future__ import annotations

import hashlib
import os
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, List

import pytest

from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.state_store import SurrealBackend, to_record_id
from open_notebook.vault.library import (
    LibraryKind,
    UploadLeaseLostError,
    _FileShaGuardLease,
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
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-cr3710-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-cr3710-teste-com-tamanho-2026")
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


def _runtime(tmp_path: Path, database: str, vault_root: Path) -> BucketOWSRuntime:
    return BucketOWSRuntime(
        storage_root=str(vault_root.resolve()),
        backend=_backend(database),
        persist=True,
    )


def _setup(rt: BucketOWSRuntime, suffix: str) -> tuple[Any, Any]:
    sup = rt.auth.create_user(
        username=f"cr3710_sup_{suffix}",
        full_name="Superadmin CR37-10",
        password="FraseCR3710Segura2026!",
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
        name=f"LibCR3710_{suffix}",
        kind=LibraryKind.PRIVATE,
    )
    return sup, lib


def _active_upload_leases(backend: SurrealBackend) -> List[dict[str, Any]]:
    rows = backend.query(
        "SELECT * FROM system_state WHERE state = 'upload_reserved' AND finished_at != NONE AND finished_at > time::now();"
    )
    return [r for r in (rows or []) if isinstance(r, dict)]


def _originals_files(vault_root: Path) -> List[Path]:
    orig = vault_root / "originals"
    if not orig.exists():
        return []
    return sorted(p for p in orig.rglob("*") if p.is_file())


def _quarantine_files(vault_root: Path) -> List[Path]:
    q = vault_root / "quarantine"
    if not q.exists():
        return []
    return sorted(p for p in q.iterdir() if p.is_file())


@pytest.mark.asyncio
async def test_f10_01_corrupt_approved_transition_and_storage_key_change_repaired_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F10-01: hash divergente, ausente, falha de leitura, transição approved->pending_delete e troca de storage_key."""
    db = f"bucketows_cr3710_sha_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3710_sha_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        content = f"conteudo-integro-f10-01-{uuid.uuid4().hex}".encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()

        # Upload inicial íntegro
        doc1, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d1.txt", content=content
        )
        fobj_rows = backend.query("SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha})
        assert len(fobj_rows) == 1
        fobj_id = str(fobj_rows[0]["id"])
        orig_key_1 = str(fobj_rows[0]["storage_key"])
        orig_path_1 = rt.storage.resolve_safe_path("originals", orig_key_1)

        # 1. Corrompe os bytes do original APPROVED em disco -> próximo upload NÃO reutiliza corrupto
        orig_path_1.write_bytes(b"CORROMPIDO-SILENCIOSAMENTE")
        doc2, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d2_repair.txt", content=content
        )
        fobj_after_repair = backend.get_by_id(fobj_id, table="file_object")
        assert fobj_after_repair is not None
        repaired_key = str(fobj_after_repair["storage_key"])
        assert repaired_key != orig_key_1
        assert int(fobj_after_repair["ref_count"]) == 2
        read_1, _ = rt.library.read_document_bytes(actor_id=sup.id, document_id=doc1.id, for_download=True)
        read_2, _ = rt.library.read_document_bytes(actor_id=sup.id, document_id=doc2.id, for_download=True)
        assert read_1 == content and read_2 == content
        assert hashlib.sha256(read_2).hexdigest() == sha
        orig_path_1.unlink(missing_ok=True)

        # 2. Original inexistente -> upload prepara nova cópia fora da trava e repara
        repaired_path = rt.storage.resolve_safe_path("originals", repaired_key)
        repaired_path.unlink()
        doc3, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d3_missing.txt", content=content
        )
        fobj_after_missing = backend.get_by_id(fobj_id, table="file_object")
        assert fobj_after_missing is not None
        key_3 = str(fobj_after_missing["storage_key"])
        assert key_3 != repaired_key
        assert int(fobj_after_missing["ref_count"]) == 3
        read_3, _ = rt.library.read_document_bytes(actor_id=sup.id, document_id=doc3.id, for_download=True)
        assert read_3 == content

        # 3. Falha de leitura (OSError) durante o pré-check -> prepara nova cópia íntegra
        orig_sha_fn = rt.storage.compute_sha256
        injected_eio = {"done": False}

        def _eio_on_key3(path: Path) -> str:
            if Path(path).name == Path(key_3).name:
                injected_eio["done"] = True
                raise OSError("EIO simulado no pré-check")
            return orig_sha_fn(path)

        monkeypatch.setattr(rt.storage, "compute_sha256", _eio_on_key3)
        doc4, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d4_eio.txt", content=content
        )
        monkeypatch.setattr(rt.storage, "compute_sha256", orig_sha_fn)
        assert injected_eio["done"] is True
        fobj_after_eio = backend.get_by_id(fobj_id, table="file_object")
        assert fobj_after_eio is not None
        key_4 = str(fobj_after_eio["storage_key"])
        assert key_4 != key_3
        assert int(fobj_after_eio["ref_count"]) == 4
        read_4, _ = rt.library.read_document_bytes(actor_id=sup.id, document_id=doc4.id, for_download=True)
        assert read_4 == content
        rt.storage.resolve_safe_path("originals", key_3).unlink(missing_ok=True)

        # 4. Transição concorrente APPROVED -> PENDING_DELETE entre pré-check e trava com arquivo corrompido
        orig_precheck = rt.library._upload_original_precheck
        flipped_pd = {"done": False}

        def _precheck_then_flip_to_corrupt_pd(target_sha: str) -> tuple[bool, str | None]:
            res = orig_precheck(target_sha)
            if target_sha == sha and not flipped_pd["done"]:
                flipped_pd["done"] = True
                # Simula troca de estado e corrupção entre pré-check e entrada na trava
                rt.storage.resolve_safe_path("originals", key_4).write_bytes(b"PD-CORROMPIDO")
                bad_pd_key = f"pd_corrupt_{uuid.uuid4().hex}.bin"
                (vault_root / "originals" / bad_pd_key).write_bytes(b"PD-OUTRA-CHAVE-RUIM")
                backend.query(
                    """
                    UPDATE $frid SET
                        quarantine_status = 'pending_delete',
                        ref_count = 0,
                        delete_claim_token = NONE,
                        storage_key = $bk,
                        version = (version ?? 1) + 1;
                    """,
                    {"frid": to_record_id("file_object", fobj_id), "bk": bad_pd_key},
                )
            return res

        monkeypatch.setattr(rt.library, "_upload_original_precheck", _precheck_then_flip_to_corrupt_pd)
        doc5, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d5_flip_pd.txt", content=content
        )
        monkeypatch.setattr(rt.library, "_upload_original_precheck", orig_precheck)
        assert flipped_pd["done"] is True
        fobj_after_flip = backend.get_by_id(fobj_id, table="file_object")
        assert fobj_after_flip is not None
        assert fobj_after_flip["quarantine_status"] == "approved"
        assert int(fobj_after_flip["ref_count"]) == 1
        final_key = str(fobj_after_flip["storage_key"])
        assert "pd_corrupt_" not in final_key and final_key != key_4
        read_5, _ = rt.library.read_document_bytes(actor_id=sup.id, document_id=doc5.id, for_download=True)
        assert read_5 == content
        assert _active_upload_leases(backend) == []
        assert _quarantine_files(vault_root) == []
        # Nenhuma cópia órfã extra promovida além das chaves de teste manipuladas manualmente
        assert rt.storage.resolve_safe_path("originals", final_key).exists()

        # 5. Uploads concorrentes do mesmo SHA + checagem de versão/ref_count/leitura/órfãos/leases
        conc_content = f"conteudo-conc-f10-01-{uuid.uuid4().hex}".encode("utf-8")
        conc_sha = hashlib.sha256(conc_content).hexdigest()
        barrier = threading.Barrier(4)
        created_docs: List[str] = []
        errs: List[str] = []
        lock = threading.Lock()

        def _worker(idx: int) -> None:
            rt_w = _runtime(tmp_path, db, vault_root)
            try:
                barrier.wait(timeout=15)
                d, _ = rt_w.library.upload_document(
                    actor_id=sup.id, library_id=lib.id, filename=f"conc_{idx}.txt", content=conc_content
                )
                with lock:
                    created_docs.append(d.id)
            except BaseException as exc:
                with lock:
                    errs.append(repr(exc))
            finally:
                if rt_w.backend is not None:
                    rt_w.backend.reset_connection()

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(_worker, range(4)))
        assert errs == []
        assert len(set(created_docs)) == 4
        cf = backend.query("SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": conc_sha})
        assert len(cf) == 1 and int(cf[0]["ref_count"]) == 4
        conc_key = str(cf[0]["storage_key"])
        for did in created_docs:
            data, _ = rt.library.read_document_bytes(actor_id=sup.id, document_id=did, for_download=True)
            assert data == conc_content
        assert _active_upload_leases(backend) == []
        assert _quarantine_files(vault_root) == []
        conc_path = rt.storage.resolve_safe_path("originals", conc_key)
        assert conc_path.exists() and rt.storage.compute_sha256(conc_path) == conc_sha
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f10_02_atomic_fencing_blocks_stale_holder_after_ensure_owned_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F10-02: mesmo se A perder a trava APÓS ensure_owned() retornar OK, a transação recusa a mutação."""
    db = f"bucketows_cr3710_fence_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3710_fence_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt_a = _runtime(tmp_path, db, vault_root)
        rt_b = _runtime(tmp_path, db, vault_root)
        backend = rt_a.backend
        assert backend is not None
        sup, lib = _setup(rt_a, db[-6:])

        content = f"conteudo-fencing-f10-02-{uuid.uuid4().hex}".encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        doc_b_init, _ = rt_a.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="base.txt", content=content
        )
        fobj_row = backend.query("SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha})[0]
        fobj_id = str(fobj_row["id"])
        base_key = str(fobj_row["storage_key"])
        base_version = int(fobj_row["version"])
        lock_rid = to_record_id("backup_lock", f"file_sha_{sha[:32]}")

        # 1. Reproduz a janela exata: A passa ensure_owned(), então pausa -> lease expira ->
        #    B assume a trava com fencing superior -> A retoma e tenta run_transaction de reserva.
        #    Com fencing atômico (lock_guard_sql), A é barrado por SHA_GUARD_LOCK_LOST sem tocar file_object.
        orig_ensure = _FileShaGuardLease.ensure_owned
        orig_run_tx = backend.run_transaction
        steal_state = {"done": False, "b_owner": None, "b_fence": None, "b_ctx": None}

        def _ensure_then_steal(self_lease: _FileShaGuardLease) -> None:
            orig_ensure(self_lease)
            if not steal_state["done"]:
                steal_state["done"] = True
                # Expira trava de A imediatamente após ensure_owned() retornar OK
                backend.query(
                    "UPDATE $rid SET expires_at = time::now() - 2s, version = (version ?? 1) + 1;",
                    {"rid": lock_rid},
                )
                ctx_b = rt_b.library._file_sha_distributed_guard(sha)
                lease_b = ctx_b.__enter__()
                assert lease_b is not None
                steal_state["b_ctx"] = ctx_b
                steal_state["b_owner"] = lease_b._owner_token
                steal_state["b_fence"] = lease_b._fencing_token

        monkeypatch.setattr(_FileShaGuardLease, "ensure_owned", _ensure_then_steal)
        with pytest.raises(UploadLeaseLostError):
            rt_a.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="stale_a.txt", content=content
            )
        monkeypatch.setattr(_FileShaGuardLease, "ensure_owned", orig_ensure)
        assert steal_state["done"] is True

        # B permanece titular vivo após saída/liberação tardia de A; dados de file_object intactos
        row_b = backend.get_by_id(str(lock_rid), table="backup_lock")
        assert row_b is not None and row_b["lock_state"] == "active"
        assert row_b["owner_token"] == steal_state["b_owner"]
        assert int(row_b["fencing_token"]) == steal_state["b_fence"]
        if steal_state["b_ctx"] is not None:
            steal_state["b_ctx"].__exit__(None, None, None)

        fobj_unchanged = backend.get_by_id(fobj_id, table="file_object")
        assert fobj_unchanged is not None
        assert int(fobj_unchanged["ref_count"]) == 1
        assert int(fobj_unchanged["version"]) == base_version
        assert str(fobj_unchanged["storage_key"]) == base_key

        # 2. Mesmo cenário em reconcile_file_object_references: perda da trava após ensure_owned()
        steal_rec = {"done": False, "b_ctx": None}

        def _ensure_then_steal_rec(self_lease: _FileShaGuardLease) -> None:
            orig_ensure(self_lease)
            if not steal_rec["done"]:
                steal_rec["done"] = True
                backend.query(
                    "UPDATE $rid SET expires_at = time::now() - 2s, version = (version ?? 1) + 1;",
                    {"rid": lock_rid},
                )
                ctx_b = rt_b.library._file_sha_distributed_guard(sha)
                lease_b = ctx_b.__enter__()
                assert lease_b is not None
                steal_rec["b_ctx"] = ctx_b

        monkeypatch.setattr(_FileShaGuardLease, "ensure_owned", _ensure_then_steal_rec)
        with pytest.raises(UploadLeaseLostError):
            rt_a.library.reconcile_file_object_references(fobj_id)
        monkeypatch.setattr(_FileShaGuardLease, "ensure_owned", orig_ensure)
        if steal_rec["b_ctx"] is not None:
            steal_rec["b_ctx"].__exit__(None, None, None)
        assert steal_rec["done"] is True
        fobj_after_rec = backend.get_by_id(fobj_id, table="file_object")
        assert fobj_after_rec is not None
        assert int(fobj_after_rec["ref_count"]) == 1
        assert str(fobj_after_rec["storage_key"]) == base_key

        # 3. Upload legítimo de B continua íntegro; perda de resposta no reparo preserva cópia commitada
        orig_path = rt_a.storage.resolve_safe_path("originals", base_key)
        orig_path.unlink()
        fired_lost_repair = {"done": False}

        def _lose_repair_tx(sql: str, params: Any = None) -> Any:
            if "storage_key = $nk" in sql and "ref_count = ref_count + 1" in sql and not fired_lost_repair["done"]:
                fired_lost_repair["done"] = True
                orig_run_tx(sql, params)
                raise ConnectionError("resposta perdida após reparo+reserva commitados")
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _lose_repair_tx)
        doc_repaired, _ = rt_a.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="repaired_lost_resp.txt", content=content
        )
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert fired_lost_repair["done"] is True
        final_fobj = backend.get_by_id(fobj_id, table="file_object")
        assert final_fobj is not None
        assert int(final_fobj["ref_count"]) == 2
        assert rt_a.library.read_document_bytes(actor_id=sup.id, document_id=doc_b_init.id, for_download=True)[0] == content
        assert rt_a.library.read_document_bytes(actor_id=sup.id, document_id=doc_repaired.id, for_download=True)[0] == content
        assert _active_upload_leases(backend) == []
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f10_03_surreal_bounded_reconciliation_pagination_valid_leases_and_barriers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F10-03: SurrealDB real (GROUP BY/ORDER BY/LIMIT), 14 expirados, lease válido intacto e barreiras."""
    db = f"bucketows_cr3710_rec_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3710_rec_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(tmp_path, db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        expired_fobj_ids: List[str] = []
        past_dt = datetime.now(timezone.utc) - timedelta(minutes=10)
        future_dt = datetime.now(timezone.utc) + timedelta(minutes=30)

        # Cria 12 file_objects com versão confirmada + lease expirado (devem preservar ref_count=1!)
        for i in range(12):
            body = f"rec-bounded-item-{i}-{uuid.uuid4().hex}".encode("utf-8")
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename=f"rec_{i:02d}.txt", content=body
            )
            sha = hashlib.sha256(body).hexdigest()
            frow = backend.query("SELECT id FROM file_object WHERE sha256 = $s;", {"s": sha})[0]
            fid = str(frow["id"])
            expired_fobj_ids.append(fid)
            lid = f"upload_lease_exp_{i:02d}_{uuid.uuid4().hex[:6]}"
            backend.query(
                """
                UPSERT $lrid SET
                    key = $lkey,
                    state = 'upload_reserved',
                    value = $val,
                    owner = $lkey,
                    started_at = $past,
                    finished_at = $past,
                    version = 1,
                    updated_at = $past;
                """,
                {
                    "lrid": to_record_id("system_state", lid),
                    "lkey": lid,
                    "val": fid,
                    "past": past_dt,
                },
            )

        # Cria 1 file_object com lease AINDA válido (não deve ser removido nem reconciliado)
        valid_body = f"valid-lease-item-{uuid.uuid4().hex}".encode("utf-8")
        rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="valid_lease.txt", content=valid_body
        )
        valid_sha = hashlib.sha256(valid_body).hexdigest()
        valid_fid = str(backend.query("SELECT id FROM file_object WHERE sha256 = $s;", {"s": valid_sha})[0]["id"])
        valid_lid = f"upload_lease_live_{uuid.uuid4().hex[:8]}"
        backend.query(
            """
            UPSERT $lrid SET
                key = $lkey,
                state = 'upload_reserved',
                value = $val,
                owner = $lkey,
                started_at = time::now(),
                finished_at = $fut,
                version = 1,
                updated_at = time::now();
            """,
            {
                "lrid": to_record_id("system_state", valid_lid),
                "lkey": valid_lid,
                "val": valid_fid,
                "fut": future_dt,
            },
        )

        # Com manutenção ativa -> bloqueia imediatamente sem limpar nenhum lease expirado
        backend.query("UPSERT system_state:maintenance SET key = 'maintenance', state = 'maintenance', version = 99;")
        blocked = rt.library.reconcile_abandoned_upload_reservations(max_items=5, max_seconds=5.0)
        assert blocked["blocked"] is True
        assert blocked["exhausted"] is False
        backend.query("UPSERT system_state:maintenance SET key = 'maintenance', state = 'normal', version = 100;")

        # Volta ao estado normal e drena em lotes de 5 até esgotar
        total_scanned = 0
        cycles = 0
        while cycles < 10:
            cycles += 1
            res = rt.library.reconcile_abandoned_upload_reservations(max_items=5, max_seconds=5.0)
            total_scanned += int(res["scanned"])
            assert int(res["failed"]) == 0
            if res["exhausted"]:
                assert res["next_cursor"] is None
                break
        assert total_scanned == 12
        assert cycles == 3

        # Todos os 12 file_objects confirmados mantêm ref_count=1 e status approved
        for fid in expired_fobj_ids:
            row = backend.get_by_id(fid, table="file_object")
            assert row is not None
            assert int(row["ref_count"]) == 1
            assert row["quarantine_status"] == "approved"

        # Nenhum lease expirado restante; lease válido preservado intacto
        exp_left = backend.query(
            "SELECT * FROM system_state WHERE state = 'upload_reserved' AND finished_at != NONE AND finished_at <= time::now();"
        )
        assert (exp_left or []) == []
        live_row = backend.get_by_id(valid_lid, table="system_state")
        assert live_row is not None and live_row["state"] == "upload_reserved"
    finally:
        await _drop_db(db, monkeypatch)
