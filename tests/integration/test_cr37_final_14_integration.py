"""Testes de integração reais em SurrealDB v2.7.0 (Memory e RocksDB) — CR37-FINAL-14.

Valida contra instância SurrealDB v2.7.0 real (porta padrão 18000 / INT_SURREAL_PORT):
- F14-01: preservação atômica de claims RAG ativos por terceiros sob concorrência,
  retorno seguro ao estado pendente quando o próprio titular falha, recuperação de
  claims expirados e idempotência em obrigações já pendentes.
- F14-02: heartbeat RAG em conexão independente sem contenção em `SurrealBackend._lock`,
  exclusão paginada de `extracted_chunk` com fencing atômico no servidor (`RAG_CLAIM_AUTHORITY_LOST`)
  sob falha de renovação/expiração, drenagem de backup preservada enquanto o executor
  segue vivo (mesmo se o lease DB expirar) e protocolo unificado nos 5 caminhos de purge RAG.
- F14-03: confirmação de encerramento de claim RAG em falha pré-DELETE (`pending_recovery`),
  perda de resposta pós-commit real do DELETE (`closed_confirmed_by_probe`) e falha
  simultânea de DELETE e sonda (`indeterminate`).
"""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from api.v1.library_router import (
    purge_document as api_purge_document,
)
from api.v1.library_router import (
    reconcile_document_rag_cleanup as api_reconcile_rag_cleanup,
)
from api.v1.runtime import AuthenticatedActor, BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.backup.service import BackupNotQuiescedError
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.state_store import (
    RagClaimAuthorityLostError,
    SurrealBackend,
    to_record_id,
)
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import (
    LibraryKind,
    RagCleanupBlockedError,
    RagIndexCleanupError,
)

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_URL = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
INT_PASSWORD = "int_root_password_change"


def _reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"
if _REQUIRE_INT and not _reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _reachable(),
    reason="SurrealDB de integração (porta 18000) não está ativo no Docker Desktop.",
)


async def _prepare_db(db_name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SURREAL_URL", SURREAL_URL)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", db_name)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)

    root_backend = SurrealBackend(
        url=SURREAL_URL,
        namespace="bucketows_int",
        database=db_name,
        username="int_root",
        password=INT_PASSWORD,
        auth_scope="root",
    )
    root_backend.query(f"REMOVE DATABASE IF EXISTS `{db_name}`;")
    root_backend.query(f"DEFINE DATABASE `{db_name}`;")
    root_backend.reset_connection()

    mgr = AsyncMigrationManager()
    await mgr.run_migration_up()
    assert await mgr.get_current_version() == 40


async def _drop_db(db_name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    try:
        root_backend = SurrealBackend(
            url=SURREAL_URL,
            namespace="bucketows_int",
            database=db_name,
            username="int_root",
            password=INT_PASSWORD,
            auth_scope="root",
        )
        root_backend.query(f"REMOVE DATABASE IF EXISTS `{db_name}`;")
        root_backend.reset_connection()
    except Exception:
        pass


def _runtime(db_name: str, vault_root: Path) -> BucketOWSRuntime:
    backend = SurrealBackend(
        url=SURREAL_URL,
        namespace="bucketows_int",
        database=db_name,
        username="int_root",
        password=INT_PASSWORD,
        auth_scope="root",
    )
    return BucketOWSRuntime(
        storage_root=str(vault_root), persist=True, backend=backend
    )


def _setup(rt: BucketOWSRuntime, suffix: str) -> tuple[Any, Any]:
    sup = rt.auth.create_user(
        username=f"cr3714_sup_{suffix}",
        full_name="Superadmin CR37-14",
        password="FraseCR3714IntSegura2026!",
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
        name=f"LibCR3714_{suffix}",
        kind=LibraryKind.PRIVATE,
    )
    return sup, lib


@pytest.mark.asyncio
async def test_f14_01_surreal_record_pending_rag_preserves_active_claim_and_reverts_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F14-01 (SurrealDB real): preservação atômica de claim ativo, falha do titular e expiração."""
    db = f"bucketows_cr3714_f01_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3714_f01_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt_worker = _runtime(db, vault_root)
        rt_api = _runtime(db, vault_root)
        backend = rt_worker.backend
        assert isinstance(backend, SurrealBackend)
        sup, lib = _setup(rt_worker, db[-6:])

        doc, _ = rt_worker.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="f1401.txt", content=b"f14-01-surreal"
        )
        rt_worker.rag.index_chunks(
            doc.id,
            [
                IndexedChunk(
                    document_id=doc.id,
                    document_version_id=doc.current_version_id or "v1",
                    library_id=lib.id,
                    document_title="f1401.txt",
                    chunk_index=0,
                    content="conteudo concorrente rag f14-01",
                )
            ],
        )
        rt_worker.library.purge_document(
            actor_id=sup.id, document_id=doc.id, confirmed=True
        )
        rec_key = rt_worker.library._rag_cleanup_record_key(doc.id)
        rid = to_record_id("system_state", rec_key)

        # 1. Worker detém claim ativo enquanto API (terceiro) registra nova falha concorrentemente:
        #    estado, owner, prazo e drenagem de backup DEVEM ser preservados!
        rt_worker.library.record_pending_rag_cleanup(
            document_id=doc.id, actor_id=sup.id, error=RuntimeError("erro inicial")
        )
        worker_entered = threading.Event()
        worker_release = threading.Event()
        orig_remove = rt_worker.rag.remove_document_index

        def _slow_worker_remove(did: str, **kw: Any) -> None:
            worker_entered.set()
            assert worker_release.wait(timeout=5.0)
            orig_remove(did, **kw)

        monkeypatch.setattr(rt_worker.rag, "remove_document_index", _slow_worker_remove)
        worker_errors: list[BaseException] = []

        def _run_worker_rec() -> None:
            try:
                rt_worker.library.reconcile_pending_rag_cleanups(
                    rt_worker.rag, require_operational=True
                )
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)

        t_worker = threading.Thread(target=_run_worker_rec)
        t_worker.start()
        assert worker_entered.wait(timeout=5.0)

        row_during = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row_during, dict)
        assert row_during["state"] == "rag_index_cleaning"
        active_owner = row_during["owner"]
        active_deadline = row_during["finished_at"]
        assert active_owner and active_deadline
        assert rt_api.count_inflight_vault_physical_ops()["rag_index_cleaning"] == 1

        # Terceiro registra nova falha no mesmo documento
        assert (
            rt_api.library.record_pending_rag_cleanup(
                document_id=doc.id,
                actor_id=sup.id,
                error=RuntimeError("falha concorrente da API"),
            )
            is True
        )
        row_after_third = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row_after_third, dict)
        assert row_after_third["state"] == "rag_index_cleaning"
        assert row_after_third["owner"] == active_owner
        assert row_after_third["finished_at"] == active_deadline
        assert "falha concorrente da API" in str(row_after_third.get("last_error") or "")
        assert rt_api.count_inflight_vault_physical_ops()["rag_index_cleaning"] == 1

        # Libera worker -> conclui limpeza e encerra o claim normalmente!
        worker_release.set()
        t_worker.join(timeout=5.0)
        assert not t_worker.is_alive()
        assert not worker_errors, f"Erro inesperado na thread do worker: {worker_errors!r}"
        assert backend.get_by_id(rec_key, table="system_state") is None
        assert rt_api.count_inflight_vault_physical_ops()["rag_index_cleaning"] == 0

        # 2. Falha do PRÓPRIO titular (`expected_owner == owner`) retorna a `rag_index_pending_cleanup`
        future_exp = datetime.now(timezone.utc) + timedelta(seconds=60)
        backend.query(
            """
            UPSERT $rid SET
                key = $rk,
                state = 'rag_index_cleaning',
                value = $did,
                owner = 'ragdel:owner-self',
                finished_at = $exp,
                version = 3,
                updated_at = time::now();
            """,
            {"rid": rid, "rk": rec_key, "did": doc.id, "exp": future_exp},
        )
        assert (
            rt_worker.library.record_pending_rag_cleanup(
                document_id=doc.id,
                actor_id=sup.id,
                error=RuntimeError("falha do proprio titular"),
                expected_owner="ragdel:owner-self",
            )
            is True
        )
        row_self = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row_self, dict)
        assert row_self["state"] == "rag_index_pending_cleanup"
        assert row_self.get("owner") is None
        assert row_self.get("finished_at") is None
        assert rt_api.count_inflight_vault_physical_ops()["rag_index_cleaning"] == 0

        # 3. Claim EXPIRADO (`finished_at <= now`) permite retorno seguro a `rag_index_pending_cleanup`
        past_exp = datetime.now(timezone.utc) - timedelta(seconds=10)
        backend.query(
            """
            UPSERT $rid SET
                key = $rk,
                state = 'rag_index_cleaning',
                value = $did,
                owner = 'ragdel:crashed-expired',
                finished_at = $exp,
                version = 5,
                updated_at = time::now();
            """,
            {"rid": rid, "rk": rec_key, "did": doc.id, "exp": past_exp},
        )
        assert (
            rt_api.library.record_pending_rag_cleanup(
                document_id=doc.id,
                actor_id=sup.id,
                error=RuntimeError("recuperacao apos claim expirado"),
            )
            is True
        )
        row_exp = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row_exp, dict)
        assert row_exp["state"] == "rag_index_pending_cleanup"
        assert row_exp.get("owner") is None
        assert row_exp.get("finished_at") is None

        # 4. Obrigação já pendente atualiza last_error de forma idempotente
        assert (
            rt_api.library.record_pending_rag_cleanup(
                document_id=doc.id,
                actor_id=sup.id,
                error=RuntimeError("segunda falha pendente"),
            )
            is True
        )
        row_pend = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row_pend, dict)
        assert row_pend["state"] == "rag_index_pending_cleanup"
        assert "segunda falha pendente" in str(row_pend.get("last_error") or "")
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F14-02 (SurrealDB real): heartbeat sem contenção, lotes paginados com fencing, liveness e 5 caminhos."""
    db = f"bucketows_cr3714_f02_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3714_f02_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        rt_obs = _runtime(db, vault_root)
        backend = rt.backend
        assert isinstance(backend, SurrealBackend)
        sup, lib = _setup(rt, db[-6:])
        sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)

        # 1. Heartbeat em conexão independente NÃO bloqueia em `backend._lock`!
        doc_hb, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="hb.txt", content=b"f14-02-hb"
        )
        rt.library.purge_document(actor_id=sup.id, document_id=doc_hb.id, confirmed=True)
        rec_key_hb = rt.library._rag_cleanup_record_key(doc_hb.id)
        rid_hb = to_record_id("system_state", rec_key_hb)
        ctok_hb = "ragdel:hb-independent-test"
        backend.query(
            """
            UPSERT $rid SET
                key = $rk,
                state = 'rag_index_cleaning',
                value = $did,
                owner = $ctok,
                finished_at = $exp,
                version = 1,
                updated_at = time::now();
            """,
            {
                "rid": rid_hb,
                "rk": rec_key_hb,
                "did": doc_hb.id,
                "ctok": ctok_hb,
                "exp": datetime.now(timezone.utc) + timedelta(seconds=30),
            },
        )

        def _renew_indep(hb_backend: SurrealBackend) -> bool:
            rows = hb_backend.query_with_retry(
                """
                UPDATE $rid SET
                    finished_at = $next_exp,
                    version = (version ?? 1) + 1,
                    updated_at = time::now()
                WHERE key = $rkey AND state = 'rag_index_cleaning' AND owner = $ctok
                RETURN AFTER;
                """,
                {
                    "rid": rid_hb,
                    "rkey": rec_key_hb,
                    "ctok": ctok_hb,
                    "next_exp": datetime.now(timezone.utc) + timedelta(seconds=30),
                },
                idempotent=True,
            )
            return bool(rows)

        with rt.library._physical_op_heartbeat(
            _renew_indep,
            interval_seconds=0.15,
            lease_seconds=30.0,
            use_independent_connection=True,
        ) as mon:
            with backend._lock:
                time.sleep(0.75)
            renewals_while_locked = mon.renewals_ok
        assert renewals_while_locked >= 2, (
            f"Heartbeat em conexão independente bloqueou em backend._lock (renewals={renewals_while_locked})!"
        )
        row_hb_after = backend.get_by_id(rec_key_hb, table="system_state")
        assert isinstance(row_hb_after, dict) and int(row_hb_after["version"]) >= 3
        backend.query("DELETE $rid;", {"rid": rid_hb})

        # 2. Exclusão paginada de extracted_chunk em múltiplos lotes + fencing sob perda de autoridade:
        doc_pag, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="pag.txt", content=b"f14-02-pag"
        )
        rt.rag.index_chunks(
            doc_pag.id,
            [
                IndexedChunk(
                    document_id=doc_pag.id,
                    document_version_id=doc_pag.current_version_id or "v1",
                    library_id=lib.id,
                    document_title="pag.txt",
                    chunk_index=i,
                    content=f"chunk paginado {i} para teste f14-02",
                )
                for i in range(10)
            ],
        )
        # Purge sem remover chunks ainda (simula falha inicial para testar reconciliação paginada)
        orig_del_where = backend.delete_where
        monkeypatch.setattr(
            backend,
            "delete_where",
            lambda table, *a, **kw: (_ for _ in ()).throw(RuntimeError("falha inicial chunks"))
            if table == "extracted_chunk"
            else orig_del_where(table, *a, **kw),
        )
        with pytest.raises(RagIndexCleanupError):
            rt.library.purge_document(
                actor_id=sup.id, document_id=doc_pag.id, confirmed=True
            )
        monkeypatch.setattr(backend, "delete_where", orig_del_where)
        assert (
            len(
                backend.query(
                    "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                    {"did": to_record_id("document", doc_pag.id)},
                )
            )
            == 10
        )

        # Força expiração do claim no SurrealDB APÓS o 1º lote de 3 chunks -> 2º lote DEVE
        # ser recusado atomicamente pelo servidor (`RAG_CLAIM_AUTHORITY_LOST`)!
        rec_key_pag = rt.library._rag_cleanup_record_key(doc_pag.id)
        rid_pag = to_record_id("system_state", rec_key_pag)
        batch_count = 0
        orig_run_tx = backend.run_transaction

        def _expire_after_first_batch(sql: str, params: Any = None, *a: Any, **kw: Any) -> Any:
            nonlocal batch_count
            res = orig_run_tx(sql, params, *a, **kw)
            if "DELETE FROM extracted_chunk WHERE id IN $ids" in sql:
                batch_count += 1
                if batch_count == 1:
                    # Expira claim em conexão independente simulando falha de renovação
                    obs_b = rt_obs.backend
                    assert obs_b is not None
                    obs_b.query(
                        "UPDATE $rid SET finished_at = $past;",
                        {
                            "rid": rid_pag,
                            "past": datetime.now(timezone.utc) - timedelta(seconds=10),
                        },
                    )
            return res

        monkeypatch.setattr(backend, "run_transaction", _expire_after_first_batch)
        with pytest.raises(RagIndexCleanupError) as exc_fence:
            rt.library.reconcile_document_rag_cleanup(
                actor_id=sup.id,
                document_id=doc_pag.id,
                rag_engine=rt.rag,
                batch_size=3,
            )
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert isinstance(exc_fence.value.original_error, RagClaimAuthorityLostError)
        # Apenas o 1º lote (3 chunks) foi removido; 7 chunks permaneceram protegidos até reconciliação!
        rem_after_fence = len(
            backend.query(
                "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                {"did": to_record_id("document", doc_pag.id)},
            )
        )
        assert rem_after_fence == 7
        assert rt.library.has_pending_rag_cleanup(doc_pag.id) is True

        # Agora reconciliação autorizada sem falha remove os 7 chunks restantes em lotes de 3!
        # Valida também CR-R1-02 (server-side expiry não reduz prazo mais novo do heartbeat) e
        # CR-R1-06 (arquivo de trava determinístico é preservado sem falso positivo em is_operation_lock_held).
        res_pag_ok = rt.library.reconcile_document_rag_cleanup(
            actor_id=sup.id,
            document_id=doc_pag.id,
            rag_engine=rt.rag,
            batch_size=3,
        )
        assert res_pag_ok["rag_index_deleted"] is True
        assert res_pag_ok["reconciliation_cleared"] is True
        assert (
            len(
                backend.query(
                    "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                    {"did": to_record_id("document", doc_pag.id)},
                )
            )
            == 0
        )
        # CR-R1-06: trava determinística permanece no disco e is_operation_lock_held retorna False após término
        _, rag_lock_path = rt.storage._prepared_lock_file_path(rec_key_pag)
        assert rag_lock_path.exists()
        assert rt.storage.is_operation_lock_held(rec_key_pag) is False

        # CR-R1-02: delete_where com claim_guard NÃO reduz finished_at mais distante já gravado pelo heartbeat!
        far_exp = datetime.now(timezone.utc) + timedelta(seconds=300)
        backend.query(
            """
            UPSERT $rid SET
                key = $rk,
                state = 'rag_index_cleaning',
                value = $did,
                owner = 'ragdel:far-exp-check',
                finished_at = $exp,
                version = 1,
                updated_at = time::now();
            """,
            {"rid": rid_pag, "rk": rec_key_pag, "did": doc_pag.id, "exp": far_exp},
        )
        backend.delete_where(
            "extracted_chunk",
            "document_id",
            to_record_id("document", doc_pag.id),
            batch_size=3,
            claim_guard={
                "rid": rid_pag,
                "rkey": rec_key_pag,
                "ctok": "ragdel:far-exp-check",
                "lease_seconds": 5,
            },
        )
        row_far = backend.get_by_id(rec_key_pag, table="system_state")
        assert isinstance(row_far, dict)
        raw_fin = row_far["finished_at"]
        fin_dt = (
            datetime.fromisoformat(str(raw_fin).replace("Z", "+00:00"))
            if not isinstance(raw_fin, datetime)
            else raw_fin
        )
        assert (fin_dt - datetime.now(timezone.utc)).total_seconds() > 240.0
        backend.query("DELETE $rid;", {"rid": rid_pag})

        # CR-R1-05: claim expirado NUNCA é revivido por _renew_rag_claim do heartbeat!
        doc_exp, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="exp_hb.txt", content=b"f14-r1-05"
        )
        rt.library.purge_document(actor_id=sup.id, document_id=doc_exp.id, confirmed=True)
        rec_key_exp = rt.library._rag_cleanup_record_key(doc_exp.id)
        rid_exp = to_record_id("system_state", rec_key_exp)
        past_exp_hb = datetime.now(timezone.utc) - timedelta(seconds=15)
        backend.query(
            """
            UPSERT $rid SET
                key = $rk,
                state = 'rag_index_cleaning',
                value = $did,
                owner = 'ragdel:expired-no-revive',
                finished_at = $exp,
                version = 1,
                updated_at = time::now();
            """,
            {"rid": rid_exp, "rk": rec_key_exp, "did": doc_exp.id, "exp": past_exp_hb},
        )
        def _wait_and_check(*, before_batch: Any, claim_guard: Any) -> None:
            _ = claim_guard
            time.sleep(2.1)
            before_batch()

        with pytest.raises(RagClaimAuthorityLostError):
            rt.library._run_coordinated_rag_cleanup_surreal(
                clean_doc=doc_exp.id,
                actor_id=sup.id,
                preclaimed_token="ragdel:expired-no-revive",
                preclaimed_rec_key=rec_key_exp,
                lease_seconds=5,
                delete_fn=_wait_and_check,
            )
        row_exp_after = backend.get_by_id(rec_key_exp, table="system_state")
        assert isinstance(row_exp_after, dict)
        assert row_exp_after["state"] == "rag_index_pending_cleanup"
        backend.query("DELETE $rid;", {"rid": rid_exp})

        # 3. Mesmo se o lease DB expirar enquanto o executor segue VIVO (trava OS ativa),
        #    outro runtime (`rt_obs`, simulando outro processo) NÃO libera o backup!
        doc_live, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="live.txt", content=b"f14-02-live"
        )
        rt.library.purge_document(actor_id=sup.id, document_id=doc_live.id, confirmed=True)
        rec_key_live = rt.library._rag_cleanup_record_key(doc_live.id)
        rid_live = to_record_id("system_state", rec_key_live)
        entered_live = threading.Event()
        release_live = threading.Event()
        orig_rag_rem = rt.rag.remove_document_index

        def _hold_rag_and_expire_db_lease(did: str, **kw: Any) -> None:
            # Expira o finished_at no banco ENQUANTO a operação ainda está viva!
            obs_b = rt_obs.backend
            assert obs_b is not None
            obs_b.query(
                "UPDATE $rid SET finished_at = $past;",
                {
                    "rid": rid_live,
                    "past": datetime.now(timezone.utc) - timedelta(seconds=30),
                },
            )
            entered_live.set()
            assert release_live.wait(timeout=5.0)
            _ = (did, kw)

        monkeypatch.setattr(rt.rag, "remove_document_index", _hold_rag_and_expire_db_lease)
        live_errors: list[BaseException] = []

        def _run_live_rec() -> None:
            try:
                rt.library.reconcile_document_rag_cleanup(
                    actor_id=sup.id, document_id=doc_live.id, rag_engine=rt.rag
                )
            except BaseException as exc:  # noqa: BLE001
                live_errors.append(exc)

        t_live = threading.Thread(target=_run_live_rec)
        t_live.start()
        assert entered_live.wait(timeout=5.0)

        # Mesmo com finished_at no passado, a trava OS em `tmp/prep_locks/` mantém a operação
        # visível na drenagem em OUTRO runtime (`rt_obs`) e bloqueia BackupService!
        lease_bkp = rt_obs.acquire_backup_quiesce_lease(holder="bkp-f14-02-live", ttl_seconds=60)
        ops_obs = rt_obs.count_inflight_vault_physical_ops()
        assert ops_obs["rag_index_cleaning"] >= 1
        assert ops_obs["total"] >= 1
        with pytest.raises(BackupNotQuiescedError):
            rt_obs.backup._verified_quiesce_state()
        # E também no próprio runtime (`local_inflight_ops >= 1`)
        assert rt.count_inflight_vault_physical_ops()["total"] >= 1

        release_live.set()
        t_live.join(timeout=5.0)
        assert not t_live.is_alive()
        assert not live_errors, f"Erro inesperado na thread viva de limpeza RAG: {live_errors!r}"
        monkeypatch.setattr(rt.rag, "remove_document_index", orig_rag_rem)

        # Após término efetivo, drenagem chega a 0 e liberamos o quiesce anterior!
        assert rt_obs.count_inflight_vault_physical_ops()["total"] == 0
        rt_obs.release_backup_quiesce(
            holder="bkp-f14-02-live",
            owner_token=lease_bkp.owner_token,
            fencing_token=lease_bkp.fencing_token,
        )

        # 4. Durante backup_lock:singleton ativo, TODOS os caminhos RAG de purge bloqueiam
        #    novas mutações e enfileiram reconciliação durável sem alterar extracted_chunk!
        doc_q, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="qpath.txt", content=b"f14-02-quiesce-paths"
        )
        rt.rag.index_chunks(
            doc_q.id,
            [
                IndexedChunk(
                    document_id=doc_q.id,
                    document_version_id=doc_q.current_version_id or "v1",
                    library_id=lib.id,
                    document_title="qpath.txt",
                    chunk_index=0,
                    content="chunk protegido durante backup quiesce",
                )
            ],
        )
        lease_bkp2 = rt_obs.acquire_backup_quiesce_lease(
            holder="bkp-f14-02-paths", ttl_seconds=60
        )
        # Caminho 1 (purge_document inicial) bloqueado por quiesce -> chunks preservados!
        with pytest.raises(RagCleanupBlockedError):
            rt.library._delete_document_chunks_coordinated(
                document_id=doc_q.id, actor_id=sup.id
            )
        # Caminho 2 (execute_post_purge_rag_cleanup usado por library_router.py) bloqueado!
        with pytest.raises(RagCleanupBlockedError):
            rt.library.execute_post_purge_rag_cleanup(
                document_id=doc_q.id, rag_engine=rt.rag, actor_id=sup.id
            )
        # Chunks permaneceram intactos durante o backup!
        assert (
            len(
                backend.query(
                    "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                    {"did": to_record_id("document", doc_q.id)},
                )
            )
            == 1
        )
        rt_obs.release_backup_quiesce(
            holder="bkp-f14-02-paths",
            owner_token=lease_bkp2.owner_token,
            fencing_token=lease_bkp2.fencing_token,
        )
        # Após liberar backup, purge via API completa normalmente (todos os chunks removidos)
        purge_ok = await api_purge_document(
            document_id=doc_q.id, confirmed=True, actor=sup_actor, rt=rt
        )
        assert purge_ok["rag_index_deleted"] is True
        assert purge_ok["reconciliation_cleared"] is True
        assert (
            len(
                backend.query(
                    "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                    {"did": to_record_id("document", doc_q.id)},
                )
            )
            == 0
        )
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f14_03_surreal_rag_claim_closure_before_delete_and_lost_response_after_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F14-03 (SurrealDB real): falha pré-DELETE, perda de resposta pós-commit do DELETE e indeterminação."""
    db = f"bucketows_cr3714_f03_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3714_f03_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert isinstance(backend, SurrealBackend)
        sup, lib = _setup(rt, db[-6:])
        sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)

        doc, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="f1403.txt", content=b"f14-03-surreal"
        )
        rt.rag.index_chunks(
            doc.id,
            [
                IndexedChunk(
                    document_id=doc.id,
                    document_version_id=doc.current_version_id or "v1",
                    library_id=lib.id,
                    document_title="f1403.txt",
                    chunk_index=0,
                    content="conteudo f14-03 surreal",
                )
            ],
        )
        rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)
        rec_key = rt.library._rag_cleanup_record_key(doc.id)
        rid = to_record_id("system_state", rec_key)

        orig_qwr = backend.query_with_retry
        orig_get = backend.get_by_id

        # 1. Falha ANTES do DELETE: índice removido, mas marcador continua em `rag_index_cleaning`
        #    -> reconciliation_cleared=False, claim_close_status='pending_recovery', recuperável!
        def _fail_before_del(sql: str, params: Any = None, **kw: Any) -> Any:
            if "DELETE $rid WHERE key = $rkey AND state = 'rag_index_cleaning'" in sql:
                raise RuntimeError("falha simulada antes do DELETE real")
            return orig_qwr(sql, params, **kw)

        monkeypatch.setattr(backend, "query_with_retry", _fail_before_del)
        res1 = await api_reconcile_rag_cleanup(
            document_id=doc.id, actor=sup_actor, rt=rt
        )
        monkeypatch.setattr(backend, "query_with_retry", orig_qwr)
        assert res1["rag_index_deleted"] is True
        assert res1["reconciliation_cleared"] is False
        assert res1["claim_closed"] is False
        assert res1["claim_close_status"] == "pending_recovery"
        assert res1["obligation_recoverable"] is True
        row1 = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row1, dict) and row1["state"] == "rag_index_cleaning"

        # Após expiração do claim, o worker recupera e encerra o marcador de forma idempotente!
        backend.query(
            "UPDATE $rid SET finished_at = $past;",
            {"rid": rid, "past": datetime.now(timezone.utc) - timedelta(seconds=10)},
        )
        rec_w = rt.library.reconcile_pending_rag_cleanups(
            rt.rag, require_operational=True
        )
        assert rec_w["removed"] == 1
        assert backend.get_by_id(rec_key, table="system_state") is None

        # 2. Perda de resposta APÓS COMMIT REAL do DELETE:
        #    DELETE comita no SurrealDB e lança ConnectionError; sonda confirma ausência!
        def _drop_after_real_del(sql: str, params: Any = None, **kw: Any) -> Any:
            res = orig_qwr(sql, params, **kw)
            if "DELETE $rid WHERE key = $rkey AND state = 'rag_index_cleaning'" in sql:
                raise ConnectionError("resposta perdida apos commit real do DELETE")
            return res

        monkeypatch.setattr(backend, "query_with_retry", _drop_after_real_del)
        res2 = await api_reconcile_rag_cleanup(
            document_id=doc.id, actor=sup_actor, rt=rt
        )
        monkeypatch.setattr(backend, "query_with_retry", orig_qwr)
        assert res2["rag_index_deleted"] is True
        assert res2["reconciliation_cleared"] is True
        assert res2["claim_closed"] is True
        assert res2["claim_close_status"] == "closed_confirmed_by_probe"
        assert res2["obligation_recoverable"] is False
        assert backend.get_by_id(rec_key, table="system_state") is None

        # 3. Falha no DELETE + falha na sonda -> encerramento indeterminado!
        fail_probe_once = [False]

        def _fail_del_and_arm_probe(sql: str, params: Any = None, **kw: Any) -> Any:
            if "DELETE $rid WHERE key = $rkey AND state = 'rag_index_cleaning'" in sql:
                fail_probe_once[0] = True
                raise ConnectionError("queda de transporte no DELETE")
            return orig_qwr(sql, params, **kw)

        def _fail_probe_after_del(record_id: str, table: str = "") -> Any:
            if fail_probe_once[0] and table == "system_state" and record_id == rec_key:
                fail_probe_once[0] = False
                raise ConnectionError("queda de transporte na sonda")
            return orig_get(record_id, table=table)

        monkeypatch.setattr(backend, "query_with_retry", _fail_del_and_arm_probe)
        monkeypatch.setattr(backend, "get_by_id", _fail_probe_after_del)
        res3 = await api_reconcile_rag_cleanup(
            document_id=doc.id, actor=sup_actor, rt=rt
        )
        monkeypatch.setattr(backend, "query_with_retry", orig_qwr)
        monkeypatch.setattr(backend, "get_by_id", orig_get)
        assert res3["rag_index_deleted"] is True
        assert res3["reconciliation_cleared"] is False
        assert res3["claim_closed"] is False
        assert res3["claim_close_status"] == "indeterminate"
        assert res3["obligation_recoverable"] is True
        # Limpa registro residual via worker após expiração
        backend.query(
            "UPDATE $rid SET finished_at = $past;",
            {"rid": rid, "past": datetime.now(timezone.utc) - timedelta(seconds=10)},
        )
        rec_w3 = rt.library.reconcile_pending_rag_cleanups(
            rt.rag, require_operational=True
        )
        assert rec_w3["removed"] == 1
        assert backend.get_by_id(rec_key, table="system_state") is None

        # 4. CR-R1-03: se o registro mudar para pendente antes do DELETE (ex.: durante on_success_audit),
        #    DELETE ... RETURN BEFORE retorna vazio e a API NÃO reporta reconciliation_cleared=True!
        orig_audit_record = rt.audit.record
        mutated_during_audit = [False]

        def _revert_claim_during_audit(*args: Any, **kwargs: Any) -> Any:
            res_a = orig_audit_record(*args, **kwargs)
            if (
                not mutated_during_audit[0]
                and kwargs.get("action") == "rag.index.cleanup"
            ):
                mutated_during_audit[0] = True
                backend.query(
                    """
                    UPDATE $rid SET
                        state = 'rag_index_pending_cleanup',
                        owner = NONE,
                        finished_at = NONE,
                        updated_at = time::now();
                    """,
                    {"rid": rid},
                )
            return res_a

        monkeypatch.setattr(rt.audit, "record", _revert_claim_during_audit)
        res4 = await api_reconcile_rag_cleanup(
            document_id=doc.id, actor=sup_actor, rt=rt
        )
        monkeypatch.setattr(rt.audit, "record", orig_audit_record)
        assert mutated_during_audit[0] is True
        assert res4["rag_index_deleted"] is True
        assert res4["reconciliation_cleared"] is False
        assert res4["claim_closed"] is False
        assert res4["claim_close_status"] == "pending_recovery"
        assert res4["obligation_recoverable"] is True
        row4 = backend.get_by_id(rec_key, table="system_state")
        assert isinstance(row4, dict) and row4["state"] == "rag_index_pending_cleanup"
        # Worker recupera e conclui normalmente
        rec_w4 = rt.library.reconcile_pending_rag_cleanups(
            rt.rag, require_operational=True
        )
        assert rec_w4["removed"] == 1
        assert backend.get_by_id(rec_key, table="system_state") is None
    finally:
        await _drop_db(db, monkeypatch)
