"""Regressões de integração CR37-FINAL-12 em SurrealDB v2.7.0 real (Memory e RocksDB).

Cobre integralmente:
- CR37-F12-02: isolamento entre `purge_document` e obrigações globais de limpeza física
  (originais substituídos e `file_object` de outros documentos), consistência do índice RAG,
  tombstones, auditoria, preservação de arquivos referenciados e recuperação posterior.
- CR37-F12-03: responsabilidade durável em `system_state` para cópias preparadas em `originals/`
  antes da gravação física, consumo atômico nas cinco transações de adoção e todos os 13 pontos
  obrigatórios de interrupção, concorrência, perda de resposta, indeterminação e fencing, sem
  nenhuma limpeza manual de teste.
- CR37-F12-04: reconciliação periódica limitada no worker e via `reconcile_pending_file_unlinks`,
  persistência após reinício, backlog com `max_items`, isolamento de `OSError`, concorrência entre
  dois workers, preservação de cópias ativas, barreiras reais (`backup_lock:singleton` e
  `system_state:maintenance`) e `stop_event` cooperativo.
- CR37-F12-05: inventário `dry-run` (`inventory_physical_originals`) distinguindo órfãos históricos
  pré-FINAL-12 de cópias preparadas ativas, obrigações recuperáveis e originais referenciados,
  sem exclusão destrutiva indiscriminada.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import signal
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

import pytest

from api.v1.library_router import purge_document as api_purge_document
from api.v1.runtime import AuthenticatedActor, BucketOWSRuntime
from commands.bucketows_worker import BucketOWSWorker
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.state_store import (
    SurrealBackend,
    SurrealTransactionError,
    _normalize_from_surreal,
    to_record_id,
)
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import (
    Document,
    DocumentVersion,
    LibraryKind,
    UploadLeaseLostError,
    _PreparedOriginal,
)
from open_notebook.vault.storage import StoredFileMetadata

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
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-cr3712-teste-com-tamanho-2026")
    monkeypatch.setenv(
        "OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-cr3712-teste-com-tamanho-2026"
    )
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


def _runtime(database: str, vault_root: Path) -> BucketOWSRuntime:
    return BucketOWSRuntime(
        storage_root=str(vault_root.resolve()),
        backend=_backend(database),
        persist=True,
    )


def _setup(rt: BucketOWSRuntime, suffix: str) -> tuple[Any, Any]:
    sup = rt.auth.create_user(
        username=f"cr3712_sup_{suffix}",
        full_name="Superadmin CR37-12",
        password="FraseCR3712Segura2026!",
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
        name=f"LibCR3712_{suffix}",
        kind=LibraryKind.PRIVATE,
    )
    return sup, lib


def _ver_of(rt: BucketOWSRuntime, doc: Document) -> DocumentVersion:
    assert doc.current_version_id is not None
    return rt.library.versions[doc.current_version_id]


def _storage_key_of(backend: SurrealBackend, file_object_id: str) -> str:
    row = backend.get_by_id(file_object_id, table="file_object")
    assert isinstance(row, dict)
    return str(row["storage_key"])


@pytest.mark.asyncio
async def test_f12_02_surreal_purge_isolates_cross_document_unlink_errors_and_cleans_rag_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-02: purge de B no SurrealDB real não falha por OSError de A/E e limpa RAG de B."""
    db = f"bucketows_cr3712_f02_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3712_f02_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)

        c_a = b"conteudo-surreal-doc-a-galaxia-andromeda"
        c_b = b"conteudo-surreal-doc-b-nebulosa-carina"
        c_shared = b"conteudo-surreal-compartilhado-quasar"
        c_e = b"conteudo-surreal-doc-e-falha-previa"
        c_self_fail = b"conteudo-surreal-doc-d-falha-propria"

        doc_a1, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="a1.txt", content=c_a
        )
        ver_a1 = _ver_of(rt, doc_a1)
        old_key_a = _storage_key_of(backend, ver_a1.file_object_id)
        rt.storage.resolve_safe_path("originals", old_key_a).write_bytes(b"CORRUPT-A")
        doc_a2, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="a2.txt", content=c_a
        )
        ver_a2 = _ver_of(rt, doc_a2)
        new_key_a = _storage_key_of(backend, ver_a1.file_object_id)
        assert new_key_a != old_key_a

        doc_b, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="b.txt", content=c_b
        )
        ver_b = _ver_of(rt, doc_b)
        key_b = _storage_key_of(backend, ver_b.file_object_id)

        doc_s1, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="s1.txt", content=c_shared
        )
        ver_s1 = _ver_of(rt, doc_s1)
        doc_s2, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="s2.txt", content=c_shared
        )
        shared_key = _storage_key_of(backend, ver_s1.file_object_id)

        doc_e, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="e.txt", content=c_e
        )
        ver_e = _ver_of(rt, doc_e)
        key_e = _storage_key_of(backend, ver_e.file_object_id)

        doc_d, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d.txt", content=c_self_fail
        )
        ver_d = _ver_of(rt, doc_d)
        key_d = _storage_key_of(backend, ver_d.file_object_id)

        for d_item, v_item, text_kw in (
            (doc_a2, ver_a2, "galaxia andromeda exclusiva"),
            (doc_b, ver_b, "nebulosa carina exclusiva"),
            (doc_d, ver_d, "supernova cassiopeia exclusiva"),
        ):
            rt.library.documents.patch(d_item.id, {"status": "ready"})
            rt.rag.index_chunks(
                d_item.id,
                [
                    IndexedChunk(
                        document_id=d_item.id,
                        document_version_id=v_item.id,
                        library_id=lib.id,
                        document_title=d_item.title,
                        chunk_index=0,
                        content=text_kw,
                        embedding=[0.2, 0.4, 0.6],
                    )
                ],
            )

        failing_keys = {old_key_a, key_e, key_d}
        orig_del = rt.storage.delete_original_if_unreferenced

        def _fail_selected(storage_key: str, ref_count: int) -> bool:
            if storage_key in failing_keys:
                raise OSError(f"EACCES persistente em '{storage_key}'")
            return orig_del(storage_key, ref_count)

        monkeypatch.setattr(
            rt.storage, "delete_original_if_unreferenced", _fail_selected
        )

        rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_e.id)
        with pytest.raises(OSError, match="EACCES persistente"):
            rt.library.purge_document(
                actor_id=sup.id, document_id=doc_e.id, confirmed=True
            )
        pre_rec = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        assert pre_rec["failed"] >= 1
        rep_a_rows = backend.query(
            "SELECT * FROM system_state WHERE state = 'replaced_original_pending_unlink' AND value = $v;",
            {"v": old_key_a},
        )
        assert len(rep_a_rows) == 1
        assert "EACCES persistente" in str(rep_a_rows[0].get("last_error") or "")

        # Purge de B via endpoint da API conclui com sucesso apesar de old_key_a e key_e falharem
        rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_b.id)
        resp = await api_purge_document(
            document_id=doc_b.id, confirmed=True, actor=actor, rt=rt
        )
        assert "tombstone" in resp["message"]
        assert backend.get_by_id(doc_b.id, table="document") is None
        assert not rt.storage.resolve_safe_path("originals", key_b).exists()
        b_chunks_db = backend.query(
            "SELECT id FROM extracted_chunk WHERE document_id = $did;",
            {"did": to_record_id("document", doc_b.id)},
        )
        assert b_chunks_db == []
        assert all(
            h.document_id != doc_b.id
            for h in rt.rag.search(
                user_id=sup.id,
                permission_epoch=int(getattr(sup, "permission_epoch", 1)),
                query="nebulosa carina exclusiva",
            )
        )
        tomb_b = backend.query(
            "SELECT * FROM deletion_tombstone WHERE target_id = $tid;",
            {"tid": doc_b.id},
        )
        assert len(tomb_b) == 1

        # Purge de D falha no unlink do PRÓPRIO arquivo de D -> propaga erro, mas remove chunks RAG de D
        rt.library.soft_delete_document(actor_id=sup.id, document_id=doc_d.id)
        with pytest.raises(OSError, match="EACCES persistente"):
            await api_purge_document(
                document_id=doc_d.id, confirmed=True, actor=actor, rt=rt
            )
        d_chunks_db = backend.query(
            "SELECT id FROM extracted_chunk WHERE document_id = $did;",
            {"did": to_record_id("document", doc_d.id)},
        )
        assert d_chunks_db == []
        assert all(
            h.document_id != doc_d.id
            for h in rt.rag.search(
                user_id=sup.id,
                permission_epoch=int(getattr(sup, "permission_epoch", 1)),
                query="supernova cassiopeia exclusiva",
            )
        )

        monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", orig_del)
        backend.reset_connection()
        rt2 = _runtime(db, vault_root)
        post_rec = rt2.library.reconcile_pending_file_unlinks(
            max_items=20, require_operational=False
        )
        assert post_rec["removed"] == 3
        assert post_rec["failed"] == 0
        assert not rt2.storage.resolve_safe_path("originals", old_key_a).exists()
        assert not rt2.storage.resolve_safe_path("originals", key_e).exists()
        assert not rt2.storage.resolve_safe_path("originals", key_d).exists()
        assert rt2.storage.resolve_safe_path("originals", new_key_a).exists()
        assert rt2.storage.resolve_safe_path("originals", shared_key).exists()
        assert (
            rt2.library.read_document_bytes(
                actor_id=sup.id, document_id=doc_a1.id, for_download=True
            )[0]
            == c_a
        )
        assert (
            rt2.library.read_document_bytes(
                actor_id=sup.id, document_id=doc_s1.id, for_download=True
            )[0]
            == c_shared
        )
        _ = doc_s2
        if rt2.backend is not None:
            rt2.backend.reset_connection()
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f12_03_prepared_originals_all_13_interruption_and_concurrency_points(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-03: exercita todos os 13 cenários de falha/interrupção/concorrência sem limpeza manual."""
    db = f"bucketows_cr3712_f03_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3712_f03_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        def _prep_rows() -> List[Dict[str, Any]]:
            rows = backend.query(
                """
                SELECT * FROM system_state
                WHERE state IN [
                    'prepared_original_active',
                    'prepared_original_pending_unlink',
                    'prepared_original_deleting'
                ];
                """
            )
            return [
                _normalize_from_surreal(r)
                for r in (rows or [])
                if isinstance(r, dict)
            ]

        # 1. Interrupção ANTES da criação física / registro persistente
        orig_precheck = rt.library._upload_original_precheck
        monkeypatch.setattr(
            rt.library,
            "_upload_original_precheck",
            lambda _sha: (_ for _ in ()).throw(RuntimeError("falha antes do registro")),
        )
        with pytest.raises(RuntimeError, match="falha antes do registro"):
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="p1.txt", content=b"p1-bytes"
            )
        monkeypatch.setattr(rt.library, "_upload_original_precheck", orig_precheck)
        assert _prep_rows() == []

        # 2. Morte abrupta APÓS registro persistente em system_state e ANTES da cópia física
        orig_copy = rt.storage.copy_quarantine_to_original
        orig_discard = rt.library._discard_prepared_original
        monkeypatch.setattr(
            rt.storage,
            "copy_quarantine_to_original",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                RuntimeError("kill antes de gravar bytes")
            ),
        )
        monkeypatch.setattr(
            rt.library, "_discard_prepared_original", lambda *_a, **_kw: False
        )
        with pytest.raises(RuntimeError, match="kill antes de gravar bytes"):
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="p2.txt", content=b"p2-bytes"
            )
        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", orig_copy)
        monkeypatch.setattr(rt.library, "_discard_prepared_original", orig_discard)
        assert len(_prep_rows()) == 1
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE state = 'prepared_original_active';"
        )
        s_p2 = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        assert s_p2["scanned"] == 1
        assert _prep_rows() == []

        # 3. Morte abrupta DURANTE a preparação física deixando arquivo parcial `.part`
        def _crash_leaving_part(qp: Path, expected_sha: str) -> tuple[str, Path]:
            _ = qp
            pre_key = getattr(rt.storage._prealloc_local, "storage_key", None)
            rt.storage._prealloc_local.storage_key = None
            assert pre_key is not None
            dest = rt.storage.resolve_safe_path("originals", str(pre_key))
            dest.parent.mkdir(parents=True, exist_ok=True)
            part = dest.parent / f".{dest.name}.part"
            part.write_bytes(b"partial-uncommitted-bytes")
            raise RuntimeError(f"SIGKILL mid-copy ({expected_sha[:8]})")

        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", _crash_leaving_part)
        monkeypatch.setattr(
            rt.library, "_discard_prepared_original", lambda *_a, **_kw: False
        )
        with pytest.raises(RuntimeError, match="SIGKILL mid-copy"):
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="p3.txt", content=b"p3-bytes"
            )
        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", orig_copy)
        monkeypatch.setattr(rt.library, "_discard_prepared_original", orig_discard)
        p3_rows = _prep_rows()
        assert len(p3_rows) == 1
        p3_dest = rt.storage.resolve_safe_path("originals", str(p3_rows[0]["value"]))
        p3_part = p3_dest.parent / f".{p3_dest.name}.part"
        assert p3_part.exists()
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE state = 'prepared_original_active';"
        )
        s_p3 = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        assert s_p3["removed"] == 1
        assert not p3_part.exists() and not p3_dest.exists()
        assert _prep_rows() == []

        # 4. Morte abrupta APÓS cópia física e ANTES de adquirir _file_sha_distributed_guard
        orig_sha_guard = rt.library._file_sha_distributed_guard
        monkeypatch.setattr(
            rt.library,
            "_file_sha_distributed_guard",
            lambda _sha: (_ for _ in ()).throw(RuntimeError("SIGKILL antes da trava SHA")),
        )
        monkeypatch.setattr(
            rt.library, "_discard_prepared_original", lambda *_a, **_kw: False
        )
        with pytest.raises(RuntimeError, match="SIGKILL antes da trava SHA"):
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="p4.txt", content=b"p4-bytes"
            )
        monkeypatch.setattr(rt.library, "_file_sha_distributed_guard", orig_sha_guard)
        monkeypatch.setattr(rt.library, "_discard_prepared_original", orig_discard)
        p4_rows = _prep_rows()
        assert len(p4_rows) == 1
        p4_key = str(p4_rows[0]["value"])
        assert rt.storage.resolve_safe_path("originals", p4_key).exists()
        assert (
            rt.library.reconcile_pending_file_unlinks(require_operational=False)[
                "removed"
            ]
            == 0
        )
        assert rt.storage.resolve_safe_path("originals", p4_key).exists()
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE key = $k;",
            {"k": str(p4_rows[0]["key"])},
        )
        rt_restart = _runtime(db, vault_root)
        assert (
            rt_restart.library.reconcile_pending_file_unlinks(require_operational=False)[
                "removed"
            ]
            == 1
        )
        if rt_restart.backend is not None:
            rt_restart.backend.reset_connection()
        assert not rt.storage.resolve_safe_path("originals", p4_key).exists()
        assert _prep_rows() == []

        # 5. Morte abrupta APÓS adquirir trava por SHA e ANTES da transação de adoção
        orig_surreal_res = rt.library._reserve_or_promote_file_object_surreal
        monkeypatch.setattr(
            rt.library,
            "_reserve_or_promote_file_object_surreal",
            lambda **_kw: (_ for _ in ()).throw(
                RuntimeError("SIGKILL dentro da trava antes da tx")
            ),
        )
        monkeypatch.setattr(
            rt.library, "_discard_prepared_original", lambda *_a, **_kw: False
        )
        with pytest.raises(RuntimeError, match="SIGKILL dentro da trava antes da tx"):
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="p5.txt", content=b"p5-bytes"
            )
        monkeypatch.setattr(
            rt.library, "_reserve_or_promote_file_object_surreal", orig_surreal_res
        )
        monkeypatch.setattr(rt.library, "_discard_prepared_original", orig_discard)
        assert len(_prep_rows()) == 1
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE state = 'prepared_original_active';"
        )
        assert (
            rt.library.reconcile_pending_file_unlinks(require_operational=False)[
                "removed"
            ]
            == 1
        )
        assert _prep_rows() == []

        # 6. Rollback confirmado durante a transação de adoção -> descarte imediato seguro
        orig_run_tx = backend.run_transaction

        def _rollback_create_tx(sql: str, params: Any = None) -> Any:
            if "CREATE $rid CONTENT $data" in sql:
                raise SurrealTransactionError(["FALHA_SIMULADA_ROLLBACK_CREATE"])
            return orig_run_tx(sql, params)

        monkeypatch.setattr(backend, "run_transaction", _rollback_create_tx)
        with pytest.raises(SurrealTransactionError):
            rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename="p6.txt", content=b"p6-bytes"
            )
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert _prep_rows() == []

        # 7. Resposta perdida APÓS commit na criação inicial -> probe confirma adoção sem órfãos
        lost_create_once = {"done": False}

        def _lost_resp_create_tx(sql: str, params: Any = None) -> Any:
            res = orig_run_tx(sql, params)
            if "CREATE $rid CONTENT $data" in sql and not lost_create_once["done"]:
                lost_create_once["done"] = True
                raise ConnectionError("resposta perdida após commit de CREATE file_object")
            return res

        monkeypatch.setattr(backend, "run_transaction", _lost_resp_create_tx)
        doc_p7, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="p7_adopted.txt",
            content=b"p7-conteudo-adotado-pos-perda-resposta",
        )
        ver_p7 = _ver_of(rt, doc_p7)
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert lost_create_once["done"] is True
        assert _prep_rows() == []
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc_p7.id, for_download=True
            )[0]
            == b"p7-conteudo-adotado-pos-perda-resposta"
        )

        # 8a. Falha simultânea de transação + probe (transação NÃO cometeu)
        p7_key_initial = _storage_key_of(backend, ver_p7.file_object_id)
        rt.storage.resolve_safe_path("originals", p7_key_initial).write_bytes(b"CORRUPT-8A")
        orig_qwr = backend.query_with_retry
        indet_8a = {"fired": False}

        def _tx_fail_no_commit(sql: str, params: Any = None) -> Any:
            if "replaced_original_pending_unlink" in sql and not indet_8a["fired"]:
                indet_8a["fired"] = True
                raise ConnectionError("queda antes do commit 8a")
            return orig_run_tx(sql, params)

        def _probe_fail_8a(sql: str, params: Any = None, **kw: Any) -> Any:
            if indet_8a["fired"] and "SELECT * FROM $rid LIMIT 1" in sql:
                raise ConnectionError("probe indisponível 8a")
            return orig_qwr(sql, params, **kw)

        monkeypatch.setattr(backend, "run_transaction", _tx_fail_no_commit)
        monkeypatch.setattr(backend, "query_with_retry", _probe_fail_8a)
        with pytest.raises(ConnectionError):
            rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename="p8a.txt",
                content=b"p7-conteudo-adotado-pos-perda-resposta",
            )
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        monkeypatch.setattr(backend, "query_with_retry", orig_qwr)
        rows_8a = _prep_rows()
        assert len(rows_8a) == 1
        key_8a = str(rows_8a[0]["value"])
        assert rt.storage.resolve_safe_path("originals", key_8a).exists()
        assert rt.storage.resolve_safe_path("originals", p7_key_initial).exists()

        # 9 & 10. Falha de E/S na recuperação (ponto 9) e queda após unlink antes de DELETE $prid (ponto 10)
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE key = $k;",
            {"k": str(rows_8a[0]["key"])},
        )
        orig_del_prep = rt.storage.delete_prepared_original_artifacts
        monkeypatch.setattr(
            rt.storage,
            "delete_prepared_original_artifacts",
            lambda _k: (_ for _ in ()).throw(OSError("EIO na recuperação da obrigação 9")),
        )
        s_p9 = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        monkeypatch.setattr(rt.storage, "delete_prepared_original_artifacts", orig_del_prep)
        assert s_p9["failed"] == 1
        p9_row = backend.get_by_id(str(rows_8a[0]["key"]), table="system_state")
        assert p9_row is not None
        assert p9_row["state"] == "prepared_original_pending_unlink"
        assert "EIO na recuperação" in str(p9_row.get("last_error") or "")

        fail_confirm_10 = {"armed": False}

        def _unlink_then_arm_crash(skey: str) -> bool:
            res = orig_del_prep(skey)
            fail_confirm_10["armed"] = True
            return res

        def _fail_delete_confirm(sql: str, params: Any = None, **kw: Any) -> Any:
            if fail_confirm_10["armed"] and "DELETE $prid" in sql:
                fail_confirm_10["armed"] = False
                raise ConnectionError("queda após unlink antes de DELETE $prid")
            return orig_qwr(sql, params, **kw)

        def _fail_delete_confirm_tx(sql: str, params: Any = None) -> Any:
            if fail_confirm_10["armed"] and "DELETE $prid" in sql:
                fail_confirm_10["armed"] = False
                raise ConnectionError("queda após unlink antes de DELETE $prid")
            return orig_run_tx(sql, params)

        monkeypatch.setattr(
            rt.storage, "delete_prepared_original_artifacts", _unlink_then_arm_crash
        )
        monkeypatch.setattr(backend, "query_with_retry", _fail_delete_confirm)
        monkeypatch.setattr(backend, "run_transaction", _fail_delete_confirm_tx)
        s_p10_a = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        monkeypatch.setattr(rt.storage, "delete_prepared_original_artifacts", orig_del_prep)
        monkeypatch.setattr(backend, "query_with_retry", orig_qwr)
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert s_p10_a["failed"] == 1
        assert not rt.storage.resolve_safe_path("originals", key_8a).exists()
        p10_row = backend.get_by_id(str(rows_8a[0]["key"]), table="system_state")
        assert p10_row is not None and p10_row["state"] == "prepared_original_deleting"
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE key = $k;",
            {"k": str(rows_8a[0]["key"])},
        )
        s_p10_b = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        assert s_p10_b["scanned"] == 1 and s_p10_b["failed"] == 0
        assert _prep_rows() == []

        # 8b. Transação COMETEU antes da queda simultânea de tx + probe:
        #     novo arquivo adotado é preservado e antigo substituído é limpo!
        indet_8b = {"fired": False}

        def _tx_commit_then_drop(sql: str, params: Any = None) -> Any:
            res = orig_run_tx(sql, params)
            if "replaced_original_pending_unlink" in sql and not indet_8b["fired"]:
                indet_8b["fired"] = True
                raise ConnectionError("queda pós-commit 8b")
            return res

        def _probe_fail_8b(sql: str, params: Any = None, **kw: Any) -> Any:
            if indet_8b["fired"] and "SELECT * FROM $rid LIMIT 1" in sql:
                raise ConnectionError("probe indisponível 8b")
            return orig_qwr(sql, params, **kw)

        monkeypatch.setattr(backend, "run_transaction", _tx_commit_then_drop)
        monkeypatch.setattr(backend, "query_with_retry", _probe_fail_8b)
        with pytest.raises(ConnectionError):
            rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename="p8b.txt",
                content=b"p7-conteudo-adotado-pos-perda-resposta",
            )
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        monkeypatch.setattr(backend, "query_with_retry", orig_qwr)
        backend.query(
            "UPDATE system_state SET finished_at = time::now() - 2s WHERE state = 'upload_reserved';"
        )
        rt.library.reconcile_abandoned_upload_reservations()
        s_8b = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        assert s_8b["removed"] == 1
        assert not rt.storage.resolve_safe_path("originals", p7_key_initial).exists()
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc_p7.id, for_download=True
            )[0]
            == b"p7-conteudo-adotado-pos-perda-resposta"
        )

        # 11 & 13. Adoção externa com owner_token inválido (11) e perda de lease da cópia preparada (13)
        c_p11 = b"p11-conteudo-protegido-contra-adocao-externa"
        sha_p11 = hashlib.sha256(c_p11).hexdigest()
        q_p11 = rt.storage.subdir("quarantine") / "q_p11.bin"
        q_p11.write_bytes(c_p11)
        tracked_11: List[_PreparedOriginal] = []
        legit_prep = rt.library._create_prepared_original(
            q_path=q_p11,
            sha256=sha_p11,
            upload_lease_id="upload_lease_p11",
            lease_seconds=120,
            tracked_out=tracked_11,
        )
        forged_prep = _PreparedOriginal(
            record_key=legit_prep.record_key,
            storage_key=legit_prep.storage_key,
            owner_token="prep:forged_foreign_token",
            sha256=sha_p11,
        )
        with pytest.raises(UploadLeaseLostError):
            with rt.library._file_sha_distributed_guard(sha_p11) as g11:
                rt.library._reserve_or_promote_file_object_surreal(
                    q_path=q_p11,
                    sha256=sha_p11,
                    content_size=len(c_p11),
                    mime_type="text/plain",
                    prepared_originals=[forged_prep],
                    guard_lease=g11,
                )

        orig_renew_prep = rt.library._renew_prepared_original_lease

        def _expire_after_renew(prep_obj: _PreparedOriginal, *, lease_seconds: int) -> None:
            orig_renew_prep(prep_obj, lease_seconds=lease_seconds)
            backend.query(
                "UPDATE system_state SET finished_at = time::now() - 2s WHERE key = $k;",
                {"k": prep_obj.record_key},
            )

        monkeypatch.setattr(
            rt.library, "_renew_prepared_original_lease", _expire_after_renew
        )
        with pytest.raises(UploadLeaseLostError):
            with rt.library._file_sha_distributed_guard(sha_p11) as g13:
                rt.library._reserve_or_promote_file_object_surreal(
                    q_path=q_p11,
                    sha256=sha_p11,
                    content_size=len(c_p11),
                    mime_type="text/plain",
                    prepared_originals=[legit_prep],
                    guard_lease=g13,
                )
        monkeypatch.setattr(
            rt.library, "_renew_prepared_original_lease", orig_renew_prep
        )
        q_p11.unlink(missing_ok=True)
        assert backend.query("SELECT * FROM file_object WHERE sha256 = $s;", {"s": sha_p11}) == []

        # 12. Dois workers concorrentes tentando limpar a mesma cópia preparada expirada
        rt_w1 = _runtime(db, vault_root)
        rt_w2 = _runtime(db, vault_root)
        entered_w1 = threading.Event()
        release_w1 = threading.Event()
        orig_w1_del = rt_w1.storage.delete_prepared_original_artifacts

        def _paused_w1_del(skey: str) -> bool:
            if skey == legit_prep.storage_key:
                entered_w1.set()
                assert release_w1.wait(timeout=15.0)
            return orig_w1_del(skey)

        monkeypatch.setattr(
            rt_w1.storage, "delete_prepared_original_artifacts", _paused_w1_del
        )

        def _worker_call(w_rt: BucketOWSRuntime) -> Dict[str, Any]:
            try:
                return w_rt.library.reconcile_pending_file_unlinks(
                    require_operational=False
                )
            finally:
                if w_rt.backend is not None:
                    w_rt.backend.reset_connection()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_worker_call, rt_w1)
            assert entered_w1.wait(timeout=15.0)
            f2 = pool.submit(_worker_call, rt_w2)
            r2 = f2.result(timeout=15.0)
            release_w1.set()
            r1 = f1.result(timeout=15.0)

        assert r1["failed"] == 0 and r2["failed"] == 0
        assert r1["removed"] + r2["removed"] == 1
        assert not rt.storage.resolve_safe_path("originals", legit_prep.storage_key).exists()
        assert _prep_rows() == []

        diag = rt.library.diagnose_integrity()
        assert diag["healthy"] is True, diag
        inv_final = rt.library.inventory_physical_originals()
        assert inv_final["untracked_historical_orphans"] == []
        assert inv_final["recoverable_unlink_obligations"] == []
        assert inv_final["active_prepared_originals"] == []
        all_fobjs = [
            StoredFileMetadata.model_validate(_normalize_from_surreal(r))
            for r in (backend.query("SELECT * FROM file_object;") or [])
            if isinstance(r, dict)
        ]
        assert rt.storage.reconcile(all_fobjs)["orphans"] == []
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f12_04_surreal_periodic_worker_reconcile_barriers_backlog_restart_and_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-04: limpeza sem purge posterior, backlog limitado, barreiras reais no banco e worker real."""
    db = f"bucketows_cr3712_f04_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3712_f04_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        _env_for_db(db, monkeypatch)
        monkeypatch.setenv("STORAGE_ROOT", str(vault_root.resolve()))
        monkeypatch.setenv("WORKER_HEARTBEAT_FILE", str(tmp_path / "worker_f12.hb"))
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        doc_live, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="live.txt",
            content=b"arquivo-ativo-preservado-f12-04",
        )
        ver_live = _ver_of(rt, doc_live)
        live_key = _storage_key_of(backend, ver_live.file_object_id)

        q_inflight = rt.storage.subdir("quarantine") / "q_inflight.bin"
        c_inflight = b"copia-preparada-em-voo-vigente"
        q_inflight.write_bytes(c_inflight)
        inflight_tracked: List[_PreparedOriginal] = []
        inflight_prep = rt.library._create_prepared_original(
            q_path=q_inflight,
            sha256=hashlib.sha256(c_inflight).hexdigest(),
            upload_lease_id="lease_inflight",
            lease_seconds=300,
            tracked_out=inflight_tracked,
        )
        q_inflight.unlink(missing_ok=True)

        obligation_keys: List[str] = []
        for idx in range(6):
            raw_c = f"doc-substituido-{idx}-{uuid.uuid4().hex}".encode("utf-8")
            doc_i, _ = rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename=f"rep_{idx}.txt",
                content=raw_c,
            )
            ver_i = _ver_of(rt, doc_i)
            old_k = _storage_key_of(backend, ver_i.file_object_id)
            rt.storage.resolve_safe_path("originals", old_k).write_bytes(b"CORRUPT")
            rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename=f"rep_{idx}_v2.txt",
                content=raw_c,
            )
            obligation_keys.append(old_k)

            q_exp = rt.storage.subdir("quarantine") / f"q_exp_{idx}.bin"
            c_exp = f"prep-expirada-{idx}-{uuid.uuid4().hex}".encode("utf-8")
            q_exp.write_bytes(c_exp)
            exp_list: List[_PreparedOriginal] = []
            p_exp = rt.library._create_prepared_original(
                q_path=q_exp,
                sha256=hashlib.sha256(c_exp).hexdigest(),
                upload_lease_id=f"lease_exp_{idx}",
                lease_seconds=60,
                tracked_out=exp_list,
            )
            q_exp.unlink(missing_ok=True)
            backend.query(
                "UPDATE system_state SET finished_at = time::now() - 5s WHERE key = $k;",
                {"k": p_exp.record_key},
            )
            obligation_keys.append(p_exp.storage_key)

        backend.query(
            """
            UPSERT system_state:maintenance SET
                key = 'maintenance',
                state = 'draining',
                updated_at = time::now();
            """
        )
        blocked_maint = rt.library.reconcile_pending_file_unlinks(
            max_items=4, require_operational=True
        )
        assert blocked_maint["blocked"] is True
        assert blocked_maint["removed"] == 0

        backend.query(
            """
            UPSERT system_state:maintenance SET
                key = 'maintenance',
                state = 'normal',
                updated_at = time::now();
            UPSERT backup_lock:singleton SET
                lock_state = 'active',
                holder = 'backup-test',
                owner_token = 'tok-bkp',
                fencing_token = 1,
                version = 1,
                acquired_at = time::now(),
                heartbeat_at = time::now(),
                expires_at = time::now() + 120s;
            """
        )
        blocked_bkp = rt.library.reconcile_pending_file_unlinks(
            max_items=4, require_operational=True
        )
        assert blocked_bkp["blocked"] is True
        assert blocked_bkp["removed"] == 0

        backend.query(
            "UPDATE backup_lock:singleton SET lock_state = 'idle', expires_at = time::now() - 1s;"
        )

        ev_stop = threading.Event()
        ev_stop.set()
        res_stopped = rt.library.reconcile_pending_file_unlinks(
            max_items=4, stop_event=ev_stop, require_operational=True
        )
        assert res_stopped["stopped_early"] is True
        assert res_stopped["removed"] == 0

        rt_restarted = _runtime(db, vault_root)
        transient_fail_key = obligation_keys[0]
        orig_del_unr = rt_restarted.storage.delete_original_if_unreferenced
        orig_del_prep = rt_restarted.storage.delete_prepared_original_artifacts
        fail_armed = {"on": True}

        def _fail_one_unr(skey: str, rc: int) -> bool:
            if fail_armed["on"] and skey == transient_fail_key:
                raise OSError("EACCES temporário em item 0")
            return orig_del_unr(skey, rc)

        def _fail_one_prep(skey: str) -> bool:
            if fail_armed["on"] and skey == transient_fail_key:
                raise OSError("EACCES temporário em item 0")
            return orig_del_prep(skey)

        monkeypatch.setattr(
            rt_restarted.storage, "delete_original_if_unreferenced", _fail_one_unr
        )
        monkeypatch.setattr(
            rt_restarted.storage, "delete_prepared_original_artifacts", _fail_one_prep
        )

        b1 = rt_restarted.library.reconcile_pending_file_unlinks(
            max_items=4, require_operational=True
        )
        assert b1["scanned"] == 4
        assert b1["exhausted"] is False

        fail_armed["on"] = False
        rt_peer = _runtime(db, vault_root)

        def _drain_worker(w_rt: BucketOWSRuntime) -> int:
            removed_sum = 0
            for _ in range(5):
                s = w_rt.library.reconcile_pending_file_unlinks(
                    max_items=4, require_operational=True
                )
                removed_sum += int(s["removed"])
            return removed_sum

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_drain_worker, rt_restarted)
            fb = pool.submit(_drain_worker, rt_peer)
            total_drained = (
                int(b1["removed"])
                + fa.result(timeout=20.0)
                + fb.result(timeout=20.0)
            )
        if rt_restarted.backend is not None:
            rt_restarted.backend.reset_connection()
        if rt_peer.backend is not None:
            rt_peer.backend.reset_connection()
        assert total_drained == 12

        # Executa ciclo real de `BucketOWSWorker.run_forever` com 1 nova obrigação substituída
        rt.storage.resolve_safe_path("originals", live_key).write_bytes(b"CORRUPT-LIVE")
        rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="live_repaired.txt",
            content=b"arquivo-ativo-preservado-f12-04",
        )
        assert rt.storage.resolve_safe_path("originals", live_key).exists()

        worker = BucketOWSWorker(backend=_backend(db))
        registered: Dict[int, Any] = {}
        orig_sig = signal.signal

        def _cap_sig(sig: Any, handler: Any) -> Any:
            registered[int(sig)] = handler
            return None

        monkeypatch.setattr(signal, "signal", _cap_sig)
        ticks = 0

        async def _fake_process_one() -> bool:
            nonlocal ticks
            ticks += 1
            if ticks >= 2:
                registered[int(signal.SIGTERM)](signal.SIGTERM, None)
            return False

        worker.process_one_job = _fake_process_one  # type: ignore[method-assign]
        try:
            await worker.run_forever(poll_interval=0.02)
        finally:
            monkeypatch.setattr(signal, "signal", orig_sig)
            if worker.backend is not None:
                worker.backend.reset_connection()

        assert not rt.storage.resolve_safe_path("originals", live_key).exists()
        assert rt.storage.resolve_safe_path("originals", inflight_prep.storage_key).exists()
        assert (
            rt.library.read_document_bytes(
                actor_id=sup.id, document_id=doc_live.id, for_download=True
            )[0]
            == b"arquivo-ativo-preservado-f12-04"
        )
        rt.library._discard_prepared_original(inflight_prep)
        assert not rt.storage.resolve_safe_path("originals", inflight_prep.storage_key).exists()
        _ = asyncio
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f12_05_surreal_inventory_distinguishes_historical_orphans_without_destructive_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR37-F12-05: inventário dry-run distingue órfãos históricos pré-FINAL-12 sem apagá-los."""
    db = f"bucketows_cr3712_f05_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3712_f05_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        hist_key = "aa/historical_orphan_pre_final_12"
        hist_path = rt.storage.resolve_safe_path("originals", hist_key)
        hist_path.parent.mkdir(parents=True, exist_ok=True)
        hist_path.write_bytes(b"bytes-historicos-nao-rastreados")

        c_act = b"conteudo-ativo-f12-05"
        doc_act, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="act.txt", content=c_act
        )
        ver_act = _ver_of(rt, doc_act)
        old_act_key = _storage_key_of(backend, ver_act.file_object_id)
        rt.storage.resolve_safe_path("originals", old_act_key).write_bytes(b"CORRUPT")
        rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="act2.txt", content=c_act
        )
        cur_act_key = _storage_key_of(backend, ver_act.file_object_id)

        q_prep = rt.storage.subdir("quarantine") / "q_f05.bin"
        c_prep = b"copia-preparada-ativa-f05"
        q_prep.write_bytes(c_prep)
        tracked_05: List[_PreparedOriginal] = []
        active_prep = rt.library._create_prepared_original(
            q_path=q_prep,
            sha256=hashlib.sha256(c_prep).hexdigest(),
            upload_lease_id="lease_f05",
            lease_seconds=300,
            tracked_out=tracked_05,
        )
        q_prep.unlink(missing_ok=True)

        inv = rt.library.inventory_physical_originals()
        assert inv["dry_run"] is True
        assert inv["persistence_mode"] == "surrealdb"
        assert inv["referenced_by_file_object"] == [cur_act_key]
        assert inv["active_prepared_originals"] == [active_prep.storage_key]
        assert inv["recoverable_unlink_obligations"] == [old_act_key]
        assert inv["untracked_historical_orphans"] == [hist_key]

        rec = rt.library.reconcile_pending_file_unlinks(require_operational=False)
        assert rec["removed"] == 1
        assert not rt.storage.resolve_safe_path("originals", old_act_key).exists()
        assert hist_path.exists()
        assert rt.storage.resolve_safe_path("originals", cur_act_key).exists()
        assert rt.storage.resolve_safe_path("originals", active_prep.storage_key).exists()
    finally:
        await _drop_db(db, monkeypatch)
