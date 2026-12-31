"""Regressões de integração CR37-FINAL-13 em SurrealDB v2.7.0 real (Memory e RocksDB).

Cobre integralmente:
- F13-02: coordenação entre produtor, autoridade, renovação, publicação física e limpeza
  de cópias preparadas nos 9 cenários obrigatórios (suspensão antes da cópia, expiração
  durante preparação, reconciliação concorrente, retomada após perda de autoridade,
  escrita parcial e `.part`, interrupção abrupta de processo / SIGKILL, perda de resposta
  pós-commit, falha simultânea de transação + sonda de confirmação, corrida preparação × limpeza).
- F13-03: coordenação de backup quiesce com operações físicas admitidas e novas solicitações
  (file_object, originais substituídos, cópias preparadas, publicação física), expiração de
  claim / portador interrompido, recuperação pós-falha e backup + restore isolados.
- F13-04: falha de remoção de `extracted_chunk` e/ou `remove_document_index` no purge
  (inclusive simultânea a falha de unlink), persistência de obrigação durável em `system_state`,
  sobrevivência a reinício da API/worker, reconciliação automática pelo worker e retry manual
  autorizado sem depender da existência do documento.
- F13-08: limpeza determinística de travas terminais `backup_lock:prep_*` no estado real
  `released` fora do contexto da trava, sem acúmulo após repetidas preparações/adoções/descartes/
  reconciliações, protegendo reaquisição concorrente e preservando `backup_lock:singleton`.
"""

from __future__ import annotations

import hashlib
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi import HTTPException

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
    DistributedLeaseLock,
    SurrealBackend,
    to_record_id,
)
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import (
    LibraryKind,
    UploadLeaseLostError,
    _PreparedOriginal,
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
        username=f"cr3713_sup_{suffix}",
        full_name="Superadmin CR37-13",
        password="FraseCR3713Segura2026!",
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
        name=f"LibCR3713_{suffix}",
        kind=LibraryKind.PRIVATE,
    )
    return sup, lib


@pytest.mark.asyncio
async def test_f13_02_prepared_original_lifecycle_and_all_failure_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-02: cobre todos os cenários obrigatórios de expiração, revogação, .part, kill e corrida."""
    db = f"bucketows_cr3713_f02_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3713_f02_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        q_dir = rt.storage.subdir("quarantine")
        orig_copy = rt.storage.copy_quarantine_to_original

        # 1. Suspensão do produtor ANTES da cópia + expiração + reconciliador remove obrigação ->
        #    ao retomar, gate pré-publicação recusa e NENHUM byte órfão é gravado em originals/.
        payload_1 = b"f13-02-pause-before-copy"
        sha_1 = hashlib.sha256(payload_1).hexdigest()
        q1 = q_dir / "q1.bin"
        q1.write_bytes(payload_1)
        captured_keys_1: List[str] = []

        orig_alloc = rt.storage.allocate_original_key

        def _capture_alloc(sha: str) -> str:
            k = orig_alloc(sha)
            captured_keys_1.append(k)
            return k

        def _pause_before_publish(q_path: Path, expected_sha: str, **kwargs: Any) -> Any:
            # Expira a obrigação e executa reconciliação ANTES de entrar no publish_guard
            rows = backend.query(
                "SELECT key FROM system_state WHERE state = 'prepared_original_active';"
            ) or []
            for r in rows:
                rk = str(r["key"])
                backend.query(
                    "UPDATE $rid SET finished_at = $past;",
                    {
                        "rid": to_record_id("system_state", rk),
                        "past": datetime.now(timezone.utc) - timedelta(seconds=30),
                    },
                )
            rec = rt.library.reconcile_pending_file_unlinks(require_operational=True)
            assert rec["scanned"] >= 1
            return orig_copy(q_path, expected_sha, **kwargs)

        monkeypatch.setattr(rt.storage, "allocate_original_key", _capture_alloc)
        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", _pause_before_publish)
        tracked_1: List[_PreparedOriginal] = []
        with pytest.raises(UploadLeaseLostError):
            rt.library._create_prepared_original(
                q_path=q1,
                sha256=sha_1,
                upload_lease_id="lease-f13-02-1",
                lease_seconds=60,
                tracked_out=tracked_1,
            )
        assert captured_keys_1
        assert not rt.storage.resolve_safe_path("originals", captured_keys_1[0]).exists()
        assert rt.library.inventory_physical_originals()["untracked_historical_orphans"] == []
        # R1-05: trava local em tmp/prep_locks deve ser recolhida após recusa em _publish_guard
        assert tracked_1 and not (
            rt.storage.subdir("tmp") / "prep_locks" / f"{tracked_1[0].record_key}.lock"
        ).exists()
        monkeypatch.setattr(rt.storage, "allocate_original_key", orig_alloc)
        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", orig_copy)

        # 2. Expiração do lease DURANTE a cópia física (dentro do OS write lock) + reconciliador
        #    concorrente -> reconciliador detecta PreparedWriteLockBusyError e mantém revogação
        #    em prepared_original_pending_unlink; produtor conclui escrita, detecta revogação na
        #    confirmação pós-publicação e remove artefatos sob fencing (0 órfãos!).
        payload_2 = b"f13-02-expiry-during-publish"
        sha_2 = hashlib.sha256(payload_2).hexdigest()
        q2 = q_dir / "q2.bin"
        q2.write_bytes(payload_2)
        orig_link = os.link

        def _force_stream_and_revoke(q_path: Path, expected_sha: str, **kwargs: Any) -> Any:
            # Intercepta escrita física após entrada no publish_guard
            orig_restrict = rt.storage._restrict_file_mode
            revoked_once = [False]

            def _restrict_and_reconcile(p: Path) -> None:
                orig_restrict(p)
                if not revoked_once[0] and "originals" in p.parts:
                    revoked_once[0] = True
                    rows = backend.query(
                        "SELECT key FROM system_state WHERE state = 'prepared_original_active';"
                    ) or []
                    for r in rows:
                        rk = str(r["key"])
                        backend.query(
                            "UPDATE $rid SET finished_at = $past;",
                            {
                                "rid": to_record_id("system_state", rk),
                                "past": datetime.now(timezone.utc) - timedelta(seconds=30),
                            },
                        )
                    # Reconciliador concorrente tenta limpar enquanto produtor detém OS write lock:
                    # deve converter para prepared_original_pending_unlink sem deletar o marcador!
                    rec2 = rt.library.reconcile_pending_file_unlinks(require_operational=True)
                    assert rec2["removed"] == 0
                    st_after = backend.query(
                        "SELECT state FROM system_state WHERE state = 'prepared_original_pending_unlink';"
                    ) or []
                    assert len(st_after) == 1

            monkeypatch.setattr(rt.storage, "_restrict_file_mode", _restrict_and_reconcile)
            try:
                return orig_copy(q_path, expected_sha, **kwargs)
            finally:
                monkeypatch.setattr(rt.storage, "_restrict_file_mode", orig_restrict)

        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", _force_stream_and_revoke)
        tracked_2: List[_PreparedOriginal] = []
        with pytest.raises(UploadLeaseLostError):
            rt.library._create_prepared_original(
                q_path=q2,
                sha256=sha_2,
                upload_lease_id="lease-f13-02-2",
                lease_seconds=60,
                tracked_out=tracked_2,
            )
        assert tracked_2 and tracked_2[0].discarded is True
        assert not rt.storage.resolve_safe_path("originals", tracked_2[0].storage_key).exists()
        assert not (
            rt.storage.subdir("tmp") / "prep_locks" / f"{tracked_2[0].record_key}.lock"
        ).exists()
        assert rt.library.inventory_physical_originals()["untracked_historical_orphans"] == []
        monkeypatch.setattr(rt.storage, "copy_quarantine_to_original", orig_copy)
        _ = orig_link

        # 3. Retomada após perda de autoridade antes da adoção: adoção recusa com UploadLeaseLostError
        payload_3 = b"f13-02-adopt-after-authority-loss"
        sha_3 = hashlib.sha256(payload_3).hexdigest()
        q3 = q_dir / "q3.bin"
        q3.write_bytes(payload_3)
        tracked_3: List[_PreparedOriginal] = []
        prep_3 = rt.library._create_prepared_original(
            q_path=q3,
            sha256=sha_3,
            upload_lease_id="lease-f13-02-3",
            lease_seconds=60,
            tracked_out=tracked_3,
        )
        backend.query(
            "UPDATE $rid SET finished_at = $past;",
            {
                "rid": to_record_id("system_state", prep_3.record_key),
                "past": datetime.now(timezone.utc) - timedelta(seconds=30),
            },
        )
        with pytest.raises(UploadLeaseLostError):
            rt.library._renew_prepared_original_lease(prep_3, lease_seconds=60)
        # Reconciliador remove o original órfão e a obrigação durável
        rec_3 = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_3["removed"] >= 1
        assert not rt.storage.resolve_safe_path("originals", prep_3.storage_key).exists()

        # 4. Escrita parcial + arquivo .part preservado após falha abrupta -> reconciliador remove .part
        payload_4 = b"f13-02-partial-part-file"
        sha_4 = hashlib.sha256(payload_4).hexdigest()
        q4 = q_dir / "q4.bin"
        q4.write_bytes(payload_4)
        tracked_4: List[_PreparedOriginal] = []
        prep_4 = rt.library._create_prepared_original(
            q_path=q4,
            sha256=sha_4,
            upload_lease_id="lease-f13-02-4",
            lease_seconds=60,
            tracked_out=tracked_4,
        )
        dest_4 = rt.storage.resolve_safe_path("originals", prep_4.storage_key)
        part_4 = dest_4.parent / f".{dest_4.name}.part"
        part_4.write_bytes(b"partial-bytes-f13-02")
        backend.query(
            "UPDATE $rid SET finished_at = $past;",
            {
                "rid": to_record_id("system_state", prep_4.record_key),
                "past": datetime.now(timezone.utc) - timedelta(seconds=30),
            },
        )
        rec_4 = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_4["removed"] >= 1
        assert not dest_4.exists()
        assert not part_4.exists()

        # 5. Interrupção abrupta de processo (kill) segurando a trava OS de publicação:
        #    enquanto vivo o reconciliador respeita a trava; após kill, kernel libera e reconciliador limpa!
        payload_5 = b"f13-02-process-kill-os-lock"
        sha_5 = hashlib.sha256(payload_5).hexdigest()
        q5 = q_dir / "q5.bin"
        q5.write_bytes(payload_5)
        tracked_5: List[_PreparedOriginal] = []
        prep_5 = rt.library._create_prepared_original(
            q_path=q5,
            sha256=sha_5,
            upload_lease_id="lease-f13-02-5",
            lease_seconds=60,
            tracked_out=tracked_5,
        )
        backend.query(
            "UPDATE $rid SET finished_at = $past;",
            {
                "rid": to_record_id("system_state", prep_5.record_key),
                "past": datetime.now(timezone.utc) - timedelta(seconds=30),
            },
        )
        # Subprocesso adquire a trava OS do mesmo record_key e sinaliza "LOCKED" em stdout
        holder_code = (
            "import sys, time; "
            "from open_notebook.vault.storage import VaultStorage; "
            "st = VaultStorage(sys.argv[1]); "
            "cm = st.try_acquire_prepared_write_lock(sys.argv[2], blocking=True); "
            "cm.__enter__(); "
            "print('LOCKED', flush=True); "
            "time.sleep(60)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", holder_code, str(vault_root.resolve()), prep_5.record_key],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            ready_line = proc.stdout.readline().strip()
            assert ready_line == "LOCKED", f"Subprocesso falhou ao travar: {ready_line}"
            # Enquanto subprocesso vivo segura trava OS, reconciliador NÃO remove os bytes
            rec_busy = rt.library.reconcile_pending_file_unlinks(require_operational=True)
            assert rec_busy["removed"] == 0
            assert rt.storage.resolve_safe_path("originals", prep_5.storage_key).exists()
            # Mata subprocesso abruptamente (SIGKILL / TerminateProcess)
            proc.kill()
            proc.wait(timeout=5.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)

        # Após morte do processo, trava OS é liberada automaticamente pelo kernel e reconciliador limpa!
        rec_after_kill = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_after_kill["removed"] >= 1
        assert not rt.storage.resolve_safe_path("originals", prep_5.storage_key).exists()

        # 6A. Marcador sintético apontando para chave já referenciada -> reconciliador preserva arquivo
        payload_6 = b"f13-02-lost-response-post-commit"
        doc_6, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="d6.txt", content=payload_6
        )
        ver_6 = rt.library.versions[doc_6.current_version_id or ""]
        key_6 = rt.library.file_objects_by_id[ver_6.file_object_id].storage_key
        # Simula obrigação residual apontando para chave já referenciada por file_object
        orphan_rec_key = f"prep_orig_{uuid.uuid4().hex}"
        backend.query(
            """
            CREATE $rid SET
                key = $rk,
                state = 'prepared_original_pending_unlink',
                value = $skey,
                details = {sha256: $sha},
                owner = NONE,
                version = 1,
                updated_at = time::now();
            """,
            {
                "rid": to_record_id("system_state", orphan_rec_key),
                "rk": orphan_rec_key,
                "skey": key_6,
                "sha": hashlib.sha256(payload_6).hexdigest(),
            },
        )
        rec_6 = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_6["removed"] == 0
        assert rt.storage.resolve_safe_path("originals", key_6).exists()
        inv_6 = rt.library.inventory_physical_originals()
        assert key_6 in inv_6["referenced_by_file_object"]
        # Limpa marcador sintético da simulação
        backend.query("DELETE $rid;", {"rid": to_record_id("system_state", orphan_rec_key)})

        # 6B (F14-05). Perda REAL de resposta após COMMIT real da transação de adoção no SurrealDB:
        #              executa a transação de adoção até o commit efetivo, lança ConnectionError
        #              antes de devolver a resposta ao chamador e comprova recuperação sem duplicação.
        payload_6b = b"f14-05-real-lost-response-after-adoption-commit"
        sha_6b = hashlib.sha256(payload_6b).hexdigest()
        orig_run_tx_6b = backend.run_transaction
        adoption_commits_dropped = 0

        def _drop_response_after_real_adoption_commit(
            sql: str, params: Any = None, *a: Any, **kw: Any
        ) -> Any:
            nonlocal adoption_commits_dropped
            res = orig_run_tx_6b(sql, params, *a, **kw)
            if (
                adoption_commits_dropped == 0
                and "prepared_original_active" in sql
                and "CREATE $rid" in sql
                and "DELETE $prep_rid" in sql
            ):
                adoption_commits_dropped += 1
                raise ConnectionError(
                    "resposta perdida simulada apos commit real da transacao de adocao (F14-05)"
                )
            return res

        monkeypatch.setattr(
            backend, "run_transaction", _drop_response_after_real_adoption_commit
        )
        try:
            doc_6b, _ = rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename="d6b_real_lost.txt",
                content=payload_6b,
            )
        finally:
            monkeypatch.setattr(backend, "run_transaction", orig_run_tx_6b)

        assert adoption_commits_dropped == 1, "Transação real de adoção não foi interceptada após commit!"
        ver_6b = rt.library.versions[doc_6b.current_version_id or ""]
        fo_6b = rt.library.file_objects_by_id[ver_6b.file_object_id]
        key_6b = fo_6b.storage_key
        assert rt.storage.resolve_safe_path("originals", key_6b).exists()
        assert rt.storage.verify_original_integrity(key_6b, sha_6b) is True
        # Sem referências duplicadas: exatamente 1 file_object (ref_count=1) e 1 versão
        fo_rows_6b = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha_6b}
        )
        assert len(fo_rows_6b) == 1
        assert int(fo_rows_6b[0]["ref_count"]) == 1
        assert str(fo_rows_6b[0]["storage_key"]) == key_6b
        # Obrigação prep_orig_* consumida atomicamente no commit (zero marcadores órfãos)
        prep_left_6b = backend.query(
            "SELECT * FROM system_state WHERE value = $skey;", {"skey": key_6b}
        )
        assert prep_left_6b == []
        # Reconciliação de referências e de unlinks preserva o original e mantém ref_count=1
        rec_ref_6b = rt.library.reconcile_file_object_references(
            fo_6b.id, require_operational=True
        )
        assert rec_ref_6b["actual_refs"] == 1
        assert rec_ref_6b["reconciled"] is False
        rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rt.storage.resolve_safe_path("originals", key_6b).exists()
        # Novo upload autorizado com o mesmo conteúdo deduplica corretamente (ref_count=2, mesma chave)
        doc_6b_dup, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="d6b_retry_dedup.txt",
            content=payload_6b,
        )
        ver_6b_dup = rt.library.versions[doc_6b_dup.current_version_id or ""]
        assert ver_6b_dup.file_object_id == fo_6b.id
        fo_rows_6b_after = backend.query(
            "SELECT * FROM file_object WHERE sha256 = $sha;", {"sha": sha_6b}
        )
        assert len(fo_rows_6b_after) == 1
        assert int(fo_rows_6b_after[0]["ref_count"]) == 2
        assert str(fo_rows_6b_after[0]["storage_key"]) == key_6b

        # 7A (R1-09): falha na transação de descarte (após aquisição da trava distribuída) ->
        #             confirma que run_transaction foi efetivamente alcançada e preserva bytes + marcador.
        payload_7 = b"f13-02-tx-failure-real"
        sha_7 = hashlib.sha256(payload_7).hexdigest()
        q7 = q_dir / "q7.bin"
        q7.write_bytes(payload_7)
        tracked_7: List[_PreparedOriginal] = []
        prep_7 = rt.library._create_prepared_original(
            q_path=q7,
            sha256=sha_7,
            upload_lease_id="lease-f13-02-7",
            lease_seconds=60,
            tracked_out=tracked_7,
        )
        orig_run_tx = backend.run_transaction
        discard_tx_calls = 0

        def _fail_discard_tx(sql: str, params: Any = None, *a: Any, **kw: Any) -> Any:
            nonlocal discard_tx_calls
            if "prepared_original_deleting" in sql:
                discard_tx_calls += 1
                raise ConnectionError("tx dropped during discard claim")
            return orig_run_tx(sql, params, *a, **kw)

        monkeypatch.setattr(backend, "run_transaction", _fail_discard_tx)
        assert rt.library._discard_prepared_original(prep_7, lease_seconds=60) is False
        assert discard_tx_calls == 1
        assert rt.storage.resolve_safe_path("originals", prep_7.storage_key).exists()
        assert backend.get_by_id(prep_7.record_key, table="system_state") is not None
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert rt.library._discard_prepared_original(prep_7, lease_seconds=60) is True
        assert not rt.storage.resolve_safe_path("originals", prep_7.storage_key).exists()

        # 7B (R1-09): falha simultânea na transação de confirmação pós-publicação + sonda de
        #             verificação durante limpeza revogada -> prep.indeterminate=True e bytes preservados.
        payload_7b = b"f13-02-probe-failure-real"
        sha_7b = hashlib.sha256(payload_7b).hexdigest()
        q7b = q_dir / "q7b.bin"
        q7b.write_bytes(payload_7b)
        tracked_7b: List[_PreparedOriginal] = []
        post_tx_calls = 0

        def _fail_post_publish_tx(sql: str, params: Any = None, *a: Any, **kw: Any) -> Any:
            nonlocal post_tx_calls
            if "publish_state: 'published'" in sql:
                post_tx_calls += 1
                raise ConnectionError("lost connection on post-publish confirm")
            return orig_run_tx(sql, params, *a, **kw)

        monkeypatch.setattr(backend, "run_transaction", _fail_post_publish_tx)
        with pytest.raises(ConnectionError, match="post-publish confirm"):
            rt.library._create_prepared_original(
                q_path=q7b,
                sha256=sha_7b,
                upload_lease_id="lease-f13-02-7b",
                lease_seconds=60,
                tracked_out=tracked_7b,
            )
        monkeypatch.setattr(backend, "run_transaction", orig_run_tx)
        assert post_tx_calls == 1
        assert tracked_7b and tracked_7b[0].indeterminate is True
        assert rt.storage.resolve_safe_path("originals", tracked_7b[0].storage_key).exists()
        # Após expiração do lease, reconciliador limpa o resíduo indeterminado com segurança
        backend.query(
            "UPDATE $rid SET finished_at = $past;",
            {
                "rid": to_record_id("system_state", tracked_7b[0].record_key),
                "past": datetime.now(timezone.utc) - timedelta(seconds=30),
            },
        )
        rec_7b = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_7b["removed"] >= 1
        assert not rt.storage.resolve_safe_path("originals", tracked_7b[0].storage_key).exists()

        # 8. Corrida concorrente entre preparação/uploads e reconciliação em paralelo: 0 órfãos!
        def _worker_upload(idx: int) -> str:
            d, _ = rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename=f"race_{idx}.txt",
                content=f"f13-02-race-payload-{idx}".encode(),
            )
            return d.id

        def _worker_reconcile(_: int) -> Dict[str, Any]:
            return rt.library.reconcile_pending_file_unlinks(require_operational=True)

        with ThreadPoolExecutor(max_workers=6) as pool:
            futs_up = [pool.submit(_worker_upload, i) for i in range(4)]
            futs_rec = [pool.submit(_worker_reconcile, i) for i in range(4)]
            uploaded_ids = [f.result(timeout=30.0) for f in futs_up]
            for fr in futs_rec:
                fr.result(timeout=30.0)

        assert len(uploaded_ids) == 4
        inv_final = rt.library.inventory_physical_originals()
        assert inv_final["untracked_historical_orphans"] == []
        assert inv_final["missing_referenced_originals"] == []
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f13_03_backup_quiesce_drain_admission_gate_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-03: drenagem de operações físicas admitidas, bloqueio pós-quiesce, expiração e restore."""
    db = f"bucketows_cr3713_f03_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3713_f03_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])

        # Cria documento estável (que deve sobreviver no backup+restore) e documento para purge
        doc_keep, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="keep.txt", content=b"keep-f13-03"
        )
        doc_del, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="del.txt", content=b"del-f13-03"
        )
        ver_del = rt.library.versions[doc_del.current_version_id or ""]
        key_del = rt.library.file_objects_by_id[ver_del.file_object_id].storage_key

        orig_del = rt.storage.delete_original_if_unreferenced
        monkeypatch.setattr(
            rt.storage,
            "delete_original_if_unreferenced",
            lambda k, rc: (_ for _ in ()).throw(OSError("falha inicial")),
        )
        with pytest.raises(OSError):
            rt.library.purge_document(
                actor_id=sup.id, document_id=doc_del.id, confirmed=True
            )

        # 1. Backup concorrente com unlink admitido + upload concorrente substituindo file_object (R1-01):
        #    mesmo após o upload mover file_object de volta para 'approved' com nova chave,
        #    `physical_unlink_inflight` mantém o unlink antigo rastreado até o retorno físico!
        entered = threading.Event()
        release = threading.Event()

        def _slow_del(k: str, rc: int) -> bool:
            entered.set()
            assert release.wait(timeout=5.0)
            return orig_del(k, rc)

        monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _slow_del)
        t_rec = threading.Thread(
            target=lambda: rt.library.reconcile_pending_file_unlinks(require_operational=True)
        )
        t_rec.start()
        assert entered.wait(timeout=5.0)

        # Upload concorrente com o mesmo conteúdo substitui file_object -> 'approved'
        doc_reupload, _ = rt.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename="del_reup.txt", content=b"del-f13-03"
        )
        ver_reup = rt.library.versions[doc_reupload.current_version_id or ""]
        key_reup = rt.library.file_objects_by_id[ver_reup.file_object_id].storage_key
        assert key_reup != key_del

        lease1 = rt.acquire_backup_quiesce_lease(holder="bkp-f13-03", ttl_seconds=60)
        ops_mid = rt.count_inflight_vault_physical_ops()
        assert ops_mid["file_object_deleting"] == 0
        assert ops_mid["physical_unlink_inflight"] == 1
        assert ops_mid["total"] >= 1
        with pytest.raises(BackupNotQuiescedError):
            rt.backup._verified_quiesce_state()

        drain_res: Dict[str, Any] = {}
        t_drain = threading.Thread(
            target=lambda: drain_res.setdefault(
                "out",
                rt.wait_for_backup_quiesce_drain(timeout_seconds=5.0, poll_interval=0.05),
            )
        )
        t_drain.start()
        time.sleep(0.15)
        assert t_drain.is_alive()

        release.set()
        t_rec.join(timeout=5.0)
        t_drain.join(timeout=5.0)
        assert drain_res["out"]["drained"] is True
        assert drain_res["out"]["vault_physical_ops"]["total"] == 0
        assert not rt.storage.resolve_safe_path("originals", key_del).exists()
        assert rt.storage.resolve_safe_path("originals", key_reup).exists()

        # 2. Durante quiesce ativo: publicação preparada, descarte preparado e novos unlinks são bloqueados
        monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", orig_del)
        q_dir = rt.storage.subdir("quarantine")
        q_blk = q_dir / "q_blk.bin"
        q_blk.write_bytes(b"blocked-publish-during-quiesce")
        sha_blk = hashlib.sha256(b"blocked-publish-during-quiesce").hexdigest()
        tracked_blk: List[_PreparedOriginal] = []
        with pytest.raises(RuntimeError, match="quiesce"):
            rt.library._create_prepared_original(
                q_path=q_blk,
                sha256=sha_blk,
                upload_lease_id="lease-blk",
                lease_seconds=60,
                tracked_out=tracked_blk,
            )
        # O descarte imediato em quiesce adia para prepared_original_pending_unlink sem tocar disco
        assert tracked_blk
        rt.library._discard_prepared_original(tracked_blk[0], lease_seconds=60)
        st_blk = backend.get_by_id(tracked_blk[0].record_key, table="system_state")
        assert isinstance(st_blk, dict)
        assert st_blk["state"] == "prepared_original_pending_unlink"

        # 3. Portador interrompido (claim expirado) NÃO trava o backup e é recuperado após quiesce
        exp_rep_key = f"replaced_orig_{uuid.uuid4().hex[:16]}"
        exp_disk_key = "ee/expired_claim_f13_03"
        exp_path = rt.storage.resolve_safe_path("originals", exp_disk_key)
        exp_path.parent.mkdir(parents=True, exist_ok=True)
        exp_path.write_bytes(b"expired-claim-bytes")
        backend.query(
            """
            CREATE $rid SET
                key = $rk,
                state = 'replaced_original_deleting',
                value = $skey,
                details = {sha256: $sha},
                owner = 'crashed-holder',
                finished_at = $past,
                version = 1,
                updated_at = time::now();
            """,
            {
                "rid": to_record_id("system_state", exp_rep_key),
                "rk": exp_rep_key,
                "skey": exp_disk_key,
                "sha": "e" * 64,
                "past": datetime.now(timezone.utc) - timedelta(seconds=30),
            },
        )
        # Claim já expirado -> 0 operações ativas -> backup cria manifesto consistente!
        assert rt.count_inflight_vault_physical_ops()["total"] == 0
        manifest = rt.backup.create_consistent_manifest(
            actor_id=sup.id,
            database_snapshot_bytes=f"snapshot:{doc_keep.id}".encode(),
        )
        assert manifest.consistent is True
        assert manifest.quiesce_coordinated is True

        # Copia árvore originals/ durante quiesce efetivo para pasta isolada de restore
        import shutil

        restore_dir = tmp_path / "isolated_restore_f13_03"
        shutil.copytree(rt.storage.subdir("originals"), restore_dir)
        assert rt.backup.verify_manifest(manifest, restored_root=restore_dir) is True

        # Libera quiesce -> reconciliador recupera claim expirado e obrigação adiada
        rt.release_backup_quiesce(
            holder="bkp-f13-03",
            owner_token=lease1.owner_token,
            fencing_token=lease1.fencing_token,
        )
        rec_after = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_after["removed"] >= 1
        assert not exp_path.exists()

        # 4. Pós-restore hardening isolado valida manifesto + tombstones
        restore_exec = rt.backup.execute_post_restore_hardening(
            actor_id=sup.id,
            backup_id=manifest.backup_id,
            manifest=manifest,
            tombstones=list(rt.library.tombstones),
            isolated_test=True,
        )
        assert restore_exec.integrity_ok is True
        assert restore_exec.status == "verified_isolated"
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f13_04_rag_cleanup_surreal_restart_and_worker_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-04 (SurrealDB real): falha simultânea unlink+RAG, reinício, worker e busca isolada."""
    db = f"bucketows_cr3713_f04_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3713_f04_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt1 = _runtime(db, vault_root)
        backend = rt1.backend
        assert backend is not None
        sup, lib = _setup(rt1, db[-6:])
        other = rt1.auth.create_user(
            username=f"cr3713_other_{db[-6:]}",
            full_name="Sem Permissão",
            password="FraseCR3713Outro2026!",
        )
        sup_actor = AuthenticatedActor(actor_id=sup.id, username=sup.username, user=sup)

        doc, _ = rt1.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename="sigilo.txt",
            content=b"documento-sigiloso-f13-04-surreal",
        )
        rt1.rag.index_chunks(
            doc.id,
            [
                IndexedChunk(
                    document_id=doc.id,
                    document_version_id=doc.current_version_id or "v1",
                    library_id=lib.id,
                    document_title="sigilo.txt",
                    chunk_index=0,
                    content="codigo ultrassecreto omega novecentos",
                )
            ],
        )

        # Falha simultânea em delete_where(extracted_chunk), unlink físico e remove_document_index
        orig_del_where = backend.delete_where

        def _fail_chunk_delete(table: str, *args: Any, **kwargs: Any) -> Any:
            if table == "extracted_chunk":
                raise RuntimeError("falha simulada delete_where extracted_chunk")
            return orig_del_where(table, *args, **kwargs)

        monkeypatch.setattr(backend, "delete_where", _fail_chunk_delete)
        monkeypatch.setattr(
            rt1.storage,
            "delete_original_if_unreferenced",
            lambda k, rc: (_ for _ in ()).throw(OSError("EIO físico simultâneo")),
        )

        with pytest.raises(HTTPException) as exc:
            await api_purge_document(
                document_id=doc.id, confirmed=True, actor=sup_actor, rt=rt1
            )
        assert exc.value.status_code == 500
        assert isinstance(exc.value.__cause__, OSError)
        detail = exc.value.detail
        assert isinstance(detail, dict)
        assert detail["logical_deleted"] is True
        assert detail["physical_deleted"] is False
        assert detail["rag_index_deleted"] is False
        assert detail["rag_reconciliation_queued"] is True

        # Simula reinício completo da API/worker com nova instância conectada ao mesmo SurrealDB
        rt2 = _runtime(db, vault_root)
        assert rt2.library.has_pending_rag_cleanup(doc.id) is True

        # Chunks ainda existem na tabela antes da reconciliação, mas busca NÃO os expõe!
        chunks_before = (
            rt2.backend.query(
                "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                {"did": to_record_id("document", doc.id)},
            )
            if rt2.backend is not None
            else []
        )
        assert len(chunks_before or []) == 1
        assert (
            rt2.rag.search(
                user_id=other.id,
                permission_epoch=1,
                query="codigo ultrassecreto omega novecentos",
            )
            == []
        )
        assert (
            rt2.rag.search(
                user_id=sup.id,
                permission_epoch=1,
                query="codigo ultrassecreto omega novecentos",
            )
            == []
        )

        # Coordenação atômica RAG × backup (R1-04):
        # 1. Durante quiesce ativo, reconciliação RAG é bloqueada e não remove chunks.
        rag_bkp_lease = rt2.acquire_backup_quiesce_lease(
            holder="bkp-rag-guard", ttl_seconds=60
        )
        blocked_rag = rt2.library.reconcile_pending_rag_cleanups(
            rt2.rag, require_operational=True
        )
        assert blocked_rag["blocked"] is True
        assert blocked_rag["removed"] == 0
        rt2.release_backup_quiesce(
            holder="bkp-rag-guard",
            owner_token=rag_bkp_lease.owner_token,
            fencing_token=rag_bkp_lease.fencing_token,
        )

        # 2. Limpeza RAG admitida em andamento é visível em `rag_index_cleaning` e drena antes do backup
        rag_entered = threading.Event()
        rag_release = threading.Event()
        orig_rag_remove = rt2.rag.remove_document_index

        def _slow_rag_remove(did: str) -> None:
            rag_entered.set()
            assert rag_release.wait(timeout=5.0)
            return orig_rag_remove(did)

        monkeypatch.setattr(rt2.rag, "remove_document_index", _slow_rag_remove)
        rec_rag_out: Dict[str, Any] = {}
        t_rag = threading.Thread(
            target=lambda: rec_rag_out.setdefault(
                "res",
                rt2.library.reconcile_pending_rag_cleanups(
                    rt2.rag, require_operational=True
                ),
            )
        )
        t_rag.start()
        assert rag_entered.wait(timeout=5.0)
        rag_bkp_lease2 = rt2.acquire_backup_quiesce_lease(
            holder="bkp-rag-drain", ttl_seconds=60
        )
        assert rt2.count_inflight_vault_physical_ops()["rag_index_cleaning"] == 1
        with pytest.raises(BackupNotQuiescedError):
            rt2.backup._verified_quiesce_state()
        rag_release.set()
        t_rag.join(timeout=5.0)
        drain_rag = rt2.wait_for_backup_quiesce_drain(timeout_seconds=5.0, poll_interval=0.05)
        assert drain_rag["drained"] is True
        assert drain_rag["vault_physical_ops"]["rag_index_cleaning"] == 0
        rt2.release_backup_quiesce(
            holder="bkp-rag-drain",
            owner_token=rag_bkp_lease2.owner_token,
            fencing_token=rag_bkp_lease2.fencing_token,
        )
        monkeypatch.setattr(rt2.rag, "remove_document_index", orig_rag_remove)
        rec_rag = rec_rag_out["res"]
        assert rec_rag["removed"] == 1
        assert rt2.library.has_pending_rag_cleanup(doc.id) is False
        chunks_after = (
            rt2.backend.query(
                "SELECT id FROM extracted_chunk WHERE document_id = $did;",
                {"did": to_record_id("document", doc.id)},
            )
            if rt2.backend is not None
            else []
        )
        assert len(chunks_after or []) == 0

        rec_unlinks = rt2.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec_unlinks["removed"] >= 1
        assert any(
            t.target_type == "document" and t.target_id == doc.id
            for t in rt2.library.tombstones
        )

        # Retry manual autorizado após tombstone continua idempotente sem exigir o documento
        retry_res = await api_reconcile_rag_cleanup(
            document_id=doc.id, actor=sup_actor, rt=rt2
        )
        assert retry_res["rag_index_deleted"] is True
        assert retry_res["tombstone_preserved"] is True
    finally:
        await _drop_db(db, monkeypatch)


@pytest.mark.asyncio
async def test_f13_08_prepared_lock_cleanup_zero_accumulation_and_reacquire_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13-08 (SurrealDB real): 0 acúmulo de backup_lock:prep_*, protege reaquisição e singleton."""
    db = f"bucketows_cr3713_f08_{uuid.uuid4().hex[:8]}"
    vault_root = tmp_path / f"vault_cr3713_f08_{uuid.uuid4().hex[:8]}"
    try:
        await _prepare_db(db, monkeypatch)
        rt = _runtime(db, vault_root)
        backend = rt.backend
        assert backend is not None
        sup, lib = _setup(rt, db[-6:])
        q_dir = rt.storage.subdir("quarantine")

        # 1. Repetidos uploads (adoção)
        for i in range(5):
            rt.library.upload_document(
                actor_id=sup.id,
                library_id=lib.id,
                filename=f"adopt_{i}.txt",
                content=f"f13-08-adopt-{i}".encode(),
            )

        # 2. Repetidos descartes diretos
        for i in range(5):
            p = q_dir / f"disc_{i}.bin"
            data = f"f13-08-discard-{i}".encode()
            p.write_bytes(data)
            tracked: List[_PreparedOriginal] = []
            prep = rt.library._create_prepared_original(
                q_path=p,
                sha256=hashlib.sha256(data).hexdigest(),
                upload_lease_id=None,
                lease_seconds=60,
                tracked_out=tracked,
            )
            assert rt.library._discard_prepared_original(prep, lease_seconds=60) is True

        # 3. Repetidas reconciliações de cópias preparadas expiradas
        for i in range(3):
            p = q_dir / f"exp_{i}.bin"
            data = f"f13-08-expired-{i}".encode()
            p.write_bytes(data)
            tracked_e: List[_PreparedOriginal] = []
            prep_e = rt.library._create_prepared_original(
                q_path=p,
                sha256=hashlib.sha256(data).hexdigest(),
                upload_lease_id=None,
                lease_seconds=60,
                tracked_out=tracked_e,
            )
            backend.query(
                "UPDATE $rid SET finished_at = $past;",
                {
                    "rid": to_record_id("system_state", prep_e.record_key),
                    "past": datetime.now(timezone.utc) - timedelta(seconds=30),
                },
            )
        rec = rt.library.reconcile_pending_file_unlinks(require_operational=True)
        assert rec["removed"] == 3

        # Zero acúmulo em backup_lock:prep_*
        leftover_prep_locks = (
            backend.query(
                "SELECT id, lock_state FROM backup_lock "
                "WHERE string::starts_with(string::concat(id), 'backup_lock:prep_');"
            )
            or []
        )
        assert leftover_prep_locks == [], leftover_prep_locks

        # 4. backup_lock:singleton nunca é removido pela limpeza de travas preparadas
        sing = rt.acquire_backup_quiesce_lease(holder="sing-f13-08", ttl_seconds=60)
        rt.release_backup_quiesce(
            holder="sing-f13-08",
            owner_token=sing.owner_token,
            fencing_token=sing.fencing_token,
        )
        assert rt.library._cleanup_released_prepared_lock("singleton") is False
        assert backend.get_by_id("singleton", table="backup_lock") is not None

        # 5. Reaquisição concorrente protegida por lock_state='released' + fencing_token
        key_c = f"prep_orig_{uuid.uuid4().hex}"
        lk = DistributedLeaseLock(
            backend=backend, table="backup_lock", record_key=f"prep_{key_c}"
        )
        l1 = lk.acquire(holder="holder-1", ttl_seconds=30)
        lk.release(
            holder="holder-1",
            owner_token=l1.owner_token,
            fencing_token=l1.fencing_token,
        )
        # Reaquisição concorrente incrementa fencing_token e torna lock_state='active'
        l2 = lk.acquire(holder="holder-2", ttl_seconds=30)
        assert (
            rt.library._cleanup_released_prepared_lock(
                key_c, expected_fencing_token=l1.fencing_token
            )
            is False
        )
        assert backend.get_by_id(f"prep_{key_c}", table="backup_lock") is not None

        lk.release(
            holder="holder-2",
            owner_token=l2.owner_token,
            fencing_token=l2.fencing_token,
        )
        # Fence obsoleto ainda é recusado; fence vigente remove o registro liberado
        assert (
            rt.library._cleanup_released_prepared_lock(
                key_c, expected_fencing_token=l1.fencing_token
            )
            is False
        )
        assert (
            rt.library._cleanup_released_prepared_lock(
                key_c, expected_fencing_token=l2.fencing_token
            )
            is True
        )
        assert backend.get_by_id(f"prep_{key_c}", table="backup_lock") is None
    finally:
        await _drop_db(db, monkeypatch)
