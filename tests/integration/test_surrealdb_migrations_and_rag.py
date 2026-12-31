"""Testes de integração reais contra SurrealDB v2.7.0 no Docker Desktop.

Requer container isolado ativo (`deploy/compose.integration.yml`, porta padrão 18000)
e variável `BUCKETOWS_RUN_SURREAL_INTEGRATION=1` (ou conexão disponível).
"""

from __future__ import annotations

import os
import socket
import uuid
from typing import Any, List

import pytest
import pytest_asyncio

from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.repository import repo_query

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


_REQUIRE_INT = os.environ.get("BUCKETOWS_REQUIRE_INTEGRATION") == "1"
if _REQUIRE_INT and not _surreal_reachable():
    raise RuntimeError(
        f"BUCKETOWS_REQUIRE_INTEGRATION=1 exige SurrealDB ativo em {SURREAL_HOST}:{SURREAL_PORT}."
    )

pytestmark = pytest.mark.skipif(
    not _surreal_reachable(),
    reason="SurrealDB de integração (porta 18000) não está ativo no Docker Desktop.",
)


@pytest_asyncio.fixture(autouse=True)
async def _surreal_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc")
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", "int_root_password_change")


@pytest.mark.asyncio
async def test_migrations_reach_version_38_and_runtime_user_connects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()
    version = await mgr.get_current_version()
    assert version == 40

    # Validar autenticação com usuário de runtime criado pelo bootstrap
    monkeypatch.setenv("SURREAL_USER", "bucketows_app")
    monkeypatch.setenv("SURREAL_PASSWORD", "int_app_password_change")
    res = await repo_query("RETURN 1;")
    assert res == [1] or res == [{"result": 1}] or bool(res)


@pytest.mark.asyncio
async def test_surrealdb_scoped_rag_functions_enforce_zero_leak_and_pt_analyzer() -> None:
    suffix = uuid.uuid4().hex[:8]
    user_id = f"user:int_u_{suffix}"
    lib_a = f"library:int_la_{suffix}"
    lib_b = f"library:int_lb_{suffix}"
    doc_a = f"document:int_da_{suffix}"
    doc_b = f"document:int_db_{suffix}"
    chunk_a = f"extracted_chunk:int_ca_{suffix}"
    chunk_b = f"extracted_chunk:int_cb_{suffix}"

    await repo_query(
        f"""
        CREATE {user_id} SET
            username = $uname,
            full_name = 'Usuário Integração',
            status = 'active';
        CREATE {lib_a} SET
            name = 'Biblioteca Alfa',
            visibility = 'private',
            owner_id = {user_id};
        CREATE {lib_b} SET
            name = 'Biblioteca Beta',
            visibility = 'private',
            owner_id = {user_id};
        CREATE {doc_a} SET
            library_id = {lib_a},
            title = 'Manual de Segurança Local',
            format = 'pdf',
            owner_id = {user_id},
            status = 'indexed';
        CREATE {doc_b} SET
            library_id = {lib_b},
            title = 'Segredo Corporativo Restrito',
            format = 'pdf',
            owner_id = {user_id},
            status = 'indexed';
        CREATE {chunk_a} SET
            document_id = {doc_a},
            document_version_id = 'v1',
            library_id = {lib_a},
            chunk_index = 0,
            content = 'Política de segurança e criptografia Argon2id no BucketOWS.',
            page_number = 3,
            embedding = [0.9, 0.1, 0.0];
        CREATE {chunk_b} SET
            document_id = {doc_b},
            document_version_id = 'v1',
            library_id = {lib_b},
            chunk_index = 0,
            content = 'Segurança restrita beta com chave confidencial XYZ-999.',
            page_number = 1,
            embedding = [1.0, 0.0, 0.0];
        """,
        {"uname": f"int_user_{suffix}"},
    )

    try:
        # 1. Escopo vazio NUNCA retorna pesquisa global
        empty_vec = await repo_query(
            "RETURN fn::bucketows_vector_search([1.0, 0.0, 0.0], 10, 0.1, []);"
        )
        assert empty_vec == []

        empty_txt = await repo_query(
            "RETURN fn::bucketows_text_search('seguranca', 10, []);"
        )
        assert empty_txt == []

        # 2. Vetorial escopada apenas a doc_a nunca vaza doc_b mesmo doc_b tendo maior similaridade (1.0)
        scoped_vec: List[Any] = await repo_query(
            f"RETURN fn::bucketows_vector_search([1.0, 0.0, 0.0], 10, 0.5, [{doc_a}]);"
        )
        assert len(scoped_vec) == 1
        assert scoped_vec[0]["document_id"] == doc_a
        assert scoped_vec[0]["page_number"] == 3

        # 3. Lexical PT-BR (ascii fold: 'seguranca' -> 'segurança') isolada em doc_a
        scoped_txt: List[Any] = await repo_query(
            f"RETURN fn::bucketows_text_search('seguranca', 10, [{doc_a}]);"
        )
        assert len(scoped_txt) == 1
        assert scoped_txt[0]["document_id"] == doc_a
        assert "Argon2id" in scoped_txt[0]["content"]
    finally:
        await repo_query(
            f"DELETE {chunk_a}, {chunk_b}, {doc_a}, {doc_b}, {lib_a}, {lib_b}, {user_id};"
        )


@pytest.mark.asyncio
async def test_surrealdb_concurrent_persistence_and_atomic_updates(tmp_path) -> None:
    """Valida RELEASE-010 contra SurrealDB v2.7.0 real em concorrência (9 cenários)."""
    from concurrent.futures import ThreadPoolExecutor

    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.auth.models import RoleAssignment, ScopeType, UserStatus
    from open_notebook.database.state_store import SurrealBackend, to_record_id
    from open_notebook.processing.queue import JobStatus
    from open_notebook.security.egress import DataClassification
    from open_notebook.vault.library import LibraryKind

    backend = SurrealBackend(
        url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
        namespace="bucketows_int",
        database="bucketows_int",
        username="bucketows_app",
        password="int_app_password_change",
        auth_scope="database",
    )
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), backend=backend, persist=True)
    suffix = uuid.uuid4().hex[:6]

    admin = rt.auth.create_user(
        username=f"conc.admin.{suffix}",
        full_name="Admin Concorrencia",
        password=f"frase-conc-admin-{suffix}-2026",
        actor_id=None,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=admin.id,
            role_id="role:superadmin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=admin.id,
        ),
        actor_is_superadmin=True,
    )
    user2 = rt.auth.create_user(
        username=f"conc.user.{suffix}",
        full_name="User Concorrencia",
        password=f"frase-conc-user-{suffix}-2026",
        actor_id=admin.id,
    )

    # 1. Revogação de sessão durante autenticações concorrentes
    _, raw_tok, _ = rt.auth.login_local(
        username=user2.username,
        password=f"frase-conc-user-{suffix}-2026",
    )
    rt.auth.revoke_all_user_sessions(user2.id, reason="conc_test", actor_id=admin.id)
    with pytest.raises(Exception):
        rt.auth.authenticate_session(raw_tok)

    # 2. Alteração de permissões incrementa permission_epoch atomicamente no DB
    before_epoch = rt.auth.users[user2.id].permission_epoch
    lib_a = rt.library.create_library(actor_id=admin.id, name=f"LibA-{suffix}", kind=LibraryKind.PRIVATE)
    lib_b = rt.library.create_library(actor_id=admin.id, name=f"LibB-{suffix}", kind=LibraryKind.PRIVATE)
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=user2.id,
            role_id="role:reader",
            scope_type=ScopeType.LIBRARY,
            scope_id=lib_a.id,
            granted_by=admin.id,
        ),
        actor_is_superadmin=True,
    )
    assert rt.auth.users[user2.id].permission_epoch > before_epoch

    # 3 & 4. Alteração concorrente de classificação e movimentação no mesmo documento
    doc, _ = rt.library.upload_document(
        actor_id=admin.id,
        library_id=lib_a.id,
        filename="conc.txt",
        content=b"conteudo para teste de concorrencia real no surrealdb",
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_move = pool.submit(
            rt.library.move_document,
            actor_id=admin.id,
            document_id=doc.id,
            target_library_id=lib_b.id,
        )
        f_cls = pool.submit(
            rt.library.change_classification,
            actor_id=admin.id,
            document_id=doc.id,
            new_classification=DataClassification.CONFIDENTIAL,
        )
        f_move.result()
        f_cls.result()

    persisted_doc = rt.library.documents[doc.id]
    assert persisted_doc.library_id == lib_b.id
    assert persisted_doc.classification == DataClassification.CONFIDENTIAL

    # 5. Alteração concorrente de configurações (system_flag)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_mm = pool.submit(rt.set_system_flag, maintenance_mode=True)
        f_ub = pool.submit(rt.set_system_flag, uploads_blocked=True)
        f_mm.result()
        f_ub.result()
    assert rt.maintenance_mode is True
    assert rt.uploads_blocked is True
    rt.set_system_flag(maintenance_mode=False, uploads_blocked=False)

    # 6 & 8. Atualização concorrente de tarefas + lease expirado + bloqueio de conclusão stale
    job = rt.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        actor_id=admin.id,
        idempotency_key=f"conc-job-{suffix}",
    )
    claimed = rt.queue.claim_next_job(worker_id="w1", job_types=("ingest_document",), lease_seconds=60)
    assert claimed is not None and claimed.worker_id == "w1"
    with pytest.raises(RuntimeError):
        rt.queue.complete(job.id, worker_id="w-stale")
    hb = rt.queue.heartbeat(job.id, worker_id="w1", lease_seconds=120)
    assert hb is not None
    done = rt.queue.complete(job.id, result={"ok": True}, worker_id="w1")
    assert done.status == JobStatus.COMPLETED

    # Simula job preso com lease expirado e recuperação automática
    stuck = rt.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        actor_id=admin.id,
        idempotency_key=f"conc-stuck-{suffix}",
    )
    backend.query(
        "UPDATE $rid SET status = 'running', worker_id = 'dead', lease_until = time::now() - 10s;",
        {"rid": to_record_id("processing_job", stuck.id)},
    )
    recovered = rt.queue.recover_interrupted_on_startup(only_expired_leases=True)
    assert recovered >= 1
    rt.queue.cancel(stuck.id)

    # 7. Exclusão de documento (movimentação deve falhar após soft_delete)
    rt.library.soft_delete_document(actor_id=admin.id, document_id=doc.id)
    with pytest.raises(KeyError):
        rt.library.move_document(actor_id=admin.id, document_id=doc.id, target_library_id=lib_a.id)
    rt.library.purge_document(actor_id=admin.id, document_id=doc.id, confirmed=True)

    # 9. Expiração e renovação de lease de GPU
    assert backend.acquire_gpu_lease(holder_id="gpu-h1", label="test1", ttl_seconds=30, wait_timeout=1.0)
    assert backend.renew_gpu_lease("gpu-h1", ttl_seconds=60)
    assert not backend.acquire_gpu_lease(holder_id="gpu-h2", label="test2", ttl_seconds=30, wait_timeout=0.5)
    backend.release_gpu_lease("gpu-h1")
    assert backend.acquire_gpu_lease(holder_id="gpu-h2", label="test2", ttl_seconds=30, wait_timeout=1.0)
    backend.release_gpu_lease("gpu-h2")
    rt.auth.set_user_status(user2.id, UserStatus.INACTIVE, actor_id=admin.id)


def test_surrealdb_system_flag_and_backup_quiesce_concurrency_regression_50x(tmp_path: Any) -> None:
    """RG03-001, RG03-002 e RG03-003: regressão determinística de 50 rodadas no SurrealDB real."""
    import threading
    import time

    from api.v1.runtime import (
        BackupLockConflictError,
        BackupLockOwnershipError,
        BucketOWSRuntime,
    )
    from open_notebook.database.state_store import SurrealBackend

    def _new_runtime(tag: str) -> BucketOWSRuntime:
        storage_dir = tmp_path / f"vault_{tag}"
        storage_dir.mkdir(parents=True, exist_ok=True)
        backend = SurrealBackend(
            url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
            namespace="bucketows_int",
            database="bucketows_int",
            username="bucketows_app",
            password="int_app_password_change",
        )
        return BucketOWSRuntime(persist=True, storage_root=storage_dir, backend=backend)

    # 4 clientes/runtimes completamente independentes (conexões WebSocket distintas)
    runtimes = [_new_runtime(f"rt{i}") for i in range(4)]

    # Garante fechamento de qualquer trava anterior antes das rodadas controladas
    for cleanup_stmt in (
        "DELETE system_setting:maintenance_mode;",
        "DELETE system_setting:uploads_blocked;",
        "DELETE backup_lock:singleton;",
        "DELETE system_flag:singleton;",
    ):
        runtimes[0].backend.query(cleanup_stmt)  # type: ignore[union-attr]

    # RG04-003: garante que _load_system_flags reseta para False quando registros não existem
    runtimes[0].set_system_flag(maintenance_mode=True, uploads_blocked=True)
    assert runtimes[0].maintenance_mode is True
    assert runtimes[0].uploads_blocked is True
    runtimes[0].backend.query("DELETE system_setting:maintenance_mode; DELETE system_setting:uploads_blocked; DELETE system_flag:singleton;")  # type: ignore[union-attr]
    assert runtimes[0].maintenance_mode is False
    assert runtimes[0].uploads_blocked is False

    # 50 iterações determinísticas com threading.Barrier:
    # - Rodadas pares: estado inicial sem registros (testa registro inexistente sob TOCTOU)
    # - Rodadas ímpares: estado inicial com registros pré-existentes
    for iteration in range(50):
        from_absent = iteration % 2 == 0
        if from_absent:
            runtimes[0].backend.query(  # type: ignore[union-attr]
                "DELETE system_setting:maintenance_mode; DELETE system_setting:uploads_blocked; "
                "DELETE backup_lock:singleton; DELETE system_flag:singleton;"
            )
        else:
            runtimes[0].set_system_flag(maintenance_mode=False, uploads_blocked=False)
            runtimes[0].backend.query(  # type: ignore[union-attr]
                "UPDATE backup_lock:singleton SET lock_state = 'released', holder = NONE, "
                "owner_token = NONE, acquired_at = NONE, expires_at = NONE;"
            )
            runtimes[0].backend.query(  # type: ignore[union-attr]
                "UPDATE system_flag:singleton SET backup_quiesce_until = NONE, backup_quiesce_holder = NONE;"
            )

        barrier = threading.Barrier(4)
        errors: List[BaseException] = []
        lock_winners: List[str] = []
        lock_conflicts: List[str] = []
        result_guard = threading.Lock()

        def worker_mm(rt_idx: int) -> None:
            try:
                barrier.wait(timeout=10)
                runtimes[rt_idx].set_system_flag(maintenance_mode=True)
            except BaseException as exc:
                with result_guard:
                    errors.append(exc)

        def worker_ub(rt_idx: int) -> None:
            try:
                barrier.wait(timeout=10)
                runtimes[rt_idx].set_system_flag(uploads_blocked=True)
            except BaseException as exc:
                with result_guard:
                    errors.append(exc)

        def worker_lock(rt_idx: int, holder_name: str) -> None:
            try:
                barrier.wait(timeout=10)
                runtimes[rt_idx].acquire_backup_quiesce(holder=holder_name, ttl_seconds=30)
                with result_guard:
                    lock_winners.append(holder_name)
            except BackupLockConflictError:
                with result_guard:
                    lock_conflicts.append(holder_name)
            except BaseException as exc:
                with result_guard:
                    errors.append(exc)

        threads = [
            threading.Thread(target=worker_mm, args=(0,)),
            threading.Thread(target=worker_ub, args=(1,)),
            threading.Thread(target=worker_lock, args=(2, f"bkp-a-{iteration}")),
            threading.Thread(target=worker_lock, args=(3, f"bkp-b-{iteration}")),
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=20)
            assert not th.is_alive()

        assert errors == [], f"Falha na iteração {iteration}: {errors}"
        assert len(lock_winners) == 1, f"Esperado 1 vencedor na trava (iter {iteration}): {lock_winners}"
        assert len(lock_conflicts) == 1, f"Esperado 1 conflito na trava (iter {iteration}): {lock_conflicts}"

        winner = lock_winners[0]
        loser = f"bkp-b-{iteration}" if winner == f"bkp-a-{iteration}" else f"bkp-a-{iteration}"

        # Verifica que campos não modificados permaneceram preservados
        reader = runtimes[0]
        assert reader.maintenance_mode is True
        assert reader.uploads_blocked is True
        status = reader.get_backup_quiesce_status()
        assert status["active"] is True
        assert status["holder"] == winner

        # Operação de manutenção NÃO pode liberar a trava de backup ativa
        runtimes[1].set_system_flag(maintenance_mode=False)
        status_after_mm = reader.get_backup_quiesce_status()
        assert status_after_mm["active"] is True
        assert status_after_mm["holder"] == winner
        assert reader.maintenance_mode is False
        assert reader.uploads_blocked is True

        # Liberação por proprietário incorreto falha e preserva trava
        with pytest.raises(BackupLockOwnershipError):
            runtimes[2].release_backup_quiesce(holder=loser)
        assert reader.get_backup_quiesce_status()["holder"] == winner

        # Renovação pelo proprietário funciona e por outro operador falha
        renewed_until = runtimes[3].renew_backup_quiesce(holder=winner, ttl_seconds=45)
        assert renewed_until is not None
        with pytest.raises(BackupLockConflictError):
            runtimes[2].renew_backup_quiesce(holder=loser, ttl_seconds=45)

        # Liberação autorizada pelo proprietário libera a trava preservando uploads_blocked=True
        assert runtimes[2].release_backup_quiesce(holder=winner) is True
        assert reader.get_backup_quiesce_status()["active"] is False
        assert reader.uploads_blocked is True

    # Testa recuperação segura de trava expirada + preservação pós-"reinicialização" (novo runtime)
    runtimes[0].set_system_flag(maintenance_mode=True, uploads_blocked=False)
    runtimes[1].acquire_backup_quiesce(holder="stale-holder", ttl_seconds=1)
    with pytest.raises(BackupLockConflictError):
        runtimes[2].acquire_backup_quiesce(holder="active-challenger", ttl_seconds=30)
    time.sleep(1.25)
    with pytest.raises(BackupLockConflictError):
        runtimes[1].renew_backup_quiesce(holder="stale-holder", ttl_seconds=30)
    recovered_until = runtimes[2].acquire_backup_quiesce(holder="recovered-holder", ttl_seconds=60)
    assert recovered_until is not None

    # Simula reinicialização lendo a partir de um 5º runtime/conexão recém-criado
    restarted = _new_runtime("restarted")
    assert restarted.maintenance_mode is True
    assert restarted.uploads_blocked is False
    restarted_status = restarted.get_backup_quiesce_status()
    assert restarted_status["active"] is True
    assert restarted_status["holder"] == "recovered-holder"

    # Limpa trava e flags ao final do teste
    assert restarted.release_backup_quiesce(holder="recovered-holder") is True
    restarted.set_system_flag(maintenance_mode=False, uploads_blocked=False)


def test_rg04_fenced_backup_lock_8_clients_and_gpu_queue_concurrency(tmp_path: Any) -> None:
    """RG04-004/006/010: valida fencing tokens com 8 clientes, GPU lease e fila distribuída."""
    import threading
    import time

    from api.v1.runtime import (
        BackupLockConflictError,
        BackupLockOwnershipError,
        BucketOWSRuntime,
    )
    from open_notebook.database.state_store import DistributedLockResult, SurrealBackend

    def _new_runtime(tag: str) -> BucketOWSRuntime:
        storage_dir = tmp_path / f"vault_rg04_{tag}"
        storage_dir.mkdir(parents=True, exist_ok=True)
        backend = SurrealBackend(
            url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
            namespace="bucketows_int",
            database="bucketows_int",
            username="bucketows_app",
            password="int_app_password_change",
        )
        return BucketOWSRuntime(persist=True, storage_root=storage_dir, backend=backend)

    runtimes = [_new_runtime(f"c{i}") for i in range(8)]
    runtimes[0].backend.query(  # type: ignore[union-attr]
        "DELETE backup_lock:singleton; DELETE gpu_lease:t1000; DELETE processing_job;"
    )

    # 1. Aquisição simultânea de backup_lock por 8 clientes independentes
    for round_idx in range(10):
        if round_idx % 2 == 0:
            runtimes[0].backend.query("DELETE backup_lock:singleton;")  # type: ignore[union-attr]
        barrier = threading.Barrier(8)
        winners: List[DistributedLockResult] = []
        conflicts: List[str] = []
        errs: List[BaseException] = []
        guard = threading.Lock()

        def _contend(idx: int) -> None:
            holder = f"rg04-h-{idx}"
            try:
                barrier.wait(timeout=10)
                lease = runtimes[idx].acquire_backup_quiesce_lease(holder=holder, ttl_seconds=15)
                with guard:
                    winners.append(lease)
            except BackupLockConflictError:
                with guard:
                    conflicts.append(holder)
            except BaseException as exc:
                with guard:
                    errs.append(exc)

        threads = [threading.Thread(target=_contend, args=(i,)) for i in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=20)
            assert not th.is_alive()

        assert errs == [], f"Erros inesperados na rodada {round_idx}: {errs}"
        assert len(winners) == 1, f"Esperado 1 vencedor em 8 clientes, obtido {len(winners)}: {winners}"
        assert len(conflicts) == 7

        lease = winners[0]
        assert lease.owner_token
        assert lease.fencing_token >= 1

        # 2. Renovação com token errado ou fencing_token antigo falha
        with pytest.raises(BackupLockConflictError):
            runtimes[0].renew_backup_quiesce_lease(
                holder=lease.holder,
                ttl_seconds=30,
                owner_token="wrong-token",
                fencing_token=lease.fencing_token,
            )
        with pytest.raises(BackupLockConflictError):
            runtimes[0].renew_backup_quiesce_lease(
                holder=lease.holder,
                ttl_seconds=30,
                owner_token=lease.owner_token,
                fencing_token=max(0, lease.fencing_token - 1),
            )
        renewed = runtimes[1].renew_backup_quiesce_lease(
            holder=lease.holder,
            ttl_seconds=30,
            owner_token=lease.owner_token,
            fencing_token=lease.fencing_token,
        )
        assert renewed.fencing_token == lease.fencing_token

        # 3. Liberação com owner_token errado ou fencing antigo rejeitada
        with pytest.raises(BackupLockOwnershipError):
            runtimes[2].release_backup_quiesce(
                holder=lease.holder,
                owner_token="wrong-token",
                fencing_token=lease.fencing_token,
            )
        assert runtimes[3].release_backup_quiesce(
            holder=lease.holder,
            owner_token=lease.owner_token,
            fencing_token=lease.fencing_token,
        )

    # 4. Expiração + takeover incrementa fencing_token e bloqueia liberação pelo antigo dono
    stale_lease = runtimes[0].acquire_backup_quiesce_lease(holder="stale-owner", ttl_seconds=1)
    time.sleep(1.3)
    new_lease = runtimes[1].acquire_backup_quiesce_lease(holder="new-owner", ttl_seconds=30)
    assert new_lease.fencing_token > stale_lease.fencing_token
    with pytest.raises(BackupLockOwnershipError):
        runtimes[0].release_backup_quiesce(
            holder="stale-owner",
            owner_token=stale_lease.owner_token,
            fencing_token=stale_lease.fencing_token,
        )
    assert runtimes[1].release_backup_quiesce(
        holder="new-owner",
        owner_token=new_lease.owner_token,
        fencing_token=new_lease.fencing_token,
    )

    # 5. RG04-006 #15: backup lock + preservação das configurações de upload/manutenção
    suffix = uuid.uuid4().hex[:8]
    active_lock = runtimes[0].acquire_backup_quiesce_lease(holder="bkp-block-writes", ttl_seconds=30)
    assert runtimes[1].is_backup_quiesce_active() is True
    runtimes[0].set_system_flag(uploads_blocked=True)
    assert runtimes[1].uploads_blocked is True
    runtimes[0].set_system_flag(uploads_blocked=False)
    runtimes[0].release_backup_quiesce(
        holder="bkp-block-writes",
        owner_token=active_lock.owner_token,
        fencing_token=active_lock.fencing_token,
    )

    # 6. GPU lease: 4 clientes simultâneos -> apenas 1 vencedor
    gpu_barrier = threading.Barrier(4)
    gpu_winners: List[str] = []
    gpu_guard = threading.Lock()

    def _gpu_worker(idx: int) -> None:
        gpu_barrier.wait(timeout=10)
        if runtimes[idx].backend.acquire_gpu_lease(holder_id=f"gpu-w{idx}", label="t1000", ttl_seconds=15, wait_timeout=0.0):  # type: ignore[union-attr]
            with gpu_guard:
                gpu_winners.append(f"gpu-w{idx}")

    gthreads = [threading.Thread(target=_gpu_worker, args=(i,)) for i in range(4)]
    for th in gthreads:
        th.start()
    for th in gthreads:
        th.join(timeout=15)
    assert len(gpu_winners) == 1, f"GPU lease teve múltiplos vencedores: {gpu_winners}"
    assert runtimes[0].backend.renew_gpu_lease(gpu_winners[0], ttl_seconds=30)  # type: ignore[union-attr]
    runtimes[0].backend.release_gpu_lease(gpu_winners[0])  # type: ignore[union-attr]

    # 7. ProcessingQueue: 4 workers concorrentes disputando 1 único job -> apenas 1 reivindicação
    job = runtimes[0].queue.enqueue(
        job_type="ingest_document",
        document_id=f"document:rg04_{suffix}",
        actor_id=f"user:rg04_{suffix}",
        idempotency_key=f"rg04-q-{suffix}",
        payload={"library_id": f"library:rg04_{suffix}"},
    )
    q_barrier = threading.Barrier(4)
    claimed_by: List[str] = []
    q_errs: List[BaseException] = []
    q_guard = threading.Lock()

    def _q_worker(idx: int) -> None:
        try:
            q_barrier.wait(timeout=10)
            c = runtimes[idx].queue.claim_next_job(worker_id=f"qw-{idx}", job_types=("ingest_document",), lease_seconds=30)
            if c is not None and c.id == job.id:
                with q_guard:
                    claimed_by.append(f"qw-{idx}")
        except BaseException as exc:
            with q_guard:
                q_errs.append(exc)

    qthreads = [threading.Thread(target=_q_worker, args=(i,)) for i in range(4)]
    for th in qthreads:
        th.start()
    for th in qthreads:
        th.join(timeout=15)
    assert q_errs == []
    assert len(claimed_by) == 1, f"Job reivindicado por múltiplos workers: {claimed_by}"
    runtimes[0].queue.complete(job.id, result={"ok": True}, worker_id=claimed_by[0])


@pytest.mark.asyncio
async def test_rg05_2_migration_34_to_35_backfills_legacy_jobs_and_recovers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Valida migração real 34 -> 35 sobre base com jobs preexistentes (pending, expired running, completed)."""
    from datetime import datetime, timedelta, timezone

    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.database.async_migrate import (
        AsyncMigrationManager,
        AsyncMigrationRunner,
    )
    from open_notebook.database.repository import repo_query
    from open_notebook.database.state_store import SurrealBackend
    from open_notebook.processing.queue import JobStatus
    from open_notebook.rag.engine import IndexedChunk
    from open_notebook.vault.library import DocumentStatus

    test_db = f"bucketows_mig35_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", test_db)

    try:
        mgr = AsyncMigrationManager()
        # 1. Inicializa schema apenas até a versão 34 (sem campos da migration 35)
        await AsyncMigrationRunner(
            up_migrations=mgr.up_migrations[:34],
            down_migrations=mgr.down_migrations[:34],
        ).run_all()
        assert await mgr.get_current_version() == 34

        # 2. Cria dados mínimos e 3 jobs no formato v34 (sem fencing_token)
        now = datetime.now(timezone.utc)
        expired_ts = now - timedelta(seconds=120)
        await repo_query(
            """
            CREATE user:mig_sup SET username = 'mig_sup', full_name = 'Mig Sup', status = 'active';
            CREATE library:mig_lib SET name = 'Lib Mig35', kind = 'private', owner_id = user:mig_sup, privacy_policy = { local_only: true };
            CREATE file_object:mig_fobj SET sha256 = 'abc123', size_bytes = 12, mime_type = 'text/plain', storage_key = 'orig/mig.txt', ref_count = 3, quarantine_status = 'approved';
            CREATE document:mig_doc_p SET library_id = library:mig_lib, title = 'Pend', format = 'txt', owner_id = user:mig_sup, classification = 'internal', status = 'queued', quarantine_status = 'approved', current_version_id = 'document_version:vp';
            CREATE document:mig_doc_r SET library_id = library:mig_lib, title = 'RunExp', format = 'txt', owner_id = user:mig_sup, classification = 'internal', status = 'processing', quarantine_status = 'approved', current_version_id = 'document_version:vr';
            CREATE document:mig_doc_c SET library_id = library:mig_lib, title = 'Comp', format = 'txt', owner_id = user:mig_sup, classification = 'internal', status = 'ready', quarantine_status = 'approved', current_version_id = 'document_version:vc';
            CREATE document_version:vp SET document_id = document:mig_doc_p, version_number = 1, file_object_id = file_object:mig_fobj, sha256 = 'abc123', created_by = user:mig_sup;
            CREATE document_version:vr SET document_id = document:mig_doc_r, version_number = 1, file_object_id = file_object:mig_fobj, sha256 = 'abc123', created_by = user:mig_sup;
            CREATE document_version:vc SET document_id = document:mig_doc_c, version_number = 1, file_object_id = file_object:mig_fobj, sha256 = 'abc123', created_by = user:mig_sup;
            CREATE processing_job:leg_pend SET job_type = 'ingest_document', document_id = 'document:mig_doc_p', document_version_id = 'document_version:vp', actor_id = 'user:mig_sup', idempotency_key = 'leg-p', status = 'pending', attempts = 0, max_attempts = 3, payload = { library_id: 'library:mig_lib' };
            CREATE processing_job:leg_exp SET job_type = 'ingest_document', document_id = 'document:mig_doc_r', document_version_id = 'document_version:vr', actor_id = 'user:mig_sup', idempotency_key = 'leg-r', status = 'running', worker_id = 'dead-w', claim_token = 'old-tok', lease_until = $exp, attempts = 1, max_attempts = 3, payload = { library_id: 'library:mig_lib' };
            CREATE processing_job:leg_comp SET job_type = 'ingest_document', document_id = 'document:mig_doc_c', document_version_id = 'document_version:vc', actor_id = 'user:mig_sup', idempotency_key = 'leg-c', status = 'completed', attempts = 1, max_attempts = 3, payload = { library_id: 'library:mig_lib' };
            """,
            {"exp": expired_ts},
        )
        pre_jobs = await repo_query("SELECT id FROM processing_job;")
        assert len(pre_jobs) == 3

        # 3. Aplica migrations pendentes (35 + 36 + 37 + 38) usando runner até v38
        # (migração 39 adiciona campos obrigatórios que quebrariam jobs legados criados antes)
        from open_notebook.database.async_migrate import AsyncMigrationRunner
        runner_38 = AsyncMigrationRunner(
            up_migrations=mgr.up_migrations[:38],
            down_migrations=mgr.down_migrations[:38],
        )
        await runner_38.run_all()
        assert await mgr.get_current_version() == 38

        rows = await repo_query("SELECT * FROM processing_job;")
        by_id = {str(r["id"]): r for r in rows}
        for jid in ("processing_job:leg_pend", "processing_job:leg_exp", "processing_job:leg_comp"):
            assert by_id[jid]["fencing_token"] == 0
        assert by_id["processing_job:leg_pend"]["status"] == "pending"
        assert by_id["processing_job:leg_exp"]["status"] == "running"
        assert by_id["processing_job:leg_comp"]["status"] == "completed"

        # 4. Recupera job expirado legado, reivindica com fencing_token=1 e conclui atomicamente
        from open_notebook.auth.models import RoleAssignment

        backend = SurrealBackend(
            url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
            namespace="bucketows_int",
            database=test_db,
            username="int_root",
            password="int_root_password_change",
        )
        rt = BucketOWSRuntime(persist=True, storage_root=tmp_path / "vault_mig35", backend=backend)
        rt.pdp.assign_role(
            RoleAssignment(
                subject_type="user",
                subject_id="user:mig_sup",
                role_id="role:superadmin",
                granted_by="user:mig_sup",
            ),
            actor_is_superadmin=True,
        )

        recovered = rt.queue.recover_interrupted_on_startup(only_expired_leases=True)
        assert recovered == 1

        # Reivindica e conclui os dois jobs legados ativos (leg_pend e leg_exp recuperado)
        claimed_jobs = []
        while (cj := rt.queue.claim_next_job(worker_id="new-mig-w", job_types=("ingest_document",), lease_seconds=30)) is not None:
            claimed_jobs.append(cj)
        assert {c.id for c in claimed_jobs} == {"processing_job:leg_pend", "processing_job:leg_exp"}
        for cj in claimed_jobs:
            assert cj.fencing_token == 1
            doc_id = cj.document_id or ""
            gen = f"gen-mig35-{doc_id.split(':', 1)[-1]}"
            rt.rag.stage_chunks(
                doc_id,
                [
                    IndexedChunk(
                        document_id=doc_id,
                        library_id="library:mig_lib",
                        document_version_id=cj.document_version_id or "",
                        document_title=doc_id,
                        chunk_index=0,
                        content=f"Conteudo pos migration 35 ({doc_id})",
                    )
                ],
                generation_id=gen,
                fencing_token=cj.fencing_token,
            )
            completed = rt.queue.publish_and_complete(
                job_id=cj.id,
                document_id=doc_id,
                worker_id="new-mig-w",
                claim_token=cj.claim_token or "",
                fencing_token=cj.fencing_token,
                generation_id=gen,
                library_service=rt.library,
                cleanup_chunks=True,
                rag_engine=rt.rag,
            )
            assert completed.status == JobStatus.COMPLETED

        doc_row = backend.query("SELECT status, active_generation_id FROM document:mig_doc_r;")[0]
        assert doc_row["status"] == DocumentStatus.READY.value
        assert doc_row["active_generation_id"] == "gen-mig35-mig_doc_r"
        doc_p_row = backend.query("SELECT status, active_generation_id FROM document:mig_doc_p;")[0]
        assert doc_p_row["status"] == DocumentStatus.READY.value
    finally:
        await repo_query(f"REMOVE DATABASE IF EXISTS {test_db};")


def test_rg05_2_real_surrealdb_atomic_worker_zombie_chat_turn_and_purge(tmp_path: Any) -> None:
    """Valida transações reais SurrealDB de publish_and_complete, zumbi, record_turn e purge compartilhado."""
    from datetime import datetime, timedelta, timezone

    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.database.state_store import SurrealBackend, to_record_id
    from open_notebook.processing.queue import JobOwnershipError
    from open_notebook.rag.engine import IndexedChunk
    from open_notebook.vault.library import DocumentStatus, LibraryKind
    from open_notebook.vault.quarantine import QuarantinePipeline

    suffix = uuid.uuid4().hex[:8]
    backend = SurrealBackend(
        url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
        namespace="bucketows_int",
        database="bucketows_int",
        username="bucketows_app",
        password="int_app_password_change",
    )
    rt = BucketOWSRuntime(persist=True, storage_root=tmp_path / f"vault_real_{suffix}", backend=backend)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine

    if not rt.auth.users:
        sup = rt.auth.bootstrap_superadmin(
            username=f"sup_{suffix}", full_name="Sup Real", password="FraseSurrealReal2026!"
        )
    else:
        from open_notebook.auth.models import RoleAssignment

        sup = next(iter(rt.auth.users.values()))
        if not rt.pdp.is_superadmin(sup.id):
            rt.pdp.assign_role(
                RoleAssignment(
                    subject_type="user",
                    subject_id=sup.id,
                    role_id="role:superadmin",
                    granted_by=sup.id,
                ),
                actor_is_superadmin=True,
            )

    lib = rt.library.create_library(actor_id=sup.id, name=f"LibReal_{suffix}", kind=LibraryKind.PRIVATE)
    shared_payload = f"Evidencia atomica SurrealDB {suffix}".encode("utf-8")
    doc1, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename=f"real1_{suffix}.txt", content=shared_payload
    )
    doc2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename=f"real2_{suffix}.txt", content=shared_payload
    )
    job = rt.queue.enqueue(
        job_type="ingest_document",
        document_id=doc1.id,
        document_version_id=doc1.current_version_id,
        actor_id=sup.id,
        idempotency_key=f"real-fencing:{suffix}",
        payload={"library_id": lib.id},
    )

    # Worker antigo reivindica e perde lease antes de publicar
    old_claim = rt.queue.claim_next_job(worker_id=f"w-old-{suffix}", job_types=("ingest_document",), lease_seconds=1)
    assert old_claim is not None and old_claim.id == job.id
    backend.query(
        "UPDATE $rid SET lease_until = $exp;",
        {
            "rid": to_record_id("processing_job", old_claim.id),
            "exp": datetime.now(timezone.utc) - timedelta(seconds=10),
        },
    )
    new_claim = rt.queue.claim_next_job(worker_id=f"w-new-{suffix}", job_types=("ingest_document",), lease_seconds=60)
    assert new_claim is not None and new_claim.id == job.id
    assert new_claim.fencing_token > old_claim.fencing_token

    # Ambos workers fazem staging em gerações distintas
    rt.rag.stage_chunks(
        doc1.id,
        [
            IndexedChunk(
                document_id=doc1.id,
                library_id=lib.id,
                document_version_id=doc1.current_version_id,
                document_title=doc1.title,
                chunk_index=0,
                content=f"Resultado valido SurrealDB {suffix}",
            )
        ],
        generation_id=f"gen-new-{suffix}",
        fencing_token=new_claim.fencing_token,
    )
    rt.rag.stage_chunks(
        doc1.id,
        [
            IndexedChunk(
                document_id=doc1.id,
                library_id=lib.id,
                document_version_id=doc1.current_version_id,
                document_title=doc1.title,
                chunk_index=0,
                content=f"ZUMBI_PROIBIDO_{suffix}",
            )
        ],
        generation_id=f"gen-old-{suffix}",
        fencing_token=old_claim.fencing_token,
    )

    # Worker novo conclui atomicamente; worker zumbi é rejeitado pelo banco tanto para publish quanto quarantine
    rt.queue.publish_and_complete(
        job_id=job.id,
        document_id=doc1.id,
        worker_id=f"w-new-{suffix}",
        claim_token=new_claim.claim_token or "",
        fencing_token=new_claim.fencing_token,
        generation_id=f"gen-new-{suffix}",
        library_service=rt.library,
        cleanup_chunks=True,
        rag_engine=rt.rag,
    )
    with pytest.raises(JobOwnershipError):
        rt.queue.publish_and_complete(
            job_id=job.id,
            document_id=doc1.id,
            worker_id=f"w-old-{suffix}",
            claim_token=old_claim.claim_token or "",
            fencing_token=old_claim.fencing_token,
            generation_id=f"gen-old-{suffix}",
            library_service=rt.library,
            cleanup_chunks=True,
            rag_engine=rt.rag,
        )
    with pytest.raises(JobOwnershipError):
        rt.queue.quarantine_and_fail(
            job_id=job.id,
            document_id=doc1.id,
            worker_id=f"w-old-{suffix}",
            claim_token=old_claim.claim_token or "",
            fencing_token=old_claim.fencing_token,
            reason="quarantine zumbi",
            library_service=rt.library,
        )

    doc_state = backend.query(
        "SELECT status, active_generation_id FROM $rid;",
        {"rid": to_record_id("document", doc1.id)},
    )[0]
    assert doc_state["status"] == DocumentStatus.READY.value
    assert doc_state["active_generation_id"] == f"gen-new-{suffix}"

    hits = rt.rag.search(user_id=sup.id, permission_epoch=1, query=f"Resultado valido {suffix}", library_ids=[lib.id])
    assert any(f"Resultado valido SurrealDB {suffix}" in h.content for h in hits)
    assert all(f"ZUMBI_PROIBIDO_{suffix}" not in h.content for h in hits)

    # record_turn persistente no SurrealDB
    sess = rt.chat.create_session(actor_id=sup.id, title=f"SessaoReal_{suffix}", library_ids=[lib.id])
    u_msg, a_msg = rt.chat.record_turn(
        actor_id=sup.id,
        session_id=sess.id,
        question="Qual o resultado?",
        answer="Resposta persistida [1].",
        hits=hits[:1],
        provider_used="ollama",
        model_used="gemma4:e2b-it-qat",
    )
    msgs = backend.query(
        "SELECT * FROM bucket_chat_message WHERE session_id = $sid;",
        {"sid": to_record_id("bucket_chat_session", sess.id)},
    )
    assert {str(m["id"]) for m in msgs} >= {u_msg.id, a_msg.id}

    # purge_document transacional: doc1 preservado fisicamente (ref_count 2 -> 1); doc2 remove físico
    fobj_id = rt.library.versions[doc1.current_version_id].file_object_id
    phys = rt.storage.resolve_safe_path("originals", rt.library.file_objects_by_id[fobj_id].storage_key)
    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc1.id)
    rt.library.purge_document(actor_id=sup.id, document_id=doc1.id, confirmed=True)
    assert (
        backend.query(
            "SELECT ref_count FROM $rid;",
            {"rid": to_record_id("file_object", fobj_id)},
        )[0]["ref_count"]
        == 1
    )
    assert phys.exists()

    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc2.id)
    rt.library.purge_document(actor_id=sup.id, document_id=doc2.id, confirmed=True)
    assert not phys.exists()


def test_rg05_3_fix02_real_surrealdb_concurrent_dedup_purge_and_cleanup(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-02: Deduplicação, reserva e exclusão física concorrente entre 2 instâncias reais no SurrealDB."""
    import threading

    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.database.state_store import SurrealBackend, to_record_id
    from open_notebook.vault.library import LibraryKind
    from open_notebook.vault.quarantine import QuarantineStatus

    suffix = uuid.uuid4().hex[:8]
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    shared_vault = str(tmp_path / f"vault_fix02_{suffix}")

    def _new_rt() -> BucketOWSRuntime:
        b = SurrealBackend(
            url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
            namespace="bucketows_int",
            database="bucketows_int",
            username="int_root",
            password="int_root_password_change",
        )
        return BucketOWSRuntime(storage_root=shared_vault, backend=b, persist=True)

    from open_notebook.auth.models import RoleAssignment

    rt_a = _new_rt()
    rt_b = _new_rt()
    sup = rt_a.auth.create_user(
        username=f"fix02_u_{suffix}",
        full_name="Fix02 User",
        password="FraseFix02IntSegura2026!",
    )
    rt_a.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=sup.id,
            role_id="role:superadmin",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    lib = rt_a.library.create_library(actor_id=sup.id, name=f"LibFix02_{suffix}", kind=LibraryKind.PRIVATE)
    payload = f"conteudo-dedup-concorrente-{suffix}-0123456789".encode("utf-8")

    # 1. Dois uploads simultâneos do mesmo SHA-256 em duas instâncias independentes
    barrier = threading.Barrier(2)
    uploaded: List[Any] = []
    errors: List[BaseException] = []
    lock = threading.Lock()

    def _upload_worker(rt: BucketOWSRuntime, fname: str) -> None:
        try:
            barrier.wait(timeout=10)
            d, _ = rt.library.upload_document(
                actor_id=sup.id, library_id=lib.id, filename=fname, content=payload
            )
            with lock:
                uploaded.append(d)
        except BaseException as exc:
            with lock:
                errors.append(exc)

    t1 = threading.Thread(target=_upload_worker, args=(rt_a, f"dup1_{suffix}.txt"))
    t2 = threading.Thread(target=_upload_worker, args=(rt_b, f"dup2_{suffix}.txt"))
    t1.start()
    t2.start()
    t1.join(timeout=20)
    t2.join(timeout=20)
    assert errors == [], f"Erros em upload concorrente: {errors}"
    assert len(uploaded) == 2

    ver1 = rt_a.library.versions[uploaded[0].current_version_id]
    ver2 = rt_b.library.versions[uploaded[1].current_version_id]
    assert ver1.file_object_id == ver2.file_object_id
    fobj_id = ver1.file_object_id
    row_after_dedup = rt_a.backend.get_by_id(fobj_id, table="file_object")  # type: ignore[union-attr]
    assert row_after_dedup is not None and int(row_after_dedup["ref_count"]) == 2
    phys1 = rt_a.storage.resolve_safe_path("originals", str(row_after_dedup["storage_key"]))
    assert phys1.exists()

    # 2. Excluir 1 documento compartilhado mantém ref_count=1 e arquivo íntegro
    rt_a.library.soft_delete_document(actor_id=sup.id, document_id=uploaded[0].id)
    rt_a.library.purge_document(actor_id=sup.id, document_id=uploaded[0].id, confirmed=True)
    row_shared = rt_a.backend.get_by_id(fobj_id, table="file_object")  # type: ignore[union-attr]
    assert row_shared is not None and int(row_shared["ref_count"]) == 1
    assert phys1.exists()
    data_b, _ = rt_b.library.read_document_bytes(actor_id=sup.id, document_id=uploaded[1].id, for_download=True)
    assert data_b == payload

    # 3. Corrida crítica: cleanup_pending_unlinks da instância A pausado DURANTE `deleting` (antes do unlink)
    #    enquanto instância B faz upload do mesmo SHA-256!
    #    Primeiro removemos o 2º documento sem chamar cleanup (deixando file_object em pending_delete, ref_count=0)
    orig_cleanup_a = rt_a.library.cleanup_pending_unlinks
    monkeypatch.setattr(rt_a.library, "cleanup_pending_unlinks", lambda **kw: 0)
    rt_a.library.soft_delete_document(actor_id=sup.id, document_id=uploaded[1].id)
    rt_a.library.purge_document(actor_id=sup.id, document_id=uploaded[1].id, confirmed=True)
    monkeypatch.setattr(rt_a.library, "cleanup_pending_unlinks", orig_cleanup_a)

    pending_row = rt_a.backend.get_by_id(fobj_id, table="file_object")  # type: ignore[union-attr]
    assert pending_row is not None
    assert pending_row["quarantine_status"] == QuarantineStatus.PENDING_DELETE.value
    assert int(pending_row["ref_count"]) == 0

    entered_unlink = threading.Event()
    allow_unlink_finish = threading.Event()
    orig_del_a = rt_a.storage.delete_original_if_unreferenced

    def _paused_unlink(storage_key: str, ref_count: int) -> bool:
        entered_unlink.set()
        assert allow_unlink_finish.wait(timeout=15)
        return orig_del_a(storage_key, ref_count)

    monkeypatch.setattr(rt_a.storage, "delete_original_if_unreferenced", _paused_unlink)
    cleanup_result: List[int] = []
    cleanup_errs: List[BaseException] = []

    def _run_cleanup() -> None:
        try:
            cleanup_result.append(rt_a.library.cleanup_pending_unlinks())
        except BaseException as exc:
            cleanup_errs.append(exc)

    th_clean = threading.Thread(target=_run_cleanup)
    th_clean.start()
    assert entered_unlink.wait(timeout=15), "cleanup_pending_unlinks não adquiriu claim deleting"

    # Enquanto A segura `deleting`, B faz upload do mesmo SHA-256 -> B promove nova storage_key e ativa approved!
    doc3, _ = rt_b.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename=f"reupload_{suffix}.txt", content=payload
    )
    # Libera A para concluir unlink(old_key) e executar DELETE condicional (que NÃO deve remover o registro de B!)
    allow_unlink_finish.set()
    th_clean.join(timeout=15)
    monkeypatch.setattr(rt_a.storage, "delete_original_if_unreferenced", orig_del_a)

    assert cleanup_errs == []
    # Valida que o arquivo de doc3 está 100% preservado no disco e íntegro no banco após reinício
    rt_c = _new_rt()
    read_c, _ = rt_c.library.read_document_bytes(actor_id=sup.id, document_id=doc3.id, for_download=True)
    assert read_c == payload
    row_c = rt_c.backend.get_by_id(rt_c.library.versions[doc3.current_version_id].file_object_id, table="file_object")  # type: ignore[union-attr]
    assert row_c is not None
    assert row_c["quarantine_status"] == QuarantineStatus.APPROVED.value
    assert int(row_c["ref_count"]) == 1

    # 4. Recuperação de pending_delete por novo upload quando ainda NÃO houve claim deleting
    orig_cleanup_c = rt_c.library.cleanup_pending_unlinks
    monkeypatch.setattr(rt_c.library, "cleanup_pending_unlinks", lambda **kw: 0)
    rt_c.library.soft_delete_document(actor_id=sup.id, document_id=doc3.id)
    rt_c.library.purge_document(actor_id=sup.id, document_id=doc3.id, confirmed=True)
    monkeypatch.setattr(rt_c.library, "cleanup_pending_unlinks", orig_cleanup_c)

    doc4, _ = rt_b.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename=f"recovered_{suffix}.txt", content=payload
    )
    read_4, _ = rt_b.library.read_document_bytes(actor_id=sup.id, document_id=doc4.id, for_download=True)
    assert read_4 == payload

    # 5. UPDATE sem registros retornados (simulado) NUNCA simula reserva local — falha fechado!
    orig_qwr = rt_a.backend.query_with_retry  # type: ignore[union-attr]
    orig_rtx = rt_a.backend.run_transaction  # type: ignore[union-attr]
    monkeypatch.setattr(
        rt_a.backend,  # type: ignore[arg-type]
        "query_with_retry",
        lambda sql, params=None, **kw: [] if "UPDATE $rid SET" in sql else orig_qwr(sql, params, **kw),
    )
    monkeypatch.setattr(
        rt_a.backend,  # type: ignore[arg-type]
        "run_transaction",
        lambda sql, params=None: [] if "UPDATE $rid SET" in sql else orig_rtx(sql, params),
    )
    with pytest.raises(RuntimeError, match="Falha ao confirmar reserva persistente"):
        rt_a.library.upload_document(
            actor_id=sup.id, library_id=lib.id, filename=f"fail_reserve_{suffix}.txt", content=payload
        )
    monkeypatch.setattr(rt_a.backend, "query_with_retry", orig_qwr)  # type: ignore[arg-type]
    monkeypatch.setattr(rt_a.backend, "run_transaction", orig_rtx)  # type: ignore[arg-type]

    # Limpeza final do último documento e confirmação de remoção física
    f4_id = rt_b.library.versions[doc4.current_version_id].file_object_id
    phys4 = rt_b.storage.resolve_safe_path("originals", rt_b.library.file_objects_by_id[f4_id].storage_key)
    rt_b.library.soft_delete_document(actor_id=sup.id, document_id=doc4.id)
    rt_b.library.purge_document(actor_id=sup.id, document_id=doc4.id, confirmed=True)
    assert not phys4.exists()
    assert rt_b.backend.get_by_id(f4_id, table="file_object") is None  # type: ignore[union-attr]
    _ = to_record_id("file_object", f4_id)


def test_rg05_3_fix03_real_surrealdb_distributed_rag_cache_invalidation(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-03: Publicação atômica no worker B invalida cache distribuído da instância A sem invalidação manual."""
    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.database.state_store import SurrealBackend
    from open_notebook.rag.engine import IndexedChunk
    from open_notebook.vault.library import LibraryKind

    suffix = uuid.uuid4().hex[:8]
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    vault_dir = str(tmp_path / f"vault_fix03_{suffix}")

    def _new_rt() -> BucketOWSRuntime:
        b = SurrealBackend(
            url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
            namespace="bucketows_int",
            database="bucketows_int",
            username="int_root",
            password="int_root_password_change",
        )
        return BucketOWSRuntime(storage_root=vault_dir, backend=b, persist=True)

    from open_notebook.auth.models import RoleAssignment

    api_a = _new_rt()
    worker_b = _new_rt()
    sup = api_a.auth.create_user(
        username=f"fix03_u_{suffix}",
        full_name="Fix03 User",
        password="FraseFix03IntSegura2026!",
    )
    api_a.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=sup.id,
            role_id="role:superadmin",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    lib = api_a.library.create_library(actor_id=sup.id, name=f"LibFix03_{suffix}", kind=LibraryKind.PRIVATE)

    # 1. Cria documento ainda não indexado
    doc, _ = api_a.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename=f"guia_{suffix}.txt",
        content=f"documento inicial {suffix}".encode("utf-8"),
    )
    token_v1 = f"oraculoalfa{suffix}"
    token_v2 = f"oraculobeta{suffix}"

    # 2-3. Instância A consulta e armazena resultado vazio em cache
    before_hits = api_a.rag.search(
        user_id=sup.id, permission_epoch=1, query=token_v1, library_ids=[lib.id]
    )
    assert before_hits == []
    assert len(api_a.rag._cache) >= 1
    epoch_before = api_a.rag.get_permission_epoch(1)

    # 4. Worker B faz staging INCOMPLETO (sem publicar): época NÃO muda e instância A NÃO vê chunks staged!
    job1 = worker_b.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        document_version_id=doc.current_version_id,
        actor_id=sup.id,
        idempotency_key=f"fix03-j1-{suffix}",
        payload={"library_id": lib.id},
    )
    claim1 = worker_b.queue.claim_next_job(
        worker_id=f"wb1-{suffix}", job_types=("ingest_document",), lease_seconds=60
    )
    assert claim1 is not None and claim1.id == job1.id
    worker_b.rag.stage_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                document_version_id=doc.current_version_id or "v1",
                library_id=lib.id,
                document_title=doc.title,
                chunk_index=0,
                content=f"Trecho publicado primeira geracao {token_v1}.",
                embedding=[0.9, 0.1, 0.0, 0.0],
            )
        ],
        generation_id=f"gen1-{suffix}",
        fencing_token=claim1.fencing_token,
    )
    assert api_a.rag.get_permission_epoch(1) == epoch_before
    assert (
        api_a.rag.search(user_id=sup.id, permission_epoch=1, query=token_v1, library_ids=[lib.id])
        == []
    )

    # 5. Worker B publica atomicamente geração 1 -> época avança na transação; instância A percebe sem invalidate manual!
    worker_b.queue.publish_and_complete(
        job_id=job1.id,
        document_id=doc.id,
        worker_id=f"wb1-{suffix}",
        claim_token=claim1.claim_token or "",
        fencing_token=claim1.fencing_token,
        generation_id=f"gen1-{suffix}",
        library_service=worker_b.library,
        cleanup_chunks=True,
        rag_engine=worker_b.rag,
    )
    assert api_a.rag.get_permission_epoch(1) > epoch_before
    hits_v1 = api_a.rag.search(
        user_id=sup.id, permission_epoch=1, query=token_v1, library_ids=[lib.id]
    )
    assert len(hits_v1) == 1
    assert token_v1 in hits_v1[0].content

    # 6-7. Reindexação com geração 2 -> instância A vê apenas geração 2 e ZERO resultados da geração 1
    job2 = worker_b.queue.enqueue(
        job_type="ingest_document",
        document_id=doc.id,
        document_version_id=doc.current_version_id,
        actor_id=sup.id,
        idempotency_key=f"fix03-j2-{suffix}",
        payload={"library_id": lib.id},
    )
    claim2 = worker_b.queue.claim_next_job(
        worker_id=f"wb2-{suffix}", job_types=("ingest_document",), lease_seconds=60
    )
    assert claim2 is not None and claim2.id == job2.id
    worker_b.rag.stage_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                document_version_id=doc.current_version_id or "v1",
                library_id=lib.id,
                document_title=doc.title,
                chunk_index=0,
                content=f"Trecho reindexado segunda geracao {token_v2}.",
                embedding=[0.0, 0.9, 0.1, 0.0],
            )
        ],
        generation_id=f"gen2-{suffix}",
        fencing_token=claim2.fencing_token,
    )
    worker_b.queue.publish_and_complete(
        job_id=job2.id,
        document_id=doc.id,
        worker_id=f"wb2-{suffix}",
        claim_token=claim2.claim_token or "",
        fencing_token=claim2.fencing_token,
        generation_id=f"gen2-{suffix}",
        library_service=worker_b.library,
        cleanup_chunks=True,
        rag_engine=worker_b.rag,
    )
    hits_old = api_a.rag.search(
        user_id=sup.id, permission_epoch=1, query=token_v1, library_ids=[lib.id]
    )
    assert hits_old == []
    hits_v2 = api_a.rag.search(
        user_id=sup.id, permission_epoch=1, query=token_v2, library_ids=[lib.id]
    )
    assert len(hits_v2) == 1
    assert token_v2 in hits_v2[0].content


@pytest.mark.asyncio
async def test_rg05_3_fix07_real_surrealdb_migration_34_to_36_and_rollback_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FIX-07: Valida v34 -> v35 -> v36 preservando chunks/transcrições legados e bloqueando rollback destrutivo da v35."""
    from datetime import datetime, timedelta, timezone

    from open_notebook.database.async_migrate import (
        AsyncMigrationManager,
        AsyncMigrationRunner,
        IrreversibleMigrationError,
    )
    from open_notebook.database.repository import repo_query

    test_db = f"bucketows_mig36_{uuid.uuid4().hex[:8]}"
    monkeypatch.setenv("SURREAL_DATABASE", test_db)

    try:
        mgr = AsyncMigrationManager()
        # 1. Aplica até v34
        runner_34 = AsyncMigrationRunner(
            up_migrations=mgr.up_migrations[:34],
            down_migrations=mgr.down_migrations[:34],
        )
        await runner_34.run_all()
        assert await mgr.get_current_version() == 34

        # 2. Popula dados legados v34 (usuário, biblioteca, documento, chunk legado sem generation_id, transcrição, job)
        await repo_query("CREATE user:leg SET username = 'leg34', full_name = 'Legado 34';")
        await repo_query(
            "CREATE library:leg SET name = 'Lib34', owner_id = user:leg, privacy_policy = {local_only: true};"
        )
        await repo_query(
            "CREATE file_object:leg SET sha256 = 'abc34', storage_key = 'ab/c34', size_bytes = 10, mime_type = 'text/plain', quarantine_status = 'approved', ref_count = 1;"
        )
        await repo_query(
            "CREATE document:leg SET library_id = library:leg, title = 'Doc Legado', format = 'txt', owner_id = user:leg, status = 'ready';"
        )
        await repo_query(
            "CREATE extracted_chunk:leg SET document_id = document:leg, document_version_id = 'v1', library_id = library:leg, chunk_index = 0, content = 'PalavraUnicaLegadaV34', embedding = [0.8, 0.2, 0.0, 0.0];"
        )
        await repo_query(
            "CREATE transcript:leg SET document_id = document:leg, document_version_id = 'v1', language = 'pt', model_name = 'tiny';"
        )
        await repo_query(
            "CREATE transcript_segment:leg SET transcript_id = transcript:leg, document_id = document:leg, segment_index = 0, start_ms = 0, end_ms = 1000, text = 'fala legada';"
        )
        expired_iso = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        await repo_query(
            f"CREATE processing_job:leg SET job_type = 'ingest_document', document_id = 'document:leg', actor_id = 'user:leg', status = 'running', attempts = 1, max_attempts = 3, worker_id = 'old-w', lease_until = d'{expired_iso}', idempotency_key = 'k-leg';"
        )

        # 3. Aplica v35 e depois insere chunk de geração interrompida em um documento com geração ativa
        runner_35 = AsyncMigrationRunner(
            up_migrations=mgr.up_migrations[:35],
            down_migrations=mgr.down_migrations[:35],
        )
        await runner_35.run_all()
        assert await mgr.get_current_version() == 35

        await repo_query(
            "CREATE document:gen SET library_id = library:leg, title = 'Doc Gen', format = 'txt', owner_id = user:leg, status = 'ready', active_generation_id = 'gen-ativa', last_fencing_token = 2;"
        )
        await repo_query(
            "CREATE extracted_chunk:gen_ok SET document_id = document:gen, document_version_id = 'v1', library_id = library:leg, chunk_index = 0, content = 'TermoGeracaoAtivaV36', embedding = [0.1, 0.9, 0.0, 0.0], generation_id = 'gen-ativa', fencing_token = 2;"
        )
        await repo_query(
            "CREATE extracted_chunk:gen_orphan SET document_id = document:gen, document_version_id = 'v1', library_id = library:leg, chunk_index = 0, content = 'TermoOrfaoInterrompido', embedding = [0.1, 0.9, 0.0, 0.0], generation_id = 'gen-interrompida', fencing_token = 1;"
        )

        # 4. Aplica migration corretiva 36 (isoladamente; a 37 é coberta pela suíte P0.3)
        await AsyncMigrationRunner(
            up_migrations=mgr.up_migrations[:36],
            down_migrations=mgr.down_migrations[:36],
        ).run_all()
        assert await mgr.get_current_version() == 36

        # Chunks legados e geração ativa preservados; órfão de geração interrompida limpo!
        ft_leg = await repo_query("RETURN fn::bucketows_text_search('PalavraUnicaLegadaV34', 5, [document:leg]);")
        assert len(ft_leg) == 1
        vec_leg = await repo_query(
            "RETURN fn::bucketows_vector_search([0.8, 0.2, 0.0, 0.0], 5, 0.5, [document:leg]);"
        )
        assert len(vec_leg) == 1
        ft_act = await repo_query("RETURN fn::bucketows_text_search('TermoGeracaoAtivaV36', 5, [document:gen]);")
        assert len(ft_act) == 1
        ft_orp = await repo_query("RETURN fn::bucketows_text_search('TermoOrfaoInterrompido', 5, [document:gen]);")
        assert ft_orp == []

        # 5. Rollback 36 -> 35 é bloqueado se houver claim de exclusão ativo em file_object
        future_iso = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        await repo_query(
            f"UPDATE file_object:leg SET quarantine_status = 'deleting', ref_count = 0, delete_claim_token = 'del:ativo', delete_claim_expires_at = d'{future_iso}';"
        )
        with pytest.raises(Exception):
            await mgr.runner.run_one_down()
        assert await mgr.get_current_version() == 36

        # Sem claim ativo, rollback 36 -> 35 funciona de forma segura e preserva buscas v35
        await repo_query(
            "UPDATE file_object:leg SET quarantine_status = 'approved', ref_count = 1, delete_claim_token = NONE, delete_claim_expires_at = NONE;"
        )
        await mgr.runner.run_one_down()
        assert await mgr.get_current_version() == 35
        ft_after_35 = await repo_query("RETURN fn::bucketows_text_search('TermoGeracaoAtivaV36', 5, [document:gen]);")
        assert len(ft_after_35) == 1

        # 6. Tentativa de rollback 35 -> 34 é recusada explicitamente (IrreversibleMigrationError) sem destruir dados!
        with pytest.raises(IrreversibleMigrationError):
            await mgr.runner.run_one_down()
        assert await mgr.get_current_version() == 35
        ft_still_ok = await repo_query("RETURN fn::bucketows_text_search('PalavraUnicaLegadaV34', 5, [document:leg]);")
        assert len(ft_still_ok) == 1
    finally:
        await repo_query(f"REMOVE DATABASE IF EXISTS {test_db};")
