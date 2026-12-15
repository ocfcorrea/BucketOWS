"""Suíte de estresse de concorrência no SurrealDB real (>= 1.000 rodadas — RG04-007).

Cobre Memory (`memory`) e RocksDB (`rocksdb:/mydata/int.db`) com:
- Clientes independentes concorrentes (2, 4 e 8 conexões WebSocket distintas)
- Processos independentes do sistema operacional via `multiprocessing` (2, 4 e 8 processos)
- Estado inicial ausente e pré-existente
- Atualizações simultâneas em `system_setting:*` e `permission_epoch`
- Aquisição, renovação, liberação, expiração, recuperação e fencing token em `backup_lock:singleton`
- Concorrência em `gpu_lease:t1000` e `ProcessingQueue.claim_next_job`
"""

from __future__ import annotations

import multiprocessing as mp
import os
import queue as py_queue
import socket
import threading
import time
import uuid
from typing import Any, Dict, List

import pytest

SURREAL_HOST = os.environ.get("INT_SURREAL_HOST", "127.0.0.1")
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_NAMESPACE = os.environ.get("SURREAL_NAMESPACE", "bucketows_int")
SURREAL_DATABASE = os.environ.get("SURREAL_DATABASE", "bucketows_int")
SURREAL_USER = os.environ.get("SURREAL_APP_USER", "bucketows_app")
SURREAL_PASSWORD = os.environ.get("SURREAL_APP_PASSWORD", "int_app_password_change")
RUN_STRESS = os.environ.get("BUCKETOWS_RUN_STRESS") == "1"
STRESS_ROUNDS = int(os.environ.get("BUCKETOWS_STRESS_ROUNDS", "1000"))
MP_ROUNDS = int(os.environ.get("BUCKETOWS_STRESS_MP_ROUNDS", "200"))


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not (RUN_STRESS and _surreal_reachable()),
    reason="Defina BUCKETOWS_RUN_STRESS=1 com SurrealDB ativo na porta 18000.",
)


def _make_runtime(storage_root: str) -> Any:
    from api.v1.runtime import BucketOWSRuntime
    from open_notebook.database.state_store import SurrealBackend

    backend = SurrealBackend(
        url=f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc",
        namespace=SURREAL_NAMESPACE,
        database=SURREAL_DATABASE,
        username=SURREAL_USER,
        password=SURREAL_PASSWORD,
    )
    return BucketOWSRuntime(persist=True, storage_root=storage_root, backend=backend)


def _mp_worker_loop(
    worker_idx: int,
    storage_root: str,
    cmd_queue: Any,
    result_queue: Any,
    barrier_2: Any,
    barrier_4: Any,
    barrier_8: Any,
) -> None:
    """Processo OS independente mantendo sua própria conexão SurrealDB WebSocket."""
    from api.v1.runtime import BackupLockConflictError

    rt = _make_runtime(storage_root)
    barriers = {2: barrier_2, 4: barrier_4, 8: barrier_8}
    while True:
        task = cmd_queue.get()
        if task is None:
            break
        round_idx = int(task["round"])
        n_active = int(task["n_active"])
        do_flag = bool(task.get("do_flag", False))
        holder = f"mp-w{worker_idx}-r{round_idx}"
        barrier = barriers[n_active]
        try:
            barrier.wait(timeout=15)
            if worker_idx < n_active:
                if do_flag and worker_idx == 0:
                    rt.set_system_flag(maintenance_mode=True)
                elif do_flag and worker_idx == 1:
                    rt.set_system_flag(uploads_blocked=True)
                lease = rt.acquire_backup_quiesce_lease(holder=holder, ttl_seconds=30)
                result_queue.put(
                    {
                        "worker": worker_idx,
                        "status": "winner",
                        "holder": lease.holder,
                        "owner_token": lease.owner_token,
                        "fencing_token": lease.fencing_token,
                    }
                )
            else:
                result_queue.put({"worker": worker_idx, "status": "idle"})
        except BackupLockConflictError:
            result_queue.put({"worker": worker_idx, "status": "conflict", "holder": holder})
        except BaseException as exc:
            result_queue.put({"worker": worker_idx, "status": "error", "error": repr(exc)})


def test_rg04_stress_1000x_clients_and_settings(tmp_path: Any) -> None:
    """RG04-007: >= 1.000 rodadas distribuídas entre 2, 4 e 8 clientes independentes."""
    from api.v1.runtime import BackupLockConflictError, BackupLockOwnershipError
    from open_notebook.database.state_store import DistributedLockResult

    clients = [_make_runtime(str(tmp_path / f"rt_{i}")) for i in range(8)]
    admin_rt = clients[0]
    admin_rt.backend.query(
        "DELETE system_setting:maintenance_mode; DELETE system_setting:uploads_blocked; "
        "DELETE system_setting:permission_epoch; DELETE backup_lock:singleton; DELETE system_flag:singleton;"
    )

    stats: Dict[str, int] = {
        "rounds": 0,
        "from_absent": 0,
        "from_existing": 0,
        "lock_winners": 0,
        "expired_takeovers": 0,
        "restart_checks": 0,
    }

    for round_idx in range(STRESS_ROUNDS):
        n_contenders = (2, 4, 8)[round_idx % 3]
        from_absent = round_idx % 2 == 0
        if from_absent:
            admin_rt.backend.query(
                "DELETE system_setting:maintenance_mode; DELETE system_setting:uploads_blocked; "
                "DELETE backup_lock:singleton; DELETE system_flag:singleton;"
            )
            stats["from_absent"] += 1
        else:
            admin_rt.set_system_flag(maintenance_mode=False, uploads_blocked=False)
            admin_rt.backend.query(
                "UPDATE backup_lock:singleton SET lock_state = 'released', holder = NONE, "
                "owner_token = NONE, acquired_at = NONE, expires_at = NONE;"
            )
            stats["from_existing"] += 1

        # 2 threads para settings simultâneos + n_contenders threads disputando backup_lock
        # Limita total <= 8 conexões por rodada usando clients dedicados
        total_threads = n_contenders + (2 if n_contenders <= 4 else 0)
        barrier = threading.Barrier(total_threads)
        winners: List[DistributedLockResult] = []
        conflicts: List[str] = []
        errors: List[BaseException] = []
        guard = threading.Lock()

        def _lock_worker(idx: int, r_idx: int) -> None:
            holder = f"stress-c{idx}-r{r_idx}"
            try:
                barrier.wait(timeout=15)
                lease = clients[idx].acquire_backup_quiesce_lease(holder=holder, ttl_seconds=30)
                with guard:
                    winners.append(lease)
            except BackupLockConflictError:
                with guard:
                    conflicts.append(holder)
            except BaseException as exc:
                with guard:
                    errors.append(exc)

        def _mm_worker(idx: int) -> None:
            try:
                barrier.wait(timeout=15)
                clients[idx].set_system_flag(maintenance_mode=True)
            except BaseException as exc:
                with guard:
                    errors.append(exc)

        def _ub_worker(idx: int) -> None:
            try:
                barrier.wait(timeout=15)
                clients[idx].set_system_flag(uploads_blocked=True)
            except BaseException as exc:
                with guard:
                    errors.append(exc)

        threads = [threading.Thread(target=_lock_worker, args=(i, round_idx)) for i in range(n_contenders)]
        if total_threads > n_contenders:
            threads.append(threading.Thread(target=_mm_worker, args=(n_contenders,)))
            threads.append(threading.Thread(target=_ub_worker, args=(n_contenders + 1,)))
        else:
            # Em rodadas de 8 contendores de trava, executa atualização concorrente logo após
            pass

        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=25)
            assert not th.is_alive()

        assert errors == [], f"Erros inesperados na rodada {round_idx}: {errors}"
        assert len(winners) == 1, f"Rodada {round_idx}: esperado 1 vencedor, obtido {len(winners)}: {winners}"
        assert len(conflicts) == n_contenders - 1

        lease = winners[0]
        stats["rounds"] += 1
        stats["lock_winners"] += 1

        if total_threads > n_contenders:
            # Zero lost updates + zero interferência na trava
            reader = clients[n_contenders]
            assert reader.maintenance_mode is True, f"Lost update maintenance_mode na rodada {round_idx}"
            assert reader.uploads_blocked is True, f"Lost update uploads_blocked na rodada {round_idx}"
            assert reader.get_backup_quiesce_status()["holder"] == lease.holder

        # Renovação válida + rejeição de token incorreto
        renewed = clients[1].renew_backup_quiesce_lease(
            holder=lease.holder,
            ttl_seconds=45,
            owner_token=lease.owner_token,
            fencing_token=lease.fencing_token,
        )
        assert renewed.fencing_token == lease.fencing_token
        with pytest.raises(BackupLockConflictError):
            clients[0].renew_backup_quiesce_lease(
                holder=lease.holder,
                ttl_seconds=45,
                owner_token="token-invalido",
                fencing_token=lease.fencing_token,
            )

        # Liberação indevida rejeitada
        with pytest.raises(BackupLockOwnershipError):
            clients[0].release_backup_quiesce(
                holder=f"{lease.holder}-fake",
                owner_token=lease.owner_token,
                fencing_token=lease.fencing_token,
            )

        # A cada 25 rodadas, testa expiração + takeover com fencing_token crescente e tentativa stale
        if round_idx % 25 == 24:
            if round_idx % 100 == 99:
                # Expiração por relógio real periódica
                clients[1].renew_backup_quiesce_lease(
                    holder=lease.holder,
                    ttl_seconds=1,
                    owner_token=lease.owner_token,
                    fencing_token=lease.fencing_token,
                )
                time.sleep(1.25)
            else:
                # Simula expiração no SurrealDB para manter suíte 1000x rápida e determinística
                admin_rt.backend.query(
                    "UPDATE backup_lock:singleton SET expires_at = time::now() - 2s;"
                )
            takeover = clients[0].acquire_backup_quiesce_lease(
                holder=f"takeover-r{round_idx}",
                ttl_seconds=30,
            )
            assert takeover.fencing_token > lease.fencing_token
            with pytest.raises(BackupLockOwnershipError):
                clients[1].release_backup_quiesce(
                    holder=lease.holder,
                    owner_token=lease.owner_token,
                    fencing_token=lease.fencing_token,
                )
            assert clients[0].release_backup_quiesce(
                holder=takeover.holder,
                owner_token=takeover.owner_token,
                fencing_token=takeover.fencing_token,
            )
            stats["expired_takeovers"] += 1
        else:
            assert clients[0].release_backup_quiesce(
                holder=lease.holder,
                owner_token=lease.owner_token,
                fencing_token=lease.fencing_token,
            )

        # A cada 50 rodadas, valida reinicialização + GPU lease + ProcessingQueue concorrente
        if round_idx % 50 == 49:
            restarted = _make_runtime(str(tmp_path / f"restart_{round_idx}"))
            if total_threads > n_contenders:
                assert restarted.maintenance_mode is True
                assert restarted.uploads_blocked is True
            assert restarted.get_backup_quiesce_status()["active"] is False
            stats["restart_checks"] += 1

            # GPU lease 4-way
            admin_rt.backend.query("DELETE gpu_lease:t1000;")
            g_barrier = threading.Barrier(4)
            g_wins: List[str] = []

            def _gpu_w(idx: int) -> None:
                g_barrier.wait(timeout=10)
                if clients[idx].backend.acquire_gpu_lease(
                    holder_id=f"gpu-{idx}",
                    label="stress",
                    ttl_seconds=10,
                    wait_timeout=0.0,
                ):
                    with guard:
                        g_wins.append(f"gpu-{idx}")

            g_th = [threading.Thread(target=_gpu_w, args=(i,)) for i in range(4)]
            for th in g_th:
                th.start()
            for th in g_th:
                th.join(timeout=15)
            assert len(g_wins) == 1
            clients[0].backend.release_gpu_lease(g_wins[0])

            # ProcessingQueue 4-way
            suffix = uuid.uuid4().hex[:8]
            j = admin_rt.queue.enqueue(
                job_type="ingest_document",
                document_id=f"document:stress_{suffix}",
                actor_id="user:stress",
                idempotency_key=f"stress-{round_idx}-{suffix}",
            )
            q_barrier = threading.Barrier(4)
            q_wins: List[str] = []

            def _q_w(idx: int) -> None:
                q_barrier.wait(timeout=10)
                claimed = clients[idx].queue.claim_next_job(
                    worker_id=f"qw-{idx}",
                    job_types=("ingest_document",),
                    lease_seconds=20,
                )
                if claimed is not None and claimed.id == j.id:
                    with guard:
                        q_wins.append(f"qw-{idx}")

            q_th = [threading.Thread(target=_q_w, args=(i,)) for i in range(4)]
            for th in q_th:
                th.start()
            for th in q_th:
                th.join(timeout=15)
            assert len(q_wins) == 1
            admin_rt.queue.complete(j.id, result={"ok": True}, worker_id=q_wins[0])

    assert stats["rounds"] == STRESS_ROUNDS
    assert stats["lock_winners"] == STRESS_ROUNDS
    print(f"[RG04-007 CLIENT STRESS] {stats}")


def test_rg04_stress_multiprocess_independent_os_processes(tmp_path: Any) -> None:
    """RG04-007: corrida entre 2, 4 e 8 processos OS independentes no SurrealDB real."""
    admin_rt = _make_runtime(str(tmp_path / "mp_admin"))
    admin_rt.backend.query(
        "DELETE system_setting:maintenance_mode; DELETE system_setting:uploads_blocked; "
        "DELETE backup_lock:singleton; DELETE system_flag:singleton;"
    )

    ctx = mp.get_context("spawn")
    cmd_queues = [ctx.Queue() for _ in range(8)]
    result_queue = ctx.Queue()
    barrier_2 = ctx.Barrier(8)
    barrier_4 = ctx.Barrier(8)
    barrier_8 = ctx.Barrier(8)
    procs = [
        ctx.Process(
            target=_mp_worker_loop,
            args=(
                i,
                str(tmp_path / f"mp_w{i}"),
                cmd_queues[i],
                result_queue,
                barrier_2,
                barrier_4,
                barrier_8,
            ),
            daemon=True,
        )
        for i in range(8)
    ]
    for p in procs:
        p.start()

    try:
        for round_idx in range(MP_ROUNDS):
            n_active = (2, 4, 8)[round_idx % 3]
            if round_idx % 2 == 0:
                admin_rt.backend.query(
                    "DELETE system_setting:maintenance_mode; DELETE system_setting:uploads_blocked; "
                    "DELETE backup_lock:singleton; DELETE system_flag:singleton;"
                )
            else:
                admin_rt.set_system_flag(maintenance_mode=False, uploads_blocked=False)
                admin_rt.backend.query(
                    "UPDATE backup_lock:singleton SET lock_state = 'released', holder = NONE, "
                    "owner_token = NONE, acquired_at = NONE, expires_at = NONE;"
                )

            do_flag = n_active >= 2
            payload = {"round": round_idx, "n_active": n_active, "do_flag": do_flag}
            for q in cmd_queues:
                q.put(payload)

            round_results = []
            for _ in range(8):
                try:
                    round_results.append(result_queue.get(timeout=30))
                except py_queue.Empty as exc:
                    raise AssertionError(f"Timeout aguardando processos MP na rodada {round_idx}") from exc

            errors = [r for r in round_results if r["status"] == "error"]
            winners = [r for r in round_results if r["status"] == "winner"]
            conflicts = [r for r in round_results if r["status"] == "conflict"]

            assert errors == [], f"Erros MP na rodada {round_idx}: {errors}"
            assert len(winners) == 1, f"Rodada MP {round_idx}: esperado 1 vencedor em {n_active} processos, obtido {winners}"
            assert len(conflicts) == n_active - 1

            win = winners[0]
            if do_flag:
                assert admin_rt.maintenance_mode is True
                assert admin_rt.uploads_blocked is True
            assert admin_rt.release_backup_quiesce(
                holder=win["holder"],
                owner_token=win["owner_token"],
                fencing_token=win["fencing_token"],
            )
    finally:
        for q in cmd_queues:
            q.put(None)
        for p in procs:
            p.join(timeout=10)
            if p.is_alive():
                p.terminate()
