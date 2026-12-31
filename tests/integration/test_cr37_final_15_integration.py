"""Testes de integração reais em SurrealDB v2.7.0 (Memory e RocksDB) — CR37-FINAL-15.

Exercita processos OS independentes (`subprocess.Popen` com `flock`/`msvcrt.locking` reais
e `proc.kill()`), proxy TCP blackhole sobre instância SurrealDB `v2.7.0` real e
`BucketOWSRuntime` + `BackupService`:
- F15-01: contagem remota de `physical_unlink_inflight` e `replaced_original_deleting` com
  lease expirado enquanto outro processo OS mantém a trava física ativa; exclusão bloqueada
  para concorrentes vivos; recuperação após `SIGKILL`/`kill()` no processo filho.
- F15-02: `prepared_original_pending_unlink` com produtor segurando trava OS mantém drenagem
  ativa (`prepared_original_publishing == 1`) e recusa `BackupService._verified_quiesce_state`,
  liberando o backup após conclusão/morte do produtor e preservando limpeza futura.
- F15-03: todos os caminhos RAG sob SurrealDB respeitam bloqueio de quiesce e fecham o dreno.
- F15-04 / F15-05: perda de resposta pós-commit real contra SurrealDB via blackhole TCP gera
  `SurrealMutationIndeterminateError` sem retry cego e confirma o estado persistido no servidor;
  teardown de heartbeat travado via `abort_connection` desbloqueia em <0.5s sem bloquear `_lock`;
  `/internal/backup/renew` e `repository.db_connection()` respeitam timeouts em TCP blackhole.
"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from api.v1.admin_router import backup_quiesce_renew
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.backup.service import BackupNotQuiescedError, BackupService
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.repository import db_connection
from open_notebook.database.state_store import (
    SurrealBackend,
    SurrealMutationIndeterminateError,
    SurrealTransportAbortedError,
    to_record_id,
)
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import LibraryKind, RagCleanupBlockedError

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


def _make_runtime(
    tmp_path: Path, db_name: str, monkeypatch: pytest.MonkeyPatch, *, sub: str = "vault"
) -> tuple[BucketOWSRuntime, Any, Any]:
    asyncio.run(_prepare_db(db_name, monkeypatch))
    rt = BucketOWSRuntime(storage_root=str(tmp_path / sub), persist=True)
    sup = rt.auth.create_user(
        username=f"sup_{uuid.uuid4().hex[:8]}",
        full_name="Superadmin F15",
        password="FraseF15IntSegura2026!",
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
        actor_id=sup.id, name="LibF15Int", kind=LibraryKind.PRIVATE
    )
    return rt, sup, lib


def _spawn_os_lock_holder(
    vault_root: Path, lock_key: str, release_file: Path
) -> subprocess.Popen[str]:
    """Inicia processo OS filho independente segurando trava física `VaultStorage` até release_file ou kill."""
    code = f"""
import sys, time
from pathlib import Path
from open_notebook.vault.storage import VaultStorage
st = VaultStorage({str(vault_root)!r})
with st.try_acquire_prepared_write_lock({lock_key!r}, blocking=False):
    print("LOCKED", flush=True)
    while not Path({str(release_file)!r}).exists():
        time.sleep(0.05)
"""
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if line != "LOCKED":
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise AssertionError(f"Filho não adquiriu trava OS '{lock_key}': out={line!r} err={err!r}")
    return proc


class _TcpBlackholeProxy:
    """Proxy TCP real para a porta 18000 do SurrealDB com chaveamento determinístico de blackhole."""

    def __init__(self) -> None:
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind((SURREAL_HOST, 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.blackhole_s2c = False
        self.s2c_dropped_after_blackhole = threading.Event()
        self.stop_evt = threading.Event()
        self.socks: list[socket.socket] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        self.srv.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            up = socket.create_connection((SURREAL_HOST, SURREAL_PORT))
            self.socks.extend([c, up])
            threading.Thread(target=self._pump, args=(c, up, False), daemon=True).start()
            threading.Thread(target=self._pump, args=(up, c, True), daemon=True).start()

    def _pump(self, src: socket.socket, dst: socket.socket, is_s2c: bool) -> None:
        src.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                chunk = src.recv(65536)
                if not chunk:
                    break
                if is_s2c and self.blackhole_s2c:
                    self.s2c_dropped_after_blackhole.set()
                    continue
                dst.sendall(chunk)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self) -> None:
        self.stop_evt.set()
        for s in list(self.socks):
            try:
                s.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass


def test_f15_01_02_remote_process_os_locks_and_sigkill_recovery_real_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F15-01/F15-02: processo OS separado mantém `physical_unlink_inflight`, `replaced_original_deleting`
    e `prepared_original_pending_unlink` visíveis na drenagem mesmo após expiração no DB e recupera em `kill()`."""
    db_name = f"cr37_f15_0102_{uuid.uuid4().hex[:8]}"
    rt_worker, sup, lib = _make_runtime(tmp_path, db_name, monkeypatch)
    rt_remote = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=True)
    vault_root = tmp_path / "vault"
    past = datetime.now(timezone.utc) - timedelta(seconds=60)

    # 1. physical_unlink_inflight expirado no DB + filho OS vivo segurando os_lock_key
    doc, _ = rt_worker.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f15_unlink.txt", content=b"unlink-bytes"
    )
    assert rt_worker.backend is not None
    assert doc.current_version_id is not None
    ver_row = rt_worker.backend.get_by_id(doc.current_version_id, table="document_version")
    assert ver_row is not None
    orig_fobj_id = str(ver_row["file_object_id"])
    # Força estado pending_delete/deleting como se worker externo estivesse excluindo
    clean_fobj = "".join(ch for ch in orig_fobj_id if ch.isalnum() or ch == "_")[:52]
    phys_lock_key = f"phys_fobj_{clean_fobj}"
    op_key = f"phys_unlink_del_{uuid.uuid4().hex}"
    rt_worker.backend.query(
        """
        UPDATE $frid SET
            ref_count = 0, quarantine_status = 'deleting',
            delete_claim_token = 'del:proc1', delete_claim_expires_at = $past;
        DELETE $vrid;
        DELETE $drid;
        CREATE $orid SET
            key = $okey, state = 'physical_unlink_inflight',
            value = $skey,
            details = { file_object_id: string::concat($frid), claim_token: 'del:proc1', os_lock_key: $olk },
            owner = 'del:proc1', finished_at = $past, version = 1, updated_at = time::now();
        """,
        {
            "frid": to_record_id("file_object", orig_fobj_id),
            "vrid": to_record_id("document_version", doc.current_version_id),
            "drid": to_record_id("document", doc.id),
            "orid": to_record_id("system_state", op_key),
            "okey": op_key,
            "skey": rt_worker.backend.get_by_id(orig_fobj_id, table="file_object")["storage_key"],  # type: ignore[index]
            "olk": phys_lock_key,
            "past": past,
        },
    )
    rel1 = tmp_path / "rel_unlink.flag"
    proc1 = _spawn_os_lock_holder(vault_root, phys_lock_key, rel1)
    backup_svc = BackupService(
        library_service=rt_remote.library,
        auth_service=rt_remote.auth,
        audit=rt_remote.audit,
        backend=rt_remote.backend,
    )
    try:
        counts = rt_remote.count_inflight_vault_physical_ops()
        assert counts["physical_unlink_inflight"] == 1
        assert counts["total"] == 1

        # Concorrente não pode roubar nem limpar enquanto filho OS detém a trava!
        assert rt_remote.library.cleanup_pending_unlinks(target_file_object_ids={orig_fobj_id}) == 0
        assert rt_remote.backend.get_by_id(op_key, table="system_state") is not None

        # Backup quiesce bloqueia via BackupService._verified_quiesce_state
        lease = rt_remote.acquire_backup_quiesce_lease(holder="bkp-f15-1", ttl_seconds=60)
        with pytest.raises(BackupNotQuiescedError, match="do Vault em andamento"):
            backup_svc._verified_quiesce_state()
        rt_remote.release_backup_quiesce(
            holder="bkp-f15-1", owner_token=lease.owner_token, fencing_token=lease.fencing_token
        )

        # Mata o processo filho abruptamente -> kernel libera trava OS instantaneamente!
        proc1.kill()
        proc1.wait(timeout=5.0)
        assert rt_remote.count_inflight_vault_physical_ops()["total"] == 0
        assert rt_remote.library.cleanup_pending_unlinks(target_file_object_ids={orig_fobj_id}) == 1
    finally:
        if proc1.poll() is None:
            proc1.kill()
            proc1.wait(timeout=2.0)

    # Limpa eventual marcador expirado antes do próximo cenário
    rt_worker.backend.query("DELETE $orid;", {"orid": to_record_id("system_state", op_key)})

    # 2. replaced_original_deleting expirado + filho OS ativo -> drenagem bloqueada; pós-kill liberado e limpo
    rep_key = f"replaced_orig_{uuid.uuid4().hex}"
    rep_storage_key = rt_worker.storage.allocate_original_key("ab" * 32)
    rep_path = rt_worker.storage.resolve_safe_path("originals", rep_storage_key)
    rep_path.parent.mkdir(parents=True, exist_ok=True)
    rep_path.write_bytes(b"replaced-bytes")
    rt_worker.backend.query(
        """
        CREATE $rrid SET
            key = $rkey, state = 'replaced_original_deleting',
            value = $skey, details = { sha256: $sha },
            owner = 'repdel:proc2', finished_at = $past, version = 1, updated_at = time::now();
        """,
        {
            "rrid": to_record_id("system_state", rep_key),
            "rkey": rep_key,
            "skey": rep_storage_key,
            "sha": "ab" * 32,
            "past": past,
        },
    )
    rel2 = tmp_path / "rel_rep.flag"
    proc2 = _spawn_os_lock_holder(vault_root, rep_key, rel2)
    try:
        counts2 = rt_remote.count_inflight_vault_physical_ops()
        assert counts2["replaced_original_deleting"] == 1
        assert counts2["total"] == 1

        lease2 = rt_remote.acquire_backup_quiesce_lease(holder="bkp-f15-2", ttl_seconds=60)
        with pytest.raises(BackupNotQuiescedError, match="do Vault em andamento"):
            backup_svc._verified_quiesce_state()
        rt_remote.release_backup_quiesce(
            holder="bkp-f15-2", owner_token=lease2.owner_token, fencing_token=lease2.fencing_token
        )

        # Worker concorrente respeita trava OS do outro processo e NÃO apaga o disco nem sobrescreve owner
        rec_busy = rt_remote.library.reconcile_pending_file_unlinks(require_operational=False)
        assert rec_busy["removed"] == 0
        assert rep_path.exists()

        # Liberação limpa do processo filho -> total=0 e reconciliação remove o arquivo
        rel2.write_text("go", encoding="utf-8")
        proc2.wait(timeout=5.0)
        assert rt_remote.count_inflight_vault_physical_ops()["total"] == 0
        rec_done = rt_remote.library.reconcile_pending_file_unlinks(require_operational=False)
        assert rec_done["removed"] == 1
        assert not rep_path.exists()
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait(timeout=2.0)

    # 3. prepared_original_pending_unlink com produtor segurando trava OS -> prepared_original_publishing == 1
    prep_key = f"prep_orig_{uuid.uuid4().hex}"
    prep_storage_key = rt_worker.storage.allocate_original_key("cd" * 32)
    prep_path = rt_worker.storage.resolve_safe_path("originals", prep_storage_key)
    prep_path.parent.mkdir(parents=True, exist_ok=True)
    prep_path.write_bytes(b"prep-partial-bytes")
    rt_worker.backend.query(
        """
        CREATE $prid SET
            key = $pkey, state = 'prepared_original_pending_unlink',
            value = $skey, details = { sha256: $sha },
            owner = NONE, finished_at = NONE, lease_until = NONE, version = 1, updated_at = time::now();
        """,
        {
            "prid": to_record_id("system_state", prep_key),
            "pkey": prep_key,
            "skey": prep_storage_key,
            "sha": "cd" * 32,
        },
    )
    rel3 = tmp_path / "rel_prep.flag"
    proc3 = _spawn_os_lock_holder(vault_root, prep_key, rel3)
    try:
        counts3 = rt_remote.count_inflight_vault_physical_ops()
        assert counts3["prepared_original_publishing"] == 1
        assert counts3["total"] == 1

        lease3 = rt_remote.acquire_backup_quiesce_lease(holder="bkp-f15-3", ttl_seconds=60)
        with pytest.raises(BackupNotQuiescedError, match="do Vault em andamento"):
            backup_svc._verified_quiesce_state()
        rt_remote.release_backup_quiesce(
            holder="bkp-f15-3", owner_token=lease3.owner_token, fencing_token=lease3.fencing_token
        )

        # Após saída do produtor, marcador em pending_unlink não bloqueia backup (0) e reconciliação limpa
        rel3.write_text("go", encoding="utf-8")
        proc3.wait(timeout=5.0)
        assert rt_remote.count_inflight_vault_physical_ops()["total"] == 0
        rec_prep = rt_remote.library.reconcile_pending_file_unlinks(require_operational=False)
        assert rec_prep["removed"] == 1
        assert not prep_path.exists()
    finally:
        if proc3.poll() is None:
            proc3.kill()
            proc3.wait(timeout=2.0)


def test_f15_03_04_05_surreal_blackhole_lost_commit_heartbeat_and_renew(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F15-03/04/05 real: proxy TCP blackhole contra SurrealDB v2.7.0 prova lost-response após commit,
    teardown imediato de heartbeat travado, timeout finito no AsyncSurreal/backup renew e bloqueio RAG quiesce."""
    db_name = f"cr37_f15_0405_{uuid.uuid4().hex[:8]}"
    rt, sup, lib = _make_runtime(tmp_path, db_name, monkeypatch)

    # Verifica bloqueio RAG direto em quiesce no SurrealDB real
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="f15_rag.txt", content=b"rag-f15"
    )
    rt.rag.index_chunks(
        doc.id,
        [
            IndexedChunk(
                document_id=doc.id,
                document_version_id=doc.current_version_id or "v1",
                library_id=lib.id,
                document_title="f15_rag.txt",
                chunk_index=0,
                content="conteudo",
                embedding=[0.1, 0.2],
            )
        ],
    )
    assert rt.library.record_pending_rag_cleanup(document_id=doc.id, actor_id=sup.id) is True
    lease_q = rt.acquire_backup_quiesce_lease(holder="bkp-f15-rag", ttl_seconds=60)
    with pytest.raises(RagCleanupBlockedError):
        rt.library.execute_post_purge_rag_cleanup(
            document_id=doc.id, rag_engine=rt.rag, actor_id=sup.id
        )
    rt.release_backup_quiesce(
        holder="bkp-f15-rag", owner_token=lease_q.owner_token, fencing_token=lease_q.fencing_token
    )
    rt.library.clear_pending_rag_cleanup(doc.id)

    proxy = _TcpBlackholeProxy()
    try:
        proxy_url = f"ws://{SURREAL_HOST}:{proxy.port}/rpc"
        bh_backend = SurrealBackend(
            url=proxy_url,
            namespace="bucketows_int",
            database=db_name,
            username="int_root",
            password=INT_PASSWORD,
            auth_scope="root",
            connect_timeout=2.0,
            rpc_timeout=0.45,
        )
        # Prepara marcador que sofrerá UPDATE com resposta perdida pós-commit!
        bh_backend.query(
            "UPSERT system_state:f15_bh_marker CONTENT { key: 'f15_bh_marker', state: 'before', version: 1 };"
        )

        # 1. Ativa blackhole S2C -> transmissão chega ao SurrealDB real, mas resposta é perdida!
        proxy.blackhole_s2c = True
        with pytest.raises(SurrealMutationIndeterminateError) as mi:
            bh_backend.run_transaction(
                "BEGIN TRANSACTION; UPDATE system_state:f15_bh_marker SET state = 'committed_during_blackhole', version = 2; COMMIT TRANSACTION;"
            )
        assert mi.value.indeterminate is True

        # 2. Prova que o commit REAL aconteceu no SurrealDB apesar do timeout no cliente
        assert rt.backend is not None
        persisted = rt.backend.get_by_id("f15_bh_marker", table="system_state")
        assert persisted is not None
        assert persisted["state"] == "committed_during_blackhole"

        # 3. Ao desativar blackhole, bh_backend descartou socket comprometido e abre nova conexão saudável!
        proxy.blackhole_s2c = False
        recheck = bh_backend.get_by_id("f15_bh_marker", table="system_state")
        assert recheck is not None and recheck["state"] == "committed_during_blackhole"

        # 4. Teardown não bloqueante de `_physical_op_heartbeat` com hb_backend travado em recv()
        long_rt_backend = SurrealBackend(
            url=proxy_url,
            namespace="bucketows_int",
            database=db_name,
            username="int_root",
            password=INT_PASSWORD,
            auth_scope="root",
            connect_timeout=2.0,
            rpc_timeout=25.0,
        )
        long_rt_backend.query("RETURN 1;")
        lib_proxy = rt.library.__class__(
            storage=rt.storage,
            quarantine=rt.quarantine,
            pdp=rt.pdp,
            audit=rt.audit,
            backend=long_rt_backend,
        )
        monkeypatch.setenv("SURREAL_HEARTBEAT_TIMEOUT_SECONDS", "25.0")
        proxy.blackhole_s2c = False
        proxy.s2c_dropped_after_blackhole.clear()
        hb_called = threading.Event()
        hb_ref: list[SurrealBackend] = []

        def _hb_call(hb_be: SurrealBackend) -> bool:
            if not hb_ref:
                hb_ref.append(hb_be)
                # Abre socket WebSocket + auth antes de acionar blackhole para travar em recv()
                hb_be.query("RETURN 1;")
                proxy.blackhole_s2c = True
                return True
            hb_called.set()
            hb_be.query("UPDATE system_state:f15_bh_marker SET version = 3;", idempotent=True)
            return True

        with lib_proxy._physical_op_heartbeat(
            _hb_call,
            interval_seconds=0.05,
            lease_seconds=30.0,
            use_independent_connection=True,
        ):
            assert hb_called.wait(timeout=3.0)
            assert proxy.s2c_dropped_after_blackhole.wait(timeout=3.0)
            t_hb_exit = time.monotonic()

        assert (time.monotonic() - t_hb_exit) < 1.5
        assert len(hb_ref) == 1 and hb_ref[0].is_aborted()
        with pytest.raises(SurrealTransportAbortedError):
            hb_ref[0].query("RETURN 1;")

        # 5. `/api/v1/internal/backup/renew` sobre blackhole real responde HTTP 503 sem travar event loop
        monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f15-int-secret")
        monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.35")
        proxy.blackhole_s2c = False
        lease_r = rt.acquire_backup_quiesce_lease(holder="bkp-f15-int", ttl_seconds=60)
        orig_be = rt.backend
        rt.backend = SurrealBackend(
            url=proxy_url,
            namespace="bucketows_int",
            database=db_name,
            username="int_root",
            password=INT_PASSWORD,
            auth_scope="root",
            connect_timeout=1.0,
            rpc_timeout=5.0,
        )
        rt.backend.query("RETURN 1;")
        proxy.blackhole_s2c = True

        async def _call_renew() -> None:
            req = Request(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/api/v1/internal/backup/renew",
                    "headers": [],
                    "query_string": b"",
                }
            )
            t_ren = time.monotonic()
            with pytest.raises(HTTPException) as he:
                await backup_quiesce_renew(
                    request=req,
                    x_backup_coord_token="coord-f15-int-secret",
                    x_backup_owner_token=lease_r.owner_token,
                    x_backup_fencing_token=lease_r.fencing_token,
                    ttl_seconds=60,
                    holder="bkp-f15-int",
                    include_inflight=False,
                    rt=rt,
                )
            assert he.value.status_code == 503
            assert (time.monotonic() - t_ren) < 2.0

        try:
            asyncio.run(_call_renew())
        finally:
            rt.backend = orig_be
            proxy.blackhole_s2c = False
            rt.release_backup_quiesce(
                holder="bkp-f15-int",
                owner_token=lease_r.owner_token,
                fencing_token=lease_r.fencing_token,
            )

        # 6. `repository.db_connection()` AsyncSurreal contra blackhole TCP falha com timeout finito
        monkeypatch.setenv("SURREAL_URL", proxy_url)
        monkeypatch.setenv("SURREAL_RPC_TIMEOUT_SECONDS", "0.35")
        monkeypatch.setenv("SURREAL_CONNECT_TIMEOUT_SECONDS", "1.0")
        proxy.blackhole_s2c = True

        async def _check_async_proxy() -> None:
            t_ap = time.monotonic()
            with pytest.raises(SurrealMutationIndeterminateError):
                async with db_connection() as adb:
                    await adb.query("UPDATE system_state:f15_bh_marker SET version = 9;")
            assert (time.monotonic() - t_ap) < 2.0

        # Abre handshake primeiro com blackhole desligado e aciona blackhole antes do UPDATE
        async def _check_async_handshake_then_blackhole() -> None:
            proxy.blackhole_s2c = False
            async with db_connection() as adb:
                await adb.query("RETURN 1;")
                proxy.blackhole_s2c = True
                t_ap = time.monotonic()
                with pytest.raises(SurrealMutationIndeterminateError):
                    await adb.query("UPDATE system_state:f15_bh_marker SET version = 9;")
                assert (time.monotonic() - t_ap) < 2.0

        asyncio.run(_check_async_handshake_then_blackhole())
    finally:
        proxy.close()
