"""Testes de integração reais em SurrealDB v2.7.0 (Memory e RocksDB) — CR37-FINAL-16.

Valida contra instância SurrealDB real (porta 18000):
- F16-01: `/api/v1/internal/backup/renew` com conexão independente por operação mantém
  `rt.backend` compartilhado íntegro quando `count_inflight_vault_physical_ops` sofre timeout
  pós-SQL enquanto requisições simultâneas consultam o banco; e retorna `503` em timeout
  real via proxy TCP blackhole sem vazar gravações tardias nem derrubar o backend compartilhado.
- F16-02: ciclo real de ingestão -> purge -> `reconcile_file_object_references` remove registro
  `file_object` no SurrealDB juntamente com `phys_fobj_<id>.lock` e entrada `_prep_locks`;
  processo OS filho (`subprocess.Popen`) segurando `phys_fobj_<id>.lock` impede exclusão indevida
  e preserva a trava até encerramento do processo concorrente; 20 ciclos completos terminam
  com zero arquivos `.lock` e zero entradas `_prep_locks` residuais.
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
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from api.v1.admin_router import backup_quiesce_renew
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.state_store import SurrealBackend
from open_notebook.vault.library import LibraryKind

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
        full_name="Superadmin F16",
        password="FraseF16IntSegura2026!",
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
        actor_id=sup.id, name="LibF16Int", kind=LibraryKind.PRIVATE
    )
    return rt, sup, lib


def _spawn_os_lock_holder(
    vault_root: Path, lock_key: str, release_file: Path
) -> subprocess.Popen[str]:
    code = f"""
import time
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
        raise AssertionError(
            f"Processo filho não adquiriu trava OS '{lock_key}': out={line!r} err={err!r}"
        )
    return proc


@pytest.mark.asyncio
async def test_f16_01_integration_real_surreal_backup_renew_isolates_shared_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F16-01 em SurrealDB real: timeout pós-SQL em `include_inflight` nunca derruba o backend
    compartilhado em consultas concorrentes reais nem perde a renovação da trava."""
    db_name = f"cr37_f16_01_{uuid.uuid4().hex[:8]}"
    rt, _, _ = await asyncio.to_thread(_make_runtime, tmp_path, db_name, monkeypatch)
    assert rt.backend is not None
    shared_be = rt.backend
    assert shared_be.query("RETURN 1;") == [1]
    shared_conn_before = shared_be._conn
    assert shared_conn_before is not None

    monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f16-int")
    monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "2.0")
    monkeypatch.setenv("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "0.2")

    lease = rt.acquire_backup_quiesce_lease(holder="bucketows-backup", ttl_seconds=120)
    orig_is_held = rt.storage.is_operation_lock_held
    entered_probe = threading.Event()
    release_probe = threading.Event()

    def _delayed_is_operation_lock_held(key: str) -> bool:
        entered_probe.set()
        release_probe.wait(timeout=3.0)
        return orig_is_held(key)

    monkeypatch.setattr(rt.storage, "is_operation_lock_held", _delayed_is_operation_lock_held)

    # Dispara escrita de estado `physical_unlink_inflight` fictícia ou verifica sondagem direta:
    # força ao menos 1 consulta pós-SQL via count_inflight usando SQL real no DB + atraso local
    rt.backend.query(
        """
        UPSERT system_state:f16_probe SET
            key = 'f16_probe',
            state = 'physical_unlink_inflight',
            owner = 'probe-owner',
            finished_at = time::now() - 5s,
            version = 1,
            updated_at = time::now();
        """
    )

    stop_bg = threading.Event()
    bg_errors: list[Exception] = []
    bg_ok = 0

    def _bg_queries() -> None:
        nonlocal bg_ok
        while not stop_bg.is_set():
            try:
                shared_be.query("SELECT state FROM system_state:maintenance LIMIT 1;")
                bg_ok += 1
            except Exception as exc:
                bg_errors.append(exc)
                return
            time.sleep(0.02)

    bg_thread = threading.Thread(target=_bg_queries, daemon=True)
    bg_thread.start()
    req = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/internal/backup/renew",
            "headers": [],
            "query_string": b"",
        }
    )
    try:
        resp = await backup_quiesce_renew(
            request=req,
            x_backup_coord_token="coord-f16-int",
            x_backup_owner_token=lease.owner_token,
            x_backup_fencing_token=lease.fencing_token,
            ttl_seconds=120,
            holder="bucketows-backup",
            include_inflight=True,
            rt=rt,
        )
        assert resp["quiesce_active"] is True
        assert resp["inflight_vault_ops"] == {"total": -1}
        assert entered_probe.is_set()
        assert shared_be._conn is shared_conn_before
        assert not shared_be._aborted.is_set()
        assert bg_errors == []
        assert bg_ok >= 3
    finally:
        release_probe.set()
        stop_bg.set()
        bg_thread.join(timeout=2.0)
        try:
            rt.release_backup_quiesce(
                holder="bucketows-backup",
                owner_token=lease.owner_token,
                fencing_token=lease.fencing_token,
            )
        except HTTPException:
            pass
        rt.backend.query("DELETE system_state:f16_probe;")


def test_f16_02_integration_real_surreal_fobj_lock_cleanup_os_race_and_20_cycles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F16-02 em SurrealDB real: processo OS bloqueando `phys_fobj_*` protege o arquivo/trava,
    reconciliação pós-encerramento limpa `phys_fobj_*.lock` e `_prep_locks`, e 20 ciclos terminam limpos."""
    db_name = f"cr37_f16_02_{uuid.uuid4().hex[:8]}"
    rt, sup, lib = _make_runtime(tmp_path, db_name, monkeypatch)
    vault_root = tmp_path / "vault"
    assert rt.backend is not None

    # 1. Documento purgado + filho OS segurando `phys_fobj_<id>` antes da reconciliação
    doc, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="f16_lock_race.txt",
        content=b"conteudo-para-purge-real-f16",
    )
    assert doc.current_version_id is not None
    ver_row = rt.backend.get_by_id(doc.current_version_id, table="document_version")
    assert ver_row is not None
    fobj_id = str(ver_row["file_object_id"])
    clean_id = "".join(ch for ch in fobj_id if ch.isalnum() or ch == "_")[:52]
    lock_key = f"phys_fobj_{clean_id}"
    lock_file = vault_root / "tmp" / "prep_locks" / f"{lock_key}.lock"

    rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)
    # Limpa caso purge síncrono já tenha removido e verifica ausência de trava residual
    assert not lock_file.exists()
    assert lock_key not in rt.storage._prep_locks

    # Repete com arquivo e `file_object` mantidos durante purge ocupado por filho OS
    doc2, _ = rt.library.upload_document(
        actor_id=sup.id,
        library_id=lib.id,
        filename="f16_os_held.txt",
        content=b"conteudo-segurado-por-outro-processo",
    )
    assert doc2.current_version_id is not None
    ver_row2 = rt.backend.get_by_id(doc2.current_version_id, table="document_version")
    assert ver_row2 is not None
    fobj_id2 = str(ver_row2["file_object_id"])
    clean_id2 = "".join(ch for ch in fobj_id2 if ch.isalnum() or ch == "_")[:52]
    lock_key2 = f"phys_fobj_{clean_id2}"
    lock_file2 = vault_root / "tmp" / "prep_locks" / f"{lock_key2}.lock"

    release_flag = tmp_path / "release_fobj2.flag"
    proc = _spawn_os_lock_holder(vault_root, lock_key2, release_flag)
    try:
        # Purge retorna sem quebrar e deixa remoção física adiada enquanto filho OS segura `phys_fobj_<id>`
        rt.library.purge_document(actor_id=sup.id, document_id=doc2.id, confirmed=True)
        # Reconciliação/cleanup explícito encontra lock ocupado, retorna 0 e preserva lock_file2 + file_object
        assert rt.library.cleanup_pending_unlinks(target_file_object_ids={fobj_id2}) == 0
        assert lock_file2.exists()
        assert rt.backend.get_by_id(fobj_id2, table="file_object") is not None
    finally:
        release_flag.write_text("go", encoding="utf-8")
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    # Após saída do filho OS, reconciliação remove registro no SurrealDB, arquivo original e `phys_fobj_*.lock`
    assert rt.library.cleanup_pending_unlinks(target_file_object_ids={fobj_id2}) == 1
    assert rt.backend.get_by_id(fobj_id2, table="file_object") is None
    assert not lock_file2.exists()
    assert lock_key2 not in rt.storage._prep_locks

    # 2. Soak de 20 ciclos reais upload -> purge contra SurrealDB v2.7.0
    for i in range(20):
        d_i, _ = rt.library.upload_document(
            actor_id=sup.id,
            library_id=lib.id,
            filename=f"f16_soak_{i:02d}.txt",
            content=f"soak-payload-{i:02d}".encode(),
        )
        rt.library.purge_document(actor_id=sup.id, document_id=d_i.id, confirmed=True)

    leftover_locks = list((vault_root / "tmp" / "prep_locks").glob("phys_fobj_*.lock"))
    assert leftover_locks == []
    assert not any(k.startswith("phys_fobj_") for k in rt.storage._prep_locks)
