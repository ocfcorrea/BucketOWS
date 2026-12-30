"""Testes de integração reais em SurrealDB v2.7.0 (Memory e RocksDB) — CR37-FINAL-18.

Valida contra instância SurrealDB real (porta 18000):
- F18-01: escrita pendente de `rt.audit.record` após timeout de `wait_for` em `/quiesce`
  preserva os tokens/trava e bloqueia confirmação da drenagem (`pending_backup_audit_writes > 0`)
  até a auditoria persistir no banco, garantindo coerência entre `audit_event` e drenagem sem
  afetar `rt.backend` compartilhado.
- F18-02: `wait_for_backup_quiesce_drain` com `owner_token`/`fencing_token` omitidos fixa
  a identidade da lease inicial no SurrealDB real e falha com `BackupNotQuiescedError` se a
  lease original expirar/for liberada e outra lease assumir entre os polls.
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from starlette.requests import Request

from api.v1.admin_router import backup_quiesce_acquire, backup_quiesce_renew
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import RoleAssignment
from open_notebook.backup.service import BackupNotQuiescedError
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.state_store import SurrealBackend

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
) -> BucketOWSRuntime:
    asyncio.run(_prepare_db(db_name, monkeypatch))
    rt = BucketOWSRuntime(storage_root=str(tmp_path / sub), persist=True)
    sup = rt.auth.create_user(
        username=f"sup_{uuid.uuid4().hex[:8]}",
        full_name="Superadmin F18",
        password="FraseF18IntSegura2026!",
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
    return rt


def _dummy_request(path: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [],
            "query_string": b"",
        }
    )


def test_f18_01_real_surreal_pending_audit_blocks_drain_until_persisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F18-01 em SurrealDB real: valida bloqueio de drenagem enquanto auditoria está pendente,
    impedimento de escrita tardia após aborto do backend dedicado e persistência integral antes
    do retorno quando a gravação conclui dentro do prazo."""
    db_name = f"cr37_f18_01_{uuid.uuid4().hex[:8]}"
    rt = _make_runtime(tmp_path, db_name, monkeypatch)
    monkeypatch.setenv("BACKUP_COORD_TOKEN", "coord-f18-int")
    monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "0.25")
    assert rt.backend is not None

    audit_entered = threading.Event()
    audit_release = threading.Event()
    audit_errors: list[BaseException] = []
    orig_record = rt.audit.record

    def _delayed_record(**kwargs: Any) -> Any:
        audit_entered.set()
        audit_release.wait(timeout=5.0)
        try:
            return orig_record(**kwargs)
        except BaseException as exc:
            audit_errors.append(exc)
            raise

    monkeypatch.setattr(rt.audit, "record", _delayed_record)

    async def _run() -> None:
        # 1. Timeout em _record_backup_audit_bounded aborta permanentemente o backend dedicado,
        #    mantém tokens/trava, bloqueia drenagem até a thread encerrar e impede escrita tardia.
        acq = await backup_quiesce_acquire(
            request=_dummy_request("/api/v1/internal/backup/quiesce"),
            x_backup_coord_token="coord-f18-int",
            x_backup_owner_token="own-f18-int",
            ttl_seconds=120,
            holder="bkp-f18-int",
            include_inflight=False,
            rt=rt,
        )
        assert acq["quiesce_active"] is True
        assert acq["owner_token"] == "own-f18-int"
        fence = int(acq["fencing_token"])
        assert audit_entered.wait(timeout=2.0)

        renew_mid = await backup_quiesce_renew(
            request=_dummy_request("/api/v1/internal/backup/renew"),
            x_backup_coord_token="coord-f18-int",
            x_backup_owner_token="own-f18-int",
            x_backup_fencing_token=fence,
            ttl_seconds=120,
            holder="bkp-f18-int",
            include_inflight=True,
            rt=rt,
        )
        assert renew_mid["inflight_vault_ops"]["pending_backup_audit_writes"] == 1
        assert renew_mid["inflight_vault_ops"]["total"] >= 1

        audit_release.set()
        deadline = time.monotonic() + 3.0
        while rt.pending_backup_audit_writes_count() > 0 and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        assert rt.pending_backup_audit_writes_count() == 0

        renew_done = await backup_quiesce_renew(
            request=_dummy_request("/api/v1/internal/backup/renew"),
            x_backup_coord_token="coord-f18-int",
            x_backup_owner_token="own-f18-int",
            x_backup_fencing_token=fence,
            ttl_seconds=120,
            holder="bkp-f18-int",
            include_inflight=True,
            rt=rt,
        )
        assert renew_done["inflight_vault_ops"]["pending_backup_audit_writes"] == 0
        assert renew_done["inflight_vault_ops"]["total"] == 0

        # Como o backend dedicado foi abortado por timeout antes de orig_record escrever,
        # nenhuma escrita tardia deve ter alcançado audit_event e rt.backend segue saudável.
        assert audit_errors
        assert rt.backend is not None
        rows_aborted = rt.backend.query(
            "SELECT action, outcome FROM audit_event WHERE action = 'backup.quiesce.acquire';"
        )
        assert rows_aborted == []
        rt.release_backup_quiesce(
            holder="bkp-f18-int",
            owner_token="own-f18-int",
            fencing_token=fence,
        )

        # 2. Quando a auditoria conclui dentro do prazo (sem aborto), o evento persiste
        #    integralmente antes da liberação da drenagem.
        monkeypatch.setenv("SURREAL_BACKUP_COORD_TIMEOUT_SECONDS", "2.0")
        monkeypatch.setattr(rt.audit, "record", orig_record)
        acq_ok = await backup_quiesce_acquire(
            request=_dummy_request("/api/v1/internal/backup/quiesce"),
            x_backup_coord_token="coord-f18-int",
            x_backup_owner_token="own-f18-int-2",
            ttl_seconds=120,
            holder="bkp-f18-int-2",
            include_inflight=False,
            rt=rt,
        )
        assert acq_ok["quiesce_active"] is True
        fence_ok = int(acq_ok["fencing_token"])
        renew_ok = await backup_quiesce_renew(
            request=_dummy_request("/api/v1/internal/backup/renew"),
            x_backup_coord_token="coord-f18-int",
            x_backup_owner_token="own-f18-int-2",
            x_backup_fencing_token=fence_ok,
            ttl_seconds=120,
            holder="bkp-f18-int-2",
            include_inflight=True,
            rt=rt,
        )
        assert renew_ok["inflight_vault_ops"]["pending_backup_audit_writes"] == 0
        assert renew_ok["inflight_vault_ops"]["total"] == 0
        rows_ok = rt.backend.query(
            "SELECT action, outcome, actor_id FROM audit_event "
            "WHERE action = 'backup.quiesce.acquire' AND actor_id = 'bkp-f18-int-2';"
        )
        assert len(rows_ok) == 1
        assert rows_ok[0]["outcome"] == "success"
        rt.release_backup_quiesce(
            holder="bkp-f18-int-2",
            owner_token="own-f18-int-2",
            fencing_token=fence_ok,
        )

    try:
        asyncio.run(_run())
    finally:
        audit_release.set()


def test_f18_02_real_surreal_wait_drain_rejects_replacement_lease_when_tokens_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F18-02 em SurrealDB real: `wait_for_backup_quiesce_drain` com tokens omitidos fixa
    a primeira lease e recusa substituição por nova lease entre os polls."""
    db_name = f"cr37_f18_02_{uuid.uuid4().hex[:8]}"
    rt = _make_runtime(tmp_path, db_name, monkeypatch)

    lease_a = rt.acquire_backup_quiesce_lease(
        holder="bkp-swap-int", ttl_seconds=60, owner_token="own-A"
    )
    swapped = [False]
    orig_count = rt.count_inflight_vault_physical_ops

    def _swap_during_first_poll() -> dict[str, int]:
        if not swapped[0]:
            swapped[0] = True
            rt.release_backup_quiesce(
                holder="bkp-swap-int",
                owner_token=lease_a.owner_token,
                fencing_token=lease_a.fencing_token,
            )
            rt.acquire_backup_quiesce_lease(
                holder="bkp-swap-int", ttl_seconds=60, owner_token="own-B"
            )
            return {"total": 1}
        return orig_count()

    monkeypatch.setattr(rt, "count_inflight_vault_physical_ops", _swap_during_first_poll)
    with pytest.raises(BackupNotQuiescedError, match="divergente"):
        rt.wait_for_backup_quiesce_drain(timeout_seconds=1.5, poll_interval=0.02)
