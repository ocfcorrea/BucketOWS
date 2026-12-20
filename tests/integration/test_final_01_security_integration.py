"""Testes de integração FINAL-01 — garantias atômicas em SurrealDB real.

Cobre, em banco isolado (Memory/RocksDB conforme INT_SURREAL_PORT):
- Bootstrap atômico (claim + usuário + papel na mesma transação; rollback sem lockout).
- Recovery token vinculado à policy revision com senha/sessões na mesma transação.
- Change-password transacional revogando sessões.
- Egress persistente versionado com recarga entre runtimes e fail-closed.
- Auditoria: hash v1/v2, singleflight com fencing/CAS, geração monotônica,
  normalização estrita de outcome e exportação conservadora de pendência legada.
"""

from __future__ import annotations

import os
import socket
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from open_notebook.auth.models import RoleAssignment
from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.repository import repo_query
from open_notebook.database.state_store import (
    SurrealBackend,
    _prepare_payload,
    to_record_id,
)
from open_notebook.security.audit import (
    AuditEvent,
    AuditLogger,
    VerificationInProgressError,
)
from open_notebook.security.egress import (
    DataClassification,
    EgressPolicyViolation,
    EgressRequestContext,
)

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))
SURREAL_HTTP = f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc"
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
        url=SURREAL_HTTP,
        namespace="bucketows_int",
        database=database,
        username="int_root",
        password=INT_PASSWORD,
    )


def _runtime(tmp_path: Path, database: str, *, tag: str):
    from api.v1.runtime import BucketOWSRuntime

    return BucketOWSRuntime(
        storage_root=str(tmp_path / f"vault_final01_{tag}_{uuid.uuid4().hex[:8]}"),
        backend=_backend(database),
        persist=True,
    )


async def _run_migrations(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", SURREAL_HTTP)
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", database)
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", INT_PASSWORD)
    monkeypatch.setenv("SESSION_SECRET", "chave-sess-final01-teste-com-tamanho-2026")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", "chave-enc-final01-teste-com-tamanho-2026")
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_BASE_SECONDS", "2")
    monkeypatch.setenv("AUDIT_OUTBOX_RETRY_MAX_SECONDS", "60")
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()


async def _drop_database(database: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_DATABASE", database)
    try:
        await repo_query(f"REMOVE DATABASE IF EXISTS {database};")
    except Exception:
        pass


def _external_ctx() -> EgressRequestContext:
    return EgressRequestContext(
        user_id="user:1",
        provider="openai",
        model="gpt-4o-mini",
        is_local_provider=False,
        library_ids=["library:l1"],
        classifications=[DataClassification.INTERNAL],
        resource_external_allowed=True,
        user_approved_transfer=True,
        payload_text="Texto autorizado de teste.",
    )


# ---------------------------------------------------------------------------
# Egress persistente/versionado entre processos
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_final01_integration_egress_versioned_cross_runtime_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_final01_eg_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt_a = _runtime(tmp_path, db, tag="eg_a")
        base = rt_a.egress_guard.config.model_copy(deep=True)
        base.allow_external_ai = True
        base.authorized_providers = {"openai"}
        base.authorized_models = {"gpt-4o-mini"}
        base.authorized_user_ids = {"user:1"}
        base.authorized_library_ids = {"library:l1"}
        base.allowed_classifications = {
            DataClassification.PUBLIC,
            DataClassification.INTERNAL,
        }
        base.require_explicit_approval = True
        base.emergency_kill_switch = False
        rt_a.egress_guard.config = base
        rt_a.egress_guard.save_to_backend()
        assert rt_a.egress_guard.config.config_version == 1
        row_v1 = rt_a.backend.get_by_id("egress_policy:singleton")
        assert row_v1 and int(row_v1["config_version"]) == 1

        # Outro runtime (processo) carrega a política persistida e permite a chamada.
        rt_b = _runtime(tmp_path, db, tag="eg_b")
        assert rt_b.egress_guard.config.config_version == 1
        rt_b.egress_guard.evaluate(_external_ctx())

        # Runtime A atualiza kill switch (nova versão atômica); B revalida sem reload manual.
        killed = rt_a.egress_guard.config.model_copy(deep=True)
        killed.emergency_kill_switch = True
        rt_a.egress_guard.config = killed
        rt_a.egress_guard.save_to_backend()
        assert rt_a.egress_guard.config.config_version == 2
        row_v2 = rt_b.backend.get_by_id("egress_policy:singleton")
        assert row_v2 and int(row_v2["config_version"]) == 2
        with pytest.raises(EgressPolicyViolation, match="emergência"):
            rt_b.egress_guard.evaluate(_external_ctx())

        # Runtime A desliga globalmente; B passa a negar por política global.
        off = rt_a.egress_guard.config.model_copy(deep=True)
        off.emergency_kill_switch = False
        off.allow_external_ai = False
        rt_a.egress_guard.config = off
        rt_a.egress_guard.save_to_backend()
        assert rt_a.egress_guard.config.config_version == 3
        with pytest.raises(EgressPolicyViolation, match="desabilitado"):
            rt_b.egress_guard.evaluate(_external_ctx())

        # Remoção da linha persistida: nenhuma admissão externa usa fallback local.
        rt_b.backend.query("DELETE egress_policy:singleton;")
        with pytest.raises(EgressPolicyViolation, match="não configurada"):
            rt_b.egress_guard.evaluate(_external_ctx())
        # Leitura administrativa inicial ainda consegue enxergar defaults sem persistir.
        readable = rt_b.egress_guard.resolve_effective_config(allow_unconfigured=True)
        assert readable.allow_external_ai is False
        rt_a.backend.reset_connection()
        rt_b.backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# Auditoria: hash v1/v2, singleflight+fencing/CAS, export legado/outcome
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_final01_integration_audit_v1_v2_fence_cas_singleflight_and_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_final01_aud_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        backend = _backend(db)
        audit = AuditLogger(backend=backend)

        # 1) Evento legado v1 inserido diretamente permanece v1 e é validado com a cadeia.
        legacy = AuditEvent(
            seq=1,
            timestamp_utc="2026-06-01T10:00:00.000000+00:00",
            actor_id="user:legacy",
            action="legacy.event",
            resource_type="system",
            outcome="success",
            previous_hash="GENESIS",
            hash_version=1,
        )
        legacy.event_hash = legacy.compute_hash()
        backend.query(
            "CREATE $rid CONTENT $data;",
            {
                "rid": to_record_id("audit_event", legacy.id),
                "data": _prepare_payload("audit_event", legacy.model_dump(mode="python")),
            },
        )
        # 2) Novo evento no schema 39 usa hash v2 encadeado ao hash v1 histórico.
        new_ev = audit.record(
            action="final01.hash",
            resource_type="system",
            actor_id="user:v2",
            outcome="success",
            details={"versao": 2},
        )
        assert new_ev.seq == 2 and new_ev.hash_version == 2
        assert new_ev.previous_hash == legacy.event_hash
        stored_new = backend.query(
            "SELECT hash_version, event_hash FROM audit_event WHERE seq = 2 LIMIT 1;"
        )
        assert stored_new and int(stored_new[0]["hash_version"]) == 2
        assert stored_new[0]["event_hash"] == new_ev.event_hash
        mixed_verify = audit.verify_chain_full(actor_id="user:verify")
        assert mixed_verify["valid"] is True
        assert mixed_verify["events_checked"] == 2
        assert mixed_verify["persisted"] is True
        assert isinstance(mixed_verify["generation"], int)

        # 3) Singleflight: lock ativo bloqueia segunda verificação (409 no contrato HTTP).
        run_a = f"run_a_{uuid.uuid4().hex[:8]}"
        fence_a = audit._acquire_verification_lock(run_a)
        assert isinstance(fence_a, int) and fence_a >= 1
        audit_b = AuditLogger(backend=_backend(db))
        with pytest.raises(VerificationInProgressError):
            audit_b.verify_chain_full()
        assert audit_b._acquire_verification_lock("run_busy") is None

        # 4) Expiração + takeover incrementa fencing monotonicamente.
        past = datetime.now(timezone.utc) - timedelta(seconds=5)
        backend.query(
            "UPDATE system_state:verification_lock SET expires_at = $past;", {"past": past}
        )
        run_b = f"run_b_{uuid.uuid4().hex[:8]}"
        fence_b = audit_b._acquire_verification_lock(run_b)
        assert isinstance(fence_b, int) and fence_b > fence_a

        # 5) Dono novo persiste evidência comprometida; dono antigo (fence obsoleto)
        #    não sobrescreve evidência nem libera o lock do novo dono.
        persisted_b, gen_b = audit_b._persist_manual_verification(
            {
                "valid": False,
                "last_seq": 2,
                "tail_hash": "compromised",
                "checked_at": "2026-06-01T12:00:00.000000+00:00",
            },
            run_b,
            fence_b,
        )
        assert persisted_b is True and isinstance(gen_b, int) and gen_b >= 1
        persisted_a, gen_a = audit._persist_manual_verification(
            {
                "valid": True,
                "last_seq": 2,
                "tail_hash": new_ev.event_hash,
                "checked_at": "2026-06-01T11:00:00.000000+00:00",
            },
            run_a,
            fence_a,
        )
        assert persisted_a is False and gen_a is None
        evidence = backend.query("SELECT state, details, run_id, generation FROM system_state:audit_verification;")
        assert evidence and evidence[0]["state"] == "compromised"
        assert evidence[0]["details"]["valid"] is False
        assert evidence[0]["run_id"] == run_b
        assert int(evidence[0]["generation"]) == gen_b

        assert audit._release_verification_lock(run_a, fence_a) is False
        lock_now = backend.query("SELECT owner_run_id, fence FROM system_state:verification_lock;")
        assert lock_now and lock_now[0]["owner_run_id"] == run_b
        assert audit_b._release_verification_lock(run_b, fence_b) is True
        released_row = backend.query(
            "SELECT owner_run_id, fence, expires_at FROM system_state:verification_lock;"
        )
        assert released_row and released_row[0]["owner_run_id"] is None
        assert int(released_row[0]["fence"]) == fence_b
        assert released_row[0]["expires_at"] is None

        # 6) Nova verificação válida reinicia evidência com geração crescente (fence monotônico).
        run_c = f"run_c_{uuid.uuid4().hex[:8]}"
        fence_c = audit_b._acquire_verification_lock(run_c)
        assert isinstance(fence_c, int) and fence_c > fence_b
        persisted_c, gen_c = audit_b._persist_manual_verification(
            {
                "valid": True,
                "last_seq": 2,
                "tail_hash": new_ev.event_hash,
                "checked_at": "2026-06-01T13:00:00.000000+00:00",
            },
            run_c,
            fence_c,
        )
        assert persisted_c is True and isinstance(gen_c, int) and gen_c > gen_b
        audit_b._release_verification_lock(run_c, fence_c)
        final_verify = audit_b.verify_chain_full(actor_id="user:final")
        assert final_verify["valid"] is True and final_verify["persisted"] is True

        # 7) Outbox legada só com payload: exportação filtrada é conservadora
        #    (pendência desconhecida no escopo -> complete=False).
        legacy_corr = f"legacy-{uuid.uuid4().hex[:8]}"
        occurred = datetime.now(timezone.utc) - timedelta(minutes=1)
        legacy_payload = (
            '{"correlation_id":"%s","action":"groups.create","resource_type":"group",'
            '"resource_id":"group:legacy","outcome":"denied","actor_id":"user:legacy"}'
            % legacy_corr
        )
        # Simula linha legada após a migration 37: colunas tipadas com placeholders
        # ('', '', 'success'), enquanto o significado original está no payload JSON.
        backend.query(
            "CREATE $rid CONTENT {"
            "action: '', resource_type: '', outcome: 'success', "
            "payload: $payload, created_at: $now, occurred_at: $occ, attempts: 0, processed_at: NONE"
            "};",
            {
                "rid": to_record_id("audit_outbox", legacy_corr),
                "payload": legacy_payload,
                "now": datetime.now(timezone.utc),
                "occ": occurred,
            },
        )
        snap_pending = audit_b.export_snapshot(resource_type="group")
        assert snap_pending["consistency"]["complete"] is False
        assert snap_pending["consistency"]["reason"] == "pending_outbox_in_scope"
        assert snap_pending["consistency"]["outbox_pending_in_scope"] >= 1
        assert audit_b.drain_outbox() == 1
        legacy_events = [
            e for e in audit_b.events if e.correlation_id == legacy_corr
        ]
        assert len(legacy_events) == 1
        assert legacy_events[0].action == "groups.create"
        assert legacy_events[0].resource_type == "group"
        # Outcome legado (denied) prevalece sobre o placeholder 'success' da migration 37.
        assert legacy_events[0].outcome == "denied"
        assert legacy_events[0].timestamp_utc.startswith("20")
        snap_ok = audit_b.export_snapshot(resource_type="group")
        assert snap_ok["consistency"]["complete"] is True
        assert snap_ok["consistency"]["hash_versions"]

        # 8) Outcome ausente nunca vira success: falha com backoff e evidência explícita.
        bad_corr = f"badout-{uuid.uuid4().hex[:8]}"
        backend.query(
            "CREATE $rid CONTENT {"
            "correlation_id: $cid, action: 'groups.update', resource_type: 'group', "
            "resource_id: 'group:bad', actor_id: 'user:bad', "
            "occurred_at: $occ, created_at: $now, attempts: 0, processed_at: NONE"
            "};",
            {
                "rid": to_record_id("audit_outbox", bad_corr),
                "cid": bad_corr,
                "occ": occurred,
                "now": datetime.now(timezone.utc),
            },
        )
        assert audit_b.drain_outbox() == 0
        bad_row = backend.query(
            "SELECT attempts, last_error, processed_at FROM audit_outbox WHERE correlation_id = $cid;",
            {"cid": bad_corr},
        )[0]
        assert int(bad_row["attempts"]) >= 1
        assert "outcome" in str(bad_row["last_error"])
        assert bad_row["processed_at"] is None
        assert not any(e.correlation_id == bad_corr for e in audit_b.events)
        # Corrigido o outcome, publica exatamente como failure (sem defaults silenciosos).
        backend.query(
            "UPDATE audit_outbox SET outcome = 'failure', next_attempt_at = $past WHERE correlation_id = $cid;",
            {"cid": bad_corr, "past": datetime.now(timezone.utc) - timedelta(seconds=5)},
        )
        assert audit_b.drain_outbox() == 1
        fixed = [e for e in audit_b.events if e.correlation_id == bad_corr]
        assert len(fixed) == 1 and fixed[0].outcome == "failure"

        # 9) Dois eventos distintos da mesma operação (correlation_id distintos) são preservados.
        corr_1 = f"same-op-a-{uuid.uuid4().hex[:6]}"
        corr_2 = f"same-op-b-{uuid.uuid4().hex[:6]}"
        for cid in (corr_1, corr_2):
            backend.query(
                "CREATE $rid CONTENT {correlation_id: $cid, action: 'roles.assign', "
                "resource_type: 'system', resource_id: 'system', outcome: 'success', "
                "actor_id: 'user:op', occurred_at: $occ, created_at: $now, attempts: 0, processed_at: NONE};",
                {
                    "rid": to_record_id("audit_outbox", cid),
                    "cid": cid,
                    "occ": occurred,
                    "now": datetime.now(timezone.utc),
                },
            )
        assert audit_b.drain_outbox() >= 2
        published = [e.correlation_id for e in audit_b.events if e.correlation_id in (corr_1, corr_2)]
        assert sorted(published) == sorted([corr_1, corr_2])
        assert audit_b.verify_chain_full(actor_id="user:end")["valid"] is True
        backend.reset_connection()
        audit_b._backend.reset_connection()  # type: ignore[union-attr]
    finally:
        await _drop_database(db, monkeypatch)


# ---------------------------------------------------------------------------
# Autorização: bootstrap atômico, recovery vinculado à revision e senha/sessões
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_final01_integration_auth_bootstrap_recovery_and_password_atomicity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = f"bucketows_final01_auth_{uuid.uuid4().hex[:8]}"
    try:
        await _run_migrations(db, monkeypatch)
        rt = _runtime(tmp_path, db, tag="auth")
        backend = rt.backend

        # 1) Bootstrap falha em manutenção: rollback do claim/usuário/papel próprio.
        backend.query(
            "UPDATE system_state:maintenance SET state = 'maintenance' WHERE key = 'maintenance';"
        )
        from open_notebook.auth.service import BootstrapUnavailableError

        with pytest.raises(BootstrapUnavailableError, match="manutenção"):
            rt.auth.bootstrap_superadmin(
                username="blocked.sup",
                full_name="Bloqueado",
                password="FraseSeguraBootstrap2026!",
            )
        assert not backend.query(
            "SELECT * FROM user WHERE username = 'blocked.sup';"
        )
        assert not backend.query(
            "SELECT * FROM bootstrap_state:singleton WHERE initialized = true;"
        )
        backend.query(
            "UPDATE system_state:maintenance SET state = 'normal' WHERE key = 'maintenance';"
        )

        # 1.1) Falha injetada DEPOIS de claim+usuário+credencial+identidade+papel mas
        #      antes do COMMIT reverte todos os efeitos (nenhum lockout/registro parcial).
        orig_exec_tx = rt.auth.pdp._execute_policy_transaction
        injected = {"hit": False}

        def _inject_failure(sql: str, params: Any) -> Any:
            if "boot_rid" in params:
                injected["hit"] = True
                sql = sql.replace(
                    "COMMIT TRANSACTION;",
                    'THROW "FINAL01_INJECTED_BOOTSTRAP_FAILURE"; COMMIT TRANSACTION;',
                )
            return orig_exec_tx(sql, params)

        rt.auth.pdp._execute_policy_transaction = _inject_failure  # type: ignore[method-assign]
        from open_notebook.database.state_store import SurrealTransactionError

        try:
            with pytest.raises(SurrealTransactionError):
                rt.auth.bootstrap_superadmin(
                    username="inject.sup",
                    full_name="Injetado",
                    password="FraseSeguraInject2026!",
                )
        finally:
            rt.auth.pdp._execute_policy_transaction = orig_exec_tx  # type: ignore[method-assign]
        assert injected["hit"] is True
        assert not backend.query("SELECT * FROM user WHERE username = 'inject.sup';")
        assert not backend.query("SELECT * FROM role_assignment;")
        assert not backend.query(
            "SELECT * FROM bootstrap_state:singleton WHERE initialized = true;"
        )

        # 2) Bootstrap válido cria usuário/credencial/identidade/papel/claim juntos.
        sup = rt.auth.bootstrap_superadmin(
            username="final.sup",
            full_name="Super Final01",
            password="FraseFinal01SuperAdmin2026!",
        )
        assert rt.pdp.is_superadmin(sup.id)
        state = backend.get_by_id("bootstrap_state:singleton")
        assert state and state.get("initialized") is True
        assert state.get("completed_by") == sup.id and state.get("token_hash") is None
        # Segundo bootstrap continua bloqueado (uso único).
        with pytest.raises(Exception):
            rt.auth.bootstrap_superadmin(
                username="outro.sup",
                full_name="Outro",
                password="FraseOutroBootstrap2026!",
            )

        # 3) Recovery token: conflito de policy revision faz rollback de token/senha/sessões.
        target = rt.auth.create_user(
            username="final.target",
            full_name="Alvo Recuperacao",
            password="FraseAlvoOriginal2026!",
            actor_id=sup.id,
        )
        rt.auth.pdp.assign_role(
            RoleAssignment(
                subject_type="user",
                subject_id=target.id,
                role_id="role:reader",
                granted_by=sup.id,
            ),
            actor_is_superadmin=True,
        )
        raw_token = rt.auth.create_recovery_token(
            target_user_id=target.id,
            created_by=sup.id,
            require_step_up_for_privileged=False,
        )
        _target_user, old_session_raw, _sess = rt.auth.login_local(
            username=target.username,
            password="FraseAlvoOriginal2026!",
            source_ip="127.0.0.1",
            user_agent="final01-test",
        )
        orig_validate = rt.auth.passwords.validate_policy
        bumped = {"done": False}

        def _validate_and_bump(*args: Any, **kwargs: Any) -> None:
            orig_validate(*args, **kwargs)
            if not bumped["done"]:
                bumped["done"] = True
                backend.query(
                    "UPDATE system_state:policy SET version = (version ?? 0) + 1 WHERE key = 'policy';"
                )

        from open_notebook.auth.service import AuthenticationFailure

        rt.auth.passwords.validate_policy = _validate_and_bump  # type: ignore[method-assign]
        try:
            with pytest.raises(AuthenticationFailure):
                rt.auth.consume_recovery_token(
                    raw_token=raw_token,
                    new_password="FraseAlvoNovaSenha2026!",
                )
        finally:
            rt.auth.passwords.validate_policy = orig_validate  # type: ignore[method-assign]

        unused = backend.query("SELECT token_hash, used FROM recovery_token;")
        assert unused and all(row["used"] is False for row in unused)
        # Sessão antiga e senha antiga continuam válidas (rollback total).
        assert rt.auth.authenticate_session(old_session_raw)[1].revoked is False
        with pytest.raises(AuthenticationFailure):
            rt.auth.login_local(
                username=target.username,
                password="FraseAlvoNovaSenha2026!",
                source_ip="127.0.0.1",
                user_agent="final01-test-conflict-new",
            )
        old_login, _raw_old, _s = rt.auth.login_local(
            username=target.username,
            password="FraseAlvoOriginal2026!",
            source_ip="127.0.0.1",
            user_agent="final01-test-old",
        )
        assert old_login.id == target.id

        # 4) Consumo válido: token usado + senha nova + sessões revogadas na mesma transação.
        rt.auth.consume_recovery_token(
            raw_token=raw_token, new_password="FraseAlvoNovaSenha2026!"
        )
        used = backend.query("SELECT token_hash, used FROM recovery_token;")
        assert len(used) == 1 and used[0]["used"] is True
        with pytest.raises(AuthenticationFailure):
            rt.auth.authenticate_session(old_session_raw)
        with pytest.raises(AuthenticationFailure):
            rt.auth.login_local(
                username=target.username,
                password="FraseAlvoOriginal2026!",
                source_ip="127.0.0.1",
                user_agent="final01-test-old2",
            )
        _u, new_session_raw, _s2 = rt.auth.login_local(
            username=target.username,
            password="FraseAlvoNovaSenha2026!",
            source_ip="127.0.0.1",
            user_agent="final01-test-new",
        )
        assert isinstance(new_session_raw, str) and new_session_raw

        # 5) Change-password transacional revoga a sessão nova e troca a credencial.
        rt.auth.change_password(
            user_id=target.id,
            new_password="FraseAlvoOutraSenha2026!",
            current_password="FraseAlvoNovaSenha2026!",
            actor_id=target.id,
        )
        with pytest.raises(AuthenticationFailure):
            rt.auth.authenticate_session(new_session_raw)
        with pytest.raises(AuthenticationFailure):
            rt.auth.login_local(
                username=target.username,
                password="FraseAlvoNovaSenha2026!",
                source_ip="127.0.0.1",
                user_agent="final01-test-old3",
            )
        _u2, final_raw, _s3 = rt.auth.login_local(
            username=target.username,
            password="FraseAlvoOutraSenha2026!",
            source_ip="127.0.0.1",
            user_agent="final01-test-final",
        )
        assert isinstance(final_raw, str) and final_raw
        rt.auth.audit.record(
            action="final01.integration.done",
            resource_type="system",
            outcome="success",
            actor_id=sup.id,
        )
        rt.auth.revoke_all_user_sessions(
            target.id, reason="test_cleanup", actor_id=sup.id
        )
        rt.backend.reset_connection()
        backend.reset_connection()
    finally:
        await _drop_database(db, monkeypatch)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
