"""Regressões FULL-SYSTEM-AUDIT-01-P0.5-B — invariantes arquiteturais e segurança transacional.

Estes testes reproduzem defeitos confirmados na P0.5-A (EXP/SEC) e devem FALHAR no HEAD base
(`a71e4f0`) e PASSAR após as correções da P0.5-B.

Cada teste crítico verifica efeitos (dados, revisão, epochs, outbox, jobs), não apenas exceções.
Eventos e barreiras são usados em vez de sleeps para sincronização determinística.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from open_notebook.auth.rbac import (
    PolicyDecisionPoint,
    build_default_roles,
)
from open_notebook.database.async_migrate import (
    ATOMIC_MIGRATION_MIN_VERSION,
    MAX_SUPPORTED_SCHEMA_VERSION,
    MIN_SUPPORTED_SCHEMA_VERSION,
    _atomic_up_sql,
    _sql_string,
    get_latest_version,
)
from open_notebook.database.state_store import (
    _canonical_user_id,
    to_record_id,
)

P = __import__("open_notebook.auth.models", fromlist=["PermissionCatalog"]).PermissionCatalog


# ======================================================================================
# INV-004 / SEC001 — RecordID com prefixo arbitrário não deve contornar hierarquia
# ======================================================================================


def test_p05_to_record_id_rejects_arbitrary_prefix():
    """SEC001: `x:<uuid-real>` deve ser rejeitado, não resolvido para `user:<uuid-real>`.

    no HEAD base `to_record_id` descarta qualquer prefixo antes de `:` e resolve o
    sufixo na tabela alvo, permitindo contornar a guarda do último superadmin.
    """
    with pytest.raises(ValueError, match="prefixo.*inválido|prefixo não esperado"):
        to_record_id("user", f"x:{'a' * 32}")


def test_p05_canonical_user_id_rejects_prefix():
    """INV-004: `_canonical_user_id` deve rejeitar prefixo diferente do esperado."""
    with pytest.raises(ValueError, match="prefixo.*inválido|esperado"):
        _canonical_user_id(f"x:{'a' * 32}")


# ======================================================================================
# INV-036 / EXP015 — leitura de versão fail-open nunca deve retornar schema 0
# ======================================================================================


@pytest.mark.asyncio
async def test_p05_get_latest_version_fail_open_on_read_error(monkeypatch):
    """EXP015: erro de leitura da versão não pode ser interpretado como schema 0.

    `get_all_versions` engole exceções e retorna `[]`; `get_latest_version` retorna 0.
    Isso permite replay destrutivo de migrations históricas e marcadores >38.
    Após a correção, erro de leitura deve propagar (fail-closed).
    """

    async def _boom(*args, **kwargs):
        raise RuntimeError("conexão com o banco perdida")

    import open_notebook.database.async_migrate as am

    monkeypatch.setattr(am, "repo_query", _boom)
    with pytest.raises(RuntimeError, match="conexão com o banco perdida"):
        await get_latest_version()


# ======================================================================================
# INV-015 / EXP008 — migration não pode liberar manutenção antes da verificação final
# ======================================================================================


def test_p05_atomic_up_sql_uses_validating_state():
    """P0.5: `_atomic_up_sql` agora escreve `validating` em vez de `completed`/`normal`
    no commit do DDL. A finalização para `completed`/`normal` ocorre após `_verify_schema`
    passar, com CAS de fence em `_finalize_migration`.
    """
    sql = _atomic_up_sql("DEFINE TABLE IF NOT EXISTS probe;", 38, 37, "migrator:test")
    assert "BEGIN TRANSACTION;" in sql
    assert "COMMIT TRANSACTION;" in sql
    # Nova comportamento: migration termina em 'validating', não 'completed'
    assert "state = 'validating'" in sql
    assert "state = 'completed'" not in sql
    # Maintenance deve ser 'migrating', não 'normal'
    assert "state = 'migrating'" in sql
    # Verifica que 'state = normal' não aparece no UPSERT de maintenance (pode aparecer em policy)
    import re
    maintenance_upserts = re.findall(r"UPSERT system_state:maintenance[^;]+;", sql)
    for upsert in maintenance_upserts:
        assert "state = 'normal'" not in upsert, f"maintenance não deve ter state=normal: {upsert}"
    # Não há finalização prematura para completed/normal


def test_p05_max_supported_schema_is_40_after_migration_40():
    """Migrations 39 e 40 aditivas: MAX_SUPPORTED_SCHEMA_VERSION == 40, mínimo 38."""
    assert MIN_SUPPORTED_SCHEMA_VERSION == 38
    assert MAX_SUPPORTED_SCHEMA_VERSION == 40
    assert ATOMIC_MIGRATION_MIN_VERSION == 37


# ======================================================================================
# INV-031 / SEC002 — hierarquia ignora regras `allow` de sistema
# ======================================================================================


def _runtime_rt_with_pdp(pdp: PolicyDecisionPoint):
    return SimpleNamespace(pdp=pdp, library=None)


def test_p05_is_privileged_account_projects_effective_system_rule():
    """SEC002: regra `allow` em `system` deve entrar na projeção efetiva e na hierarquia."""
    roles = build_default_roles()
    pdp = PolicyDecisionPoint(backend=None)
    # Insere papéis padrão no PDP em memória
    for rid, role in roles.items():
        pdp.roles[rid] = role

    # Cria usuário alvo SEM papel, com regra allow de sistema para USERS_RESET_PASSWORD
    target_id = "user:target-sem-papel"
    from open_notebook.auth.models import ResourcePermissionRule

    rule = ResourcePermissionRule(
        id="permission_rule:system-reset",
        subject_type="user",
        subject_id=target_id,
        scope_type=__import__("open_notebook.auth.models", fromlist=["ScopeType"]).ScopeType.SYSTEM,
        scope_id="system",
        permission=P.USERS_RESET_PASSWORD,
        effect="allow",
    )
    pdp.rules.append(rule)

    # PDP efetivo concede a permissão e a projeção/hierarquia também deve reconhecê-la.
    assert pdp.evaluate(target_id, P.USERS_RESET_PASSWORD).allowed is True
    assert P.USERS_RESET_PASSWORD in pdp.get_system_permissions(target_id)
    assert pdp.is_privileged_account(target_id) is True


# ======================================================================================
# INV-030 / EXP018 — literal SQL de erro não deve escapar o delimitador final
# ======================================================================================


def test_p05_sql_string_limit_preserves_delimiter():
    """EXP018: com 499 letras + aspa, o corte depois do escape escapa o delimitador final,
    gerando SQL malformado que impede o registro de `recovery_required`.

    Após a correção, a mensagem deve ser enviada como parâmetro SQL (não interpolada)
    e o limite aplicado ao valor antes do envio.
    """
    message = "x" * 499 + "'"
    literal = _sql_string(message)
    # O literal deve terminar com aspa simples fechando (não com barra invertida escapando-a)
    assert literal.endswith("'") and not literal.endswith("\\'"), (
        f"literal malformado: {literal[-12:]}"
    )
    # O conteúdo não pode conter barra invertida antes da aspa de fechamento
    body = literal[1:-1]  # remove aspas externas
    assert not body.endswith("\\"), f"barra invertida antes do fechamento: {literal[-12:]}"


# ======================================================================================
# INV-016 / EXP017 — versão futura não suportada deve ser recusada antes da indexação
# ======================================================================================


def test_p05_future_schema_version_rejected_before_index(monkeypatch):
    """Versão futura (41 > MAX=40) é recusada antes de acessar a lista/DB de down migrations."""
    import asyncio

    from open_notebook.database import async_migrate as am
    from open_notebook.database.async_migrate import (
        AsyncMigrationRunner,
        MigrationStateError,
    )

    async def _future_version() -> int:
        return 41

    monkeypatch.setattr(am, "get_latest_version", _future_version)
    runner = AsyncMigrationRunner(up_migrations=[], down_migrations=[])
    with pytest.raises(MigrationStateError, match="acima do máximo suportado"):
        asyncio.run(runner.run_one_down())


# ======================================================================================
# INV-001 / SEC009-010 — PDP antes da revisão (documentação do defeito)
# ======================================================================================


def test_p05_policy_revision_stale_decision_is_rejected():
    """Captura da revisão antes do PDP + guarda transacional rejeitam decisão obsoleta."""
    from open_notebook.auth.models import Role
    from open_notebook.auth.rbac import (
        PolicyDecisionPoint,
        PolicyRevisionConflictError,
    )
    from open_notebook.database.state_store import SurrealTransactionError

    pdp = PolicyDecisionPoint(backend=None)
    observed = {"current": 7, "committed": False}

    class _StaleRevisionBackend:
        def run_transaction(self, sql: str, params: dict) -> list:
            assert "POLICY_REVISION_CONFLICT" in sql
            if params.get("expected_policy_revision") != observed["current"]:
                raise SurrealTransactionError(["POLICY_REVISION_CONFLICT"])
            observed["committed"] = True
            return [{"status": "ok"}]

    pdp._backend = _StaleRevisionBackend()  # type: ignore[assignment]
    stale_role = Role(
        id="role:p05_stale",
        name="Papel obsoleto",
        description="",
        permissions={P.USERS_READ},
    )
    with pytest.raises(PolicyRevisionConflictError):
        pdp.add_role(stale_role, expected_policy_revision=observed["current"] - 1)
    assert observed["committed"] is False
    assert pdp.roles.get(stale_role.id) is None
    # A mesma revisão realmente observada é aceita e confirma o commit.
    pdp.add_role(stale_role, expected_policy_revision=observed["current"])
    assert observed["committed"] is True


# ======================================================================================
# INV-009 / SEC007 — evidência antiga não pode sobrescrever comprometida
# ======================================================================================


def test_p05_verify_chain_persists_with_run_id_and_generation():
    """SEC007: evidência recente comprometida não é sobrescrita por escrita obsoleta."""
    from open_notebook.database.state_store import SurrealTransactionError
    from open_notebook.security.audit import AuditLogger

    class _FakeAuditBackend:
        def __init__(self) -> None:
            self.lock: dict | None = None
            self.verification: dict | None = None
            self.generation = 0

        def list_table(self, table: str, order_by: str | None = None) -> list:
            assert table == "audit_event"
            return []

        def run_transaction(self, sql: str, params: dict) -> list:
            if "verification_lock" in sql and "RETURN {acquired" in sql:
                if self.lock is None or self.lock.get("expired"):
                    previous = int(self.lock.get("fence", 0)) if self.lock else 0
                    fence = previous + 1
                    self.lock = {
                        "owner_run_id": params["run_id"],
                        "fence": fence,
                        "expired": False,
                    }
                    return [{"acquired": True, "fence": fence}]
                return [{"acquired": False, "fence": self.lock["fence"]}]
            if "VERIFICATION_FENCE_LOST" in sql:
                mine = (
                    self.lock is not None
                    and self.lock.get("owner_run_id") == params.get("run_id")
                    and self.lock.get("fence") == params.get("fence")
                )
                if not mine:
                    raise SurrealTransactionError(["VERIFICATION_FENCE_LOST"])
                self.generation += 1
                self.verification = {
                    "state": params["state"],
                    "details": params["details"],
                    "run_id": params["run_id"],
                    "fence": params["fence"],
                    "generation": self.generation,
                }
                return [{"persisted": True, "generation": self.generation}]
            if "RETURN {released" in sql:
                mine = (
                    self.lock is not None
                    and self.lock.get("owner_run_id") == params.get("run_id")
                    and self.lock.get("fence") == params.get("fence")
                )
                if not mine:
                    return [{"released": False}]
                fence = int(self.lock["fence"])
                self.lock = {"owner_run_id": None, "fence": fence, "expired": True}
                return [{"released": True}]
            raise AssertionError(f"transação inesperada: {sql[:120]}")

    backend = _FakeAuditBackend()
    audit = AuditLogger(backend=backend)  # type: ignore[arg-type]
    first = audit.verify_chain_full(actor_id="user:manual")
    assert first["valid"] is True and first["persisted"] is True
    assert first["run_id"] and isinstance(first["generation"], int)
    old_run = first["run_id"]
    old_fence = int(backend.verification["fence"])  # type: ignore[index]

    # Lease expira; novo dono adquire fence monotônico e persiste estado comprometido.
    assert backend.lock is not None
    backend.lock["expired"] = True
    new_fence = audit._acquire_verification_lock("run_new_owner")
    assert isinstance(new_fence, int) and new_fence > old_fence
    persisted_new, gen_new = audit._persist_manual_verification(
        {
            "valid": False,
            "last_seq": 1,
            "tail_hash": "compromised",
            "checked_at": "2026-06-01T12:00:00.000000+00:00",
        },
        "run_new_owner",
        new_fence,
    )
    assert persisted_new is True and isinstance(gen_new, int)
    # Dono antigo (run/fence obsoletos) não sobrescreve a evidência recente.
    persisted_old, gen_old = audit._persist_manual_verification(
        {"valid": True, "last_seq": 1, "tail_hash": "hash-antigo"},
        old_run,
        old_fence,
    )
    assert persisted_old is False and gen_old is None
    assert backend.verification is not None
    assert backend.verification["state"] == "compromised"
    assert backend.verification["run_id"] == "run_new_owner"
    assert backend.verification["fence"] == new_fence


# ======================================================================================
# INV-012 / EXP003-app — leitura de manutenção não é fencing
# ======================================================================================


def test_p05_leave_validates_origin_state_same_transaction(monkeypatch):
    """EXP003-app: `leave` obsoleto não altera estado nem revisão de política."""
    import open_notebook.database.maintenance as m
    from open_notebook.database.maintenance import MaintenanceStateConflict
    from open_notebook.database.state_store import SurrealTransactionError

    shared = {
        "schema_version": 40,
        "maintenance_state": "draining",
        "migration_state": "completed",
        "fencing_token": 4,
        "policy_revision": 11,
    }
    observed_sql: dict[str, str] = {}

    monkeypatch.setattr(m, "read_system_state", lambda _b: dict(shared))

    def _stale_commit(_backend, sql, _params=None, **_kwargs):
        observed_sql["sql"] = sql
        # Outro processo confirmou `migrating`/fence 5 antes do commit do leave antigo.
        shared["maintenance_state"] = "migrating"
        shared["fencing_token"] = 5
        shared["policy_revision"] = 12
        raise SurrealTransactionError(["MAINTENANCE_STATE_CONFLICT"])

    monkeypatch.setattr(m, "_run_tx_with_conflict_retry", _stale_commit)
    with pytest.raises(MaintenanceStateConflict):
        m.leave_maintenance(object())  # type: ignore[arg-type]
    sql = observed_sql["sql"]
    assert "current_state != 'draining'" in sql
    assert "current_fence != 4" in sql
    assert shared == {
        "schema_version": 40,
        "maintenance_state": "migrating",
        "migration_state": "completed",
        "fencing_token": 5,
        "policy_revision": 12,
    }


# ======================================================================================
# INV-029 / EXP014 — erro pós-commit não pode ser apresentado como downgrade recusado
# ======================================================================================


def test_p05_downgrade_outcome_inequivocable(monkeypatch):
    """Falha pós-commit é classificada como `committed` e não convida a retry cego."""
    from types import SimpleNamespace

    import open_notebook.database.maintenance as m
    from open_notebook.database.maintenance import (
        DowngradeBlockedError,
        perform_guarded_schema_downgrade,
    )

    version = {"value": 38}
    state = {
        "schema_version": 38,
        "maintenance_state": "normal",
        "migration_state": "completed",
        "fencing_token": 2,
        "policy_revision": 5,
    }
    monkeypatch.setattr(m, "_latest_version", lambda _b: version["value"])
    monkeypatch.setattr(m, "read_system_state", lambda _b: dict(state))
    monkeypatch.setattr(m, "enter_maintenance", lambda *_a, **_k: dict(state))
    monkeypatch.setattr(m, "drain_outbox_for_maintenance", lambda *_a, **_k: {})
    monkeypatch.setattr(m, "verify_chain_for_maintenance", lambda _b: {"valid": True})
    monkeypatch.setattr(m, "_enter_transition_with_fence", lambda *_a, **_k: dict(state))

    def _commit_downgrade(*_args: object, **_kwargs: object) -> None:
        version["value"] = 37

    monkeypatch.setattr(m, "_atomic_downgrade", _commit_downgrade)
    backend = SimpleNamespace(
        query=lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("INFO pós-commit falhou"))
    )
    with pytest.raises(DowngradeBlockedError) as exc:
        perform_guarded_schema_downgrade(
            backend,  # type: ignore[arg-type]
            current_version=38,
            target_version=37,
            down_sql="",
        )
    assert exc.value.outcome == "committed"
    assert "commitado" in str(exc.value).lower()
    # Retentativa cega reconhece o commit em vez de tentar reexecutar o downgrade.
    with pytest.raises(DowngradeBlockedError) as retry_exc:
        perform_guarded_schema_downgrade(
            backend,  # type: ignore[arg-type]
            current_version=38,
            target_version=37,
            down_sql="",
        )
    assert retry_exc.value.outcome == "committed"


# ======================================================================================
# Schema 38 publicada permanece intacta (não alterar silenciosamente)
# ======================================================================================


def test_p05_published_37_and_38_intact():
    """As migrations 37 e 38 publicadas não podem ser alteradas silenciosamente."""
    base = Path("open_notebook/database/migrations")
    down37 = (base / "37_down.surrealql").read_text(encoding="utf-8")
    up38 = (base / "38.surrealql").read_text(encoding="utf-8")
    down38 = (base / "38_down.surrealql").read_text(encoding="utf-8")

    assert "ROLLBACK_37_BLOCKED_PENDING_AUDIT_OUTBOX" in down37
    assert "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX" in down38
    assert "system_state" in up38
    assert "bucketows_active_superadmin_ids_after_group" in up38
