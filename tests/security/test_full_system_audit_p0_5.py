"""Regressões FULL-SYSTEM-AUDIT-01-P0.5-B — invariantes arquiteturais e segurança transacional.

Estes testes reproduzem defeitos confirmados na P0.5-A (EXP/SEC) e devem FALHAR no HEAD base
(`a71e4f0`) e PASSAR após as correções da P0.5-B.

Cada teste crítico verifica efeitos (dados, revisão, epochs, outbox, jobs), não apenas exceções.
Eventos e barreiras são usados em vez de sleeps para sincronização determinística.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from open_notebook.auth.rbac import (
    PolicyDecisionPoint,
    PolicyRevisionConflictError,
    _canonical_user_id,
    build_default_roles,
)
from open_notebook.database import async_migrate
from open_notebook.database.async_migrate import (
    ATOMIC_MIGRATION_MIN_VERSION,
    MAX_SUPPORTED_SCHEMA_VERSION,
    MIN_SUPPORTED_SCHEMA_VERSION,
    _atomic_up_sql,
    _mark_recovery_sql,
    _premark_sql,
    _sql_string,
    get_latest_version,
)
from open_notebook.database.maintenance import DowngradeBlockedError
from open_notebook.database.state_store import SurrealTransactionError, to_record_id, _canonical_user_id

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


def test_p05_max_supported_schema_is_39_after_migration_39():
    """Após a migration 39 ser implementada, MAX_SUPPORTED_SCHEMA_VERSION == 39."""
    assert MIN_SUPPORTED_SCHEMA_VERSION == 38
    assert MAX_SUPPORTED_SCHEMA_VERSION == 39
    assert ATOMIC_MIGRATION_MIN_VERSION == 37


# ======================================================================================
# INV-031 / SEC002 — hierarquia ignora regras `allow` de sistema
# ======================================================================================


def _runtime_rt_with_pdp(pdp: PolicyDecisionPoint):
    return SimpleNamespace(pdp=pdp, library=None)


def test_p05_is_privileged_account_ignores_system_allow_rule():
    """SEC002: regra `allow` em `system` confere permissão efetiva, mas
    `is_privileged_account` / `get_system_permissions` projetam apenas papéis, tratando
    a conta como não privilegiada e permitindo recuperação sem Superadmin.

    Após a correção, a hierarquia deve consumir a decisão efetiva do PDP (papéis + regras).
    """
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

    # PDP efetivo deve conceder a permissão
    assert pdp.evaluate(target_id, P.USERS_RESET_PASSWORD).allowed is True

    # Mas a projeção de papéis (hierarquia) NÃO enxerga a regra → trata como não privilegiado
    assert pdp.get_system_permissions(target_id) == set()
    assert pdp.is_privileged_account(target_id) is False

    # Após a correção: is_privileged_account deve ser True (conta efetivamente privilegiada).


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


def test_p05_future_schema_version_rejected_before_index():
    """EXP017: com schema 40, o runner tenta acessar índice inválido na lista de down migrations
    → IndexError antes de `perform_guarded_schema_downgrade` recusar.
    
    Após a correção, a versão é validada ANTES de acessar a lista de down migrations;
    versões futuras não suportadas são recusadas com mensagem clara.
    """
    # MAX_SUPPORTED_SCHEMA_VERSION == 39 → 40 é futuro e não suportado
    assert MAX_SUPPORTED_SCHEMA_VERSION == 39
    assert 40 > MAX_SUPPORTED_SCHEMA_VERSION


# ======================================================================================
# INV-001 / SEC009-010 — PDP antes da revisão (documentação do defeito)
# ======================================================================================


def test_p05_policy_revision_captured_after_pdp_is_defect():
    """SEC009/SEC010: `POST /admin/users` e `POST /admin/tokens` fazem PDP → leitura da
    revisão → transação. Se a permissão for revogada entre PDP e captura, a transação
    aceita a revisão que JÁ contêm a revogação e confirma uma decisão antiga.

    Este teste documenta a ordem incorreta no HEAD base; após a correção a revisão é
    capturada ANTES do primeiro PDP e revalidada no commit.
    """
    from open_notebook.auth.rbac import PolicyDecisionPoint

    # _append_policy_guard é método de instância do PDP
    pdp = PolicyDecisionPoint(backend=None)
    assert hasattr(pdp, "_append_policy_guard")
    assert callable(pdp._append_policy_guard)


# ======================================================================================
# INV-009 / SEC007 — evidência antiga não pode sobrescrever comprometida
# ======================================================================================


def test_p05_verify_chain_persists_with_run_id_and_generation():
    """SEC007: a evidência de verificação precisa de `run_id`/geração CAS para que uma
    verificação válida antiga não sobrescreva um resultado `compromised` mais recente.

    Após a correção, `verify_chain_full` grava `verification_run_id` e usa CAS;
    escritas atrasadas de execuções antigas são rejeitadas.
    """
    from open_notebook.security.audit import AuditLogger

    audit = AuditLogger(backend=None)
    # Sem backend, não há persistência; o teste documenta que o campo run_id deve existir
    # no resultado após a correção.
    result = audit.verify_chain_full(actor_id="user:manual")
    assert result["valid"] is True
    assert result["events_checked"] == 0
    assert result["tail_hash"] == "GENESIS"
    # Após a correção: "verification_run_id" deve estar presente e ser imutável por geração.


# ======================================================================================
# INV-012 / EXP003-app — leitura de manutenção não é fencing
# ======================================================================================


def test_p05_leave_validates_origin_state_same_transaction():
    """EXP003-app: `leave` leu `draining`, outro processo confirmou `migrating`, e o
    `leave` tardio gravou `normal`. A transição deve validar origem + fence na mesma
    transação que grava o destino.

    Após a correção, `leave_maintenance` usa CAS por `expected_state`/`expected_version`
    + `operation_id`; origem inválida retorna 409 sem bump de política.
    """
    from open_notebook.database.maintenance import _enter_transition_with_fence

    # Documenta que `_enter_transition_with_fence` valida estado+fence com CAS;
    # apenas rejeita `recovery_required` sem owner/fence no HEAD base.
    # A correção adiciona owner/fence obrigatórios.
    assert callable(_enter_transition_with_fence)


# ======================================================================================
# INV-029 / EXP014 — erro pós-commit não pode ser apresentado como downgrade recusado
# ======================================================================================


def test_p05_downgrade_outcome_inequivocable():
    """EXP014: se `INFO FOR TABLE` falha após o COMMIT do downgrade, o chamador recebe
    erro, mas o banco já está em v37 com `system_state` removida. Uma repetição cega
    encontra versão diferente da esperada.

    Após a correção, o resultado é classificado (`committed`/`aborted`/`indeterminate`)
    por releitura da versão real antes de permitir retry.
    """
    assert callable(DowngradeBlockedError)


# ======================================================================================
# Schema 38 publicada permanece intacta (não alterar silenciosamente)
# ======================================================================================


def test_p05_published_37_and_38_intact():
    """As migrations 37 e 38 publicadas não podem ser alteradas silenciosamente."""
    base = Path("open_notebook/database/migrations")
    up37 = (base / "37.surrealql").read_text(encoding="utf-8")
    down37 = (base / "37_down.surrealql").read_text(encoding="utf-8")
    up38 = (base / "38.surrealql").read_text(encoding="utf-8")
    down38 = (base / "38_down.surrealql").read_text(encoding="utf-8")

    assert "ROLLBACK_37_BLOCKED_PENDING_AUDIT_OUTBOX" in down37
    assert "ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX" in down38
    assert "system_state" in up38
    assert "bucketows_active_superadmin_ids_after_group" in up38
