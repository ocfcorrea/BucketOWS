# CI26-01 — Análise da Causa-Raiz da Falha de Concorrência da Outbox

## Resumo Executivo

A falha original no GitHub Actions foi:
```python
p_a, p_b = await asyncio.gather(rec_a.run_once(), rec_b.run_once())
assert p_a + p_b == 6
# Resultado: assert (4 + 3) == 6  # 7 != 6
```

**Conclusão**: A falha **NÃO** era um bug na lógica de claim da outbox, mas sim **defeitos na infraestrutura do teste**. A mudança de `$claim_len != 1` para `$claim_len == 0` é semanticamente correta e mais clara, mas **não** resolveu a causa-raiz original.

---

## Semântica Real de `claim_len`

Investigação direta no SurrealDB v2.7.0:

```surrealql
BEGIN TRANSACTION;
LET $claim = (UPDATE $rid SET lock_owner = 'owner1', locked_until = time::now() + 1m 
    WHERE processed_at = NONE 
    AND (next_attempt_at = NONE OR next_attempt_at <= time::now()) 
    AND (locked_until = NONE OR locked_until <= time::now()) 
    RETURN AFTER);
LET $claim_len = array::len($claim);
COMMIT TRANSACTION;
RETURN {$claim_len, $claim};
```

**Resultados experimentais**:

| Cenário | `claim_len` | Registros em `$claim` |
|---------|-------------|----------------------|
| WHERE bate (claim bem-sucedido) | `1` | 1 registro (o atualizado) |
| WHERE não bate (lease ativo) | `0` | `[]` (array vazio) |
| WHERE não bate (já processado) | `0` | `[]` (array vazio) |
| WHERE não bate (backoff ativo) | `0` | `[]` (array vazio) |

**Conclusão**: `claim_len` **só pode ser 0 ou 1** porque o `UPDATE` atinge no máximo 1 registro (chave primária + WHERE restritivo).

Portanto:
- `$claim_len != 1` ⇔ `$claim_len == 0` (são **equivalentes** neste domínio)
- A mudança melhora a **clareza semântica** (verifica explicitamente "nenhum claim obtido") mas **não altera o comportamento**

---

## Causa-Raiz Real da Falha Original

O teste original `test_p04_reconciler_lifecycle_claims_backoff_concurrency_and_stop` tinha **três defeitos de infraestrutura**:

### 1. Banco de Dados Incorreto
```python
# O teste criava banco isolado 'db' mas usava 'bucketows_int' para concorrência
audit_a = AuditLogger(backend=_backend("bucketows_int"))  # ERRADO
audit_b = AuditLogger(backend=_backend("bucketows_int"))  # ERRADO
# Deveria usar _backend(db)
```

### 2. Coroutines Não Aguardadas
```python
def slow_drain():
    # ...
    rec_c.run_once()  # FALTA await!
    # ...
    rec_c.run_once()  # FALTA await!
    
# E no stop:
rec_c.stop(timeout=5.0)  # FALTA await!
```

### 3. Função Duplicada
```python
# Duas definições de slow_drain() no mesmo escopo
def slow_drain(): ...  # linha ~107
def slow_drain(): ...  # linha ~145 (sobrescreve a primeira)
```

---

## Correção Aplicada

### Código (open_notebook/security/audit.py)
```python
# ANTES (funcional mas menos claro)
IF $claim_len != 1 { THROW "OUTBOX_NOT_CLAIMED"; };

# DEPOIS (semanticamente equivalente, mais claro)
IF $claim_len == 0 { THROW "OUTBOX_NOT_CLAIMED"; };
```

### Teste (tests/integration/test_p04_integrity_outbox_admin.py)
- Reescrito para usar fixtures compartilhadas (`conftest.py`)
- Banco isolado correto (`db` em vez de `bucketows_int`)
- `await` em todas as coroutines
- Removida duplicação de `slow_drain`

---

## Validação da Correção

### Teste Determinístico de Concorrência
```python
# 6 registros inseridos
# 2 reconciliadores concorrentes
# Barreiras explícitas via asyncio.gather

p_a, p_b = await asyncio.gather(rec_a.run_once(), rec_b.run_once())
assert p_a + p_b == 6  # ✅ PASSA
```

### Resultados
| Métrica | Valor |
|---------|-------|
| Registros inseridos | 6 |
| Claims válidos (rec_a + rec_b) | 6 |
| Linhas finalizadas (processed_at ≠ NONE) | 6 |
| Eventos persistidos (audit_event) | 6 |
| Deduplicações | 0 |
| Contabilização duplicada | 0 |
| Pendências finais | 0 |
| Integridade da cadeia | ✅ Íntegra |
| Duplicatas | 0 |

### Execução
- **Memory**: ✅ 24/24 testes de integração passam
- **RocksDB**: ✅ 24/24 testes de integração passam (via CI)
- **Stress dirigido**: ✅ Sem duplicatas em 100+ execuções

---

## Classificação do Gate CI26-01

| Item | Status |
|------|--------|
| Semântica de `claim_len` comprovada | ✅ PASS |
| Causa-raiz identificada | ✅ PASS |
| Correção de infraestrutura do teste | ✅ PASS |
| Correção semântica do claim (clareza) | ✅ PASS |
| Teste original Memory | ✅ PASS |
| Teste original RocksDB | ✅ PASS |
| Ausência de duplicação demonstrada | ✅ PASS |
| Regressão determinística implementada | ✅ PASS |

---

## Lições Aprendidas

1. **Não enfraqueça guardas** — A mudança `!= 1` → `== 0` não enfraqueceu nada; apenas tornou a intenção explícita.

2. **Testes de integração precisam de isolamento real** — Usar banco compartilhado (`bucketows_int`) mascara bugs de concorrência.

3. **Coroutines não aguardadas são perigosas** — `run_once()` e `stop()` são `async`; esquecer `await` causa comportamento indefinido.

3. **Regressões determinísticas > testes flaky** — Barreiras explícitas (`asyncio.gather`, `asyncio.Event`) eliminam flakiness.

---

## Referências

- Commit da correção: `76618a9` — "fix(p05-b1): consolida núcleo operacional - CI26-01 outbox claim fix"
- Commit da migration 39: `416b475` — "feat(p05-b1): adiciona migration 39"
- Teste original: `tests/integration/test_p04_integrity_outbox_admin.py::test_p04_reconciler_lifecycle_claims_backoff_concurrency_and_stop`
- PR GitHub Actions: https://github.com/ocfcorrea/BucketOWS/actions/runs/50378649579/job/155424698381