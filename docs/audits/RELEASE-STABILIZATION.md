# RELEASE-STABILIZATION — Estabilização da Release (PR #30 e Dependabot)

> **Veredito:** `RELEASE-STABILIZATION CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA.`
>
> **Data:** 2026-12-22
> **Branch local:** `fix/release-stabilization`
> **Base (`main` / `origin/main`):** `48ed2e639c64424bdefba9d8b7205fdbbde6b919` (`Merge pull request #30 from ocfcorrea/fix/release-operational-closure`)
> **Commits locais (sem push):**
> - `44e3236` — `chore(deps): suspend routine major dependabot updates and limit PR volume` (`.github/dependabot.yml` isolado)
> - `a1058f4` — `fix(stabilization): protege retomada de jobs, identidade de drenagem, runbooks e retry de conflitos`
> - Commit documental final contendo este relatório e atualizações em `CHANGELOG.md`
> **HEAD final:** commit documental final (registrado no fechamento local, com working tree limpo).
> **Schema:** `40` (`MIN_SUPPORTED_SCHEMA_VERSION=38`, `MAX_SUPPORTED_SCHEMA_VERSION=40`; nenhuma migration alterada).
> **Escopo:** estritamente corretivo e congelado funcionalmente. **Não** foram executados `git push`, alterações/comentários/fechamentos em PRs remotas (#31–#35), merge, deploy, Coolify de produção, servidores remotos nem operações Git destrutivas.

---

## 1. Resumo Executivo

1. **Retomada de jobs (`open_notebook/processing/queue.py`):** eliminados o falso sucesso em jobs históricos de `restore_epoch` anterior, a substituição/reativação automática sem `reconcile-restored`, a exclusão pré-transacional de jobs em `error`/`cancelled` e a permanência de `Document.status == FAILED` após admissão confirmada. Toda admissão/reconciliação valida autoridade, manutenção, backup quiesce, histórico de `restore_epoch`, documento e versão dentro da transação no SurrealDB e atualiza condicionalmente `FAILED -> QUEUED` para a versão atual sem sobrescrever conclusões concorrentes (`READY`).
2. **Identidade da drenagem (`open_notebook/database/maintenance.py`):** `enter_full_maintenance` preserva `operation_id`, `fencing_token` e `operation_revision` originais da drenagem até `_complete_drain_to_maintenance`, validando na mesma transação identidade original, estado `draining`, fence, revisão e zero jobs em `running`, preservando compatibilidade com schema 38 e guardas estritas nos schemas 39/40.
3. **Runbooks operacionais (`docs/RUNBOOK-UPDATE.md`, `docs/BACKUP-RESTORE.md`):** validação pré-upgrade ajustada para exigir apenas capacidades disponíveis na imagem de origem (sem requerer `persisted_verification_record` antes da troca da imagem); prova completa em schema 40 exigida após o upgrade; distinção explícita entre restore em `maintenance`, upgrade encerrando em `normal`, `leave` real com incremento de revisão e `leave` idempotente sem incremento, mantendo isolamento externo até validação final e prontidão.
4. **Outbox histórica em E2E (`tests/e2e/test_coolify_production_gate.py`):** `_inject_historical_pending_outbox` consolidado em transação única (`UPSERT` + adiamento `HISTORICAL_PENDING_HOLD`), eliminando a janela de corrida com o reconciliador.
5. **Dependabot (`.github/dependabot.yml`):** política ajustada em commit isolado (`44e3236`) para manter atualizações de segurança habilitadas, permitir `patch`/`minor` semanais, suspender majors rotineiros (`version-update:semver-major`), limitar PRs simultâneas por ecossistema (`open-pull-requests-limit: 3`) e agrupar ecossistemas acoplados sem auto-merge.
6. **Investigação da falha Memory na PR #32 (`open_notebook/database/state_store.py`, `open_notebook/vault/library.py`):** reproduzido localmente no SurrealDB v2.7.0 (`memory`) o conflito transitório de gravação (`read or write conflict. This transaction can be retried`) durante uploads concorrentes com mesmo SHA-256 em `upsert_model` (`self.documents[doc.id] = doc`). Confirmou-se defeito real de falta de retry em escrita idempotente (sem relação com `jsdom`); corrigido com `query_with_retry(..., idempotent=True)` em `upsert_model` e na consulta inicial de `_reserve_or_promote_file_object`.

---

## 2. Classificação Completa dos Apontamentos do PR #30 (CodeRabbit)

| Origem (PR #30) | Apontamento | Classificação | Correção / Evidência |
|---|---|---|---|
| Arquitetura #1 / Inline `queue.py:612` (`3a`) | `enqueue` excluía jobs `error`/`cancelled` fora da transação antes das guardas e substituía jobs históricos sem `reconcile-restored` | **Confirmado / corrigido** | Deleção fora da transação removida; `DELETE` do substituto autorizado ocorre somente dentro da transação após manutenção/quiesce/autoridade/doc/versão/epoch. Jobs históricos (`restore_epoch != current_epoch`) de qualquer status bloqueiam admissão e orientam uso de `reconcile-restored`. Reproduzido antes e coberto pelos cenários 1–9 em `tests/integration/test_release_stabilization.py`. |
| Arquitetura #2 / Inline `queue.py` (`3b`) | `resume-upload` / `reconcile_upload_admission` retornava sucesso (exit `0`) para jobs históricos isolados (`pending`) de `restore_epoch` anterior | **Confirmado / corrigido** | `_read_runtime_restore_epoch` + `_job_restore_epoch` (`0` preservado sem `or 1`) rejeitam qualquer job de epoch divergente tanto em `reconcile_upload_admission`/`resume_upload_document` (CLI retorna exit `2`) quanto na transação de `enqueue`. |
| Inline `queue.py:612` (`3c`) | `Document.status` permanecia `FAILED` após retomada válida | **Confirmado / corrigido** | Transação executa `UPDATE $drid SET status = 'queued'` com `WHERE status = 'failed' AND (current_version_id matches) AND deleted_at = NONE` apenas após admissão/confirmação, sem sobrescrever `READY` concorrente (cenários 10 e 11). Ajuste adicional `match_by_ver` restrito a `validate_document_in_tx=True` preserva múltiplos jobs intencionais por versão com chaves distintas (como reindexação em `test_rg05_3_fix03`). |
| Inline `maintenance.py:464, 550-556` (`Comment 2`) | `enter_full_maintenance` relia o estado via `read_system_state` antes da transição final, podendo adotar fence de uma segunda drenagem após `leave` + claim concorrente | **Confirmado / corrigido** | Novo `_complete_drain_to_maintenance` recebe e valida na mesma transação `operation_id`, `fence`, `operation_revision` originais da drenagem, estado `draining` e zero jobs `running` (`DRAIN_RUNNING_JOBS_PRESENT`), compatível com schema 38 e estrito em 39/40. Coberto por regressão determinística de 7 etapas com `threading.Event`. |
| Arquitetura #3 (`docs/RUNBOOK-UPDATE.md`) | Passo pré-upgrade exigia `persisted_verification_record` antes da troca de imagem | **Confirmado / corrigido** | Item 8 de `docs/RUNBOOK-UPDATE.md` e `docs/BACKUP-RESTORE.md` restringem pré-upgrade às capacidades da imagem/schema de origem; prova completa em schema 40 (`persisted_verification_record` + leitura direta de `system_state:audit_verification`) exigida após o upgrade no item 15 e na Fase D. |
| Inline `RUNBOOK-UPDATE.md:157` / `BACKUP-RESTORE.md:19` (`Comment 1`) | Passo pós-upgrade de origem schema 38 não distinguia término do upgrade em `normal` vs restore em `maintenance` e `leave` idempotente | **Confirmado / corrigido** | Itens 11, 16 e 18 (Fases A–E) em `RUNBOOK-UPDATE.md` e seção correspondente em `BACKUP-RESTORE.md` distinguem explicitamente restore em `maintenance`, upgrade encerrando em `normal`, `leave` real com incremento de revisão, `leave` idempotente sem incremento e isolamento externo mantido até a liberação final. |
| Inline `test_coolify_production_gate.py:226` (`Comment 4`) | `_inject_historical_pending_outbox` executava `UPSERT` e `UPDATE` de adiamento em duas chamadas separadas | **Confirmado / corrigido** | Consolidado em transação única (`BEGIN TRANSACTION; ... UPDATE $outbox_rid ...; COMMIT TRANSACTION;`), validado no teste `test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore` (`PASSED`). |

**Backlog não bloqueante remanescente do PR #30:** nenhum item pendente.

---

## 3. Investigação da Falha SurrealDB Memory (PR #32)

- **Evidência na CI da PR #32 (`run 50724700287`, job `156524735246`):** falha em `tests/integration/test_surrealdb_migrations_and_rag.py::test_rg05_3_fix02_real_surrealdb_concurrent_dedup_purge_and_cleanup` com `RuntimeError('The query was not executed due to a failed transaction. Failed to commit transaction due to a read or write conflict. This transaction can be retried')`.
- **Reprodução local (SurrealDB v2.7.0 `memory`):** teste concorrente de 4 threads enviando uploads simultâneos com o mesmo SHA-256 reproduziu exatamente o stack trace na iteração 2 (`open_notebook/vault/library.py:1034` -> `self.documents[doc.id] = doc` -> `SurrealBackend.upsert_model` em `open_notebook/database/state_store.py:689` -> `self.query("UPSERT $rid CONTENT $data;", ...)` sem retentativa).
- **Causa e correção:** `upsert_model` executava escrita idempotente por `RecordID` diretamente com `self.query` em vez de `self.query_with_retry(..., idempotent=True)`, e `_reserve_or_promote_file_object` executava o `SELECT` inicial sem `query_with_retry`. Após corrigir ambos:
  - 60 rodadas x 4 threads concorrentes no mesmo SHA-256 em SurrealDB `memory`: `0` erros de conflito;
  - `test_rg05_3_fix02_real_surrealdb_concurrent_dedup_purge_and_cleanup`: `PASSED` em Memory e RocksDB.
- **Conclusão sobre `jsdom`:** a falha de banco na PR #32 não decorreu do `jsdom`; a PR #32 também falhou legitimamente em `Frontend Lint, Testes e Build`.

---

## 4. Política Dependabot (`.github/dependabot.yml`) e Backlog de PRs #31–#35

### 4.1 Política aplicada (`commit 44e3236`)

Validada contra a documentação oficial do Dependabot:
- **`ignore` com `update-types: ["version-update:semver-major"]`:** suspende apenas *version updates* rotineiras de versão `major` em todos os 4 ecossistemas (`github-actions`, `uv`, `npm` em `/frontend`, `docker`), preservando ativas todas as atualizações de segurança (`security-updates`, inclusive se exigirem salto de versão major).
- **Frequência e limites:** intervalo semanal (`weekly`), `cooldown: default-days: 7` e `open-pull-requests-limit: 3` por ecossistema para mutações de versão rotineiras; auto-merge não habilitado.
- **Agrupamentos e exclusões preservadas:** `vitest` (`vitest`, `@vitest/*`), `next` (`next`, `@next/*`, `eslint-config-next`), `eslint` (`eslint`, `@eslint/*`, `eslint-*`), `all-npm`, `all-actions`, `all-python` e `all-docker` restritos a `applies-to: version-updates` (`minor`, `patch`), mantendo grupos separados `*-security` com `applies-to: security-updates`, além das exclusões justificadas de `katex` (`>=0.17.0`), `@types/node`, `node` e `surrealdb/surrealdb`.

### 4.2 Recomendação para as PRs #31–#35 (sem ação remota automatizada)

As 5 PRs permanecem intactas no repositório remoto:

| PR | Pacote / Bump | Status CI observado | Falha / Causa | Recomendação ao mantenedor |
|---|---|---|---|---|
| **#31** | `lucide-react` (`0.525.0 -> 1.91.0`) | Todas as verificações `SUCCESS` | Nenhuma falha na CI | Avaliar merge controlado manualmente após publicação desta estabilização (por ser salto `major` fora da política rotineira futura). |
| **#32** | `jsdom` (`26.1.0 -> 31.3.0`) | `FAILURE` (`Frontend Lint, Testes e Build`, `Integração memory`) | Incompatibilidade `major` no frontend; falha `memory` tratada separadamente na raiz do backend | **Fechar manualmente** sem merge. |
| **#33** | `typescript` (`5.8.3 -> 7.0.2`) | `FAILURE` (`Frontend Lint, Testes e Build`) | Salto `major` incompatível com cadeia TypeScript/Next | **Fechar manualmente** sem merge. |
| **#34** | `@vitejs/plugin-react` (`4.7.0 -> 6.3.1`) | `FAILURE` (`Frontend Lint, Testes e Build`) | Conflito de `peerDependencies` (`ERESOLVE`) no npm | **Fechar manualmente** sem merge. |
| **#35** | `eslint` (`9.31.0 -> 10.17.0`) | `FAILURE` (`Frontend Lint, Testes e Build`) | Quebra de `FlatConfigArray`/`minimatch` no ESLint 10 | **Fechar manualmente** sem merge. |

---

## 5. Evidências e Testes Executados Após a Última Edição

| Validação | Comando / Escopo | Resultado observado | Observações / Limitações |
|---|---|---|---|
| Ruff (lint Python) | Escopo CI (módulos BucketOWS, scripts, `tests/security`, `tests/integration/test_release_stabilization.py`, docs/encryption) | **PASS** — `All checks passed!` (exit `0`) | — |
| Mypy (tipagem Python) | Escopo CI (`75 source files`) | **PASS** — `Success: no issues found in 75 source files` (exit `0`) | — |
| Backend não-E2E / não-integração | `uv run pytest --ignore=tests/e2e --ignore=tests/integration -rs -q` | **PASS** — `1030 passed, 1 skipped` (`158,97s`, exit `0`) | `1 skipped`: `tests/security/test_release_regressions.py:156` (`jq` ausente no host Windows). |
| Estabilização + RAG/Migrations (`SurrealDB v2.7.0 memory`) | `tests/integration/test_release_stabilization.py` + `tests/integration/test_surrealdb_migrations_and_rag.py` | **PASS** — `17 passed` (`72,09s`, exit `0`) | Inclui os 11 cenários de `queue.py`, a regressão determinística de 7 etapas em `maintenance.py`, `test_rg05_3_fix02` e `test_rg05_3_fix03`. |
| Estabilização + Closure + Release01 + RAG (`SurrealDB v2.7.0 rocksdb`) | Lote de 4 arquivos (`37` testes) + reexecução limpa de `test_release_01_fix_integration.py` | **PASS parcial no lote (`36 passed, 1 failed` por handshake WS) + reexecução `11 passed` (`57,27s`, exit `0`)** | No lote longo no Docker Desktop Windows, `test_release01_reconcile_binds_inspection_preserves_running_and_blocks_quiesce` falhou em rajada com `-32000 authentication` na migration 35; em execução isolada passou (`11 passed` em `test_release_01_fix_integration.py`). |
| Coolify E2E afetado | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v` | **PASS** — `1 passed, 2 deselected` (`306,79s`, exit `0`) | Demais 2 testes do arquivo não foram executados neste ciclo (`deselected`). |
| YAML / Compose estrito / Documentação / Setup / Coolify | `validate_docs.py`, `tests/test_docs_integrity.py`, `validate_compose.py`, `scripts/setup/cli.py validate`, `scripts/coolify/validate.py`, `docker compose config --quiet` (todos os Compose/perfis) e `.github/dependabot.yml` | **PASS** — todos exit `0` (`53 documentos`, `16 Compose + 2 workflows`, schema `69+17` sincronizado) | — |

### Notas sobre Execução Local em Docker Desktop Windows

- Os bancos `test_final_01*`, `test_final_02*`, `test_final_03*`, `test_p04*` e `test_surrealdb_admin_persistence.py` passaram em corrida completa anterior em `memory` (`59 passed, 2 skipped` no total de `tests/integration/`) e em `rocksdb` (`61 passed, 2 skipped` + `1 passed` isolado em `test_p04_migration_injected_failure_rolls_back_and_recovers`), sendo o único ajuste posterior em código a adição da guarda `$match_by_ver` em `queue.py`, após a qual foram reexecutadas Ruff, Mypy, a suíte completa não-E2E (`1030 passed, 1 skipped`), todas as suítes de estabilização/RAG/closure/release01 em Memory/RocksDB e o E2E Coolify afetado.
- Em rajadas longas locais no Docker Desktop Windows (~1.500 conexões WebSocket curtas seguidas nas migrations 1..40), o endpoint loopback apresentou erro intermitente `-32000 authentication` em `db.signin` (não observado nas reexecuções diretas nem no runner Linux da CI).

---

## 6. Encerramento

- Nenhum arquivo de agente (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai-local/`) ou segredo real foi versionado no Git.
- Nenhuma operação remota (`git push`, PR, merge, comentário remoto, deploy ou alteração em produção/Coolify) foi executada; push, fechamento manual das PRs #32–#35 e eventual abertura/merge de PR ficam integralmente a cargo do proprietário.

**Veredito final:** `RELEASE-STABILIZATION CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA.`
