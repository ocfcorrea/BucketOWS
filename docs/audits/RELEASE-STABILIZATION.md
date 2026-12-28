# RELEASE-STABILIZATION — Estabilização da Release (PR #30 e Dependabot)

> **Veredito histórico (CR37-FINAL-14 + Snyk):** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(todos os 9 achados `F14-01..F14-09`, as rodadas locais do CodeRabbit CLI e a consulta/remediação **Snyk CLI `v1.1310.0`** — eliminando `13` CVEs Python `Critical`/`High`/`Medium` corrigíveis via `pip 26.3.1`, `fastapi 0.168.5`, `starlette 1.11.2`, `python-multipart 0.0.37`, `pydantic 2.14.4`, `pyyaml 6.0.5`, adicionando guarda dupla `python/PT` no router HTTP e mitigação defensiva Axios no frontend — validados sobre `b545c51`, com `0` falhas em segurança `326 passed`, Python completo `1140 passed`, frontend `726 passed`/`build=0`, SurrealDB `v2.7.0` `memory`/`rocksdb` `112 passed` e E2E Coolify `1 passed`; **`4` execuções de stress concorrente por engine atribuídas ao commit `b186cbe`**; bloqueio externo mantido exclusivamente por `pillow 13.0.0 / CVE-2026-137940` em `pip-audit` estrito `exit 1`; erratas e encerramento das pendências de unlinks remotos, `prepared_original_pending_unlink`, admissão RAG `backend=None`, heartbeat non-blocking e timeout de transporte WebSocket em [CR37-FINAL-15.md](./CR37-FINAL-15.md))* — preservação atômica de claims RAG ativos (`b79b1ba`/`97fff89`), protocolo unificado nos 5 caminhos RAG de purge com heartbeat em conexão independente, exclusão paginada com fencing no servidor e liveness via trava OS + contador in-process na drenagem do backup (`b79b1ba`/`87577b2`/`b186cbe`), confirmação real de encerramento de claims RAG (`b79b1ba`/`87577b2`), endurecimento de `F13-01` (prova de mutação `MUTATED_EXIT=1`/`RESTORED_EXIT=0`) e perda real de resposta pós-commit da adoção (`fbbf2d3`), regularização documental (`6c9f790`), e remediação Snyk + compatibilidade FastAPI `0.168.5` (`82722c2`/`b545c51`). Consulte [CR37-FINAL-14.md](./CR37-FINAL-14.md).
>
> **Veredito histórico (CR37-FINAL-13):** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(qualificado e sucedido por `CR37-FINAL-14`)* — todos os 8 achados `F13-01..F13-08`, os 9 achados da Rodada 1 e os 2 achados `minor` da Rodada 2 do CodeRabbit CLI corrigidos e validados sobre `251668f`: captura imutável no claim em memória (`109726a`), coordenação física preparada com `prepared_original_publishing` e heartbeat daemon (`67206b3`/`ad70781`), drenagem completa de operações físicas do Vault e limpeza RAG no backup quiesce (`97aa143`/`ad70781`), auditoria e reconciliação durável para falhas RAG no purge (`325cf6d`/`251668f`), rotação justa com limite quantitativo compartilhado estrito e orçamento temporal cooperativo no worker (`51a9fd8`), inventário `dry-run` linear $O(N)$ e limpeza de travas `backup_lock:prep_*` liberadas (`232ab53`), e regressões completas (`db6c89d`). Consulte [CR37-FINAL-13.md](./CR37-FINAL-13.md).
>
> **Veredito histórico (CR37-FINAL-12):** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(qualificado e sucedido por `CR37-FINAL-13`)* — encerramento estrutural do ciclo de vida físico de arquivos do Vault: isolamento entre `purge_document` estrito e obrigações físicas globais com proteção do índice RAG (`ff108fb`), registro durável `system_state:prep_orig_*` antes da criação física em `originals/` e consumo atômico nas cinco transações de adoção + inventário `dry-run` (`3d19615`/`ffe1c87`), reconciliação periódica limitada `reconcile_pending_file_unlinks` integrada ao `BucketOWSWorker` sob barreiras operacionais (`a407f11`) e regressões completas sem limpeza manual (`92161ff`). Consulte [CR37-FINAL-12.md](./CR37-FINAL-12.md).
>
> **Veredito histórico (CR37-FINAL-11):** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(com ressalva dos riscos residuais pendentes de decisão do mantenedor)* — limpeza durável e recuperável de originais substituídos em `open_notebook/vault/library.py` (`4eabcee`), correção do teste das barreiras no worker em `tests/security/test_cr37_final_10.py` e qualificação documental do TTL de `15 s` / links relativos em `docs/audits/CR37-FINAL-10.md`; qualificado e sucedido por `CR37-FINAL-12`. Consulte [CR37-FINAL-11.md](./CR37-FINAL-11.md).
>
> **Veredito histórico (CR37-FINAL-10):** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** — integridade SHA-256 fora da trava, fencing transacional atômico nos reparos e reconciliação limitada no worker (`4812f55`/`b0a8b2a`/`6b09af3`/`951a275`); qualificado em `CR37-FINAL-11`. Consulte [CR37-FINAL-10.md](./CR37-FINAL-10.md).
>
> **Veredito histórico (CR37-FINAL-09):** **NÃO APTO PARA MERGE / `BLOCKED_EXTERNAL_DEPENDENCY`** — parser da CLI sem eco de abreviações/argumentos desconhecidos (`2a8e725bded4655c5e4e1f087b66aa775185a1b6`), trava por SHA com cópia física fora da seção crítica e renovação/fencing fail-closed (`bfa0e3153c8fd6fce25163eff7313f0eac3b9e69`); `pip-audit` permanece bloqueado por `pillow 13.0.0 / CVE-2026-137940` sem versão oficial corrigida. Consulte `docs/audits/CR37-FINAL-09.md`.
>
> **Veredito histórico (CR37-FINAL-08):** **NÃO APTO PARA MERGE / `BLOCKED_EXTERNAL_DEPENDENCY`** — tokens de sessão/API removidos dos argumentos da CLI e recebidos apenas por stdin/prompt sem eco ou ambiente protegido (`f8be51cefd9a779d85dc864240bbbc4af86c550e`), orientação de push alinhada e cobertura de provedor legado ampliada; `pip-audit` permanece bloqueado por `pillow 13.0.0 / CVE-2026-137940` sem versão oficial corrigida. Consulte `docs/audits/CR37-FINAL-08.md`.
>
> **Veredito histórico (CR37-FINAL-07):** **NÃO APTO PARA MERGE / `BLOCKED_EXTERNAL_DEPENDENCY`** — procedência das chaves corrigida (`182fa2da6bd9c4c6146cdb421aa438f734fc2954`), mas `pip-audit` permanece bloqueado por `pillow 13.0.0 / CVE-2026-137940` sem versão oficial corrigida. Consulte `docs/audits/CR37-FINAL-07.md`.
>
> **Veredito histórico (CR37-PREUPGRADE-RECOVERY-06):** consulte `docs/audits/CR37-PREUPGRADE-RECOVERY-06.md` para as evidências dessa etapa. Desde CR37-FINAL-CLOSURE-04, `resume-upload` recusa criar geração para sucessor terminal; a recuperação exige `recover-restored-upload` autenticado e autorizado.
>
> **Veredito histórico (CR37-CRYPTO-COMPATIBILITY-05): FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY.** Consulte `docs/audits/CR37-CRYPTO-COMPATIBILITY-05.md` para as evidências dessa etapa.

> **Veredito histórico (2026-12-23, CR37-FINAL-CLOSURE-04): FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY.** Validações funcionais locais concluídas; integração e release bloqueadas pela CVE-2026-137940 do Pillow. Consulte `docs/audits/CR37-FINAL-CLOSURE-04.md`.

> **Veredito histórico (2026-12-23, `CR37-REMEDIATION-03`):** `CR37-REMEDIATION-03: BLOCKED` — bloqueio externo de upstream no PyPI (`pillow==13.1.0`/correção de `CVE-2026-137940` indisponível; `latest=13.0.0`) mantém `pip-audit` em exit `1`, sem `--ignore-vuln`. Ver relatório histórico em `docs/audits/CR37-REMEDIATION-03.md`. A conclusão mais recente consta no topo deste documento.
>
> **Veredito histórico (2026-12-22, estado original deste relatório):** `RELEASE-STABILIZATION CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA.` — **histórico/superado** pelo veredito vigente acima; mantido apenas como registro do estado daquela data.
>
> **Data original:** 2026-12-22 (**atualizado em 2026-12-23 com marcação histórica e veredito vigente**)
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

## 6. Encerramento (histórico — estado de 2026-12-22)

- Nenhum arquivo de agente (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai-local/`) ou segredo real foi versionado no Git.
- Nenhuma operação remota (`git push`, PR, merge, comentário remoto, deploy ou alteração em produção/Coolify) foi executada; push, fechamento manual das PRs #32–#35 e eventual abertura/merge de PR ficam integralmente a cargo do proprietário.

**Veredito histórico desta seção (2026-12-22):** `RELEASE-STABILIZATION CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA.` — superado pelos fechamentos posteriores; consulte o veredito vigente no topo deste documento.

---

## Anexo — Auditoria independente (`RELEASE-STABILIZATION-INDEPENDENT-GATE-01`) — **registro histórico de 2026-12-22**

> **Veredito independente (histórico, 2026-12-22):** `RELEASE-STABILIZATION-INDEPENDENT-GATE: PASS` (válido para o commit `94544e4` à época; superado pelos fechamentos posteriores; consulte o veredito vigente no topo deste documento)
>
> **Data:** 2026-12-22
> **Branch local:** `fix/release-stabilization`
> **Base verificada:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`
> **Commits herdados auditados:** `44e3236` (Dependabot), `a1058f4` (correções de estabilização), `ffd9682` (documentação/changelog)
> **Commit corretivo independente validado:** `94544e46259dbaa1d2fb786771573aaf5b996667` — `fix(stabilization): preserva idempotencia distinta, integridade concorrente de uploads e sessao SurrealDB`
> **HEAD documental final:** commit imediatamente posterior que adiciona este anexo e atualiza o `CHANGELOG.md` (árvore de código idêntica a `94544e4`).
> **Schema:** `40` (`MIN_SUPPORTED_SCHEMA_VERSION=38`, `MAX_SUPPORTED_SCHEMA_VERSION=40`; nenhuma migration alterada).
> **Escopo:** auditoria crítica independente, correções mínimas em novo commit local e validação integral nos dois mecanismos. **Não houve** `git push`, merge, rebase remoto, deploy, acesso ao OWS-SERVER-03, alteração de produção/Coolify ou alteração das PRs remotas #31–#35.

### A.1 Resumo executivo da auditoria independente

A auditoria confirmou que a maior parte das correções de `a1058f4` está correta e foi mantida, mas refutou a suficiência de três afirmações do relatório original e encontrou defeitos reais adicionais, todos corrigidos no commit `94544e4`:

1. **P1-IG-01 — Jobs legítimos com idempotency_key distinta:** `reconcile_upload_admission`/`enqueue` com validação transacional ainda casavam/deduplicavam por `documento + versão` (`$match_by_ver`), podendo reutilizar um job ativo/completo de reindexação com outra chave ou **excluir** um job legítimo `error`/`cancelled` de outra chave. Corrigido para casar exclusivamente por `idempotency_key`, preservando qualquer job de chave distinta. Evidência: `test_stab_queue_preserves_distinct_idempotency_keys` (PASSED em Memory e RocksDB).
2. **P1-IG-02 — Corrida de uploads concorrentes no mesmo documento e retry estale:** `upload_document` fazia leitura-modificação-escrita de `Document` (`version_ids`/`current_version_id`) com `upsert_model`; 4 uploads concorrentes de novas versões no mesmo documento perderam 2 de 4 referências em `document.version_ids`, duplicaram `version_number` e deixaram versões órfãs. Além disso, `upsert_model` repetia `UPSERT CONTENT` completo após conflito/resposta perdida, podendo sobrescrever estado concorrente mais novo. Corrigido com transações idempotentes e guardadas para criação/append de versão (`_persist_new_document_version_atomic`, `_append_document_version_atomic`) e reversão do retry inseguro de `upsert_model` para escrita única; a transação de upload reconcilia resposta perdida após commit sem duplicar registros. Evidências: `test_stab_upload_concurrent_same_sha_preserves_integrity`, `test_stab_upload_lost_response_after_commit_retry_is_idempotent` e `test_stab_upsert_model_does_not_retry_stale_content_on_conflict` (PASSED em Memory e RocksDB).
3. **P1-IG-03 — Perda de incremento de `ref_count` em `file_object`:** o ramo `APPROVED` de `_reserve_or_promote_file_object` fazia `UPDATE ref_count = ref_count + 1` sem CAS de versão; a reprodução com 4 uploads concorrentes do mesmo SHA-256 em Memory resultou em `ref_count=3` para 4 versões/documentos. Corrigido com CAS por `version`, confirmação exata de `version`/`ref_count` e retry limitado do laço de reserva. O teste de concorrência agora exige `ref_count=4`, um único arquivo físico íntegro e ausência de arquivos órfãos em ambos os mecanismos.
4. **P2-IG-04 — Falso positivo de path traversal no Windows sob concorrência:** `Path.resolve()` pode retornar prefixo `\\?\` para o candidato durante criação concorrente de diretório, fazendo `resolve_safe_path` rejeitar caminhos legítimos (`Path traversal detectado no acesso ao vault`) em ~1/80 uploads concorrentes no host Windows. Corrigido com normalização de prefixo longo/`normcase` nas verificações de contêiner (`resolve_safe_path`, `copy_quarantine_to_original`, `promote_to_original`), sem enfraquecer a checagem. Coberto pelo teste concorrente em Windows e nas suítes dos dois mecanismos.
5. **P1-IG-05 — Causa raiz do `-32000 authentication` (substitui a classificação anterior de "transitória"):** investigação com logs `--log debug/trace` do SurrealDB v2.7.0 e captura do payload CBOR do cliente provou que o servidor rejeitava a senha correta com `surrealdb_core::iam::signin: Failed to verify signin credentials for user int_root in root: The password did not verify` (`InvalidPass`), apesar de o cliente enviar bytes idênticos (exceto o UUID da requisição), `INFO FOR ROOT` manter o mesmo hash Argon2 válido (`argon2` Python verifica `True`) e o mesmo comportamento ocorrer em:
   - `test_release_stabilization.py` (agrupamento original, falhas nas migrations 8/12/15/27/38);
   - HTTP `POST /signin` direto (1/4.000);
   - WebSocket nova conexão (1/1.500);
   - WebSocket mesma conexão (1/1.500);
   - usuário root alternativo criado em runtime (2/1.200).
   Não é, portanto, ciclo de vida de conexão, corrupção de payload, isolamento de testes nem concorrência do código do repositório: é uma falha intermitente do verificador de senha do servidor SurrealDB v2.7.0 no ambiente local Docker Desktop Windows (~1/1.200 `SIGNIN`s), não observada no runner Linux da CI. **Mitigação implementada sem retries genéricos de autenticação:** `open_notebook/database/session_tokens.py` reutiliza o JWT emitido pelo `SIGNIN` (chaveada por URL/usuário/hash da senha/escopo, com margem de expiração e invalidação em rejeição) em `repository.db_connection` e `SurrealBackend._connect`, usando `authenticate(token)` em vez de reverificar Argon2 a cada conexão curta. As suítes completas deixaram de executar milhares de `SIGNIN`s com senha; a validação de segurança do servidor permanece intacta (nenhum retry de senha, nenhum bypass). Teste unitário: `tests/security/test_session_tokens.py`.
6. **Refutação/confirmação de pontos do relatório anterior:** o teste `test_stab_queue_preserves_prior_job_on_refusal_and_tx_failure` dizia cobrir rollback transacional, mas seu wrapper falhava antes de chamar a transação; foi adicionado `test_stab_queue_transaction_failure_after_delete_preserves_prior_job`, que injeta falha real após `DELETE $replaceable_ids` e comprova rollback preservando job anterior. A identidade da drenagem, zero jobs running, compatibilidade schema 38/39/40, runbooks, injeção atômica da outbox no E2E e política Dependabot foram auditados e confirmados sem novo defeito.

### A.2 Diagnóstico específico da falha SurrealDB `-32000 authentication`

- **Sintoma:** `-32000` em `db.signin` durante migrations/testes; o relatório original atribuiu a rajada de conexões curtas/Docker Desktop.
- **Evidência de servidor:** trace do container `surrealdb/surrealdb:v2.7.0` mostra `iam::signin` recebendo a requisição e retornando `The password did not verify`; não há erro de rede, timeout ou conflito de transação.
- **Evidência de cliente:** spy de `signin`/`_send` registrou o payload CBOR hexadecimal completo; requisições com sucesso e falha têm bytes idênticos exceto o `id` UUID, com `user=int_root` e `pass=int_root_password_change`; o hash em `INFO FOR ROOT` permanece estável em 3.000 leituras e o hash armazenado valida a senha.
- **Isolamento:** reproduzido em HTTP `/signin` puro (sem WebSocket/DB use), WebSocket nova conexão e mesma conexão, em banco Memory; a mesma falha foi observada no relatório original em RocksDB. Não há relação com isolamento entre testes ou migrações específicas.
- **Conclusão:** defeito/limitação do servidor SurrealDB v2.7.0 no ambiente local (verificação Argon2 retorna falso negativo raro); não é falha do código BucketOWS. A correção de produto aplicada é reutilização de sessão/JWT (prática recomendada pelo SurrealDB) para eliminar reverificação de senha em cada conexão curta; nenhum retry de autenticação foi adicionado.
- **Incerteza residual:** o `SIGNIN` inicial (e renovações após expiração de 1h) continua exposto à falha rara do servidor; em execuções locais o risco caiu de milhares de eventos para poucos eventos por processo. Sem evidência de ocorrência no CI Linux.

### A.3 Avaliação de idempotência dos retries transacionais

- `query_with_retry(..., idempotent=True)` em `upsert_model`: **removido** porque `UPSERT CONTENT` com snapshot completo não é idempotente sob concorrência/resposta perdida; agora a escrita é única e falha de conflito não sobrescreve dados mais novos. Teste de regressão com conflito injetado confirma uma única tentativa e preservação do estado concorrente `ready`/`active_generation_id`.
- `SELECT` inicial de `_reserve_or_promote_file_object` com `idempotent=True`: leitura pura, sem efeitos colaterais; mantido.
- Escritas de `file_object`: incremento `APPROVED` agora tem CAS de `version` e confirmação exata; ramos `PENDING_DELETE`/`DELETING` já tinham CAS de versão; `CREATE` exclusivo usa índice único com retry limitado. Validação de integridade final (documentos, versões, `file_object`, `ref_count`, arquivo físico e ausência de órfãos) passou em uploads concorrentes nos dois mecanismos.
- Persistência de upload: transações `_persist_new_document_version_atomic`/`_append_document_version_atomic` são idempotentes por verificação de existência + relação documento/versão dentro da própria transação; retry limitado cobre conflito abortado e resposta perdida após commit sem duplicar registros. Teste injeta `ConnectionError` após commit e valida contagens/arquivos/`ref_count`.
- Fila: retries de conflito em `enqueue` continuam limitados (6 tentativas), transação relê runtime/manutenção/quiesce/epoch/documento/versão e só remove job `error`/`cancelled` da mesma chave dentro da transação; rollback real após `DELETE` preserva job anterior.
- **Risco residual P3:** caminhos pré-existentes com `idempotent=True` e incrementos relativos (`_write_setting_bool`, `bootstrap_state`, `_bump_remote_epoch`) podem repetir incremento de contador/versão se a resposta for perdida após commit; não alteram autorização nem conteúdo crítico do release e não foram modificados por estarem fora do diff de estabilização.

### A.4 Matriz de invariantes e testes

| Invariante / problema | Implementação | Teste principal | Memory | RocksDB |
|---|---|---|---|---|
| Rejeitar job histórico de qualquer status/epoch | `_read_runtime_restore_epoch`, `_job_restore_epoch`, `$idem_jobs` transacional | `test_stab_queue_historical_jobs_protected_across_all_statuses` | PASS | PASS |
| Preservar jobs legítimos com idempotency_key diferente | Casamento exclusivo por `idempotency_key` em fila/Python/transação | `test_stab_queue_preserves_distinct_idempotency_keys` | PASS | PASS |
| Substituição atômica só após guardas e rollback real | `enqueue` transacional + teste com falha após `DELETE` | `test_stab_queue_transaction_failure_after_delete_preserves_prior_job` | PASS | PASS |
| Documento/versão/arquivo válidos na admissão | `doc_validation_sql` transacional | `test_stab_queue_valid_replacement_concurrent_resume_and_status_guards` | PASS | PASS |
| `FAILED -> QUEUED` condicional sem regredir `READY` | `UPDATE ... WHERE status='failed' AND current_version_id ... AND deleted_at=NONE` | cenário 10/11 + testes de fila | PASS | PASS |
| Identidade da drenagem (`operation_id`/fence/revisão) e zero running | `_complete_drain_to_maintenance` CAS estrito por schema 38/39/40 | `test_stab_maintenance_drain_identity_7step...` + `test_cr28_04_real_schema38...` | PASS | PASS |
| Retry seguro de upload e preservação de documento/versão | transações idempotentes + `upsert_model` sem retry estale | `test_stab_upload_*` + `test_stab_upsert_model...` | PASS | PASS |
| Reserva/promoção de `file_object` e integridade de arquivos | CAS de versão em `APPROVED`, confirmação exata, normalização de caminho Windows | `test_stab_upload_concurrent_same_sha_preserves_integrity` | PASS | PASS |
| Injeção histórica de outbox atômica no E2E | `BEGIN ... UPSERT ... UPDATE hold ... COMMIT` em transação única | `test_release_002_to_008...` (E2E Coolify) | PASS | PASS |
| Política Dependabot preserva security updates | `ignore.update-types` seguro por documentação oficial; grupos `applies-to`; limites; sem auto-merge | validação YAML + referência oficial GitHub | PASS | N/A |
| Autenticação sem retry genérico | cache de JWT com expiração/credencial/escopo e `authenticate` | `tests/security/test_session_tokens.py` + suítes completas | PASS | PASS |

### A.5 Validações finais executadas após a última alteração de código (`94544e4`)

| Validação | Escopo / comando | Resultado | Evidência / observação |
|---|---|---|---|
| Ruff (CI) | escopo oficial do `.github/workflows/ci.yml` | **PASS** — `All checks passed!` | exit `0` |
| Mypy (CI) | escopo oficial do `.github/workflows/ci.yml` | **PASS** — `Success: no issues found in 75 source files` | exit `0` |
| Backend não-E2E/não-integração | `uv run pytest --ignore=tests/e2e --ignore=tests/integration -rs -q` | **PASS** — `1032 passed, 1 warning` (`169,00s`) | `PYTHONUTF8=1`, Git Bash e jq 1.7.1 real no PATH; warning é depreciação `pydantic` de dependência `surreal_commands`; zero skips |
| Segurança completa | `uv run pytest tests/security/ -q` | **PASS** — `218 passed, 1 warning` (`182,23s`) | Inclui `test_cr28_07...` com jq real e `test_session_tokens`; execução inicial isolada teve 1 falha intermitente `401` em `test_rg05_002` (runtime `persist=False`, sem banco) não reproduzida em 10 execuções isoladas nem na reexecução integral 218/218 |
| Integração Memory | SurrealDB v2.7.0 `memory`, bootstrap + migrations, `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v` | **PASS** — `67 passed, 2 skipped` (`302,20s`) | Container próprio `bucketows-gate-mem`, schema 40; 2 skips são stress opt-in documentados abaixo |
| Integração RocksDB | SurrealDB v2.7.0 `rocksdb:/mydata/int.db`, bootstrap + migrations, `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v` | **PASS** — `67 passed, 2 skipped` (`295,05s`) | Container/volume próprios `bucketows-gate-rocks` removidos ao final; schema 40 |
| Concorrência específica (stress) | `BUCKETOWS_RUN_STRESS=1 pytest tests/integration/test_surrealdb_concurrency_stress.py -q` em cada engine | **PASS** — Memory `2 passed` (`83,73s`); RocksDB `2 passed` (`49,91s`) | 1.000 rodadas multi-cliente + 200 rodadas multiprocesso; sem redução de rodadas/asserts |
| E2E Coolify afetado | `BUCKETOWS_RUN_COOLIFY_E2E=1 pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v` | **PASS** — `1 passed, 2 deselected` (`358,42s`) | Inclui injeção histórica de outbox transacional, fases A–E, reconciliação e prova persistida pós-restore |
| Docs / integridade documental | `scripts/validate_docs.py`; `tests/test_docs_integrity.py` | **PASS** — `53 documentos`; `2 passed` | sem links quebrados/desvios de env |
| Compose / workflows / schemas | `scripts/validate_compose.py`; `scripts/setup/cli.py validate`; `scripts/coolify/validate.py`; `docker compose config --quiet` (16 perfis) | **PASS** — `16 Compose + 2 workflows`; schema `69+17`; 16/16 configs | perfis de produção/bind-interface/dev/coolify validados com variáveis CI |
| Dependabot | `.github/dependabot.yml` validado contra documentação oficial vigente | **PASS** — 4 ecossistemas, YAML válido, sem auto-merge | `ignore.update-types` afeta apenas version updates; atualizações de segurança continuam ativas; `open-pull-requests-limit: 3` limita version updates (security tem limite separado); grupos coerentes |

**Testes ignorados/não executados:** nas duas suítes completas de integração, `test_rg04_stress_1000x_clients_and_settings` e `test_rg04_stress_multiprocess_independent_os_processes` ficaram `SKIPPED` por dependerem de `BUCKETOWS_RUN_STRESS=1` (mesmo comportamento padrão da CI); ambos foram executados explicitamente nos dois mecanismos e passaram conforme tabela acima. Frontend (`npm lint`/`test`/`build`), E2E full-stack/Playwright e host de produção/off-site não foram executados nesta auditoria porque o diff não altera frontend e o escopo obrigatório desta gate é backend/integração/E2E Coolify afetado; nenhuma alteração de frontend foi feita.

### A.6 Riscos residuais, estado final e recomendação

- **Risco residual P3 (externo ao código do repositório):** `SIGNIN` por senha contra SurrealDB v2.7.0 no Docker Desktop Windows permanece sujeito à falha rara de verificação Argon2 (~1/1.200) até expiração/renovação do JWT; mitigado por cache de sessão, sem retry genérico. Não observado no runner Linux da CI.
- **Risco residual P3:** uma execução isolada da suíte de segurança apresentou `401` intermitente não reproduzido em `test_rg05_002` (runtime em memória `persist=False`); 10 execuções isoladas e a suíte completa 218/218 passaram; sem evidência de relação com o diff. Recomenda-se monitorar se reaparecer.
- **Risco residual P3:** caminhos pré-existentes de contador relativo com `idempotent=True` podem duplicar incremento de métrica/versão em resposta perdida após commit; sem impacto em autorização, outbox ou integridade de dados deste release.
- **Estado final do Git:** branch `fix/release-stabilization`; base `48ed2e639c64424bdefba9d8b7205fdbbde6b919`; commits `44e3236`, `a1058f4`, `ffd9682`, `94544e46259dbaa1d2fb786771573aaf5b996667` e commit documental final deste anexo; working tree limpo; nenhum arquivo de agente rastreado (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai-local/`) nem segredo versionado.
- **Recomendação histórica (na data da auditoria independente, 2026-12-22):** **PASS**; naquele estado a branch estava apta para publicação controlada pelo proprietário, com revisão das PRs #31–#35 mantida manualmente conforme relatório original. Nenhum `git push`, merge, deploy, acesso ao OWS-SERVER-03, alteração de produção/Coolify ou alteração em PRs remotas foi realizado nesta auditoria.
- **Estado histórico (2026-12-23, `CR37-REMEDIATION-03`):** **`BLOCKED`** por dependência externa `pillow` (`CVE-2026-137940` sem versão corrigida publicada); a recomendação `PASS` acima é histórica e não deve ser usada como autorização de publicação. Ver registro histórico em `docs/audits/CR37-REMEDIATION-03.md` e a conclusão vigente no topo deste documento.

---

## Anexo CR37 — Remediação PR #37 e Auditoria de Dependências (`RELEASE-STABILIZATION-CR37-01`)

> **Veredito histórico (CR37-REMEDIATION-03, 2026-12-23):** `CR37-REMEDIATION-03: BLOCKED` (bloqueio externo de upstream no PyPI para `pillow>=13.1.0` / `CVE-2026-137940`; `pillow==13.1.0` ausente, `latest=13.0.0`; auditoria de dependências mantida estrita em exit `1` sem `--ignore-vuln`; demais correções/testes/validadores registrados em `docs/audits/CR37-REMEDIATION-03.md`).
>
> **Veredito histórico (CR37-01, 2026-12-22, estado de `1e50887`):** `CR37-REMEDIATION: BLOCKED` (mesmo bloqueio externo de `pillow`; código, testes, lint, tipagem e suítes SurrealDB Memory/RocksDB daquele commit). Registro preservado abaixo como histórico.
>
> **Data original:** 2026-12-22 (**revisado em 2026-12-23**)
> **Branch local:** `fix/release-stabilization` (PR #37, HEAD inicial analisado `5870530099ba696643cfd660c7baa3b603f3d3d6`)
> **Base (`main` / `origin/main`):** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`
> **Commits locais separados por responsabilidade (sem push):**
> - `91bcb22` — `fix(vault,queue): protege reservas de arquivo pos-commit e recupera jobs historicos esgotados` (`CR37-01`, `CR37-02`, testes de integração `test_release_stabilization.py`)
> - `447eed8` — `fix(database): garante fechamento de conexoes SurrealDB em falhas de autenticacao e setup` (`CR37-03`, `CR37-04`, regressões `tests/security/test_cr37_remediation.py`)
> - `bd5a770` — `fix(security): atualiza docutils para 0.23.1 contra CVEs` (`uv.lock`: `docutils 0.22.4 -> 0.23.1`)
>   - `cb38c76` — `docs(stabilization): atualiza runbooks pos-restore e relatorio de remediacao PR #37`
>   - `dd105f9` — `fix(vault,queue,cli): protege reservas em voo no reconcile e exige autenticacao no recover-restored-upload` (lease `system_state:upload_reserved`, trava CAS `DistributedLeaseLock` por SHA-256 compatível com SurrealDB `memory` e `rocksdb`, autenticação real obrigatória do operador no CLI + vinculação de `expected_policy_revision`)
>   - Commit documental final — atualização deste anexo (`B.3`/`B.4`) e `CHANGELOG.md` com as evidências após `dd105f9` (incluindo execução com `jq-1.7.1` real e zero skips no backend unit/sec/docs)
> **Escopo e restrições cumpridas:** sem `git push`, sem merge/rebase remoto, sem alterações nas PRs #31–#36, sem deploy ou acesso ao OWS-SERVER-03, sem `--ignore-vuln`, sem relaxamento de auditorias ou migrations.

### B.1 Matriz de Rastreabilidade dos Apontamentos do PR #37

| ID | Apontamento (PR #37 CodeRabbit) | Causa confirmada no código | Correção implementada | Regressões adicionadas |
|---|---|---|---|---|
| **CR37-01** | Compensação indevida de `file_object` após persistência do documento/versão e falha na leitura pós-commit (e perda física em caminho adjacente) | Em `open_notebook/vault/library.py`, `upload_document` executava persistência e leituras pós-commit (`self.versions.get`/`self.documents.get`) no mesmo `try` com rollback incondicional; em `_reserve_or_promote_file_object`, `CREATE $rid` / `UPDATE deleting` apagava `new_key` em disco imediatamente após exceção sem verificar commit prévio. | Introduzida `UploadPersistenceIndeterminateError(RuntimeError)` e distinção explícita dos 5 estágios da transação (não executada, revertida com ausência confirmada, persistida, indeterminada e falha pós-commit). Nunca decrementa `ref_count` após commit ou em resultado indeterminado; `_rollback_file_reservation` recusa no SQL se `$vrid` existir (`ROLLBACK_REFUSED_VERSION_EXISTS`); adicionado `reconcile_file_object_references`; caminho adjacente em `_reserve_or_promote_file_object` sonda `$rid`/SHA-256 antes de limpar `new_key` (não apaga em erro indeterminado); `api/v1/library_router.py` mapeia `UploadPersistenceIndeterminateError` para HTTP `503` recuperável. | `test_cr37_01_*` (`tests/security/test_cr37_remediation.py`) e `test_cr37_01_vault_post_commit_read_retry_exhaustion_rollback_and_file_create` (SurrealDB Memory e RocksDB). |
| **CR37-02** | Incompatibilidade entre mensagem de erro em `queue.py` (`reconcile-restored`) e elegibilidade em `maintenance.py` para jobs históricos esgotados | `_historical_epoch_error` e `enqueue` (`ADMISSION_BLOCKED_HISTORICAL_EPOCH`) encaminhavam inclusive `error` com `attempts >= max_attempts` e `cancelled` para `reconcile-restored`, enquanto `maintenance.py` só aceita `pending` ou `error` com `attempts < max_attempts`. | `_historical_epoch_error` e `enqueue` agora distinguem: (a) `pending`/`error` com tentativas restantes -> `reconcile-restored`; (b) `error` esgotado -> exclusivamente `recover-restored-upload`; (c) definitivos (`cancelled`/`completed`/bloqueados) -> recusa definitiva. Implementado `ProcessingQueue.recover_restored_exhausted_upload` + CLI `recover-restored-upload` exigindo `--actor-id` validado via PDP RBAC (`DOCUMENTS_REPROCESS`), `--library-id`, versão atual, estado `normal`, sem backup ativo e `--expected-epoch`/`--expected-operation-revision` sob CAS, preservando imutável o job histórico esgotado e registrando `audit_outbox`. | `test_cr37_02_historical_error_messages_match_executable_paths` (`tests/security/test_cr37_remediation.py`), atualização de `test_stab_queue_historical_jobs_protected_across_all_statuses` e `test_cr37_02_historical_exhausted_upload_recovery_and_runbook_enter_guard` (autorizado, reader negado, biblioteca errada, versão v1, 4x concorrência CAS, idempotência CLI + `resume-upload`, claim por worker em Memory e RocksDB). |
| **CR37-03** | Conexão `AsyncSurreal` não fechada em falhas durante setup em `repository.py` | Em `open_notebook/database/repository.py`, `db = AsyncSurreal(url)` ficava fora de `try/except`; exceções em `_authenticate_cached`, `signin` (`root`, `database`, fallback `auto`) ou `db.use` vazavam a conexão aberta. | Todo o bloco de autenticação e `db.use(ns, db_name)` em `db_connection` foi encapsulado em `try ... except BaseException`, garantindo `await db.close()` (ignorando erros no `close`) preservando `invalidate_token` e a exceção original sem retries extras. | `test_cr37_03_async_db_connection_closes_on_setup_failure` (`3 scopes x 3 stages = 9 casos`). |
| **CR37-04** | Conexão síncrona `Surreal` não fechada em falhas de `_connect` em `state_store.py` | Em `open_notebook/database/state_store.py`, `SurrealBackend._connect` atribuía `self._conn` apenas ao retornar; falhas em `authenticate`, `signin` ou `use` vazavam o socket sem `reset_connection()`. | `_connect` encapsulado integralmente em `try ... except BaseException` com `db.close()` seguro, mantendo `self._conn = None` e propagando a exceção original. | `test_cr37_04_sync_surreal_backend_connect_closes_on_setup_failure` (`3 scopes x 3 stages = 9 casos`). |
| **CR37-05** | Runbooks sugeriam reativar manutenção com `enter` após upgrade `38 -> 40` antes da Fase C | `docs/RUNBOOK-UPDATE.md` e `docs/BACKUP-RESTORE.md` sugeriam rodar `maintenance enter` se endpoints fossem expostos antes da Fase D; porém `enter_full_maintenance` drena `audit_outbox`, falhando por `OUTBOX_RESTORE_EPOCH_MISMATCH` (`ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`) em pendências históricas e travando em `draining`. | Removida a instrução incorreta de `enter` pós-upgrade pré-Fase C em ambos os runbooks; explicitado o motivo do bloqueio, o isolamento externo verificável durante Fases A–D e o uso de `recover-restored-upload` para jobs esgotados. | `test_cr37_05_runbooks_forbid_enter_before_phase_c` e prova real de bloqueio em `test_cr37_02_historical_exhausted_upload_recovery_and_runbook_enter_guard`. |

### B.2 Dependências e Bloqueio Externo (`pip-audit` / PyPI)

- **Resolvido (`bd5a770`):** `docutils` atualizado em `uv.lock` de `0.22.4` para `0.23.1`, eliminando `CVE-2026-144963` e `CVE-2026-144966`.
- **Bloqueio externo confirmado (`pillow 13.0.0` / `CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`):**
  - Verificação direta na API JSON do PyPI (`https://pypi.org/pypi/pillow/json`) confirmou que as versões `>= 12` publicadas no índice são exclusivamente `12.0.0`, `12.1.0`, `12.1.1`, `12.2.0`, `12.3.0` e `13.0.0` — **`pillow==13.1.0` ainda não foi publicada no PyPI**.
  - Em `uv.lock`, `pillow 13.0.0` atende `pyproject.toml` (`"pillow>=13.0.0"` em `[tool.uv] constraint-dependencies`) e é dependência transitiva de `content-core==2.3.0`, `pdfplumber==0.11.10` e `python-pptx==1.0.2`.
  - Varredura do código-fonte BucketOWS (`open_notebook/`, `api/`, `commands/`, `scripts/`, `docker/`) confirma **zero importações diretas** de `PIL`, `ImageMath` ou `pillow` (superfície eventual apenas indireta via parsers de documentos/imagens de terceiros caso processem arquivos maliciosos exercitando `ImageMath`).
  - Cumprindo a política de tolerância zero a bypass (`sem --ignore-vuln` e `sem continue-on-error`), `uv run --with pip-audit pip-audit` permanece em **EXIT 1** acusando exclusivamente `pillow 13.0.0` (`CVE-2026-137940`, sem `Fix Versions`), bloqueando o merge e a publicação em produção até que `pillow>=13.1.0` esteja disponível no PyPI ou haja decisão explícita de mitigação do mantenedor.
  - **Política de publicação com o gate vermelho (esclarecimento CR37-FINAL-08):** o push manual do proprietário para publicar a branch e validar a CI remota é permitido mesmo com este gate vermelho; push automatizado executado por agentes é proibido pela política local (`AGENTS.md` #7 / `.ai-local/instructions/GIT-POLICY.md`); merge na `main` e publicação em produção permanecem bloqueados enquanto o gate de segurança estiver vermelho. A redação histórica anterior desta seção, que atribuía o bloqueio ao `git push`, fica substituída por esta distinção.

### B.3 Evidências Executadas Após a Última Edição de Código

| Validação | Comando / Escopo | Resultado observado | Observações |
|---|---|---|---|
| Ruff (CI + arquivos alterados) | escopo CI + `open_notebook/database/repository.py` + `tests/integration/test_release_stabilization.py` + `tests/integration/test_surrealdb_migrations_and_rag.py` + `tests/security` | **PASS** — `All checks passed!` (exit `0`) | Validado sobre o código de `dd105f9` |
| Mypy (CI + `repository.py`) | escopo CI + `open_notebook/database/repository.py` (`76 source files`) | **PASS** — `Success: no issues found in 76 source files` (exit `0`) | Validado sobre o código de `dd105f9` |
| Auditoria de dependências Python | `uv run --with pip-audit pip-audit` | **BLOCKED (`exit 1`)** — `pillow 13.0.0` (`CVE-2026-137940`, Fix Versions vazio) | `docutils` `0.23.1` sem CVEs; PyPI reconfirmado (`latest=13.0.0`, `13.1.0` ausente) |
| Suíte Python não-E2E / não-integração | `uv run pytest --ignore=tests/e2e --ignore=tests/integration -q -rs` | **PASS** — `1057 passed, 1 warning` (`162,19s`, exit `0`) | Com Git Bash e `jq-1.7.1` no `PATH`: `0 skipped`; `test_cr28_07_backup_file_object_parser_rejects_malformed_and_accepts_empty` e `test_rg05_3_fix05...` aprovados |
| Suíte CR37 (`tests/security/test_cr37_remediation.py`) | incluída integralmente na execução de `1057 passed` acima (`25 passed` isolado) | **PASS** | Inclui bloqueio de `--actor-id` sem credencial, spoofing, ator inativo, `system:*` e variação de `policy_revision` |
| Integração SurrealDB v2.7.0 (`memory`) | container isolado `bucketows-gate-mem`, `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -q -rs` | **PASS** — `69 passed, 2 skipped` (`173,53s`, exit `0`) | + sonda de estresse 25 rodadas x 4 threads (`MEMORY_DEDUP_STRESS_25X4_OK=1`); 2 skips são testes opt-in `BUCKETOWS_RUN_STRESS=1` |
| Estresse SurrealDB v2.7.0 (`memory`) | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_surrealdb_concurrency_stress.py -v -rs` (executado em `cb38c76`) | **PASS** — `2 passed` (`81,13s`, exit `0`) | Em `dd105f9`, validado estresse dedicado `25x4` em deduplicação de upload |
| Integração SurrealDB v2.7.0 (`rocksdb`) | container isolado `bucketows-gate-rocks`, `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -q -rs` | **PASS** — `69 passed, 2 skipped` (`174,05s`, exit `0`) | Validado sobre `dd105f9`; container/volume removidos após testes |
| Estresse SurrealDB v2.7.0 (`rocksdb`) | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_surrealdb_concurrency_stress.py -v -rs` (executado em `cb38c76`) | **PASS** — `2 passed` (`47,87s`, exit `0`) | — |
| E2E Coolify afetado | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v` (executado em `cb38c76`) | **PASS** — `1 passed, 2 deselected` (`386,09s`, exit `0`) | Reexecução em `dd105f9` dispensada pois o diff não altera Dockerfiles/Compose/scripts Coolify |
| Documentação, YAML, Schemas e Compose | `validate_docs.py`, `test_docs_integrity.py`, `validate_compose.py`, `scripts/setup/cli.py validate`, `scripts/coolify/validate.py`, `docker compose config --quiet` (16 alvos) | **PASS** — todos exit `0` (`53 docs`, `2 passed`, `16 Compose + 2 workflows`, schema `69+17`, 16/16 Compose válidos) | Revalidado em `dd105f9` e após este ajuste documental |

### B.4 Revisão de Concorrência, Confiança RBAC e Inexistência de Disparo de Deploy (`CR37-REMEDIATION-PUBLICATION-02`)

- **Concorrência de `reconcile_file_object_references` e engine `memory` (`open_notebook/vault/library.py`):**
  - `_reserve_or_promote_file_object` passa a emitir lease distribuído em `system_state:upload_lease_<hex>` (`state = 'upload_reserved'`, expiração bounded) atomicamente na reserva/promoção do `file_object`, consumido na mesma transação de persistência (`upload_document` / `_append_document_version_atomic`) ou liberado apenas após ausência confirmada/rejeição transacional.
  - `reconcile_file_object_references` e `_cleanup_single_pending_unlink_surreal` consultam leases ativos (`upload_reserved` não expirado) antes de decrementar `ref_count` ou reivindicar `deleting`, retornando `status = 'upload_in_flight'` sem corromper uploads concorrentes.
  - `_file_sha_distributed_guard` serializa operações no mesmo `sha256` por `DistributedLeaseLock` (CAS de 2 fases) nas fases curtas de reserva/reconciliação/claim/delete de banco, liberando antes do unlink físico em disco para evitar deadlock com reuploads concorrentes em `deleting`, eliminando lost updates observados sob SurrealDB `memory` v2.7.0 (`test_stab_upload_concurrent_same_sha_preserves_integrity` e 25x4 stress).
- **Fronteira de confiança em `recover-restored-upload` (`open_notebook/cli/maintenance.py`, `open_notebook/processing/queue.py`):**
  - O comando CLI exige credencial real verificável (`--username` com senha por `--password-stdin`, `BUCKETOWS_OPERATOR_PASSWORD` ou `getpass`; tokens de sessão/API por `--session-token-stdin` / `--api-token-stdin` lidos do stdin com prompt sem eco em terminal interativo, ou por `BUCKETOWS_OPERATOR_SESSION_TOKEN` / `BUCKETOWS_OPERATOR_API_TOKEN` em ambiente protegido), recusa operação sem credencial, rejeita `--actor-id` divergente da identidade autenticada (anti-spoofing/impersonação) e revoga a sessão temporária ao final do comando. Nota histórica: no estado de CR37-REMEDIATION-PUBLICATION-02 as opções `--api-token`/`--session-token` eram aceitas em argumentos; desde CR37-FINAL-08 elas são removidas e recusadas sem refletir o valor, conforme `docs/audits/CR37-FINAL-08.md`.
  - `recover_restored_exhausted_upload` recusa atores `system:*`, exige usuário/conta `active` sem `deleted_at`, vincula `expected_policy_revision` do `PolicyDecisionPoint` e valida na transação no SurrealDB `RECOVER_ACTOR_INACTIVE` e `RECOVER_POLICY_CHANGED`.
- **Segurança de publicação:** `gh api repos/ocfcorrea/BucketOWS/hooks` retornou lista vazia (`0` webhooks configurados) e `.github/workflows/{ci,e2e-manual}.yml` executam apenas validações de CI; o push da branch `fix/release-stabilization` não dispara deploy em produção nem acessa `OWS-SERVER-03`.

---

## Encerramento técnico histórico (`CR37-FINAL-10`, 2026-12-24)

> **Registro histórico:** seção referente exclusivamente ao estado da etapa `CR37-FINAL-10`, sucedida por [CR37-FINAL-11.md](./CR37-FINAL-11.md) e pelo encerramento vigente no topo deste documento e em [CR37-FINAL-12.md](./CR37-FINAL-12.md).

- **Veredito histórico da etapa `CR37-FINAL-10`:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** — bloqueadores internos avaliados na `CR37-FINAL-10` validados localmente (ver [CR37-FINAL-10.md](./CR37-FINAL-10.md)), permanecendo o bloqueio externo **`pillow 13.0.0 / CVE-2026-137940`** (`pip-audit` estrito exit `1`, `13.1.0` ausente no PyPI).
- **Commits locais adicionados naquela etapa sobre `b04b7c3`:** `4812f55` (SHA-256 fora da trava em `approved`/`pending_delete`/reentrada, fencing transacional atômico via `lock_guard_sql()` em todas as mutações protegidas e reconciliação limitada de reservas no worker) e `b0a8b2a` (regressões unitárias e de integração Memory/RocksDB). Sem `git push`, merge, deploy ou alterações em dependências/migrations/workflows.
