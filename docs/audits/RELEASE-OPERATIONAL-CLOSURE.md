# RELEASE-OPERATIONAL-CLOSURE — Encerramento Operacional do PR #29

> **Veredito:** `RELEASE-OPERATIONAL-CLOSURE CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA`
>
> **Data:** 2026-12-20
> **Branch local:** `fix/release-operational-closure`
> **HEAD inicial:** `931ee851c6d28a5567fa0f56ddc11aff84fd6f66` (`origin/main` — merge do PR #29)
> **Commits locais (sem push):** `edb9f84` (`fix(operacional): corrige retomada de upload, schema 38 e evidência de auditoria`), `ae706f5` (`test(operacional): cobre upload, schema 38, restore e gates E2E`) + commit documental final que contém este relatório
> **HEAD final:** commit documental final (este relatório); working tree limpo ao encerramento (SHA exato informado no retorno da sessão)
> **Schema:** `40` (`MIN_SUPPORTED_SCHEMA_VERSION=38`, `MAX_SUPPORTED_SCHEMA_VERSION=40`; nenhuma migration alterada)
> **Escopo:** encerramento operacional sobre o PR #29 já incorporado à `main`, sem nova auditoria geral, sem novas funcionalidades/telas/serviços/migrations e sem reabrir garantias aprovadas. **Não** foram executados `git push`, PR/comentários remotos, merge, deploy, produção, dados reais, segredos/volumes reais nem operações Git destrutivas.

## 1. Resumo Executivo

Os três grupos operacionais obrigatórios foram corrigidos e validados em SurrealDB v2.7.0 real (Memory e RocksDB), gates E2E Docker-Native/full-stack e Coolify isolado:

1. **Retomada operacional de upload:** caminho real via CLI (`resume-upload`), reconciliação vinculada à versão exata, idempotência sem duplicação concorrente, compensação indeterminada honesta e identificação estruturada da operação no `503`.
2. **Restore e evidência durável de auditoria:** procedimento em fases explícitas (pré-`leave` compatível com pendências históricas isoladas por epoch, `leave`, reconciliação explícita de IDs autorizados, validação final com outbox vazia/nova evidência persistida/`chain_status=intact`, liberação de usuários), leitura direta do registro persistido sem cache local e origem schema 38 tratada sem exigir campos da migration 39 antes do upgrade.
3. **Drenagem em schema 38:** revisão persistida usada quando existe; zero sintetizado somente quando ausente; guardas estritas preservadas em schema 39/40.

Os apontamentos do PR #29 foram classificados individualmente: **5 inline + 3 achados de arquitetura (2 duplicados por inline) + comentários menores de CHANGELOG/TESTING/CR28-06**, todos corrigidos nesta entrega, sem backlog não bloqueante novo.

## 2. Classificação dos Apontamentos do PR #29

| Origem | Apontamento | Classificação | Correção / Evidência |
|---|---|---|---|
| Inline `4994613846` (`api/v1/library_router.py:429`) | Compensação que falha após possível commit não era convertida em resultado indeterminado e o `503` afirmava preservação indevidamente | **Confirmado / corrigido** | `UploadCompensationIndeterminateError` em `LibraryService.rollback_uploaded_document`; `UploadCompensationBlockedError` separa recusa confirmada por job existente; router consulta `uploaded_document_state` (`present`/`absent`/`unknown`) e só afirma o que foi observado; testes unitários (`test_upload_compensation_indeterminate_reports_observed_state_honestly`, `..._blocked_...`) e integração real (`test_release_closure_upload_compensation_indeterminate_checks_real_state`). |
| Inline `4994613851` (`api/v1/library_router.py:443`) | `reconcile_upload_admission` não tinha caminho operacional em produção e o `503` não identificava a operação preservada | **Confirmado / corrigido** | Novo spec compartilhado `build_upload_admission_request`; CLI `python -m open_notebook.cli.maintenance resume-upload --document-id ... [--version-id ...]` valida documento/versão atual/arquivo/elegibilidade no backend persistente e reutiliza a chave original; `503` retorna `operation_id`/`idempotency_key`/`document_id`/`version_id`/`recovery_command`/headers; testes reais de CLI, resposta perdida e concorrência. |
| Inline `4994613856` (`docs/RUNBOOK-UPDATE.md:123`) | Runbook exigia outbox vazia antes do `leave`, impossível com pendências históricas que só podem ser reconciliadas após o `leave` | **Confirmado / corrigido** | Runbook e `docs/BACKUP-RESTORE.md` reescritos em Fases A–E: pré-`leave` aceita `intact_with_pending` com classificação; `leave`; reconciliação explícita de IDs autorizados com epoch/revisão relistados após o `leave`; validação final exige outbox vazia/nova verificação persistida direta/`intact`; liberação só depois. Gate E2E Coolify executa o cenário real com outbox histórica pendente; teste de integração cobre o fluxo completo. |
| Inline `4994613861` (`open_notebook/database/maintenance.py:463`) | Schema 38 ignorava a revisão persistida quando o metadado runtime existia | **Confirmado / corrigido** | SQL de `_interrupt_jobs_past_drain_deadline` detecta `operation_revision` persistido em `system_state:runtime`; usa o valor persistido quando presente e sintetiza `0` apenas quando ausente; schema 39/40 exige autoridade persistida. Testes reais: schema 38 histórico sem runtime, schema 38 com revisão persistida (rejeita revisão divergente e interrompe com a revisão correta) e regressões 39/40. |
| Inline `4994613865` (`open_notebook/processing/queue.py:339`) | Fallback por `document_id` retornava job `completed` de V1 ao reconciliar V2; fallback em memória tinha o mesmo defeito | **Confirmado / corrigido** | `reconcile_upload_admission` usa conjunção documento+versão e `_upload_job_matches` em backend e memória; conflito de chave de idempotência com identidade divergente é recusado; teste real V2 com job `completed` da V1 cria/retorna somente o job da V2 e preserva V1. |
| Arquitetura #1 (duplica inline `4994613856`) | Sequência de restore/publicação de pendências históricas | **Confirmado / corrigido** | Mesma correção das Fases A–E + E2E Coolify real com restore, reconciliação e publicação normal do evento histórico preservando `correlation_id`/`timestamp_utc`. |
| Arquitetura #2 (duplica inline `4994613851`) | Recuperação do upload preservado sem reupload | **Confirmado / corrigido** | Mesmo caminho CLI/queue/503 estruturado; retomada concorrente idempotente sem duplicação; teste real do caminho operacional. |
| Arquitetura #3 (schema 38 pré-upgrade) | Runbook/CHANGELOG exigiam geração persistida da verificação antes do upgrade em origem schema 38, onde os campos da migration 39 ainda não existem | **Confirmado / corrigido** | Runbook e BACKUP-RESTORE documentam validação compatível com schema 38 antes do upgrade sem exigir `runtime`/`verification_lock`/`audit_verification` da migration 39; garantia completa somente após upgrade para schema 40 e antes de liberar usuários; evidência anterior/não persistida não equivale à nova verificação. Teste real de origem schema 38 (validação criptográfica pré-upgrade + nova verificação persistida pós-upgrade 40). |
| Menor — CHANGELOG/TESTING (readiness pós-worker) | Registros afirmavam readiness 200 após iniciar worker/transcriber, mas o teste só consultava antes | **Confirmado / corrigido** | `test_coolify_production_gate.py` agora revalida readiness `200` e `ready=true` após iniciar worker/transcriber; CHANGELOG e `docs/TESTING.md` atualizados para refletir a consulta real. |
| Menor — CR28-06 (GET/cache de auditoria) | GET podia ser atendido pelo cache local e ser tratado como confirmação independente do registro persistido | **Confirmado / corrigido** | `AuditLogger.read_persisted_manual_verification` lê diretamente `system_state:audit_verification`; `get_chain_verification`/`integrity_report` usam o registro persistido como autoridade (fail-closed, sem fallback para cache); POST/GET expõem `persisted_record_verified`/`persisted_verification_record`; gates E2E consultam diretamente o registro no SurrealDB real. |

**Backlog não bloqueante do PR #29:** nenhum item permanece pendente. Backlogs históricos de fases anteriores permanecem fora deste escopo.

## 3. Correções Implementadas por Grupo

### 3.1 Upload — retomada operacional, idempotência e compensação

- **Spec determinístico:** `build_upload_admission_request` centraliza `job_type` (`transcribe_media` para mídia; `ingest_document` demais), `idempotency_key` original (`{job_type}:{document_id}:{version_id or 'v1'}`), payload e ator original da versão (`version.created_by`, fallback `doc.owner_id`).
- **Retomada real:** `ProcessingQueue.resume_upload_document` exige backend persistente, valida documento (existência, status, quarentena, não excluído), versão atual (existência, pertencimento ao documento, igualdade com `current_version_id`), biblioteca e `file_object` (existência, `quarantine_status=approved`, `ref_count>=1`), e então reconcilia/admite com a chave original sem reupload. CLI `resume-upload`/`reconcile-upload` em `open_notebook/cli/maintenance.py` retorna JSON com `job_id`, status, identidade, `reused_existing_job` e `recovery_command`.
- **Vínculo à versão:** backend e memória exigem `document_id` e `document_version_id` exatos quando a versão é informada; um job `completed` de V1 nunca é retornado para V2.
- **Concorrência:** corrida entre duas retomadas simultâneas relê o job idempotente após conflito e devolve o mesmo job; teste real com threads/barreira em 3 tentativas confirma um único job persistido.
- **Compensação honesta:** `rollback_uploaded_document` converte qualquer falha de transação em `UploadCompensationIndeterminateError`, preservando `UploadCompensationBlockedError` para recusa confirmada (`UPLOAD_COMPENSATION_JOB_EXISTS`). O router consulta `uploaded_document_state` e retorna `503` com `document_state`, `compensation_state`, `recovery_required`, identidade estruturada da operação e comando de recuperação; em `unknown` não afirma preservação.
- **Cobertura obrigatória:** (1) admissão confirmada com resposta perdida após commit; (2) admissão não confirmada sem job; (3) retomada pela CLI real; (4) duas retomadas concorrentes sem duplicação; (5) documento V2 com job `completed` da V1; (6) documento/versão inexistentes e versão de outro documento; (7) compensação com resultado indeterminado (commit confirmado/ausente e falha antes do commit). Unitários adicionais cobrem `unknown`/`present`/`absent` e bloqueio confirmado por job.

### 3.2 Restore e auditoria — fases, IDs autorizados e prova persistida direta

- **Pré-`leave` (Fase A):** cadeia criptográfica válida + evidência durável da execução atual; em schema `>=39/40`, `POST /api/v1/admin/audit/chain-verify` com `valid=true`, `persisted=true`, `run_id`/`generation` confirmados por leitura direta do registro persistido; pendências históricas isoladas por epoch são apenas identificadas/classificadas (`reconcile-restored` dry-run), sem exigir outbox vazia (`intact_with_pending` esperado).
- **`leave` controlado (Fase B):** incrementa `operation_revision`; não publica pendências antigas nem libera usuários.
- **Reconciliação explícita (Fase C):** após o `leave`, candidatos são relistados para obter epoch/revisão vigentes; apenas IDs aprovados são reconciliados com `--expected-epoch`/`--expected-operation-revision`; a transação rejeita epoch/revisão divergentes e quiesce ativo, preserva fencing/epoch/revisão/identidade dos eventos (`occurred_at`/`correlation_id`) e claims válidos.
- **Validação final (Fase D):** outbox drenada até `pending_count=0`; **nova** verificação `POST` (execução distinta da pré-`leave`) com `valid=true`, `persisted=true`, `persisted_record_verified=true`, `run_id`/`generation` confirmados diretamente em `system_state:audit_verification` (sem cache local), `GET /api/v1/admin/audit/chain-verify` com `last_manual_verification`/`persisted_verification_record` correspondentes e `chain_status=intact`.
- **Liberação (Fase E):** somente após a Fase D; workers/transcriber iniciados e readiness `200` revalidada após iniciá-los; sessões restauradas revogadas (`backup_restore`) e isolamento entre usuários confirmados.
- **Origem schema 38:** antes do upgrade, validação compatível (criptográfica/estado) sem exigir `system_state:runtime`, `verification_lock` ou `audit_verification` da migration 39; após upgrade para schema 40, exige-se nova verificação durável completa antes da liberação; evidência anterior ou `persisted=false` não é aceita como prova nova.
- **Leitura direta:** `AuditLogger.read_persisted_manual_verification()` consulta o registro persistido; `get_chain_verification()` com backend não usa cache local como autoridade (falha de leitura é fail-closed); `verify_chain_full` anexa `persisted_record`/`persisted_record_verified`; `GET`/`POST` expõem `persisted_verification_record`.
- **Evidência real:** teste de integração em SurrealDB real executa restore (hardening transacional), sessão revogada, pendência histórica isolada, classificação pré-`leave`, `leave`, reconciliação via CLI real, rejeição de revisão obsoleta, publicação normal com identidade preservada, validação final persistida direta e liberação. Gate E2E Coolify executa restore real (`bucketows-restore`) com outbox histórica pendente injetada antes do backup, reconciliação explícita e validação direta no container SurrealDB.

### 3.3 Schema 38 — drenagem e autoridade

- `_interrupt_jobs_past_drain_deadline` consulta `system_state:runtime`; em schema `<39` usa `operation_revision` persistido quando presente e sintetiza `0` somente quando ausente; em schema `>=39` exige runtime com revisão persistida (fail-closed).
- Testes reais: schema 38 histórico sem runtime/revisão (síntese zero), schema 38 com runtime/revisão persistida (usa valor real, rejeita revisão divergente, interrompe job no deadline) e schema 39/40 com runtime ausente (recusa com `MaintenanceStateConflict`).

## 4. Evidências Reais, Testes e Códigos de Saída

| Validação | Comando | Resultado / exit code |
|---|---|---|
| Ruff | `PYTHONUTF8=1 uv run ruff check .` | **PASS** — `All checks passed!` (exit `0`) |
| Mypy | `PYTHONUTF8=1 uv run python -m mypy open_notebook/` | **PASS** — `Success: no issues found in 88 source files` (exit `0`) |
| Backend não-E2E | `PYTHONUTF8=1 uv run pytest --ignore=tests/e2e --ignore=tests/integration -q` | **PASS** — `1030 passed, 1 skipped` (`147,37s`, exit `0`) |
| Suíte de segurança | `PYTHONUTF8=1 uv run pytest tests/security/ -q` | **PASS** — `216 passed, 1 skipped` (`101,91s`, exit `0`) |
| Novas regressões unitárias | `PYTHONUTF8=1 uv run pytest tests/security/test_release_operational_closure.py -q` | **PASS** — `7 passed` (`8,28s`, exit `0`) |
| Novas regressões de integração (dirigidas) | `PYTHONUTF8=1 uv run pytest tests/integration/test_release_operational_closure_integration.py -q` | **PASS** — `9 passed` (`57,26s`, exit `0`) |
| Integração real completa — RocksDB (`:18000`) | `BUCKETOWS_REQUIRE_INTEGRATION=1 PYTHONUTF8=1 uv run pytest tests/integration -q` | **PASS** — `55 passed, 2 skipped` (`259,40s`, exit `0`) |
| Integração real completa — Memory (`:18000`) | `BUCKETOWS_REQUIRE_INTEGRATION=1 PYTHONUTF8=1 uv run pytest tests/integration -q` | **PASS** — `55 passed, 2 skipped` (`248,84s`, exit `0`) |
| **E2E full-stack Docker-Native atualizado** | `docker compose -p bucketows-e2e -f deploy/compose.e2e.yml up -d --wait` + `BUCKETOWS_RUN_FULL_E2E=1 PYTHONUTF8=1 uv run pytest tests/e2e/test_full_stack_persistence.py -v` | **PASS** — `1 passed` (`48,18s`, exit `0`); leitura direta de `system_state:audit_verification` no container SurrealDB real antes/depois do restart |
| **E2E Coolify completo** | `BUCKETOWS_RUN_COOLIFY_E2E=1 PYTHONUTF8=1 uv run pytest tests/e2e/test_coolify_production_gate.py -v -s` | **PASS** — `3 passed` (`391,41s` / `0:06:31`, exit `0`); restore real com outbox histórica pendente, pré-`leave` `intact_with_pending`, `leave`, reconciliação explícita, validação final `intact`/persistida direta e readiness `200` revalidada após iniciar worker/transcriber |
| Validadores documentais/Compose/Coolify/setup | `validate_docs.py`, `pytest tests/test_docs_integrity.py -q`, `validate_compose.py`, `scripts/setup/cli.py validate`, `scripts/coolify/validate.py` | **PASS** — `53 documentos`, `2 passed`, `16 Compose + 2 workflows`, schemas Coolify/setup sincronizados (exit `0`) |

**Nota de execução:** na primeira rodada do E2E Coolify, o teste usou a revisão observada antes do `leave`; como o `leave` incrementa `operation_revision`, a reconciliação recusou corretamente a revisão obsoleta. O teste e os runbooks foram ajustados para relistar os candidatos após o `leave` (mantendo os IDs aprovados) e a execução final passou integralmente (`3 passed`). Isso reforça a garantia de fencing/revisão exigida.

## 5. Commits Locais, Working Tree e Encerramento

- **HEAD inicial:** `931ee851c6d28a5567fa0f56ddc11aff84fd6f66` (`origin/main`, merge do PR #29).
- **Commits locais:**
  - `edb9f84` — `fix(operacional): corrige retomada de upload, schema 38 e evidência de auditoria`;
  - `ae706f5` — `test(operacional): cobre upload, schema 38, restore e gates E2E`;
  - commit documental final — atualiza runbooks, `CHANGELOG.md`, `docs/TESTING.md`, `docs/SECURITY.md` e este relatório.
- **HEAD final:** commit documental final que contém este relatório; working tree limpo ao encerramento (verificado com `git status`).
- **Operações remotas/produção:** nenhuma; `git push`, PR/comentários remotos, merge, deploy, produção, dados/segredos/volumes reais e backup off-site permanecem manuais do proprietário.

## 6. Veredito

`RELEASE-OPERATIONAL-CLOSURE CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA`
