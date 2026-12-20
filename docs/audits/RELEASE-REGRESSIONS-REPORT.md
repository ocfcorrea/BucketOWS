# RELEASE-REGRESSIONS — Relatório de Correção das Regressões do PR #28

> **Veredito:** `RELEASE-REGRESSIONS CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA`
>
> **Branch local:** `fix/release-critical-regressions`
> **Base:** `af23c424e5b9739d0d6375f4c807a35df1a87839` (`Merge pull request #28`)
> **Commits locais (sem push):** `c840c9f` (correções CR28-01..08 e comentários funcionais), `48986cc` (regressões e gates E2E), commit documental final que contém este relatório
> **HEAD final:** commit documental final (SHA final informado no retorno da sessão)
> **Schema:** `40` (`MIN_SUPPORTED_SCHEMA_VERSION=38`, `MAX_SUPPORTED_SCHEMA_VERSION=40`)
> **Escopo:** correção exclusiva das regressões obrigatórias CR28-01..08 e classificação dos demais comentários do PR #28, sem nova auditoria geral, sem `git push`/PR/comentários remotos/merge/deploy e sem acesso ou alteração de produção.

## 1. Resultado Individual dos Oito Itens Obrigatórios

| Item | Resultado | Correção e evidência |
|---|---|---|
| **CR28-01 — Migration 40** | **CORRIGIDO / VALIDADO** | Reproduzida falha real no SurrealDB v2.7.0 com schema 39 e `backup_record` histórico (`Found NONE for field quiesce_coordinated`). A migration 40 publicada recebeu correção explícita e documentada (comentário no SQL + `docs/DATABASE.md` + `docs/RUNBOOK-UPDATE.md`): o backfill dos três campos obrigatórios ocorre no mesmo `UPDATE` usando `??` para preservar valores válidos existentes, mantendo schema final e versão 40 idênticos. Cobre bancos que ainda não aplicaram 40, bancos já em 40 (nenhuma reexecução necessária; reaplicação preserva valores), e operações interrompidas (`recovery_required` com lease expirado recuperado por roll-forward). Testes reais Memory/RocksDB: schema 39 com múltiplos registros, reaplicação em schema 40 e recuperação de interrupção. |
| **CR28-02 — Upload e resultado indeterminado** | **CORRIGIDO / VALIDADO** | `JobAdmissionIndeterminateError` separa resultado indeterminado de rejeição definitiva. O router só tenta compensação em `JobAdmissionBlockedError`/`QueueAuthorityUnavailableError`; a própria transação de compensação verifica atomicamente ausência de job por documento/versão/idempotência (`UPLOAD_COMPENSATION_JOB_EXISTS`) antes de excluir documento/versão/reserva. Em resultado indeterminado (perda de resposta após possível commit) documento/versão/arquivo são preservados e retorna-se `503` com orientação de reconciliação; `ProcessingQueue.reconcile_upload_admission` reconcilia de forma idempotente (retorna job existente ou executa admissão atômica). Testes reais Memory/RocksDB cobrem rejeição anterior ao commit, perda de resposta após commit confirmado, recusa de rollback com job existente e reconciliação antes/depois do commit; teste unitário cobre o router preservando o upload. |
| **CR28-03 — Workers obsoletos** | **CORRIGIDO / VALIDADO** | O `UPDATE` de reconciliação preserva somente claims `running` do epoch atual cuja `operation_revision` ainda é igual a `$expected_revision`; claims já invalidados não recuperam autoridade. Teste real simultâneo com job legítimo e obsoleto no mesmo `restore_epoch`: o legítimo permanece com heartbeat/conclusão válidos após a reconciliação; o obsoleto permanece com revisão antiga, heartbeat retorna `None` e conclusão levanta `JobOwnershipError` (impedido de publicar). |
| **CR28-04 — Compatibilidade schema 38** | **CORRIGIDO / VALIDADO** | A interrupção pós-deadline de draining usa `operation_revision=0` sintetizado somente quando `schema_version < 39` (schema 38 real, sem coluna persistida nem `system_state:runtime`); em schema 39/40 exige linha runtime e `operation_revision` persistido, preservando as guardas estritas (`DRAIN_AUTHORITY_UNAVAILABLE`/`DRAIN_AUTHORITY_LOST`). Teste usa estrutura histórica real do schema 38 (migrations 1..36 + 37/38 publicadas via SQL bruto, sem `_ensure_control_schema`), confirma ausência de `operation_revision`/`restore_epoch`/runtime, interrompe job no deadline e verifica guarda estrita em schema 40 com runtime removido. |
| **CR28-05 — E2E Coolify** | **CORRIGIDO / VALIDADO (EXECUTADO)** | Sequência do teste corrigida: (1) parar efetivamente writers; (2) restaurar backup; (3) iniciar apenas web/API; (4) confirmar readiness `503`; (5) validar estado restaurado em manutenção (leitura + `chain-verify` durável); (6) executar `leave`; (7) iniciar worker/transcriber com `--wait` e health `healthy`; (8) confirmar readiness `200`, busca funcional e upload/processamento de novo documento até `ready`. Gate Coolify completo executado com sucesso: **`3 passed` em `393,49s` (`0:06:33`), exit code `0`**. |
| **CR28-06 — Evidência durável de auditoria** | **CORRIGIDO / VALIDADO** | Evidência persistida recarrega `run_id`, `generation` e `persisted=true` de `system_state:audit_verification`. Runbooks (`RUNBOOK-UPDATE`, `SECURITY`, `BACKUP-RESTORE`) e gates E2E passaram a exigir da execução solicitada `valid=true`, `persisted=true`, `run_id`/`generation` persistidos confirmados por leitura subsequente, `outbox.available=true`/`pending_count=0` e `chain_status=intact`; `persisted=false` é diagnóstico sem valor de passagem e verificação anterior não substitui a atual. Teste real recarrega nova instância de `AuditLogger` e confirma identidade persistida; gates Coolify e full-stack atualizados (Coolify executado). |
| **CR28-07 — Parser do backup** | **CORRIGIDO / VALIDADO** | O parser jq de `file_object` rejeita qualquer linha não objeto ou com `storage_key`/`sha256` ausente/vazio (`linha malformada em file_object`), mantendo `[[]]` como tabela legitimamente vazia; o laço também rejeita SHA ausente/divergente, impedindo `consistent=true` sem reconciliação comprovada. Validação comportamental com jq da imagem Docker: `[[]]` exit `0`; `[["erro"]]`, chave vazia e sha vazio exit `5`; linha válida exit `0` com `arquivo.txt<TAB>abc123`. Backup real em Docker com tabela vazia e `verify-backup` passaram (`exit 0`). |
| **CR28-08 — Teste concorrente** | **CORRIGIDO / VALIDADO** | Teste de drenagem obsoleta após `leave` substituiu sleeps/deadline curto por sincronização determinística com eventos: pausa a tentativa de interrupção antes da validação de autoridade via wrapper de `_run_tx_with_conflict_retry`, executa `leave`, reivindica novo job e só então libera a tentativa; timeouts permanecem apenas como proteção anti-travamento. Confirma `MaintenanceStateConflict`, job novo intacto e job antigo sem interrupção. Passou em Memory e RocksDB. |

## 2. Estratégia Adotada para a Migration 40 (CR28-01)

1. A falha foi reproduzida em SurrealDB v2.7.0 real com schema 39 e dois registros históricos em `backup_record`; o primeiro `UPDATE` individual falhava na revalidação dos demais campos obrigatórios ainda `NONE`.
2. Como uma migration posterior isolada não pode ser executada enquanto a 40 falha, e a alteração não pode ser silenciosa, a menor estratégia compatível foi a **correção explícita e documentada do SQL da migration 40** (comentário no arquivo, `docs/DATABASE.md`, `docs/RUNBOOK-UPDATE.md`, CHANGELOG e este relatório), mantendo versão/schema final 40 e sem alterar migrations 1–39.
3. O backfill dos três campos obrigatórios (`consistent`, `quiesce_coordinated`, `restore_epoch`) ocorre em um único `UPDATE` com `??`, preservando valores válidos existentes; `quiesce_fencing_token` permanece opcional.
4. Compatibilidade por estado:
   - **Ainda não aplicou 40:** executa o SQL corrigido em uma única transação atômica e conclui em 40;
   - **Já aplicou 40:** schema/valores finais são idênticos; não há reexecução necessária, e reaplicação explícita do SQL preserva valores válidos;
   - **Operação interrompida:** a fronteira transacional atômica não deixa DDL parcial; `recovery_required` com lease expirado é recuperado pelo roll-forward, que reaplica a 40 corrigida.

## 3. Demais Comentários do PR #28

Foram classificadas **13 entradas** (9 inline + 2 achados de arquitetura + 2 adicionais):

- **Corrigido nesta entrega:** confirmação de controles emergenciais de manutenção/uploads não depende mais de leitura de egress (retorna sucesso com `egress_state=unavailable`/`external_ai_kill_switch=null`, sem apresentar cache como confirmado); além dos CR28-01..08 e do achado de auditoria/upload já cobertos acima.
- **Backlog não bloqueante (`docs/audits/RELEASE-REGRESSIONS-BACKLOG.md`):** R28-B01 otimização de performance da projeção RBAC (`get_system_permissions` recarrega tabelas por permissão; sem incorreção funcional/segurança); R28-B02 limpeza física de `file_object` em `pending_delete` após compensação de upload rejeitado (retenção de espaço, sem perda de dados); R28-B03 precisão cosmética de redação em `docs/SECURITY.md` sobre devolução antecipada de slot; R28-B04 E2E full-stack Docker-Native atualizado para o gate de evidência durável, mas não executado nesta rodada (gate Coolify completo executado).

## 4. Testes e Validações Executados

| Validação | Comando | Resultado / Exit code |
|---|---|---|
| Ruff (escopo CI) | `uv run ruff check open_notebook/... api/... tests/security ...` | **PASS** — `All checks passed!` (exit `0`) |
| Mypy (escopo CI) | `uv run python -m mypy open_notebook/... api/...` | **PASS** — `75 source files`, sem erros (exit `0`) |
| Backend não-E2E | `uv run pytest --ignore=tests/e2e --ignore=tests/integration -q` | **PASS** — `1023 passed, 1 skipped` (`156,35s`, exit `0`) |
| Suíte de segurança | `uv run pytest tests/security/ -q` | **PASS** — `209 passed, 1 skipped` (`104,40s`, exit `0`) |
| Regressões CR28 dirigidas Memory | `BUCKETOWS_REQUIRE_INTEGRATION=1 pytest tests/integration/test_release_01_fix_integration.py -q` | **PASS** — `11 passed` (`55,31s`, exit `0`) |
| Regressões CR28 dirigidas RocksDB | `INT_SURREAL_PORT=18001 SURREAL_STORAGE_ENGINE=rocksdb ... test_release_01_fix_integration.py -q` | **PASS** — `11 passed` (`61,59s`, exit `0`) |
| Integração real completa Memory (`:18000`) | `BUCKETOWS_REQUIRE_INTEGRATION=1 pytest tests/integration/ -q` | **PASS** — `46 passed, 2 skipped` (`221,48s`, exit `0`) |
| Integração real completa RocksDB (`:18001`) | `INT_SURREAL_PORT=18001 SURREAL_STORAGE_ENGINE=rocksdb ... pytest tests/integration/ -q` | **PASS** — `46 passed, 2 skipped` (`251,28s`, exit `0`) |
| **E2E Coolify completo** | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -v -s` | **PASS** — `3 passed` (`393,49s` / `0:06:33`, exit `0`), incluindo o fluxo de restore/writers/readiness/leave/processamento funcional e evidência durável de auditoria |
| Backup real (imagem `docker/backup.Dockerfile`) | Backup com stub autenticado de quiesce, tabela `file_object` vazia, Restic + `verify-backup` | **PASS** — backup exit `0`; manifesto `schema_version=40`, `consistent=true`, `quiesce_coordinated=true`, `quiesce_fencing_token=42`, `restic_snapshot_confirmed=true`, `integrity_verified=true`; `verify-backup` exit `0` |
| Restore real | Restore do snapshot gerado em destino schema 40 com `restore_epoch=5`/`operation_revision=7` | **PASS** — restore exit `0`; estado pós-restore confirmado `restore_epoch=6`, `operation_revision=13`, `maintenance`/`restore_validation_required` (consulta de verificação exit `0`) |
| Parser CR28-07 via jq Docker | Casos `[[]]`, `[["erro"]]`, chave/sha vazios e linha válida | **PASS** — exit codes `0`, `5`, `5`, `5`, `0` conforme esperado |
| Validadores documentais/Compose/Coolify/setup | `validate_docs.py`, `test_docs_integrity.py`, `validate_compose.py`, `scripts/coolify/validate.py`, `scripts/setup/cli.py validate` | **PASS** — `53 documentos`, `2 passed`, `16 Compose + 2 workflows`, schema Coolify/setup sincronizados (exit `0`) |

> Nota de execução: uma primeira rodada da suíte completa Memory em paralelo com a suíte backend apresentou conflito transitório de commit no teste concorrente pré-existente `test_rg05_3_fix02_real_surrealdb_concurrent_dedup_purge_and_cleanup`; o teste isolado passou e a suíte completa Memory foi reexecutada isoladamente com `46 passed, 2 skipped` (exit `0`), resultado registrado acima.

## 5. Backlog, Limitações e Encerramento

- Backlog não bloqueante: `docs/audits/RELEASE-REGRESSIONS-BACKLOG.md` (R28-B01..B04).
- Nenhuma operação remota foi executada: **sem `git push`, PR remoto, comentários remotos, merge, deploy, CI remota ou CodeRabbit**; nenhum acesso/alteração de produção, segredos ou volumes reais.
- Commits locais organizados na branch `fix/release-critical-regressions`; working tree limpa ao final.
- **Veredito:** `RELEASE-REGRESSIONS CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA`.
