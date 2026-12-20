# RELEASE-01-FIX — Relatório de Correção dos Apontamentos CodeRabbit (PR #27)

> **Veredito:** `RELEASE-01-FIX CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA`
>
> **Data:** 2026-12-20
> **Branch local:** `fix/release-01-coderabbit-blockers`
> **Base obrigatória:** `origin/main` em `e72545a96e83efc274f72679684b76d82ebef23b`
> **Commits locais preparados (sem push):** `2d5650d` (auth/RBAC), `bcc9e3e` (egress), `2135dfc` (migration 40/backup-restore/fila/manutenção), `b64857c` (upload/disponibilidade/auditoria), `6c01f9d` (frontend), `778d3f8` (testes), `8adeda4` (documentação) + commit documental deste registro
> **Schema:** `40` (`MIN_SUPPORTED_SCHEMA_VERSION=38`, `MAX_SUPPORTED_SCHEMA_VERSION=40`; migrations 1–39 preservadas, 40 adicionada)
> **Escopo:** correção dos defeitos confirmados dos Grupos A–F, regressões, documentação e evidências locais. **Não** executa `git push`, PR, comentários/resolução remota, CodeRabbit, merge, deploy, CI remota nem alteração de produção/segredos/volumes reais.

## 1. Resumo Executivo

Os 36 apontamentos do PR #27 (26 inline + 4 achados de arquitetura + 6 adicionais) foram investigados e classificados individualmente:

- **32 corrigidos** com alterações de código, scripts, testes e/ou documentação;
- **4 não bloqueantes registrados no backlog** (`docs/audits/RELEASE-01-FIX-BACKLOG.md`): acessibilidade `role="alert"`, i18n de indicadores administrativos, duplicata/linha vazia de `DEC-069` em `docs/DECISIONS.md` e achado não confirmado do renovador do quiesce antes da confirmação SQL;
- **1 correção adicional de borda** encontrada na validação real: `scripts/backup` falhava ao interpretar resposta válida de `file_object` vazio (`[[]]`); o parser foi endurecido e passou a aceitar zero linhas sem falso erro.

Foram exercitados SurrealDB v2.7.0 real em **Memory** e **RocksDB**, stress concorrente oficial em ambos, frontend, validadores documentais/Compose/Coolify/setup, varredura de segredos e execução real em Docker da imagem de backup com Restic + `verify-backup` + restore sucessivo + restore de schemas históricos 38 (sem `system_state:runtime`) e 30 em destino limpo. Todos os testes obrigatórios executados passaram.

## 2. Correções por Grupo

### Grupo A — Autorização, RBAC e Egress

- `set_user_status`: removido o bloco residual de negação após `_authorize_with_revision()` bem-sucedido; operador autorizado altera status e operador sem permissão continua negado.
- `update_service_account`: autorização global do operador aplicada apenas aos escopos de sistema (`SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES`); escopos documentais permanecem validados no bloco por biblioteca.
- `rbac.py`: `get_system_permissions` projeta a decisão efetiva (papéis + regras `allow`/`deny` de sistema) e `is_privileged_account` considera regras de sistema; regressão P0.5 passou a exigir `USERS_RESET_PASSWORD` e `is_privileged_account=True`.
- Egress: `save_to_backend(config=None)` persiste explicitamente o snapshot candidato, serializa gravações com `_save_lock` (sem bloquear leituras), retorna o snapshot com a versão confirmada pela transação e atualiza o cache local monotonicamente sob `_config_lock`; leitura concorrente obsoleta não sobrescreve política mais nova. O endpoint emergencial devolve o snapshot confirmado do kill switch. Falha de persistência não altera a configuração local.

### Grupo B — Migrations, Recuperação e Downgrade

- Criada a migration `40.surrealql` (`40_down.surrealql` bloqueia downgrade automático), adicionando `consistent`, `quiesce_coordinated`, `quiesce_fencing_token` e `restore_epoch` em `backup_record` (`SCHEMAFULL`) com backfill, sem alterar migrations publicadas 1–39. `MAX_SUPPORTED_SCHEMA_VERSION=40` e `BackupManifest.schema_version` padrão `40`.
- Claim de recuperação `_claim_recovery_sql` valida na mesma transação owner/fence/lease/estado/versões observados, calcula o próximo fence a partir do estado confirmado e persiste `$owner` explicitamente; `lease_until` é comparado em representação canônica de microssegundos (`time::format`), evitando falso conflito por truncamento de precisão do SurrealDB.
- `_mark_recovery` envia o parâmetro `error` (`last_error` persistido); `_apply_atomic_up` cria o owner antes do laço de retries da mesma migration (identidade estável entre retentativas, sem colidir com migrador concorrente).
- `run_one_down()` encaminha schema `>=38` ao controlador guardado; schema 39/40 são bloqueados sem executar SQL de downgrade e apenas `38 -> 37` permanece suportado. Falhas no downgrade são classificadas em `committed`/`aborted`/`indeterminate` com `observed_version`, evitando repetição cega de downgrade já commitado; `enter_maintenance` permanece no fluxo guardado.

### Grupo C — Fila, Drenagem, Upload e Compatibilidade Schema 38

- Interrupção pós-deadline em `_interrupt_jobs_past_drain_deadline` recebe identidade/fence/revisão da drenagem e valida estado `draining`, `version`, `operation_id` e `operation_revision` dentro da transação; `leave` concorrente invalida a drenagem antiga e jobs reivindicados em `normal` não são alterados.
- Gates da fila (`enqueue`, claim, heartbeat/conclusão, recuperação) usam `_runtime_authority_sql`: em schema `>=39` a linha `system_state:runtime` é obrigatória; em schema 38 ausente usa valores sintetizados `(operation_revision=0, restore_epoch=1)` equivalentes a `read_system_state`, mantendo fail-closed em estados incompatíveis. O deadline de drenagem é avaliado com `type::datetime(...) >= time::now()` dentro da transação.
- Rejeição de admissão no upload: `LibraryService.rollback_uploaded_document` remove versão/documento e decrementa `ref_count`/promove `file_object` para `pending_delete` (ou restaura documento anterior) na mesma transação persistente; o router compensa em `JobAdmissionBlockedError`/`QueueAuthorityUnavailableError` e retorna `503` com `Retry-After: 5`, sem deixar documento `queued` órfão.

### Grupo D — Backup, Restore e Reconciliação

- `BackupManifest`: canonicalização versionada — v1 para schema `<=38` exclui os quatro campos novos (`consistent`, `quiesce_coordinated`, `quiesce_fencing_token`, `restore_epoch`); v2 para schema `>=39` inclui todos os campos. `verify_manifest` valida pela versão canônica do próprio manifesto sem recalcular hashes históricos com defaults novos.
- `scripts/restore`: parser fail-closed para identidade temporal do destino, resposta da transação de endurecimento e manutenção pós-restore; preparo de schema/backfill para snapshots históricos schema `>=30` (inclui schema 38 sem `restore_epoch`/`operation_revision`/`system_state:runtime`); alto-marca persistente em `<staging>/.bucketows-restore-state/<hash>.json` gravado antes da recriação destrutiva (reserva + confirmação), impedindo regressão de epoch/revisão após interrupção; validação da identidade confirmada contra snapshot e destino anterior; pós-leitura de runtime/manutenção. `scripts/backup` reconfirma `backup_lock` (holder/fence) e identidade runtime (`restore_epoch`/`operation_revision`) após o export antes de publicar o manifesto.
- Reconciliação: `reconcile_restored_intents` exige `expected_restore_epoch`/`expected_operation_revision` (CLI `reconcile-restored` obriga as flags quando IDs são informados), valida `backup_lock` ativo dentro da própria transação (bloqueia reconciliação durante quiesce/snapshot), rejeita epoch/revisão divergentes e preserva explicitamente a autoridade dos jobs `running` do epoch atual ao incrementar `operation_revision` (heartbeat/conclusão continuam válidos).
- Teste E2E Coolify ajustado para parar de fato `bucketows-api`, `bucketows-worker` e `bucketows-transcriber` (com verificação de container parado) antes do restore e reiniciar todos os writers/web depois, em vez de confiar apenas na variável de ambiente.

### Grupo E — Disponibilidade, Singleflight e Auditoria

- `submit_bounded`: semáforo adquirido antes da submissão e devolvido exatamente uma vez (no `finally` do trabalho ou no callback de término do Future quando cancelado antes de iniciar); timeout/cancelamento do chamador não vaza slot e o slot permanece ocupado até o término real do trabalho iniciado.
- Readiness: `_readiness_inflight` só é limpo no callback de conclusão real do Future; timeout de cada chamada limita apenas a espera da resposta, sem iniciar verificação duplicada enquanto a verificação síncrona compartilhada continua em execução; callback é registrado fora do lock para evitar deadlock.
- `POST /api/v1/admin/audit/chain-verify` adicionado às exceções de manutenção do middleware (permanece sujeito a autenticação, CSRF e `audit.export`), permitindo verificação durante manutenção sem reabrir mutações gerais; durante quiesce de backup todo `/api/` continua pausado (incluindo `chain-verify`, GET, login e logout), exceto rotas internas de backup com token válido.
- Frontend de auditoria: `persisted=false` deixa de ser promovido a evidência durável; resultado não persistido exibe erro/aviso sem atualizar a evidência autoritativa, badge ou cache como sucesso.

### Grupo F — Testes e Regressões

- Corrigidas senhas inválidas nos cenários de falha transacional de bootstrap (`test_final_01_security_integration.py`), com exceções específicas e verificação de efeito real.
- `pytest.main` em `test_p04_integrity_outbox_admin.py` propaga código de saída via `raise SystemExit(pytest.main(...))`.
- Testes P0.5 deixaram de ser placeholders: exigem classificação corrigida (`is_privileged_account`/permissão efetiva), exercitam `run_one_down` em schema 40 e verificam efeitos reais de revisão de política, `leave` e downgrade.
- Novas regressões: `tests/security/test_release_01_fix.py` (8 testes unitários) e `tests/integration/test_release_01_fix_integration.py` (7 testes de integração real, incluindo compensação persistente de upload em Memory/RocksDB).

## 3. Matriz de Classificação dos 36 Apontamentos

### 3.1 Inline (26)

| ID | Arquivo:linha | Apontamento (resumo) | Classificação / Status | Evidência |
|---|---|---|---|---|
| I01 | `docs/AUTHORIZATION.md:33` | Separar exceções de manutenção das de `backup_lock` | **Corrigido (doc)** | `AUTHORIZATION.md` distingue manutenção (login/logout + `chain-verify` autorizado) × quiesce (pausa toda `/api/`, só rotas internas de backup) |
| I02 | `docs/RUNBOOK-UPDATE.md:102` | `leave` antes da reconciliação explícita | **Corrigido (doc)** | Item 18 do runbook: validar → `leave` com acesso controlado → reconciliar IDs com `--expected-epoch`/`--expected-operation-revision` → liberar usuários |
| I03 | `open_notebook/auth/service.py:1367` | Remover negação residual após autorização de status | **Corrigido** | Código + `test_release01_set_user_status_authorized_and_unauthorized_persistent` (Memory/RocksDB) |
| I04 | `open_notebook/auth/service.py:2274` | Autorização global só para escopos de sistema | **Corrigido** | Código + `test_release01_update_service_account_checks_system_scopes_globally_and_document_scopes_per_library` |
| I05 | `open_notebook/database/async_migrate.py:390` | Claim de recuperação condicionado ao estado observado e `$owner` | **Corrigido** | `_claim_recovery_sql` transacional + `test_release01_migration_recovery_claim_does_not_overwrite_concurrent_premark` |
| I06 | `open_notebook/database/async_migrate.py:475` | Enviar parâmetro `error` na recuperação | **Corrigido** | `_mark_recovery` passa `{"error": ...}`; `test_p04_migration_injected_failure_rolls_back_and_recovers` verifica `last_error` |
| I07 | `open_notebook/database/async_migrate.py:691` | Owner estável entre retentativas da mesma migration | **Corrigido** | Owner criado fora do laço de retries em `_apply_atomic_up`; testes concorrentes de migration passaram |
| I08 | `open_notebook/database/async_migrate.py:767` | Manter schema 38 no caminho de downgrade guardado | **Corrigido** | `run_one_down` usa controlador para `>=38`; testes de schema 40/futuro e downgrade guardado passaram |
| I09 | `open_notebook/database/maintenance.py:444` | Validar operação de drenagem antes de interromper jobs | **Corrigido** | `_interrupt_jobs_past_drain_deadline` valida estado/fence/op_id/revisão; `test_release01_stale_drain_after_leave_does_not_interrupt_new_running_job` |
| I10 | `open_notebook/database/maintenance.py:638` | Preservar autoridade dos jobs atuais na reconciliação | **Corrigido** | `reconcile_restored_intents` atualiza revisão dos jobs running atuais; teste verifica heartbeat/conclusão após reconciliar |
| I11 | `open_notebook/database/migrations/39.surrealql:56` | Declarar campos de quiescência/epoch em `backup_record` | **Corrigido via migration 40** | 39 preservada; `40.surrealql` adiciona os 4 campos + backfill; `test_release01_migration40_persists_backup_record_fields_and_roundtrip` |
| I12 | `open_notebook/processing/queue.py:222` | Deadline com hora transacional do banco | **Corrigido** | Gate usa `type::datetime(...) >= time::now()`; `_runtime_authority_sql`/gates testados em integração |
| I13 | `open_notebook/processing/queue.py:283` | Rejeição de admissão no upload compensada | **Corrigido** | `_run_upload` compensa via `rollback_uploaded_document`; unitário + `test_release01_upload_admission_rejection_compensates_persistent_document` (Memory/RocksDB) |
| I14 | `open_notebook/security/egress.py:208` | Política candidata explícita e snapshot salvo retornado | **Corrigido** | `save_to_backend` com candidato explícito, lock de gravação, retorno confirmado; `test_release01_egress_explicit_candidate_survives_concurrent_read` + HTTP |
| I15 | `tests/e2e/test_coolify_production_gate.py:1228` | Parar writers antes de confirmar destino parado | **Corrigido (teste E2E)** | Teste para containers antes do restore e reinicia todos depois; execução E2E completa diferida (R01-B07) |
| I16 | `tests/integration/test_final_01_security_integration.py:447` | Senhas válidas nos cenários de falha transacional | **Corrigido (teste)** | Senhas válidas, exceções específicas e asserção de injeção; suíte de integração passou |
| I17 | `tests/integration/test_p04_integrity_outbox_admin.py:519` | Propagar código de saída de `pytest.main` | **Corrigido (teste)** | `raise SystemExit(pytest.main([...]))` |
| I18 | `tests/security/test_full_system_audit_p0_5.py:158` | Teste deve exigir classificação corrigida da conta | **Corrigido (teste)** | Asserções atualizadas para regra de sistema/`is_privileged_account`; backend 1020 passed |
| I19 | `tests/security/test_full_system_audit_p0_5.py:200` | Exercitar runner com schema 40 | **Corrigido (teste)** | Teste chama `run_one_down`/valida bloqueio de versão futura; passou |
| I20 | `tests/security/test_full_system_audit_p0_5.py:221` | Substituir placeholders por verificação de efeitos | **Corrigido (teste)** | Testes reescritos com efeitos reais de política/`leave`/downgrade; passaram |
| I21 | `api/v1/runtime.py:506` | Singleflight preservado enquanto verificação síncrona continua | **Corrigido** | `_readiness_inflight` limpo só no callback de conclusão; `test_release01_readiness_singleflight_lasts_until_sync_check_finishes` |
| I22 | `open_notebook/availability.py:90` | Devolver slot em cancelamento/timeout antes de iniciar | **Corrigido** | `submit_bounded` com liberação once via callback; `test_release01_run_bounded_returns_slot_on_timeout_and_cancellation_before_start` |
| I23 | `open_notebook/backup/service.py:49` | Preservar canonicalização de manifestos históricos | **Corrigido** | Canonicalização versionada v1/v2; `test_release01_historical_manifest_canonicalization_and_invalid_rejection` |
| I24 | `open_notebook/database/maintenance.py:638` | Incluir quiesce na decisão transacional de reconciliação | **Corrigido** | Validação de `backup_lock` ativa dentro da transação; teste com `_backup_quiesce_active` neutralizado ainda bloqueia |
| I25 | `open_notebook/processing/queue.py:282` | Preservar suporte ao schema 38 nos gates | **Corrigido** | `_runtime_authority_sql` sintetiza autoridade sem runtime em schema 38; `test_release01_schema38_queue_gates_work_without_runtime_row` em Memory/RocksDB |
| I26 | `scripts/restore:237` | Preparar campos operacionais ao restaurar schema 38 | **Corrigido** | `PREP_SCHEMA_SQL` + backfill; execução real Docker em schema 38 sem runtime e schema 30 passou |

### 3.2 Achados de Arquitetura (4)

| ID | Apontamento | Classificação / Status | Evidência |
|---|---|---|---|
| ARQ-01 | `POST /admin/audit/chain-verify` bloqueado durante manutenção | **Corrigido** | `_MAINTENANCE_SAFE_PATHS` + `test_release01_audit_chain_verify_allowed_during_maintenance_with_permission`; mutações gerais continuam `503` |
| ARQ-02 | Restore precisa preservar marco anterior à recriação destrutiva | **Corrigido** | Alto-marca persistente com reserva/confirmação em `scripts/restore`; execuções reais após falha avançaram epoch/revisão monotonicamente (sem regressão) |
| ARQ-03 | CLI de reconciliação não vinculada à restauração inspecionada | **Corrigido** | `--expected-epoch`/`--expected-operation-revision` obrigatórios ao reconciliar IDs e validados na transação; testes unitários/integrados rejeitam inspeção obsoleta |
| ARQ-04 | Frontend promove `valid=true, persisted=false` a evidência durável | **Corrigido** | `admin/audit/page.tsx` distingue não persistido; teste de render (24 passed no arquivo; 724 passed suíte) |

### 3.3 Adicionais (6)

| ID | Apontamento | Classificação / Status | Evidência / Encaminhamento |
|---|---|---|---|
| ADD-01 | `scripts/backup` iniciar renovação antes da confirmação SQL (Unverified) | **Backlog R01-B04** | Achado não confirmado; validação real do backup passou com TTL 30s/renovação 2s e recheck final; monitorar em bases grandes |
| ADD-02 | `scripts/restore` rejeitar resposta ausente/inválida ao ler identidade do destino | **Corrigido** | Parsers jq fail-closed distinguem `[[]]` explícito (zero) de resposta ausente/malformada; restore real validado |
| ADD-03 | `scripts/restore` exigir confirmação da nova identidade antes de aceitar restore | **Corrigido** | Parser estruturado da transação + releitura pós-restore e comparação com candidato/snapshot/destino; restore real `epoch 8→9`/`rev 10→11` |
| ADD-04 | Acessibilidade: `role="alert"` em atualizações rotineiras | **Backlog R01-B01** | Cosmético/não bloqueante; migrar para região persistente `role="status"`/`aria-live="polite"` |
| ADD-05 | i18n dos novos indicadores administrativos | **Backlog R01-B02** | Cosmético/não bloqueante; usar `useTranslation`/`t()` |
| ADD-06 | Linha vazia/duplicata truncada de `DEC-069` em `docs/DECISIONS.md` | **Backlog R01-B03** | Formatação histórica; remover linhas 88–89 sem alterar decisões |

**Contagem:** 32 corrigidos (26 inline + 4 arquitetura + 2 adicionais) · 4 em backlog não bloqueante · 0 bloqueantes em aberto.

## 4. Testes e Validações Executados

| Validação | Comando / Escopo | Resultado |
|---|---|---|
| Ruff (escopo CI) | `uv run ruff check open_notebook/... api/... tests/security ...` | **PASS** — `All checks passed!` |
| Mypy (escopo CI) | `uv run python -m mypy open_notebook/... api/...` | **PASS** — `75 source files` sem erros |
| Backend não-E2E | `uv run pytest --ignore=tests/e2e --ignore=tests/integration -q` | **PASS** — `1020 passed`, 1 warning de dependência (`135,63s`) |
| Suíte de segurança | `uv run pytest tests/security/ -q` | **PASS** — `206 passed`, 1 warning (`96,31s`) |
| Regressões novas unitárias | `tests/security/test_release_01_fix.py` | **PASS** — 8 testes (incluído no total acima) |
| Integração real Memory (`:18000`) | `BUCKETOWS_REQUIRE_INTEGRATION=1 pytest tests/integration/ -q` | **PASS** — `41 passed, 2 skipped` (`179,42s`) |
| Integração real RocksDB (`:18001`) | `INT_SURREAL_PORT=18001 SURREAL_STORAGE_ENGINE=rocksdb ... pytest tests/integration/ -q` | **PASS** — `41 passed, 2 skipped` (`189,11s`) |
| Novo teste persistente de upload | `...::test_release01_upload_admission_rejection_compensates_persistent_document` em Memory e RocksDB | **PASS** — `1 passed` em cada engine (`6,20s`/`6,43s`) |
| Stress concorrente Memory | `BUCKETOWS_RUN_STRESS=1 ... test_surrealdb_concurrency_stress.py -q` | **PASS** — `2 passed` (`80,06s`) |
| Stress concorrente RocksDB | `... INT_SURREAL_PORT=18001 ... test_surrealdb_concurrency_stress.py -q` | **PASS** — `2 passed` (`50,50s`) |
| Frontend `tsc` | `npx tsc --noEmit` | **PASS** |
| Frontend testes | `npm run test` (59 arquivos) + direcionado `pages.render.test.tsx` | **PASS** — `724 passed`; direcionado `24 passed` |
| Frontend lint | `npm run lint` | **PASS** — `0 errors`, `81 warnings` preexistentes |
| Frontend build | `npm run build` | **PASS** — 32 páginas geradas |
| Docs | `python scripts/validate_docs.py`; `pytest tests/test_docs_integrity.py` | **PASS** — `53 documentos`; `2 passed` |
| Compose/workflows | `python scripts/validate_compose.py` | **PASS** — `16 arquivos Compose e 2 workflows` |
| Schema Coolify/setup | `python scripts/coolify/validate.py`; `python scripts/setup/cli.py validate` | **PASS** — `69` variáveis gerenciáveis/`17` fixas/alias sincronizadas |
| Varredura de segredos | Regex sobre arquivos alterados/novos (chaves privadas, AWS, GitHub, Slack, tokens genéricos) | **OK** — somente fixtures sintéticos de testes existentes (`int_root_password_change`, tokens de gate); nenhum segredo real/novo |
| `git diff --check` | Alterações locais | **OK** (apenas avisos CRLF→LF do Git para arquivos Windows) |

### 4.1 Validação real Docker de Backup/Restore (containers descartáveis)

- Imagem construída de `docker/backup.Dockerfile` (SurrealDB v2.7.0 + Restic + jq + scripts atuais).
- **Backup real:** stub HTTP autenticado de quiesce respondeu `holder=relfix-backup-holder`/`fencing_token=42`; `scripts/backup` exportou o banco, reconciliou `file_object` vazio (sem falso erro de parser), gerou manifesto com `consistent=true`, `quiesce_coordinated=true`, `quiesce_verified=true`, `quiesce_fencing_token=42`, `restic_snapshot_confirmed=true`, `integrity_verified=true`, `restore_epoch=8`, `operation_revision=10`, e `scripts/verify-backup` retornou sucesso.
- **Restore sucessivo real:** o snapshot gerado acima foi restaurado pela imagem reconstruída em `relfix_dst38`, resultando em `restore_epoch=9` e `operation_revision=11`, com manutenção obrigatória (`restore_validation_required`).
- **Retomada após falha:** tentativas anteriores falharam após reserva do marco/commit da transação; as retomadas avançaram monotonicamente o alto-marca persistente (epochs 6→7→8→9; revisões coerentes) sem regressão de identidade.
- **Legado schema 38 sem `system_state:runtime`:** fixture própria (migrations 1–38, linha runtime removida, dump + vault + Restic) restaurada em destino limpo resultou em `restore_epoch=2`, `operation_revision=1`, `system_state:maintenance=maintenance` e `reason=restore_validation_required`.
- **Legado schema 30:** fixture com migrations 1–30 restaurada em destino limpo resultou em `restore_epoch=2`, `operation_revision=1`, `maintenance=maintenance`/`restore_validation_required`.
- **Cobertura adicional:** restore para schema 38/30 com `system_state:runtime` ausente confirma criação/backfill operacional, parser estruturado das respostas SurrealDB e pós-leitura de identidade/manutenção.

## 5. Limitações e Itens Fora de Escopo

- `git push`, PR remoto, comentários/resolução de threads, execução remota do CodeRabbit, merge, deploy e qualquer ação em produção/segredos/volumes reais **não foram executados**.
- CI remota no GitHub Actions e E2E Coolify completo (Ollama/Whisper/ClamAV) não foram executados nesta estação; o teste E2E de writers foi corrigido e a prova real de backup/restore foi feita em containers descartáveis com stub autenticado de quiesce (R01-B07).
- Itens não bloqueantes residuais em `docs/audits/RELEASE-01-FIX-BACKLOG.md` (R01-B01..B07).
- A duplicata/linha vazia de `DEC-069` em `docs/DECISIONS.md` foi deliberadamente mantida nesta etapa para não ampliar escopo documental e está registrada em R01-B03.

## 6. Veredito e Encaminhamento

**`RELEASE-01-FIX CONCLUÍDA — APTA PARA PUBLICAÇÃO CONTROLADA`**

Os defeitos bloqueantes confirmados dos Grupos A–F foram corrigidos, as regressões relevantes foram adicionadas/reescritas e passaram em execuções reais Memory/RocksDB, stress, frontend, validadores e prova Docker de backup/restore. A publicação permanece sob ação manual do proprietário (revisão do diff/commits locais, `git push`, PR/merge e deploy) com os itens não bloqueantes do backlog e as limitações acima explicitamente aceitos.
