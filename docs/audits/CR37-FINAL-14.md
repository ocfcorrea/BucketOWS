# CR37-FINAL-14 — Encerramento direcionado do protocolo RAG, backup e cobertura de regressões (`PR #37`)

> **Veredito:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(todos os 9 achados obrigatórios `F14-01..F14-09`, os 6 achados da Rodada 1 e os 2 achados `minor` da Rodada 2 do CodeRabbit CLI local, bem como a consulta completa e remediação **Snyk CLI `v1.1310.0`** — eliminando `13` CVEs Python `Critical`/`High`/`Medium` corrigíveis sem salto major, adicionando guarda dupla `python/PT` no router HTTP e mitigação defensiva `CVE-2026-151520` no `apiClient` do frontend — validados sobre `b545c51`, com `0` falhas em segurança, Python completo, frontend, SurrealDB `v2.7.0` `memory`/`rocksdb` e E2E Coolify, e stress concorrente validado integralmente sobre `b186cbe` — revalidado integralmente posteriormente na etapa `CR37-FINAL-15`; bloqueio exclusivo de merge/release mantido pela dependência externa **`pillow 13.0.0 / CVE-2026-137940`** em `pip-audit` estrito `exit 1`, além das pendências externas sem `fixedIn` reportadas pelo Snyk e das pendências resolvidas em [`CR37-FINAL-15.md`](./CR37-FINAL-15.md))*.
> **Não apto para merge na `main` nem publicação em produção enquanto `pip-audit` permanecer reprovado.**
>
> **Data:** 2026-12-27  
> **Repositório / PR:** `ocfcorrea/BucketOWS` · PR `#37` (`OPEN`, `mergeStateStatus=BLOCKED`)  
> **Branch local:** `fix/release-stabilization` (base `origin/main` `48ed2e639c64424bdefba9d8b7205fdbbde6b919`)  
> **HEAD inicial (local e remoto):** `c262eeb04ee395b9df02502191e0a0d67c6e4f08` (`0` atrás / `0` à frente de `origin/fix/release-stabilization`)  
> **HEAD funcional/testes validado:** `b545c51cfa2d1767f1387347ba78e3631a176b37` (`b545c51`, inclui `CR37-FINAL-14` `b186cbe` + incremento de auditoria/remediação Snyk `82722c2` e `b545c51`, sem `git push`)  
> **Revisão remota analisada:** `PRR_kwDOWTXOdc8AAAABhIlDeg` (`2026-12-27T01:48:21Z`; `42` review threads no total: `32` resolvidas, `10` abertas)  
> **Schema vigente:** `40` (`0` migrations criadas ou alteradas) · **SurrealDB validado:** `v2.7.0` (`memory` e `rocksdb`)  
> **Política aplicada:** `LOCAL-QUALITY-GATE-01` (CodeRabbit CLI local `v1.20261221.1` + **Snyk CLI `v1.1310.0`**)

---

## 1. Resumo executivo

A revisão remota `PRR_kwDOWTXOdc8AAAABhIlDeg` sobre `CR37-FINAL-13` (`c262eeb`) abriu cinco comentários inline, um nitpick e quatro comentários adicionais (`F14-01` a `F14-09`), além de exigir a reavaliação técnica das threads históricas ainda abertas (`5062240174` sobre drenagem de backup e `5051049334` sobre ausência de timeout no transporte WebSocket `BlockingWsSurrealConnection._send`).

Todos os problemas funcionais (`F14-01`, `F14-02`, `F14-03`) foram reproduzidos antes da edição contra SurrealDB `v2.7.0` real sobre o HEAD inalterado `c262eeb`, corrigidos estruturalmente sem alterar o schema `40` nem dependências, acompanhados do endurecimento determinístico dos testes (`F14-04` com prova controlada de mutação e `F14-05` com perda real de resposta após commit da adoção) e da regularização documental (`F14-06..F14-09`). Em seguida, o conjunto passou por **2 rodadas de revisão local independente** no **CodeRabbit CLI `v1.20261221.1`** (`--agent --base-commit c262eeb04ee395b9df02502191e0a0d67c6e4f08`):

- **Rodada 1 (`5m46s`, `17` arquivos revisados):** `6` achados (`1 major`, `5 minor` — `CR-R1-01..CR-R1-06`), todos analisados contra o código, confirmados `VALID` e tratados em `87577b2` (offload de `/api/v1/internal/backup/renew` com `include_inflight=false` nas renovações periódicas e timeout delimitado; cálculo da nova expiração no relógio do servidor dentro da transação preservando prazo mais distante do heartbeat; verificação do retorno `RETURN BEFORE` no `DELETE` de encerramento; captura de exceções de threads nos testes; bloqueio de revivificação de claims expirados no heartbeat; preservação do arquivo determinístico de trava OS entre tentativas do mesmo documento).
- **Rodada 2 (`3m47s`, `6` arquivos revisados):** **`0 critical`, `0 major`, apenas `2 minor`** (`CR-R2-01` parsing resiliente de `BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS` dentro do `try` e `CR-R2-02` comprovação explícita da thread do executor e retorno antes do término da consulta lenta no teste de event loop), ambos corrigidos cirurgicamente e commitados em `b186cbe`. O limite máximo de `2` rodadas de `LOCAL-QUALITY-GATE-01` foi respeitado sem 3ª rodada.

Sobre a árvore final de código (`b186cbe`), toda a matriz obrigatória passou com **`0` falhas**: Git/segredos, `uv lock --check`, integridade documental, YAML estrito, schemas declarativos (`69+17`), `16/16` configurações Compose oficiais, Ruff, Mypy (`75` arquivos CI + `4` arquivos de teste), suíte de segurança (`325 passed, 2 skipped`), suíte Python completa não-E2E/não-integração (`1139 passed, 2 skipped`), SurrealDB `v2.7.0` `memory` (`112 passed` + stress `4 passed`), `rocksdb` (`112 passed` + stress `4 passed`) e E2E Coolify da release (`1 passed`, `0` containers/volumes residuais). O bloqueio externo de merge/release permanece inalterado: **`pillow 13.0.0 / CVE-2026-137940`** (`pip-audit` estrito `exit 1` no host e em container Linux limpo; PyPI `2026-12-27` mantém `latest = 13.0.0`, `13.1.0` indisponível).

---

## 2. Baseline, escopo e caminhos protegidos

- **Repositório:** `ocfcorrea/BucketOWS` · PR `#37` · branch `fix/release-stabilization`.
- **Base `origin/main`:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`.
- **HEAD inicial (local e remoto `origin/fix/release-stabilization`):** `c262eeb04ee395b9df02502191e0a0d67c6e4f08` (`0` atrás / `0` à frente).
- **Schema vigente:** `40` (`0` migrations criadas ou alteradas).
- **Caminhos protegidos preservados:** `.github/workflows/*`, `open_notebook/database/migrations/*` e `deploy/*` permaneceram intactos (`0` alterações). Na fase principal `CR37-FINAL-14` (`c262eeb..b186cbe`), `pyproject.toml`, `uv.lock`, `docker/*` e `frontend/*` também permaneceram intactos; na solicitação complementar expressa do mantenedor para consulta e remediação **Snyk** (`a7766dd..b545c51`, Seção 8), foram atualizados cirurgicamente os pisos de segurança em `pyproject.toml`/`uv.lock`, `docker/egress.Dockerfile`, `docker/transcriber.Dockerfile` e a mitigação defensiva em `frontend/src/lib/api/client.ts` (com validação integral do frontend, Python, SurrealDB e E2E Coolify).
- **Restrições cumpridas:** nenhum `git push`, `merge`, `rebase`, alteração/comentário/resolução remota na PR `#37`, deploy, acesso ao `OWS-SERVER-03`/Coolify de produção, `--ignore-vuln` ou versionamento de arquivos de agentes (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai-local/`).

---

## 3. Matriz de rastreabilidade dos achados (`F14-01` a `F14-09`)

| ID | Origem / Severidade original | Arquivo(s) afetado(s) | Causa raiz | Impacto | Evidência (reprodução / inspeção) | Correção realizada | Teste(s) de regressão | Classificação |
|---|---|---|---|---|---|---|---|---|
| **F14-01** | CodeRabbit PR `#37` · Thread `[38]` (`5063942830`) · `Minor` | [open_notebook/vault/library.py](../../open_notebook/vault/library.py) | `record_pending_rag_cleanup()` executava `UPSERT` incondicional para `state='rag_index_pending_cleanup'`, limpando `owner` e `finished_at` mesmo quando outro executor detinha `rag_index_cleaning` vigente. | Perda de autoridade/fencing do executor ativo e desaparecimento da operação na drenagem de backup (`rag_index_cleaning` caía de `1` para `0`). | `REPRO_F14_01` em SurrealDB `v2.7.0` sobre `c262eeb`: `ops_before=1`, `ops_after=0`, `state_after=rag_index_pending_cleanup`, `owner_after=None`. | Transação atômica em `record_pending_rag_cleanup(..., expected_owner, rec_key_override)` diferenciando 4 casos: (a) terceiro com claim ativo preserva `state`/`owner`/`finished_at`/`version` e registra apenas `last_error`; (b) próprio titular (`expected_owner == owner`) retorna de modo seguro a `rag_index_pending_cleanup`; (c) claim expirado retorna a pendente; (d) ausência/pendente atualiza/cria obrigação idempotentemente. Equivalente aplicado no modo `backend=None`. Fix SurrealQL `!$is_same_owner` em `97fff89`. | `test_f14_01_in_memory_record_pending_preserves_active_owner_and_reverts_own_failure` · `test_f14_01_surreal_record_pending_rag_preserves_active_claim_and_reverts_owner` (Memory + RocksDB) | **`VALID` -> `FIXED`** |
| **F14-02** | CodeRabbit PR `#37` · Thread `[40]` (`5063942840`) · `Minor` | [open_notebook/database/state_store.py](../../open_notebook/database/state_store.py), [open_notebook/vault/storage.py](../../open_notebook/vault/storage.py), [open_notebook/rag/engine.py](../../open_notebook/rag/engine.py), [open_notebook/vault/library.py](../../open_notebook/vault/library.py), [api/v1/library_router.py](../../api/v1/library_router.py), [api/v1/runtime.py](../../api/v1/runtime.py), [api/v1/admin_router.py](../../api/v1/admin_router.py), [open_notebook/backup/service.py](../../open_notebook/backup/service.py), [scripts/backup](../../scripts/backup) | (1) Heartbeat RAG disputava `SurrealBackend._lock` com o próprio `DELETE` de `extracted_chunk`; (2) `DELETE` monolítico sem paginação/fencing por lote; (3) drenagem liberava backup por mera expiração de `finished_at` no DB mesmo com executor ainda vivo; (4) `purge_document` e `library_router.py` executavam mutações RAG fora do protocolo coordenado. | Heartbeat travava durante exclusões longas (`0` renovações), operações vivas podiam sumir da drenagem ao vencer TTL e `extracted_chunk` podia ser removido durante `backup_lock:singleton` ativo. | `REPRO_F14_02A_LOCK_CONTENTION`: `renewals_during_1.3s_lock_hold=0`; `REPRO_F14_02B_UNCOORDINATED_DIRECT_RAG`: `chunks_before=1 -> chunks_after_during_quiesce=0`. | Protocolo unificado nos 5 caminhos RAG de purge (Seção 5): conexão independente via `SurrealBackend.open_independent_backend()` com retry em erro transitório e detecção de `authority_lost` (sem reviver claims expirados, `CR-R1-05`); exclusão paginada `delete_where(..., batch_size=200, before_batch, claim_guard)` com guarda atômica `RAG_CLAIM_AUTHORITY_LOST` e cálculo de expiração no servidor (`CR-R1-02`); prova de liveness por trava OS (`VaultStorage.is_operation_lock_held`) + contador intra-processo `_inflight_physical_ops` consultados na drenagem da API, `BackupService` e `scripts/backup` (via `/api/v1/internal/backup/renew`). | `test_f14_02_in_memory_post_purge_rag_respects_quiesce_and_drains` · `test_f14_02_heartbeat_monitor_assert_healthy_enforces_authority_and_deadline` · `test_f14_r1_01_backup_renew_offloads_inflight_and_respects_include_flag` · `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths` (Memory + RocksDB) | **`VALID` -> `FIXED`** *(dependência de socket timeout isolada em `5051049334`)* |
| **F14-03** | CodeRabbit PR `#37` · Thread `[39]` (`5063942835`) · `Minor` | [open_notebook/vault/library.py](../../open_notebook/vault/library.py), [api/v1/library_router.py](../../api/v1/library_router.py) | `_close_rag_cleanup_claim` / `reconcile_document_rag_cleanup` engolia erro no `DELETE` do marcador `rag_index_cleaning` (ou ignorava `DELETE` vazio) e devolvia `reconciliation_cleared=True`. | Falso positivo operacional ao operador/API reportando obrigação encerrada enquanto o registro permanecia em `system_state`. | `REPRO_F14_03` em SurrealDB `v2.7.0` sobre `c262eeb`: `returned_reconciliation_cleared=True`, `row_still_in_db=True`, `row_state=rag_index_cleaning`. | `_close_rag_cleanup_claim` verifica retorno de `DELETE ... RETURN BEFORE` (`CR-R1-03`); em exceção ou retorno vazio, executa sonda read-only `get_by_id` diferenciando `closed`, `closed_confirmed_by_probe`, `pending_recovery` (`reconciliation_cleared=False, obligation_recoverable=True`) e `indeterminate` (`reconciliation_cleared=False, obligation_recoverable=True`). Rota `POST /documents/{id}/rag-cleanup` propaga os campos e adapta `message`. | `test_f14_03_rag_cleanup_differentiates_closed_probe_pending_and_indeterminate` · `test_f14_03_surreal_rag_claim_closure_before_delete_and_lost_response_after_commit` (Memory + RocksDB) | **`VALID` -> `FIXED`** |
| **F14-04** | CodeRabbit PR `#37` · Thread `[41]` (`5063942842`) · `Major` | [tests/security/test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py) | Checkpoint do teste `F13-01` pausava dentro de `_gated_del`, quando `key` já havia sido avaliado; upload concorrente ocorria tarde demais e não detectava reintrodução da leitura desprotegida de `storage_key` após saída de `_file_ref_lock`. | Regressão crítica de exclusão do original recém-gravado passaria despercebida no teste. | Inspeção de `test_cr37_final_13.py:120` + prova controlada de mutação sobre `library.py:5350`. | Criado `_LockExitUploadHook` envolvendo `_file_ref_lock.__exit__` imediatamente após o claim (`quarantine_status == 'deleting'`) e antes da possível leitura desprotegida de `storage_key`, desarmando-se antes de disparar o upload concorrente, tanto em `reconcile_pending_file_unlinks` quanto em `cleanup_pending_unlinks`. Validado com mutação controlada (`MUTATED_EXIT=1` -> `RESTORED_EXIT=0`). | `test_f13_01_in_memory_reconcile_and_cleanup_capture_immutable_storage_key` | **`VALID` -> `FIXED`** |
| **F14-05** | CodeRabbit PR `#37` · Nitpick (`PRR_kwDOWTXOdc8AAAABhIlDeg`) · `Trivial` | [tests/integration/test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py) | Cenário 6 de `test_f13_02_prepared_original_lifecycle_and_all_failure_modes` criava apenas marcador sintético pós-upload sem injetar queda real de resposta após commit da transação de adoção. | Não exercitava a fronteira real de perda de resposta pós-commit da adoção no SurrealDB. | Inspeção de `test_cr37_final_13_integration.py:406-439`. | Preservado o cenário sintético (`6A`) e adicionado cenário independente (`6B`) que confirma a transação real de adoção no SurrealDB, lança `ConnectionError` antes de retornar ao chamador, verifica preservação do original físico/SHA-256, ausência de referências duplicadas (`ref_count == 1`) e comportamento correto após reconciliação e retry autorizado. | `test_f13_02_prepared_original_lifecycle_and_all_failure_modes` (Memory + RocksDB) | **`VALID` -> `FIXED`** |
| **F14-06** | CodeRabbit PR `#37` · Thread `[37]` (`5063942825`) · `Minor` | [docs/audits/CR37-FINAL-13.md](./CR37-FINAL-13.md) | Quatro nomes dos testes de integração estavam divergentes dos identificadores reais em `test_cr37_final_13_integration.py`. | Impedia localização e execução direcionada (`pytest -k`) dos testes documentados. | Comparação direta com AST de `tests/integration/test_cr37_final_13_integration.py`. | Corrigidos todos os 4 nomes na matriz (linhas 65–67, 71) e na Seção 9 (linhas 152–155) para os identificadores exatos verificados por AST. | Inspeção AST + `scripts/validate_docs.py` + `tests/test_docs_integrity.py` | **`VALID` -> `FIXED`** |
| **F14-07** | CodeRabbit PR `#37` · Additional Comment (`PRR_kwDOWTXOdc8AAAABhIlDeg`) · `Minor` | [docs/audits/CR37-FINAL-13.md](./CR37-FINAL-13.md), [CHANGELOG.md](../../CHANGELOG.md), [docs/audits/RELEASE-STABILIZATION.md](./RELEASE-STABILIZATION.md), [docs/audits/CR37-FINAL-12.md](./CR37-FINAL-12.md), `.ai-local/status/STATUS.md` | Descrição misturava o limite quantitativo estrito de itens com o orçamento temporal cooperativo (`DEFAULT_RECONCILE_MAX_SECONDS=5.0`). | Sugeria interrupção preemptiva de chamada já em andamento em vez de verificação cooperativa entre etapas/itens. | Inspeção direta dos 5 documentos e `commands/bucketows_worker.py`. | Distinguido explicitamente o limite quantitativo estrito (`<= DEFAULT_RECONCILE_BATCH_SIZE`) do orçamento temporal cooperativo verificado entre etapas e itens em todos os documentos pertinentes. | `scripts/validate_docs.py` + `tests/test_docs_integrity.py` | **`VALID` -> `FIXED`** |
| **F14-08** | CodeRabbit PR `#37` · Additional Comment (`PRR_kwDOWTXOdc8AAAABhIlDeg`) · `Minor` | [docs/audits/CR37-FINAL-13.md](./CR37-FINAL-13.md) | Caracteres pipe sem escape dentro de trechos de código nas linhas 70 e 175 quebravam a renderização das colunas de tabela Markdown. | Deslocamento de células e ocultação do nome do teste de regressão na renderização GitHub. | Inspeção direta das linhas 70 e 175 de `CR37-FINAL-13.md`. | Escapados os pipes como `\|` nas linhas 70 e 175 de `CR37-FINAL-13.md`. | Verificação programática de colunas + `scripts/validate_docs.py` | **`VALID` -> `FIXED`** |
| **F14-09** | CodeRabbit PR `#37` · Additional Comment (`PRR_kwDOWTXOdc8AAAABhIlDeg`) · `Minor` | [docs/audits/CR37-FINAL-13.md](./CR37-FINAL-13.md), [CHANGELOG.md](../../CHANGELOG.md), [docs/audits/CR37-FINAL-12.md](./CR37-FINAL-12.md), `.ai-local/status/STATUS.md` | Relatos documentais de `F13-08` invertiam `'released'` e `'idle'`: `DistributedLeaseLock.release()` grava `'released'` (`state_store.py:1285`) e `_cleanup_released_prepared_lock()` filtra `lock_state = 'released'` (`library.py:1628`), corrigindo o predicado antigo defeituoso que buscava `'idle'`. | Divergência factual entre documentação histórica e código correto em produção. | Inspeção direta em `state_store.py:1285`, `library.py:1628` e `git show bbfc626:open_notebook/vault/library.py`. | Corrigida exclusivamente a documentação nos arquivos afetados, mantendo intacto o código correto (`lock_state = 'released'`). | Inspeção direta + `scripts/validate_docs.py` | **`VALID` -> `FIXED`** |

---

## 4. Reproduções controladas (antes e depois)

### 4.1 Reproduções baseline sobre `c262eeb` (SurrealDB `v2.7.0` real)

Executadas antes de qualquer modificação de código contra container isolado `surrealdb/surrealdb:v2.7.0` (`memory`):

1. **`F14-01` (sobrescrita de claim ativo por terceiro):**
   - **Antes (`c262eeb`):** `REPRO_F14_01: ops_before=1 ops_after=0 state_after=rag_index_pending_cleanup owner_after=None` — chamada de terceiro a `record_pending_rag_cleanup` destruiu o claim `rag_index_cleaning` ativo e zerou a drenagem do backup.
   - **Depois (`b186cbe`):** `test_f14_01_surreal_record_pending_rag_preserves_active_claim_and_reverts_owner` comprova em `memory` e `rocksdb` que terceiro preserva `state='rag_index_cleaning'`, `owner`, `finished_at` e `rag_index_cleaning == 1`, enquanto falha do próprio titular (`expected_owner == owner`) retorna imediatamente a `rag_index_pending_cleanup` (`owner=None`, `finished_at=None`).
2. **`F14-02A` (contenção do heartbeat em `SurrealBackend._lock`):**
   - **Antes (`c262eeb`):** `REPRO_F14_02A_LOCK_CONTENTION: renewals_during_1.3s_lock_hold=0 total_after_release=1` — enquanto `backend._lock` permanecia retido pela exclusão, nenhuma renovação conseguia avançar.
   - **Depois (`b186cbe`):** `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths` retém `backend._lock` por `0,75s` com intervalo `0,15s` e comprova `renewals_while_locked >= 2` e `version >= 3` via conexão independente (`SurrealBackend.open_independent_backend()`).
3. **`F14-02B` (mutação RAG direta fora do protocolo durante backup quiesce):**
   - **Antes (`c262eeb`):** `REPRO_F14_02B_UNCOORDINATED_DIRECT_RAG: chunks_before=1 chunks_after_during_quiesce=0` — `remove_document_index` / exclusão inicial removia `extracted_chunk` mesmo com `backup_lock:singleton` ativo.
   - **Depois (`b186cbe`):** durante `backup_lock:singleton` ativo, `_delete_document_chunks_coordinated` e `execute_post_purge_rag_cleanup` falham fechados com `RagCleanupBlockedError`, mantendo `extracted_chunk` intacto (`== 1`) e enfileirando obrigação durável; se o executor foi admitido antes do quiesce e o lease DB expira enquanto ele permanece vivo, a trava OS + contador in-process mantêm `total >= 1` e bloqueiam `BackupService._verified_quiesce_state()`.
4. **`F14-03` (falso positivo `reconciliation_cleared=True` após falha no `DELETE` do claim):**
   - **Antes (`c262eeb`):** `REPRO_F14_03: returned_reconciliation_cleared=True row_still_in_db=True row_state=rag_index_cleaning`.
   - **Depois (`b186cbe`):** `test_f14_03_surreal_rag_claim_closure_before_delete_and_lost_response_after_commit` comprova `pending_recovery` (`reconciliation_cleared=False`) em falha pré-DELETE e em `DELETE ... RETURN BEFORE` vazio após reversão durante `on_success_audit`, `closed_confirmed_by_probe` (`reconciliation_cleared=True`) em perda de resposta pós-commit real do `DELETE`, e `indeterminate` (`reconciliation_cleared=False`) quando `DELETE` e sonda falham simultaneamente.

### 4.2 Prova controlada de mutação para `F14-04` (`test_f13_01`)

Para demonstrar objetivamente que `test_f13_01_in_memory_reconcile_and_cleanup_capture_immutable_storage_key` agora detecta a regressão exata da thread `[41]`:

- **Mutação temporária controlada:** linha `5350` de `open_notebook/vault/library.py` alterada temporariamente para reler `self.file_objects_by_id[f_id].storage_key` após a saída de `_file_ref_lock`:
  - Resultado: **`MUTATED_EXIT=1`** — `AssertionError: assert ['da/8bd2befb...8ef2f5373452'] == ['da/94e14302...621a67417c7c']` (`1 failed in 10.53s`), capturando exatamente a exclusão indevida da chave nova!
- **Restauração imediata no `finally` (código corrigido):**
  - Resultado: **`RESTORED_EXIT=0`** — `1 passed in 15.62s`, com `git diff open_notebook/vault/library.py` livre de qualquer resíduo da mutação.

---

## 5. Protocolo operacional unificado dos 5 caminhos RAG relacionados ao purge (`F14-02`)

Todos os cinco caminhos de mutação RAG relacionados ao expurgo de documentos passam agora pelo mesmo protocolo coordenado de admissão, autoridade, heartbeat, paginação e drenagem:

| Caminho operacional | Ponto de entrada | Admissão e bloqueio sob quiesce | Execução e fencing por lote | Heartbeat e liveness sob expiração de lease DB | Encerramento e falhas |
|---|---|---|---|---|---|
| **1. Exclusão inicial de `extracted_chunk` no `purge_document`** | `LibraryService._delete_document_chunks_coordinated` ([library.py](../../open_notebook/vault/library.py)) | Transação atômica `_run_coordinated_rag_cleanup_surreal` verifica `backup_lock:singleton` (`RAG_CLEANUP_BLOCKED`) e ausência de claim ativo (`RAG_CLEANUP_IN_PROGRESS`), criando `rag_index_cleaning`. | `SurrealBackend.delete_where(..., batch_size=200, before_batch=hb.assert_healthy, claim_guard=...)` com guarda atômica `RAG_CLAIM_AUTHORITY_LOST` e renovação no relógio do servidor preservando prazo mais distante (`CR-R1-02`). | Conexão independente (`open_independent_backend()`), retry em falhas transitórias, recusa de revivificação de claim expirado (`finished_at > time::now()`, `CR-R1-05`), trava OS determinística em `tmp/prep_locks/` (não removida por `unlink`, `CR-R1-06`) e contador in-process `_inflight_physical_ops`. | `_close_rag_cleanup_claim` valida `DELETE ... RETURN BEFORE` + sonda read-only (`F14-03` / `CR-R1-03`). Em erro/bloqueio, `record_pending_rag_cleanup(..., expected_owner=claim_token)` devolve a pendência sem atropelar terceiro (`F14-01`). |
| **2. Chamadas pós-purge na API (`library_router.py`)** | `LibraryService.execute_post_purge_rag_cleanup` chamada nos 4 fluxos de [api/v1/library_router.py](../../api/v1/library_router.py) | Mesmo `_run_coordinated_rag_cleanup_surreal` (SurrealDB) e mesma barreira de quiesce + `_active_rag_cleanups` + `_inflight_physical_ops` (`backend=None`). | Delega a `IsolatedRAGEngine.remove_document_index(..., batch_size, before_batch, claim_guard)` antes de `_bump_remote_epoch()`. | Mesma conexão independente + trava OS + contador in-process. | Falha/bloqueio enfileira obrigação durável sem sobrescrever titular ativo e retorna `HTTP 500` explícito com flags reais. |
| **3. Reconciliação manual autorizada (`POST /documents/{id}/rag-cleanup`)** | `LibraryService.reconcile_document_rag_cleanup` ([library.py](../../open_notebook/vault/library.py) / [library_router.py](../../api/v1/library_router.py)) | Mesmo `_run_coordinated_rag_cleanup_surreal` com validação de tombstone + `backup_lock:singleton`. | Mesmo `remove_document_index` paginado com `before_batch` + `claim_guard`. | Mesma conexão independente + trava OS + contador in-process. | Auditoria `rag.index.cleanup` antes de `_close_rag_cleanup_claim`; resposta HTTP distingue `closed`, `closed_confirmed_by_probe`, `pending_recovery` e `indeterminate`. |
| **4. Reconciliação periódica pelo worker** | `LibraryService.reconcile_pending_rag_cleanups` ([library.py](../../open_notebook/vault/library.py) / [bucketows_worker.py](../../commands/bucketows_worker.py)) | Claim transacional exigindo `system_state:maintenance = 'normal'` e ausência de `backup_lock:singleton`, passando `preclaimed_token` e `preclaimed_rec_key` ao mesmo `_run_coordinated_rag_cleanup_surreal`. | Mesmo `remove_document_index` paginado com `before_batch` + `claim_guard`. | Mesma conexão independente + trava OS + contador in-process. | Isolamento por item (`R2-01`) + `_close_rag_cleanup_claim` + atualização de cursor rotativo. |
| **5. Registro de falhas, remoção de marcadores e drenagem de backup** | `record_pending_rag_cleanup`, `clear_pending_rag_cleanup`, `_close_rag_cleanup_claim`, `count_inflight_vault_physical_ops`, `BackupService._verified_quiesce_state`, `scripts/backup` | `record_pending_rag_cleanup` protege claims ativos de terceiros (`F14-01`); `clear_pending_rag_cleanup` nunca remove `rag_index_cleaning`. | N/A (coordenação e drenagem). | Drenagem em `runtime.py` sonda `expired_rag_keys` e `expired_prep_keys` com `VaultStorage.is_operation_lock_held()` e inclui `local_inflight_ops`; `scripts/backup` valida `inflight_vault_ops.total == 0` via `/api/v1/internal/backup/renew` antes do snapshot (e envia `include_inflight=false` no heartbeat periódico pós-drenagem). | Backup nunca é liberado apenas por expiração do lease DB enquanto o executor continua vivo. |

---

## 6. Reavaliação das pendências históricas (Seção 5)

### 6.1 Thread `[35]` (`PRRT_kwDOWTXOdc7JKTSg`, comentário `5062240174` — drenagem de backup)

- **Classificação:** **`VALID` -> `FIXED` (invariantes reconfirmados na implementação vigente, não apenas por `outdated=True`).**
- **Verificação contra o código vigente (`b186cbe`):**
  1. **Unlinks físicos e publicações preparadas:** `file_object_deleting`, `physical_unlink_inflight` (`system_state:phys_unlink_<ctok>`), `replaced_original_deleting`, `prepared_original_deleting`, `prepared_original_publishing` (`prepared_original_active` com `lease_until > time::now()`) e `rag_index_cleaning` são todos verificados atomicamente na admissão contra `backup_lock:singleton` e contados nos 3 pontos de drenagem (`api/v1/runtime.py`, `open_notebook/backup/service.py` e `scripts/backup`).
  2. **Proteção além da simples expiração de TTL no DB (`F14-02` + errata histórica `CR37-FINAL-15`):** na árvore `b186cbe`/`b545c51`, `api/v1/runtime.py` e `open_notebook/backup/service.py` sondavam a trava OS via `VaultStorage.is_operation_lock_held(key)` para registros expirados de `rag_index_cleaning`, `prepared_original_active` (lease expirado) e `prepared_original_deleting`, somando `local_inflight_ops`; naquela revisão específica (`b545c51`), `physical_unlink_inflight`, `replaced_original_deleting` e `prepared_original_pending_unlink` ainda não mantinham/eram sondados por trava OS quando expiravam em processo remoto (`[42]`/`[43]`), lacuna integralmente corrigida em `CR37-FINAL-15` (`F15-01` e `F15-02`). Como `bucketows-backup` não monta `vault/tmp`, `scripts/backup` confirma `inflight_vault_ops.total == 0` via `/api/v1/internal/backup/renew` antes de liberar o export/tar.
  3. **Revalidação pós-consulta e protocolo RAG unificado:** `get_consistent_backup_readiness` revalida `backup_lock:singleton` (holder, `owner_token`, `fencing_token`) após todas as consultas, e todos os 5 caminhos RAG de purge obedecem à barreira de quiesce. Coberto por `test_f13_03_backup_quiesce_drain_admission_gate_and_restore` e `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths` em `memory` e `rocksdb`.

### 6.2 Thread `[23]` (`PRRT_kwDOWTXOdc7IwotZ`, comentário `5051049334` — timeout do transporte WebSocket SurrealDB, reavaliada em conjunto com `F14-02` e `CR-R1-01`)

- **Classificação:** **`DEFERRED` — dependência arquitetural transversal submetida à decisão do mantenedor.**
- **O que foi resolvido em `F14-02` e `CR-R1-01` sem alteração transversal de transporte:**
  - Eliminada a contenção de `SurrealBackend._lock` entre exclusão RAG e heartbeat (conexão independente `open_independent_backend()`).
  - Exclusões `extracted_chunk` quebradas em lotes paginados (`LIMIT 200`) com verificação `before_batch` + guarda atômica no servidor `RAG_CLAIM_AUTHORITY_LOST` por lote.
  - Em `/api/v1/internal/backup/renew` (`api/v1/admin_router.py`), o heartbeat periódico de `scripts/backup` passou a enviar `include_inflight=false` (eliminando a consulta extra durante `tar`/`restic`), e a consulta opcional `count_inflight_vault_physical_ops` foi protegida em `asyncio.wait_for(asyncio.to_thread(...), timeout=...)` de modo que essa consulta de operações em andamento retorna fail-closed (`{"total": -1}`) sem travar o event loop (`[45]`: em `b545c51`, `renew_backup_quiesce_lease` nas linhas `2282-2289` ainda não possuía timeout de transporte nem `wait_for`, pendência de risco residual eliminada posteriormente em `CR37-FINAL-15` via `F15-05B`).
- **Dependência arquitetural remanescente (`5051049334`):**
  - Em `surrealdb==1.0.8`, `BlockingWsSurrealConnection._send` (`surrealdb/connections/blocking_ws.py`) continua executando `self.socket.recv()` de forma síncrona sem timeout de socket.
  - Se o transporte TCP para o SurrealDB sofrer *blackhole* silencioso (sem `FIN`/`RST`) **no meio de um único lote paginado** ou **durante `count_inflight_vault_physical_ops` / `process_one_job` / reconciliação do worker**, aquela thread específica permanece bloqueada em `socket.recv()` até o keepalive TCP do SO ou `SIGKILL`.
  - Uma correção segura não pode apenas injetar `socket.settimeout` sem contrato transversal: exige definir timeout de conexão/leitura/escrita no `SurrealBackend`, fechar e descartar obrigatoriamente qualquer socket após timeout para evitar dessincronização CBOR/RPC, tratar timeout em mutações como resultado indeterminado (`SurrealTransportTimeoutError`, sem retry cego em transações não idempotentes) e validar contra proxy TCP blackhole em `memory` e `rocksdb`.
  - **Decisão solicitada ao mantenedor:** aprovar (ou postergar para ciclo pós-merge) a introdução de camada transversal de timeout/descarte de socket no `SurrealBackend` (`open_notebook/database/state_store.py`), conforme desenho técnico detalhado em [CR37-FINAL-13.md](./CR37-FINAL-13.md) (Seção 13.3).

### 6.3 Demais threads históricas abertas (`OUTDATED`)

- **Threads `[10]` (`5027145421`), `[13]` (`5031568255`) e `[15]` (`5031568283`):** reconfirmadas **`ALREADY_FIXED`** sem regressão nas suítes completas executadas sobre `b186cbe`.

---

## 7. Revisões locais independentes — CodeRabbit CLI (`LOCAL-QUALITY-GATE-01`)

- **Ferramenta / Versão / Autenticação:** CodeRabbit CLI `v1.20261221.1` (`C:\Users\ocfco\AppData\Local\Programs\coderabbit\coderabbit.exe`), `auth status --agent` confirmado `authenticated: true`.
- **Escopo revisado:** `--agent --base-commit c262eeb04ee395b9df02502191e0a0d67c6e4f08` (apenas arquivos rastreados do escopo `CR37-FINAL-14`; verificação prévia confirmou `SECRET_SCAN_HITS: []` e zero arquivos de agentes).
- **Observação operacional:** avisos não bloqueantes de telemetria `PostHogFetchNetworkError (ENOTFOUND us.i.posthog.com)` apareceram em stderr; ambas as revisões concluíram normalmente com `status: review_completed` e `exit 0`.

### 7.1 Rodada 1 (`exit 0`, duração `5m46s`, `17` arquivos revisados, sobre `6c9f790`)

Total: **`6` achados** (`0 critical`, **`1 major`**, **`5 minor`**):

| ID | Severidade original | Arquivo:linha | Resumo do achado | Classificação | Causa / Correção realizada (`87577b2`) e teste |
|---|---|---|---|---|---|
| **CR-R1-01** | `major` | [api/v1/admin_router.py](../../api/v1/admin_router.py):2293 (+ [scripts/backup](../../scripts/backup):158) | `backup_quiesce_renew` (`async def`) chamava `rt.count_inflight_vault_physical_ops()` de forma síncrona no event loop; sem timeout em `socket.recv()`, uma conexão muda travaria o event loop e a thread. | **`VALID` -> `FIXED` (consulta `inflight_vault_ops` com `wait_for`) + `DEFERRED` (socket timeout `5051049334` e timeout em `renew_backup_quiesce_lease`)** | Adicionado `include_inflight: bool = Query(default=True)` (heartbeat periódico de `scripts/backup` envia `include_inflight=false`); `renew_backup_quiesce_lease` e `count_inflight_vault_physical_ops` movidos para `asyncio.to_thread`, com `asyncio.wait_for(..., timeout=...)` restringido à consulta `count_inflight_vault_physical_ops` retornando fail-closed `{"total": -1}`. Em `b545c51`, `renew_backup_quiesce_lease` (`2282-2289`) e o bloqueio de socket na thread nativa permaneciam vinculados à decisão transversal `5051049334` (resolvida posteriormente em `CR37-FINAL-15`). Coberto por `test_f14_r1_01_backup_renew_offloads_inflight_and_respects_include_flag`. |
| **CR-R1-02** | `minor` | [open_notebook/database/state_store.py](../../open_notebook/database/state_store.py):893-895 | `claim_next_exp` era calculado no cliente antes de `run_transaction()` adquirir `_lock`, podendo sobrescrever prazo mais recente gravado pelo heartbeat independente por um prazo antigo/vencido. | **`VALID` -> `FIXED`** | Calculado `LET $candidate_exp = time::now() + {lease_secs}s;` dentro da transação no servidor com `IF finished_at > $candidate_exp THEN finished_at ELSE $candidate_exp END`. Coberto em `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths` (Memory + RocksDB). |
| **CR-R1-03** | `minor` | [open_notebook/vault/library.py](../../open_notebook/vault/library.py):7537-7541 | `_close_rag_cleanup_claim` não inspecionava o resultado de `DELETE ... RETURN BEFORE`; se o claim tivesse mudado de estado/dono durante `on_success_audit`, retornava vazio sem exceção e reportava `reconciliation_cleared=True`. | **`VALID` -> `FIXED`** | Verificado `if deleted_rows:` antes de retornar `closed`; quando vazio, executa a mesma sonda read-only `get_by_id` (`closed_confirmed_by_probe` / `pending_recovery` / `indeterminate`). Coberto em `test_f14_03_rag_cleanup_differentiates_closed_probe_pending_and_indeterminate` e `test_f14_03_surreal_rag_claim_closure_before_delete_and_lost_response_after_commit`. |
| **CR-R1-04** | `minor` | [tests/security/test_cr37_final_14.py](../../tests/security/test_cr37_final_14.py):169-172 | Exceções lançadas na thread `t_op` geravam apenas `PytestUnhandledThreadExceptionWarning` sem reprovar o teste. | **`VALID` -> `FIXED`** | Captura explícita de exceções em `op_errors`/`drain_errors` (`test_cr37_final_14.py`) e `worker_errors`/`live_errors` (`test_cr37_final_14_integration.py`) com `assert not ...` após `join()`. |
| **CR-R1-05** | `minor` | [open_notebook/vault/library.py](../../open_notebook/vault/library.py):7719 | `_renew_rag_claim` não filtrava `finished_at != NONE AND finished_at > time::now()`, podendo reviver um claim já expirado após suspensão do executor. | **`VALID` -> `FIXED`** | Adicionado filtro `AND finished_at != NONE AND finished_at > time::now()` e cálculo monotônico no relógio do servidor em `_renew_rag_claim`. Coberto em `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths` (Memory + RocksDB). |
| **CR-R1-06** | `minor` | [open_notebook/vault/library.py](../../open_notebook/vault/library.py):7799 | `cleanup_prepared_write_lock(rec_key)` fazia `unlink()` do arquivo de trava determinístico/reutilizável por documento após o `unlock`, abrindo corrida POSIX `flock` entre tentativas concorrentes do mesmo documento. | **`VALID` -> `FIXED`** | Removida a chamada `cleanup_prepared_write_lock(rec_key)` para a chave reutilizável `rec_key`, preservando o mesmo inode entre tentativas sem causar falso positivo em `is_operation_lock_held(rec_key)`. Coberto em `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths`. |

### 7.2 Rodada 2 (`exit 0`, duração `3m47s`, `6` arquivos revisados, sobre `87577b2`)

Total: **`2` achados** (**`0 critical`, `0 major`, `2 minor`** — todos os 6 pontos da Rodada 1 confirmados sem regressão):

| ID | Severidade original | Arquivo:linha | Resumo do achado | Classificação | Correção realizada (`b186cbe`) e teste |
|---|---|---|---|---|---|
| **CR-R2-01** | `minor` | [api/v1/admin_router.py](../../api/v1/admin_router.py):2302 | Conversão `float(os.environ.get("BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS", "10.0"))` estava fora do bloco `try`, lançando `ValueError` em valor vazio/inválido após renovar a lease. | **`VALID` -> `FIXED`** | Conversão e checagem `math.isfinite(inflight_timeout) and inflight_timeout > 0` movidas para dentro do `try`, retornando fallback fail-closed `{"total": -1}` junto aos dados da lease renovada. Coberto em `test_f14_r1_01_backup_renew_offloads_inflight_and_respects_include_flag`. |
| **CR-R2-02** | `minor` | [tests/security/test_cr37_final_14.py](../../tests/security/test_cr37_final_14.py):449-450 | Asserções originais em `_slow_inflight` podiam aceitar execução síncrona bloqueante caso `to_thread` falhasse após a chamada. | **`VALID` -> `FIXED`** | Registrados `event_loop_tid` vs. `worker_tids[0]` (`!=`), `returned_while_slow_still_running is True` e `elapsed < 1.0`, além do cenário de variável de ambiente inválida. |

- **Conformidade de teto:** política `LOCAL-QUALITY-GATE-01` limita a no máximo `2` rodadas por etapa; nenhuma 3ª rodada foi executada.

---

## 8. Consulta e remediação Snyk (`Snyk CLI v1.1310.0`)

Atendendo à solicitação explícita do mantenedor ao final de `CR37-FINAL-14`, foi executada uma auditoria completa com o **Snyk CLI `v1.1310.0`** (`C:\Users\ocfco\AppData\Local\snyk-ls\snyk-win.exe`, autenticado como `ocf.correa`, `whoami exit 0`, sem exposição de tokens ou segredos) cobrindo `Snyk Code`, `Snyk Open Source` (Python e Frontend) e `Snyk IaC`.

### 8.1 Snyk Open Source Python (`.venv` congelado — `209` pacotes resolvidos)

- **Baseline antes da remediação (sobre `a7766dd`):** **`23` vulnerabilidades únicas** (`1 critical`, `6 high`, `14 medium`, `2 low`).
- **Pós-remediação (sobre `82722c2` / `b545c51`):** **`10` vulnerabilidades únicas** (**`0 critical`**, `2 high`, `6 medium`, `2 low`) — **redução de 100% em `CRITICAL` (`1 -> 0`) e eliminação de todos os `13` CVEs `Critical`/`High`/`Medium` com correção upstream disponível sem salto major**, preservando exatamente os `243` pacotes do lockfile (`uv lock --check` `exit 0`).
- **Nota de compatibilidade descoberta e corrigida nos testes:** o upgrade `fastapi 0.136.3 -> 0.168.5` passou a encapsular sub-routers de `include_router()` em `fastapi.routing._IncludedRouter`. A suíte completa Python detectou a quebra em `/api/v1/admin/security/routes-inventory` e nos testes de inventário de rotas, corrigida em `b545c51` com `iter_registered_routes()` em [api/bucketows_app.py](../../api/bucketows_app.py) e [api/v1/admin_router.py](../../api/v1/admin_router.py).

| ID Snyk | Severidade | Pacote / Versão inicial | CVE / GHSA | `fixedIn` | Classificação | Tratamento aplicado (`82722c2` / `b545c51`) |
|---|---|---|---|---|---|---|
| `SNYK-PYTHON-PIP-22744915` | `critical` (`9.3`) | `pip 26.2` | `CVE-2026-133949` | `26.2.2` | **`VALID` -> `FIXED`** | Atualizado para `pip 26.3.1` (`pyproject.toml`, `uv.lock`) e `--upgrade "pip>=26.2.2"` em [docker/egress.Dockerfile](../../docker/egress.Dockerfile) e [docker/transcriber.Dockerfile](../../docker/transcriber.Dockerfile). |
| `SNYK-PYTHON-FASTAPI-23787148` | `high` | `fastapi 0.136.3` | `GHSA-f56c-v883-vx8r` | `0.163.2` | **`VALID` -> `FIXED`** | Atualizado para `fastapi 0.168.5` (`pyproject.toml`, `uv.lock`, `egress.Dockerfile`, `transcriber.Dockerfile`) + `iter_registered_routes()` (`b545c51`). |
| `SNYK-PYTHON-STARLETTE-24633707` | `high` | `starlette 1.3.1` | `CVE-2026-156195` | `1.11.2` | **`VALID` -> `FIXED`** | Atualizado para `starlette 1.11.2` (`pyproject.toml`, `uv.lock`, `egress.Dockerfile`, `transcriber.Dockerfile`). |
| `SNYK-PYTHON-STARLETTE-24583851` | `high` | `starlette 1.3.1` | `CVE-2026-155725` | `1.11.0` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `starlette 1.11.2`. |
| `SNYK-PYTHON-PYTHONMULTIPART-24526747` | `high` | `python-multipart 0.0.31` | `CVE-2026-154999` | `0.0.36` | **`VALID` -> `FIXED`** | Atualizado para `python-multipart 0.0.37` (`pyproject.toml`, `uv.lock`). |
| `SNYK-PYTHON-STARLETTE-24633453` | `medium` | `starlette 1.3.1` | `CVE-2026-152758` | `1.11.2` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `starlette 1.11.2`. |
| `SNYK-PYTHON-STARLETTE-24633700` | `medium` | `starlette 1.3.1` | `CVE-2026-155940` | `1.11.1` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `starlette 1.11.2`. |
| `SNYK-PYTHON-PYTHONMULTIPART-24528409` | `medium` | `python-multipart 0.0.31` | `CVE-2026-149228` | `0.0.35` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `python-multipart 0.0.37`. |
| `SNYK-PYTHON-PYTHONMULTIPART-24529041` | `medium` | `python-multipart 0.0.31` | `CVE-2026-154331` | `0.0.35` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `python-multipart 0.0.37`. |
| `SNYK-PYTHON-PYDANTIC-22733145` | `medium` | `pydantic 2.12.5` | `CVE-2026-133424` | `2.14.2` | **`VALID` -> `FIXED`** | Atualizado para `pydantic 2.14.4` (`pydantic-core 2.50.5`, `pyproject.toml`, `uv.lock`, `egress.Dockerfile`, `transcriber.Dockerfile`). |
| `SNYK-PYTHON-PYDANTIC-22733125` | `medium` | `pydantic 2.12.5` | `CVE-2026-133428` | `2.14.0` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `pydantic 2.14.4`. |
| `SNYK-PYTHON-PYDANTIC-22733162` | `medium` | `pydantic 2.12.5` | `CVE-2026-133426` | `2.14.0` | **`VALID` -> `FIXED`** | Corrigido pelo upgrade `pydantic 2.14.4`. |
| `SNYK-PYTHON-PYYAML-23352466` | `medium` | `pyyaml 6.0.3` | `CVE-2026-142207` | `6.0.5` | **`VALID` -> `FIXED`** | Atualizado para `pyyaml 6.0.5` (`pyproject.toml`, `uv.lock`). |
| `SNYK-PYTHON-FASTMCPSLIM-24745441` | `low` | `fastmcp-slim 3.4.11` | `CVE-2026-156830` | `4.2.8` | **`DEFERRED`** | Exigiria salto major `fastmcp 3 -> 4` e `mcp 1 -> 2` (removendo 11 pacotes transitivos de `content-core`); o BucketOWS não importa nem expõe `fastmcp`. |
| `SNYK-PYTHON-HTTPX-23352778` / `-23352826` | `high` / `medium` | `httpx 0.28.1` | `CVE-2026-142228` / `-142229` | `[]` | **`BLOCKED_EXTERNAL`** | Sem versão corrigida na base Snyk (`[0,]`); tráfego externo já mediado pelo `EgressPolicyGuard` e limites de tamanho. |
| `SNYK-PYTHON-PDFMINERSIX-24223825` / `-24223826` / `-24633350` / `-24633351` | `high` + `3 medium` | `pdfminer.six 20260107` | `CVE-2026-148942` / `-148941` / `-152863` / `-152864` | `[]` | **`BLOCKED_EXTERNAL`** | Sem versão corrigida no PyPI (`latest = 20260107`, transitivo de `pdfplumber`); extração isolada no worker com limites de tamanho/quarentena. |
| `SNYK-PYTHON-PILLOW-23049969` | `medium` | `pillow 13.0.0` | `CVE-2026-137940` | `[]` | **`BLOCKED_EXTERNAL`** | Mesmo bloqueio externo de `pip-audit` (`pillow 13.1.0` ausente no PyPI). |
| `SNYK-PYTHON-LOGURU-22132235` | `medium` | `loguru 0.7.3` | `CVE-2026-120217` | `[]` | **`BLOCKED_EXTERNAL`** | Sem versão corrigida na base Snyk (`[0,]`). |
| `SNYK-PYTHON-LANGGRAPH-17817813` | `low` | `langgraph 1.2.20` | `CVE-2026-14742` | `[]` | **`BLOCKED_EXTERNAL`** | Sem versão corrigida na base Snyk (`[0,]`). |

### 8.2 Snyk Open Source Frontend (`frontend/package-lock.json`)

- **Achado único:** `SNYK-JS-AXIOS-24427179` (`medium`, CVSS `6.3`, `CVE-2026-151520` / `GHSA-5gxj-9r28-x6r4`) em `axios@1.22.0` (`fixedIn: []`, `isUpgradable: false`). Sonda dedicada com o próprio Snyk CLI contra `axios@1.23.0` confirmou que a base Snyk também marca `1.23.0` como vulnerável (`fixedIn: []`).
- **Exposição e mitigação aplicada (`82722c2`):** o `BucketOWS` usa `axios` no navegador com adaptador XHR padrão e `${apiUrl}/api` (não utiliza o adaptador Fetch com URLs fornecidas por atacante e `maxContentLength`). Ainda assim, aplicou-se a mitigação oficial recomendada pelo Snyk em [frontend/src/lib/api/client.ts](../../frontend/src/lib/api/client.ts): `assertSafeApiRequestUrl()` rejeita esquemas fora de `http:`/`https:` (bloqueando `data:`, `DATA:`, `data://`, `javascript:` e `//` de forma case-insensitive), coberto por [frontend/src/lib/api/client.test.ts](../../frontend/src/lib/api/client.test.ts) (`tsc=0`, `lint=0`, `726 passed`, `build=0`). Classificação do CVE upstream: **`BLOCKED_EXTERNAL`** (mitigação defensiva ativa no cliente; `npm audit --omit=dev` `0` vulnerabilidades).

### 8.3 Snyk Code (SAST) e Snyk IaC

- **Snyk Code (`snyk code test --json`):** `451` resultados no total (`1` `ERROR`/High, `3` `WARNING`/Medium, `447` `NOTE`/Low — sendo `51` em código de produção e `400` `NOTE` em testes/`.ai-local/`).
  - **`ERROR` (`High`) `python/PT` em [api/v1/library_router.py](../../api/v1/library_router.py) (`download_document`):** **`FALSE_POSITIVE` com defesa em profundidade reforçada**. `resolve_document_file` já valida RBAC, integridade SHA-256 e confina o caminho em `originals/` via `VaultStorage.resolve_safe_path()`; o Snyk Code perde o rastreamento ao cruzar `asyncio.to_thread()` e `def _iter_file():`. Mesmo assim, foi adicionada a guarda explícita `_ensure_confined_original_path()` no próprio router HTTP em `download_document` e `stream_document` (verificando não-symlink, `os.path.realpath`, `startswith(allowed_prefix)`, `os.path.commonpath` e `os.path.isfile`, devolvendo `HTTP 403`), coberta por `test_snyk_pt_router_blocks_file_outside_originals_and_symlink` em [tests/security/test_cr37_final_14.py](../../tests/security/test_cr37_final_14.py).
  - **`3 WARNING` (`Medium`):** `javascript/NoHardcodedPasswords` em `frontend/src/components/auth/LoginForm.tsx:189` (`setClientErrors({ password: 'Informe a senha.' })`) e `2x python/NoHardcodedPasswords` em `api/validation_errors.py:38-39` (`_FIELD_LABELS = {"password": "senha", "current_password": "senha atual"}`) -> **`FALSE_POSITIVE`** comprovado (mensagens/rótulos pt-BR de UI, zero segredos).
  - **`47 NOTE` (`Low`) em produção + `400 NOTE` em testes/`.ai-local/`:** `api/v1/auth_router.py:92` (`CSRF_COOKIE_NAME` intencionalmente `httponly=False` no padrão Double-Submit Cookie enquanto `SESSION_COOKIE_NAME` é `httponly=True`), `46 NOTE python/PT` oriundos exclusivamente de variáveis de ambiente de configuração do servidor (`STORAGE_ROOT`, etc.) ou flags de CLI administrativo local (ex.: `--from` tipado como `int` em `maintenance.py`) e fixtures sintéticas de testes -> **`FALSE_POSITIVE`**.
  - Nenhuma regra ou vulnerabilidade foi ocultada ou ignorada em `.snyk`.
- **Snyk IaC (`snyk iac test docker deploy .github/workflows`):** `exit 3` (`SNYK-CLI-0012: Could not find any valid IaC files`), pois o Snyk IaC analisa Terraform/Kubernetes/CloudFormation/ARM/Helm; Dockerfiles, Docker Compose e workflows continuam cobertos pelos gates oficiais (`validate_compose.py`, `16/16 docker compose config --quiet`, Gate A e E2E Coolify).
- **Revisão local CodeRabbit CLI sobre o incremento Snyk (`--base-commit a7766dd9878409ddd16dd109be9f54ca676e7829`):**
  - Sobre `82722c2` (`8` arquivos): `review_completed`, **`0` achados** (`2m08s`, `exit 0`).
  - Sobre `b545c51` (`4` arquivos): `review_completed`, **`0` achados** (`2m46s`, `exit 0`).

### 8.4 Situação real do Semgrep e decisão do mantenedor sobre o SonarQube

Registrado com transparência conforme `AGENTS.md` (política `LOCAL-QUALITY-GATE-01`, Seções 2.1 e 2.3):

- **Semgrep (ferramenta complementar — `BLOCKED_EXTERNAL` / não executado):** mantido na política como ferramenta complementar enquanto a CLI oficial não estiver operacional no ambiente. `Get-Command semgrep` retornou vazio no `PATH` do host Windows; nenhuma dependência adicional foi instalada e nenhuma aprovação presumida foi declarada.
- **SonarQube (removido por decisão do mantenedor em `2026-12-27` — não executado):** a verificação diagnóstica confirmou ausência de autenticação (`sonar.exe v1.14.0`: `Token: Not Set`, `analyze` e `analyze secrets` retornando `exit 1 / Not authenticated`, sem `sonar-project.properties`, `.sonarlint`, `sonar-scanner` ou extensão SonarLint). Por decisão explícita do mantenedor, o SonarQube foi **removido do fluxo obrigatório e complementar de `LOCAL-QUALITY-GATE-01`** no `AGENTS.md` local (não versionado), com diretriz permanente de **não instalar, configurar, autenticar ou executar SonarQube**; não foi executado nesta etapa e nenhuma aprovação falsa ou presumida foi declarada.
- **Política preservada:** CodeRabbit CLI permanece obrigatório (limite máximo de `2` rodadas por etapa), Semgrep permanece complementar enquanto a CLI oficial não estiver operacional, e todos os gates de qualidade, segurança, integração, stress e regressão do projeto permanecem obrigatórios.

---

## 9. Matriz completa de validação final (árvore final `b545c51` + histórico `b186cbe`)

Todas as validações abaixo foram reexecutadas integralmente sobre a árvore final de código **`b545c51cfa2d1767f1387347ba78e3631a176b37`** (`b545c51`, pós-remediação Snyk e compatibilização FastAPI `0.168.5`; as corridas de stress dedicadas e `16x docker compose config` executadas sobre `b186cbe` sem alteração nos módulos de stress ou arquivos Compose também constam discriminadas):

| Validação | Comando / Escopo executado | Ambiente | Árvore / Commit | Exit | Resultado (Pass / Fail / Skip / Warn) | Tempo |
|---|---|---|---|---:|---|---:|
| **Escopo Git, arquivos proibidos e segredos** | Filtro oficial `ci.yml` em `git ls-files` + `git grep` de chaves/tokens | Host Windows (Git) | `b545c51` (+ revalidado pós-docs) | `0` | `FORBIDDEN_COUNT=0`, `SECRETS_COUNT=0` | `0,26s` |
| **Consistência do lockfile** | `uv lock --check` | Host Windows (`uv`) | `b545c51` | `0` | `Resolved 243 packages in 0.82ms` | `0,10s` |
| **Integridade documental** | `uv run python scripts/validate_docs.py` + `uv run pytest tests/test_docs_integrity.py -v -rs` | Host Windows (`uv`) | `b545c51` (+ revalidado pós-docs) | `0` | `53` docs validados + `2 passed` (`0` links quebrados / `0` links locais absolutos) | `2,11s` |
| **YAML estrito e equivalência Compose** | `uv run python scripts/validate_compose.py` | Host Windows (`uv`) | `b545c51` | `0` | `16` Compose + `2` workflows validados | `0,86s` |
| **Schemas declarativos (Setup + Coolify)** | `uv run python scripts/setup/cli.py validate` + `uv run python scripts/coolify/validate.py` | Host Windows (`uv`) | `b545c51` | `0` | Schema canônico sincronizado (`69` configuráveis, `17` fixas/alias) | `1,93s` |
| **Todas as configurações Compose oficiais** | `16x docker compose -f ... config --quiet` (subshell `bash` isolado `ci.yml`) | Host Windows + Docker CLI | `b186cbe` (`deploy/*` inalterado) | `0` | **`COMPOSE_CONFIGS_OK=16`** | `6,94s` |
| **Ruff (escopo oficial CI + integração)** | `uv run ruff check <escopo ci.yml> tests/integration` | Host Windows (`uv`) | `b545c51` | `0` | `All checks passed!` (`0` falhas) | `0,09s` |
| **Mypy (escopo oficial CI)** | `uv run python -m mypy <escopo ci.yml>` | Host Windows (`uv`) | `b545c51` | `0` | `Success: no issues found in 75 source files` | `37,26s` |
| **Mypy (testes `CR37-FINAL-13/14`)** | `uv run python -m mypy tests/security/test_cr37_final_13.py tests/security/test_cr37_final_14.py tests/integration/test_cr37_final_13_integration.py tests/integration/test_cr37_final_14_integration.py` | Host Windows (`uv`) | `b545c51` | `0` | `Success: no issues found in 4 source files` | `14,12s` |
| **Frontend (`tsc`, ESLint, Vitest, Next.js build)** | `npx tsc --noEmit` + `npm run lint` + `npm run test` + `npm run build` em `frontend/` | Host Windows (Node 22) | `82722c2` (`frontend/` inalterado em `b545c51`) | `0` | **`tsc=0`, `lint=0`, `60 files / 726 passed`, `build=0` (`32/32` páginas)** | `131s` |
| **Suíte completa de segurança** | `uv run pytest tests/security/ -v -rs` | Host Windows + Git Bash + `jq-1.7.1` | `b545c51` | `0` | **`326 passed, 0 failed, 2 skipped, 1 warning`** | `155,92s` |
| **Suíte Python completa não-E2E/não-integração** | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -v -rs` | Host Windows + Git Bash + `jq-1.7.1` | `b545c51` | `0` | **`1140 passed, 0 failed, 2 skipped, 1 warning`** | `203,23s` |
| **Integração completa SurrealDB `v2.7.0` (`memory`)** | `db bootstrap` + `db migrate` (`v40`) + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v -rs` | Container isolado `bkt-snyk-memory` | `b545c51` | `0` | **`112 passed, 0 failed, 4 skipped, 7 warnings`** | `434,78s` |
| **Stress concorrente SurrealDB `v2.7.0` (`memory`)** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -v -rs` | Container isolado `bkt-cr37-14-memory` | `b186cbe` | `0` | **`4 passed, 0 failed, 0 skipped, 0 warnings`** | `143,09s` |
| **Integração completa SurrealDB `v2.7.0` (`rocksdb`)** | `db bootstrap` + `db migrate` (`v40`) + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v -rs` | Container `bkt-snyk-rocksdb` (`UID 65532`) + volume `bkt-snyk-rocksdb-vol` | `b545c51` | `0` | **`112 passed, 0 failed, 4 skipped, 7 warnings`** | `413,51s` |
| **Stress concorrente SurrealDB `v2.7.0` (`rocksdb`)** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -v -rs` | Container `bkt-cr37-14-rocksdb` (`UID 65532`) + volume `bkt-cr37-14-rocksdb-vol` | `b186cbe` | `0` | **`4 passed, 0 failed, 0 skipped, 0 warnings`** | `93,93s` |
| **E2E Coolify da release (inclui Dockerfiles atualizados)** | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | Docker Desktop local (stack isolada removida ao término) | `b545c51` | `0` | **`1 passed, 0 failed, 2 deselected`** | `384,74s` |
| **Revisão local CodeRabbit CLI (`CR37-FINAL-14` R1 / R2)** | `coderabbit review --agent --base-commit c262eeb04ee395b9df02502191e0a0d67c6e4f08` | CodeRabbit CLI `v1.20261221.1` | `6c9f790` / `87577b2` | `0` | R1: `6` (`1 major`, `5 minor`) -> `87577b2`; R2: `2 minor` -> `b186cbe` | `346s` / `227s` |
| **Revisão local CodeRabbit CLI (incremento Snyk)** | `coderabbit review --agent --base-commit a7766dd9878409ddd16dd109be9f54ca676e7829` | CodeRabbit CLI `v1.20261221.1` | `82722c2` / `b545c51` | `0` | **`0` achados** em ambas (`8` + `4` arquivos revisados) | `128s` / `166s` |
| **Snyk CLI (`Code` + `OSS Python` + `OSS Frontend` + `IaC`)** | `snyk code test`, `snyk test` (`.venv` + `frontend/package-lock.json`), `snyk iac test` | Snyk CLI `v1.1310.0` (`ocf.correa`) | `82722c2` / `b545c51` | `1` / `3` | Python OSS: **`23 -> 10` únicos (`0 critical`, `13` CVEs corrigidos)**; Frontend OSS: `1 medium` (`axios`, `fixedIn: []`, mitigado); Snyk Code: `1 ERROR` `FALSE_POSITIVE` com guarda dupla + `3 WARNING` `FALSE_POSITIVE`; IaC: `exit 3` (sem arquivos IaC) | `53s` |
| **`pip-audit` estrito (host Windows)** | `uv export --frozen --no-emit-project --no-hashes` -> `uvx pip-audit -r ... --no-deps --disable-pip` | Host Windows (`uvx`) | `b545c51` | **`1`** | **`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`** (`Fix Versions` vazio) | `14,29s` |
| **`pip-audit` estrito (container Linux limpo)** | `uv export --frozen --no-emit-project --no-hashes -o reqs_audit.txt && docker run --rm -v "${PWD}/reqs_audit.txt:/tmp/reqs.txt:ro" python:3.12-slim sh -c "pip install --no-cache-dir pip-audit >/dev/null && pip-audit -r /tmp/reqs.txt --no-deps --disable-pip"` | Container Linux isolado (`python:3.12-slim`) | `b545c51` | **`1`** | **`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`** (`Fix Versions` vazio) | `19,25s` |
| **Verificação de resíduos Docker** | `docker ps -a` + `docker volume ls` | Docker Desktop local | pós-testes | `0` | **`containers=0`, `volumes=0`** | < `1s` |

**Notas de transparência (skips, warnings e não executados):**
- **Skips justificados:** os `2` skips em `tests/security/test_cr37_preupgrade_recovery.py:119,142` validam permissões POSIX exclusivas de imagens Linux; os `4` skips na corrida padrão de `tests/integration/` correspondem exatamente aos 4 casos opt-in `BUCKETOWS_RUN_STRESS=1`, executados e aprovados em `memory` e `rocksdb` (`4 passed` em cada).
- **Warnings:** `1` `PydanticDeprecatedSince20` na dependência externa `surreal_commands` e `6` `InsecureSecretWarning` emitidos intencionalmente pelo fixture legado TOTP de 80 bits em `test_cr37_05_runtime_and_cli_login_with_legacy_openbao_mfa`.
- **Validações não executadas e motivos (sem aprovação presumida):** `Semgrep` (ferramenta complementar — CLI oficial indisponível no `PATH` do host) e `SonarQube` (não executado — removido do fluxo obrigatório e complementar de `LOCAL-QUALITY-GATE-01` por decisão do mantenedor em `2026-12-27`, com diretriz de não instalar, configurar, autenticar ou executar).

### 9.1 Inventário exato dos testes de regressão `CR37-FINAL-13` e `CR37-FINAL-14` (verificado por AST)

- **[tests/security/test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py) (`7` testes):**
  - `test_f13_01_in_memory_reconcile_and_cleanup_capture_immutable_storage_key` *(fortalecido em `F14-04` com `_LockExitUploadHook` e prova de mutação)*
  - `test_f13_03_in_memory_quiesce_blocks_new_unlinks_and_drains_inflight`
  - `test_f13_03_scripts_backup_vault_ops_jq_fail_closed`
  - `test_f13_04_purge_rag_failures_no_silent_swallow_audit_and_authorized_retry`
  - `test_r2_01_reconcile_pending_rag_cleanups_isolates_claim_delete_failure`
  - `test_f13_05_and_f13_06_worker_fair_rotation_and_strict_shared_budget`
  - `test_f13_07_inventory_physical_originals_exact_classification_and_linear_scale`
- **[tests/security/test_cr37_final_14.py](../../tests/security/test_cr37_final_14.py) (`6` testes):**
  - `test_f14_01_in_memory_record_pending_preserves_active_owner_and_reverts_own_failure`
  - `test_f14_02_in_memory_post_purge_rag_respects_quiesce_and_drains`
  - `test_f14_03_rag_cleanup_differentiates_closed_probe_pending_and_indeterminate`
  - `test_f14_r1_01_backup_renew_offloads_inflight_and_respects_include_flag`
  - `test_f14_02_heartbeat_monitor_assert_healthy_enforces_authority_and_deadline`
  - `test_snyk_pt_router_blocks_file_outside_originals_and_symlink` *(guarda dupla `python/PT` no router HTTP)*
- **[frontend/src/lib/api/client.test.ts](../../frontend/src/lib/api/client.test.ts) (`2` testes Vitest):**
  - validação de allowlist `http:`/`https:`/relativos e bloqueio case-insensitive de `data:`/`DATA:`/`data://`/`javascript:`/`//` (`CVE-2026-151520` / `SNYK-JS-AXIOS-24427179`).
- **[tests/integration/test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py) (`4` suítes — Memory e RocksDB):**
  - `test_f13_02_prepared_original_lifecycle_and_all_failure_modes` *(ampliado em `F14-05` com Cenário `6B` de perda real de resposta após commit da adoção)*
  - `test_f13_03_backup_quiesce_drain_admission_gate_and_restore`
  - `test_f13_04_rag_cleanup_surreal_restart_and_worker_recovery`
  - `test_f13_08_prepared_lock_cleanup_zero_accumulation_and_reacquire_safety`
- **[tests/integration/test_cr37_final_14_integration.py](../../tests/integration/test_cr37_final_14_integration.py) (`3` suítes — Memory e RocksDB):**
  - `test_f14_01_surreal_record_pending_rag_preserves_active_claim_and_reverts_owner`
  - `test_f14_02_surreal_independent_heartbeat_paginated_fencing_liveness_and_all_paths`
  - `test_f14_03_surreal_rag_claim_closure_before_delete_and_lost_response_after_commit`

---

## 10. Invariantes preservados e riscos residuais

### 10.1 Invariantes preservados

- Negação por padrão (RBAC, tombstones, escopo RAG nunca global, tokens de coordenação interna via headers).
- Schema `40` intacto sem migrations novas ou alteradas.
- Preservação de originais referenciados (`ref_count >= 1`), deduplicação sem duplicatas e proteção de claims ativos contra sobrescrita por terceiros.
- Coordenação atômica com `backup_lock:singleton` nos 5 caminhos de mutação RAG do purge e drenagem fail-closed mesmo sob expiração de TTL no banco enquanto o executor segue vivo.
- Encerramento de claims RAG com confirmação explícita (`closed` / `closed_confirmed_by_probe` / `pending_recovery` / `indeterminate`), nunca falsificando `reconciliation_cleared=True`.
- Preservação do inode da trava OS para chaves determinísticas reutilizáveis `rag_cleanup_<hex>`, eliminando corrida POSIX `flock` + `unlink`.

### 10.2 Riscos residuais e decisões pendentes do mantenedor

1. **P2 / `BLOCKED_EXTERNAL` — `pillow 13.0.0 / CVE-2026-137940`:** bloqueia `pip-audit` (`exit 1`) e impede merge/release até disponibilização oficial de `pillow >= 13.1.0` no PyPI (Seção 11).
2. **P2 / `DEFERRED` — Timeout transversal no transporte WebSocket `BlockingWsSurrealConnection._send` (Thread `[23]` / `5051049334` + `CR-R1-01`):** `F14-02` e `CR-R1-01` eliminaram a contenção de `_lock`, introduziram lotes paginados com fencing no servidor e tiraram `/internal/backup/renew` do event loop com prazo HTTP delimitado; contudo, um *blackhole* TCP silencioso sem `FIN`/`RST` durante um único lote ou consulta síncrona ainda mantém a thread nativa bloqueada em `socket.recv()`. Aguarda decisão explícita do mantenedor para implementação transversal em ciclo dedicado.
3. **P3 — Ausência local da CLI oficial do Semgrep (ferramenta complementar):** pendente de instalação/habilitação autorizada pelo mantenedor caso deseje ativar essa camada complementar (o SonarQube deixou de integrar o escopo por decisão do mantenedor em `2026-12-27`, Seção 8.4).
4. **P3 — Acúmulo de arquivos 0-byte `rag_cleanup_<hex>.lock` em `tmp/prep_locks/`:** por segurança contra corrida POSIX `flock` + `unlink` (`CR-R1-06`), o arquivo de trava determinístico por documento expurgado permanece em `vault/tmp/prep_locks/` (1 byte cada, sem causar falso positivo em `is_operation_lock_held`); eventual compactação offline somente deve ocorrer com o stack em manutenção/parado.
5. **P3 — Limite físico de congelamento total de VM/processo (`SIGSTOP`) e modo não persistente `backend=None`:** preservados nos termos já documentados em [CR37-FINAL-13.md](./CR37-FINAL-13.md).

---

## 11. Situação do bloqueio externo (`pillow`)

- **Pacote / CVE:** `pillow 13.0.0` · `CVE-2026-137940` (`GHSA-rr9w-vmjp-9cg9`).
- **Consulta real ao PyPI em `2026-12-27` (`https://pypi.org/pypi/pillow/json`):**
  - `PILLOW_LATEST: 13.0.0`
  - `PILLOW_13_RELEASES: ['13.0.0']` (`upload=2026-10-16T22:15:24.672561Z`)
  - **`pillow 13.1.0` permanece indisponível no PyPI.**
- **`pip-audit` estrito:** `exit 1` tanto no host Windows (`16,16s`) quanto em container Linux limpo `python:3.12-slim` (`19,78s`) sobre `uv export --frozen`, reportando exclusivamente `pillow 13.0.0 CVE-2026-137940` (`Fix Versions` vazio). Nenhum `--ignore-vuln`, downgrade ou alteração de `pyproject.toml`/`uv.lock`/CI foi aplicado.

---

## 12. Estado técnico vs. estado remoto das 42 threads da PR `#37`

Nenhuma thread foi comentada, alterada ou resolvida remotamente no GitHub por este agente.

| Thread(s) | ID GraphQL / Comentário | Local | Estado remoto no GitHub | Estado técnico após `CR37-FINAL-14` |
|---|---|---|---|---|
| `32` threads anteriores (`[00]–[09]`, `[11]–[12]`, `[14]`, `[16]–[22]`, `[24]–[34]`, `[36]`) | Histórico PR `#37` | Histórico PR `#37` | `RESOLVED` | Preservadas sem alteração. |
| `[10]` | `PRRT_kwDOWTXOdc7H6GQw` (`5027145421`, outdated) | `open_notebook/processing/queue.py` | `OPEN` | **`ALREADY_FIXED`** (reconfirmado). |
| `[13]` | `PRRT_kwDOWTXOdc7IEPSc` (`5031568255`, outdated) | `docs/BACKUP-RESTORE.md` | `OPEN` | **`ALREADY_FIXED`** (reconfirmado). |
| `[15]` | `PRRT_kwDOWTXOdc7IEPSq` (`5031568283`, outdated) | `open_notebook/processing/queue.py` | `OPEN` | **`ALREADY_FIXED`** (reconfirmado). |
| `[23]` | `PRRT_kwDOWTXOdc7IwotZ` (`5051049334`, outdated) | `commands/bucketows_worker.py` | `OPEN` | **`DEFERRED`** (reavaliada com `F14-02` e `CR-R1-01`; decisão arquitetural do mantenedor na Seção 6.2). |
| `[35]` | `PRRT_kwDOWTXOdc7JKTSg` (`5062240174`, outdated) | `open_notebook/vault/library.py` | `OPEN` | **`VALID` -> `FIXED`** (todos os invariantes de drenagem física e RAG reconfirmados na Seção 6.1). |
| `[37]` | `PRRT_kwDOWTXOdc7JOOWm` (`5063942825`, current) | `docs/audits/CR37-FINAL-13.md:155` | `OPEN` | **`VALID` -> `FIXED`** (`F14-06`). |
| `[38]` | `PRRT_kwDOWTXOdc7JOOWn` (`5063942830`, current) | `open_notebook/vault/library.py:7223` | `OPEN` | **`VALID` -> `FIXED`** (`F14-01`). |
| `[39]` | `PRRT_kwDOWTXOdc7JOOWq` (`5063942835`, current) | `open_notebook/vault/library.py:7521` | `OPEN` | **`VALID` -> `FIXED`** (`F14-03` + `CR-R1-03`). |
| `[40]` | `PRRT_kwDOWTXOdc7JOOWu` (`5063942840`, current) | `open_notebook/vault/library.py:7836` | `OPEN` | **`VALID` -> `FIXED`** (`F14-02` + `CR-R1-01`/`CR-R1-02`/`CR-R1-05`/`CR-R1-06`/`CR-R2-01`). |
| `[41]` | `PRRT_kwDOWTXOdc7JOOWv` (`5063942842`, current) | `tests/security/test_cr37_final_13.py:120` | `OPEN` | **`VALID` -> `FIXED`** (`F14-04`, mutação `MUTATED_EXIT=1` / `RESTORED_EXIT=0`). |
| *(corpo da revisão)* | Nitpick `PRR_kwDOWTXOdc8AAAABhIlDeg` | `tests/integration/test_cr37_final_13_integration.py:408-410` | *(comentário geral)* | **`VALID` -> `FIXED`** (`F14-05`, Cenários `6A` + `6B`). |
| *(corpo da revisão)* | Additional Comments `PRR_kwDOWTXOdc8AAAABhIlDeg` (4 itens) | `CR37-FINAL-13.md`, `CHANGELOG.md`, `RELEASE-STABILIZATION.md`, `CR37-FINAL-12.md` | *(comentário geral)* | **`VALID` -> `FIXED`** (`F14-05` doc, `F14-07`, `F14-08`, `F14-09`). |

---

## 13. Commits locais e arquivos modificados (sem push)

- **HEAD inicial:** `c262eeb04ee395b9df02502191e0a0d67c6e4f08`
- **Commits locais de código/testes/ajustes documentais:**
  1. `b79b1ba` — `fix(vault,rag,backup): preserva claims RAG ativos, elimina contencao de heartbeat e confirma encerramento`
  2. `97fff89` — `fix(vault): corrige negacao booleana SurrealQL em record_pending_rag_cleanup`
  3. `fbbf2d3` — `test(stabilization): fortalece F13-01, perda de resposta real e protocolo RAG/backup`
  4. `6c9f790` — `docs(stabilization): corrige nomes de testes, pipes, orcamento cooperativo e estado released`
  5. `87577b2` — `fix(rag,backup): aplica correcoes validadas da 1a rodada local do CodeRabbit`
  6. `b186cbe` — `fix(backup): protege parsing de timeout e fortalece teste de event loop (rodada 2 CodeRabbit)`
  7. `a7766dd` — `docs(stabilization): registra fechamento e matriz CR37-FINAL-14`
  8. `82722c2` — `fix(security): remedia CVEs Python reportados pelo Snyk, defesa PT no router e mitigacao Axios`
  9. `b545c51` — `fix(api): compatibiliza inventario de rotas com FastAPI 0.168.5`
  10. `4bcaa4d` — `docs(stabilization): inclui consulta e remediacao Snyk no relatorio CR37-FINAL-14`
  11. *(commit documental final desta entrega)* — `docs(stabilization): registra decisao do mantenedor sobre SonarQube em CR37-FINAL-14`
- **Arquivos modificados / criados no ciclo (`27` arquivos rastreados no total):**
  - Código backend/Docker: `api/bucketows_app.py`, `api/v1/admin_router.py`, `api/v1/library_router.py`, `api/v1/runtime.py`, `open_notebook/backup/service.py`, `open_notebook/database/state_store.py`, `open_notebook/rag/engine.py`, `open_notebook/vault/library.py`, `open_notebook/vault/storage.py`, `scripts/backup`, `pyproject.toml`, `uv.lock`, `docker/egress.Dockerfile`, `docker/transcriber.Dockerfile`.
  - Frontend: `frontend/src/lib/api/client.ts`, `frontend/src/lib/api/client.test.ts` *(novo)*.
  - Testes backend: `tests/security/test_cr37_final_13.py`, `tests/security/test_cr37_final_14.py` *(novo)*, `tests/security/test_external_providers_and_legacy_audit.py`, `tests/security/test_stab24_security_boundaries.py`, `tests/integration/test_cr37_final_13_integration.py`, `tests/integration/test_cr37_final_14_integration.py` *(novo)*.
  - Documentação: `CHANGELOG.md`, `docs/audits/CR37-FINAL-12.md`, `docs/audits/CR37-FINAL-13.md`, `docs/audits/CR37-FINAL-14.md` *(novo)*, `docs/audits/RELEASE-STABILIZATION.md`.

---

## 14. Veredito final fundamentado

**Veredito:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`**

- **Aprovado tecnicamente no código, segurança e testes:** todos os 9 achados da revisão remota (`F14-01..F14-09`), todos os apontamentos acionáveis das rodadas locais do CodeRabbit CLI (`CR-R1-01..CR-R1-06`, `CR-R2-01..CR-R2-02` e `0` achados sobre `82722c2`/`b545c51`), os `13` CVEs Python `Critical`/`High`/`Medium` corrigíveis reportados pelo **Snyk CLI `v1.1310.0`** (reduzindo de `23` para `10` únicos e **`0 critical`**), a defesa dupla `python/PT` no router HTTP, a mitigação defensiva `CVE-2026-151520` no frontend e os invariantes históricos da thread `5062240174` (exceto a errata de `physical_unlink_inflight`/`replaced_original_deleting` tratada em `CR37-FINAL-15`) foram validados em `b545c51` para segurança (`326 passed`), Python não-E2E/não-integração (`1140 passed`), frontend (`tsc=0`, `lint=0`, `726 passed`, `build=0`), SurrealDB `v2.7.0` `memory` (`112 passed`), `rocksdb` (`112 passed`) e E2E Coolify (`1 passed` incluindo os Dockerfiles atualizados), com as **`4` testes aprovados de stress concorrente por engine** (`1` corrida dedicada em `memory` e `1` em `rocksdb`) validadas explicitamente sobre **`b186cbe`** (e revalidadas sobre a árvore final em [`CR37-FINAL-15.md`](./CR37-FINAL-15.md)), sem alterações de schema e com `0` resíduos Docker.
- **Bloqueado para merge na `main` e publicação em produção:** exclusivamente pela vulnerabilidade externa **`pillow 13.0.0 / CVE-2026-137940`** (`pip-audit` estrito `exit 1`; `pillow 13.1.0` indisponível no PyPI em `2026-12-27`), além das dependências externas sem `fixedIn` reportadas pelo Snyk (`httpx`, `pdfminer.six`, `loguru`, `langgraph`, `axios`) e da decisão pendente do mantenedor quanto ao timeout transversal de transporte WebSocket (`5051049334`) e eventual salto major `fastmcp 3 -> 4`.
- **Publicação controlada:** permanece exclusivamente sob ação manual do mantenedor (`git push` não executado por este agente conforme `AGENTS.md` #7 / `GIT-POLICY.md`).
