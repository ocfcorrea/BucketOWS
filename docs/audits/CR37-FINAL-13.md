# CR37-FINAL-13 — Integridade do Vault, coordenação operacional e revisão local independente (`PR #37`)

> **Nota histórica (`2026-12-27`):** esta etapa foi qualificada e sucedida por **[CR37-FINAL-14.md](./CR37-FINAL-14.md)** (encerramento direcionado do protocolo RAG, backup, cobertura de regressões e correções documentais sobre `b186cbe`, mantendo o bloqueio externo exclusivo `pillow 13.0.0 / CVE-2026-137940`).
>
> **Veredito histórico da etapa:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(todos os 8 achados obrigatórios `F13-01..F13-08`, os 9 achados da Rodada 1 e os 2 achados `minor` da Rodada 2 do CodeRabbit CLI corrigidos e validados sobre a árvore final `251668f`, com `0` regressões em Memory, RocksDB e E2E Coolify; bloqueio exclusivo de merge/release mantido pela dependência externa **`pillow 13.0.0 / CVE-2026-137940`** em `pip-audit` estrito `exit 1`, além das decisões arquiteturais pendentes do mantenedor)*.
> **Não apto para merge na `main` nem publicação em produção enquanto `pip-audit` permanecer reprovado.**
>
> **Data:** 2026-12-26  
> **Repositório / PR:** `ocfcorrea/BucketOWS` · PR `#37` (`OPEN`, `mergeStateStatus=BLOCKED`)  
> **Branch local:** `fix/release-stabilization` (base `origin/main` `48ed2e639c64424bdefba9d8b7205fdbbde6b919`)  
> **HEAD inicial (local e remoto):** `bbfc6263889a634ee4b0ea3fcf64df6c1c83313a` (`0` atrás / `0` à frente de `origin/fix/release-stabilization`)  
> **HEAD funcional/testes validado:** `251668f582fa6d455b5a278b15ce67f6cea5b1fe` (`251668f`, `9` commits locais, sem `git push`)  
> **Schema vigente:** `40` (`0` migrations criadas ou alteradas) · **SurrealDB validado:** `v2.7.0` (`memory` e `rocksdb`)  
> **Política aplicada:** `LOCAL-QUALITY-GATE-01` (CodeRabbit CLI local em modo agente — `2` rodadas concluídas, teto atingido)

---

## 1. Resumo executivo

A revisão remota `PRR_kwDOWTXOdc8AAAABhGjxoA` (`2026-12-26T18:47:28Z`) na PR `#37` sobre o fechamento `CR37-FINAL-12` (`bbfc626`) abriu oito achados técnicos (`F13-01` a `F13-08`) envolvendo concorrência no ciclo de vida de arquivos físicos do Vault, coordenação entre exclusões/publicações físicas e backup quiesce, tratamento de falhas do índice RAG no `purge`, justiça e limite compartilhado de reconciliações no worker, complexidade quadrática no inventário `dry-run` e limpeza de registros de travas `prep_*` liberadas.

Todos os oito achados foram confirmados por inspeção e reprodução controlada sobre o HEAD inicial inalterado `bbfc626` antes de qualquer edição funcional, corrigidos de forma estrutural sem alterar o schema `40` nem adicionar dependências, cobertos por testes determinísticos de regressão (unitários e de integração real em SurrealDB `v2.7.0` `memory` e `rocksdb`), e submetidos à revisão local independente pelo **CodeRabbit CLI v1.20261221.1** (`--agent --base-commit bbfc6263889a634ee4b0ea3fcf64df6c1c83313a`) em duas rodadas:

- **Rodada 1 (`5m49s`, 10 arquivos revisados):** `9` achados (`3 major`, `6 minor`), todos validados como `VALID` e corrigidos integralmente no commit `ad70781` (incluindo rastreamento independente `system_state:phys_unlink_<ctok>` sob substituição concorrente, thread daemon `_physical_op_heartbeat` para manter leases vivos durante syscalls C bloqueantes, coordenação atômica da limpeza RAG com `backup_lock:singleton`, revalidação pós-consulta do quiesce, `PurgeAuditError` para não reportar `physical_deleted=False` em falha pós-unlink de auditoria, limpeza de arquivos locais `tmp/prep_locks/*.lock` e endurecimento dos testes de complexidade e falha simultânea).
- **Rodada 2 (`7m41s`, 7 arquivos revisados):** **`0 critical`, `0 major`, apenas `2 minor`** (`R2-01` isolamento de falha transitória no `DELETE` do claim RAG em lote e `R2-02` alinhamento da mensagem de erro HTTP 500 quando `rag_reconciliation_queued` for `False`), ambos corrigidos e testados no commit `251668f`. O teto obrigatório de `2` rodadas da política `LOCAL-QUALITY-GATE-01` foi rigorosamente respeitado (nenhuma 3ª rodada executada).

Sobre a árvore final de código (`251668f`), toda a matriz obrigatória passou integralmente com **`0` falhas**: Ruff, Mypy (`75` arquivos oficiais + `2` novos testes), `uv lock --check`, integridade documental, YAML estrito, schemas declarativos (`69+17`), `16/16` configurações Compose oficiais, suíte de segurança (`320 passed, 2 skipped`), suíte Python não-E2E/não-integração (`1134 passed, 2 skipped`), integração SurrealDB `v2.7.0` `memory` (`109 passed`) + stress (`4 passed`), `rocksdb` (`109 passed`) + stress (`4 passed`) e E2E Coolify da release (`1 passed`). O único bloqueio remanescente de merge/release continua sendo externo: **`pillow 13.0.0 / CVE-2026-137940`** (`pip-audit` estrito `exit 1` tanto no host quanto em container Linux limpo; `pillow 13.1.0` segue ausente do PyPI em `2026-12-26`).

---

## 2. Baseline e escopo

- **Repositório:** `ocfcorrea/BucketOWS` · PR `#37` · branch `fix/release-stabilization`.
- **Base `origin/main`:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`.
- **HEAD inicial confirmado (local e remoto `origin/fix/release-stabilization`):** `bbfc6263889a634ee4b0ea3fcf64df6c1c83313a` (`0` divergência).
- **Schema vigente:** `40` (`open_notebook/database/migrations/*` intacto).
- **SurrealDB validado:** `v2.7.0` (`memory` e `rocksdb` em containers Docker isolados locais).
- **Escopo estritamente respeitado:**
  - Nenhuma execução de `git push`, `merge`, `rebase`, alteração remota da PR `#37`, publicação de comentário remoto, resolução remota de threads, deploy ou acesso ao servidor `OWS-SERVER-03`/Coolify de produção.
  - Nenhuma alteração em `pyproject.toml`, `uv.lock`, `.github/workflows/*`, `open_notebook/database/migrations/*`, `deploy/*` ou `frontend/*`.
  - Nenhum arquivo de instruções de agentes (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai-local/`) ou segredo rastreado no Git.
  - Preflight `LOCAL-QUALITY-GATE-01` concluído com ajuste de `--base` vs `--base-commit` no `AGENTS.md` local (não versionado).

---

## 3. Estado inicial da PR

Consulta somente leitura via GraphQL na PR `#37` antes de qualquer edição confirmou exatamente a baseline esperada:

- **Última revisão remota do CodeRabbit:** ID `PRR_kwDOWTXOdc8AAAABhGjxoA`, timestamp `2026-12-26T18:47:28Z`, estado `COMMENTED`.
- **Contagem de threads na PR `#37`:** **37 review threads** no total:
  - **`26` `RESOLVED`** (incluindo as threads `[27]`, `[28]` e `[29]` da `CR37-FINAL-12`).
  - **`11` `OPEN`**:
    - `3` threads antigas `OUTDATED` (`[10]` `5027145421`, `[13]` `5031568255`, `[15]` `5031568283`) -> reconfirmadas `ALREADY_FIXED`.
    - `1` thread arquitetural aberta (`[23]` `5051049334`, `commands/bucketows_worker.py:562`) -> transporte WebSocket síncrono SurrealDB sem timeout por requisição -> reproduzida e documentada como `DEFERRED` com proposta arquitetural fundamentada.
    - `7` threads inline novas da revisão `PRR_kwDOWTXOdc8AAAABhGjxoA` (`[30]`..`[36]`, correspondentes a `F13-01`..`F13-07`) + `1` comentário adicional fora de diff no corpo da mesma revisão (`F13-08`, limpeza de travas `prep_*` em `open_notebook/vault/library.py:1497`).

---

## 4. Matriz de rastreabilidade dos oito achados

Todos os campos obrigatórios exigidos pela seção 2.2 do `AGENTS.md` (ferramenta de origem, severidade, arquivo afetado, causa raiz, impacto, evidência, correção realizada e teste de regressão aplicável):

| ID | Origem / Comentário | Severidade original | Classificação | Arquivo(s) afetado(s) | Causa raiz | Impacto | Evidência (reprodução em `bbfc626`) | Correção realizada | Teste de regressão |
|---|---|---|---|---|---|---|---|---|---|
| **F13-01** | CodeRabbit PR `#37` (`5062240168`, Thread `[34]`) | `major` | **`VALID` -> `FIXED`** | [open_notebook/vault/library.py](../../open_notebook/vault/library.py) | Em `backend=None`, `cleanup_pending_unlinks` e `reconcile_pending_file_unlinks` capturavam o objeto mutável `cand` (`StoredFileMetadata`), liberavam `_file_ref_lock` e só então liam `cand.storage_key` para executar o `unlink`. | Upload concorrente re-aprovando/substituindo `cand.storage_key` no mesmo objeto fazia o reconciliador excluir o **novo** original válido e limpar o objeto atualizado. | Reproduzido deterministicamente em `bbfc626`: novo original apagado durante upload concorrente (`new_file_exists=False`). | Captura imutável da tupla `(cand.id, cand.sha256, cand.storage_key, claim_token)` dentro de `_file_ref_lock`; `unlink` opera exclusivamente sobre a `claimed_key` capturada; finalização/reversão valida identidade (`id`, `storage_key`, `delete_claim_token`) antes de remover ou reverter (`109726a`). | `test_f13_01_in_memory_reconcile_and_cleanup_capture_immutable_storage_key` em [test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py) |
| **F13-02** | CodeRabbit PR `#37` (`5062240162`, Thread `[33]`) | `minor` (elevado a integridade física) | **`VALID` -> `FIXED`** | [open_notebook/vault/library.py](../../open_notebook/vault/library.py), [open_notebook/vault/storage.py](../../open_notebook/vault/storage.py) | `_create_prepared_original` persistia `prep_orig_*` e gravava bytes sem coordenação mútua com o reconciliador na fase de publicação física; após expiração do lease, o reconciliador removia a obrigação vendo destino ausente e o produtor atrasado retomava a cópia criando um arquivo sem obrigação durável. | Criação de arquivo físico órfão em `originals/` sem metadado nem responsabilidade recuperável após suspensão/atraso do produtor. | Reproduzido em SurrealDB `v2.7.0` em `bbfc626`: após reconciliação da obrigação expirada, produtor atrasado retomou gravação e gerou original órfão não rastreado (`untracked_orphans=1`). | Protocolo de publicação coordenada sob trava distribuída `prep_<key>` + lock OS local `tmp/prep_locks/<key>.lock`, estado explícito `prepared_original_publishing` (com renovação via thread daemon `_physical_op_heartbeat` e validação de `backup_lock:singleton`), gravação em `.part` + validação de autoridade no SurrealDB **antes** do `os.replace` atômico, confirmação pós-publicação fail-closed e limpeza controlada de artefatos parciais em perda de autoridade (`67206b3`, `ad70781`). | `test_f13_02_prepared_original_lifecycle_and_all_failure_modes` (cenários 1–9 incluindo 6A/6B e 7A/7B) em [test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py) |
| **F13-03** | CodeRabbit PR `#37` (`5062240174`, Thread `[35]`) | `minor` (elevado a consistência de backup) | **`VALID` -> `FIXED`** | [open_notebook/vault/library.py](../../open_notebook/vault/library.py), [api/v1/runtime.py](../../api/v1/runtime.py), [api/v1/admin_router.py](../../api/v1/admin_router.py), [open_notebook/backup/service.py](../../open_notebook/backup/service.py), [scripts/backup](../../scripts/backup) | As guardas de manutenção/quiesce protegiam o claim no banco, mas o `unlink` físico (e publicação física / limpeza RAG) prosseguia fora da transação sem que a drenagem do backup aguardasse essas operações físicas já admitidas. | Backup podia adquirir quiesce, constatar `0` jobs `running` e iniciar snapshot Restic de `originals/` concorrentemente com um `unlink`/publicação física ainda em voo. | Reproduzido em `bbfc626`: durante `unlink` admitido pausado em disco, `get_consistent_backup_readiness` retornava `drained=True` e `scripts/backup` iniciava cópia. | Drenagem unificada em `api/v1/runtime.py`, `open_notebook/backup/service.py` e `scripts/backup` (SQL + filtro `jq` fail-closed) contabilizando os 6 contadores de operações físicas ativas (`file_object_deleting`, `physical_unlink_inflight` via `system_state:phys_unlink_<ctok>`, `replaced_original_deleting`, `prepared_original_deleting`, `prepared_original_publishing`, `rag_index_cleaning`), manutenção de liveness por `_physical_op_heartbeat`, revalidação do quiesce pós-consulta e suporte em memória via `_inflight_physical_ops` (`97aa143`, `ad70781`). | `test_f13_03_in_memory_quiesce_blocks_new_unlinks_and_drains_inflight`, `test_f13_03_scripts_backup_vault_ops_jq_fail_closed` ([test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py)) e `test_f13_03_backup_quiesce_drain_admission_gate_and_restore` ([test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py)) |
| **F13-04** | CodeRabbit PR `#37` (`5062240136`, Thread `[30]`) | `minor` (elevado a retenção/auditoria) | **`VALID` -> `FIXED`** | [api/v1/library_router.py](../../api/v1/library_router.py), [open_notebook/vault/library.py](../../open_notebook/vault/library.py), [commands/bucketows_worker.py](../../commands/bucketows_worker.py) | Em `purge_document` e `api/v1/library_router.py`, exceções ao remover `extracted_chunk` no SurrealDB e exceções secundárias em `rt.rag.remove_document_index` podiam ser silenciadas ou sobrescrever a causa primária, sem registro durável nem mecanismo autorizado de recuperação após exclusão do documento. | Conteúdo residual podia permanecer na camada RAG sem visibilidade auditável nem caminho idempotente de reconciliação pós-purge (apesar de a busca permanecer fail-closed por RBAC/tombstone). | Reproduzido em `bbfc626`: falha simultânea em `unlink` + `remove_document_index` descartada silenciosamente sem evento de auditoria nem obrigação de reconciliação. | Removido descarte silencioso (`PurgeChunkCleanupError`, `PurgeAuditError`, `RagIndexCleanupError`, preservação de `__cause__`); auditoria explícita `rag.index.cleanup` e `rag.index.cleanup.reconciled`; obrigação durável `system_state:rag_cleanup_<hex>` (`rag_index_pending_cleanup` -> `rag_index_cleaning` sob `backup_lock:singleton`); endpoint autorizado `POST /api/v1/documents/{id}/rag-cleanup` que opera via tombstone sem exigir documento ativo; reconciliador periódico `reconcile_pending_rag_cleanups` integrado ao worker (`325cf6d`, `ad70781`, `251668f`). | `test_f13_04_purge_rag_failures_no_silent_swallow_audit_and_authorized_retry`, `test_r2_01_reconcile_pending_rag_cleanups_isolates_claim_delete_failure` ([test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py)) e `test_f13_04_rag_cleanup_surreal_restart_and_worker_recovery` ([test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py)) |
| **F13-05** | CodeRabbit PR `#37` (`5062240147`, Thread `[31]`) | `minor` | **`VALID` -> `FIXED`** | [commands/bucketows_worker.py](../../commands/bucketows_worker.py) | `BucketOWSWorker.run_forever` executava sempre `reconcile_abandoned_upload_reservations` antes de `reconcile_pending_file_unlinks` com orçamento sequencial fixo. | Sob backlog contínuo ou latência elevada em reservas, `reconcile_pending_file_unlinks` (e `reconcile_pending_rag_cleanups`) sofria starvation indefinida. | Reproduzido em `bbfc626`: com backlog contínuo de reservas consumindo `5,0s`, `reconcile_pending_file_unlinks` teve `0` execuções em 6 ciclos consecutivos. | Rotação justa round-robin `_reconcile_turn` entre as etapas de reconciliação (reservas, unlinks físicos e limpezas RAG) com avanço garantido a cada ciclo e prioridade preservada para `process_one_job()` (`51a9fd8`). | `test_f13_05_and_f13_06_worker_fair_rotation_and_strict_shared_budget` ([test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py)) |
| **F13-06** | CodeRabbit PR `#37` (`5062240152`, Thread `[32]`) | `minor` | **`VALID` -> `FIXED`** | [commands/bucketows_worker.py](../../commands/bucketows_worker.py) | Cálculo `max(1, DEFAULT_RECONCILE_BATCH_SIZE - res_scanned)` forçava ao menos `1` item adicional na etapa seguinte mesmo após todo o orçamento compartilhado de itens ou tempo já ter sido esgotado. | Violação sistemática do limite quantitativo compartilhado `DEFAULT_RECONCILE_BATCH_SIZE` (`10`) e do orçamento temporal cooperativo `DEFAULT_RECONCILE_MAX_SECONDS` (`5,0s`) por ciclo do worker. | Reproduzido em `bbfc626`: após reservas escanearem `10/10` itens, unlinks ainda recebia `max_items=1` (total `11 > 10`). | Subtração estrita do limite de itens (`remaining_items = DEFAULT_RECONCILE_BATCH_SIZE - total_scanned`) e checagem cooperativa entre etapas/itens do prazo temporal (`remaining_secs = reconcile_deadline - time.monotonic()`); encerra o ciclo de reconciliação imediatamente quando `remaining_items <= 0` ou `remaining_secs <= 0`, garantindo a vez da etapa adiada no próximo ciclo via rotação round-robin (`51a9fd8`). | `test_f13_05_and_f13_06_worker_fair_rotation_and_strict_shared_budget` ([test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py)) |
| **F13-07** | CodeRabbit PR `#37` (`5062240182`, Thread `[36]`) | `minor` | **`VALID` -> `FIXED`** | [open_notebook/vault/library.py](../../open_notebook/vault/library.py) | Em `inventory_physical_originals()`, uniões de conjuntos (`pre_referenced \| post_referenced`, etc.) eram reconstruídas dentro do loop `for rel_entry in disk_entries:`. | Degradação quadrática $O(N^2)$ no diagnóstico `dry-run` em Vaults com milhares de arquivos físicos. | Benchmark em `bbfc626`: `500 -> 0,0429s`, `1500 -> 0,1839s`, `3000 -> 0,4895s` (razão `3000/1500 = 2,66`, quadrática). | Pré-cálculo único de todos os conjuntos (`all_referenced`, `all_pending_fo`, `all_recoverable`, `all_known`) fora do loop; preservação integral dos 5 buckets e do modo estrito `dry_run=True` (`232ab53`). Pós-fix: `3000 -> 0,1993s` (**2,46x mais rápido**), `6000 -> 0,4167s` (razão `3000/1500 = 1,84`, linear $O(N)$). | `test_f13_07_inventory_physical_originals_exact_classification_and_linear_scale` (inclui verificação AST proibindo `\|` no loop + mediana `3x` sem piso) em [test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py) |
| **F13-08** | CodeRabbit PR `#37` (Additional Comment em `PRR_kwDOWTXOdc8AAAABhGjxoA`) | `minor` | **`VALID` -> `FIXED`** | [open_notebook/vault/library.py](../../open_notebook/vault/library.py) | Em `bbfc626`, o predicado de limpeza tentava apagar `backup_lock:prep_<key>` exigindo `lock_state = 'idle'`, enquanto `DistributedLeaseLock.release()` grava o estado terminal real `lock_state = 'released'` e limpa `holder`/`owner_token`. | Acúmulo ilimitado de registros `backup_lock:prep_<key>` liberados no SurrealDB após preparações, descartes e reconciliações repetidas. | Reproduzido em SurrealDB `v2.7.0` em `bbfc626`: após 5 preparações e descartes, `5/5` registros `backup_lock:prep_*` permaneciam em `lock_state='released'` sem remoção. | Alinhamento do predicado condicionado pós-`release()` para `lock_state = 'released' AND holder = NONE AND owner_token = NONE AND (expires_at = NONE OR expires_at <= time::now()) AND ($expected_fence == NONE OR fencing_token == $expected_fence)` (impedindo exclusão se novo titular adquiriu a trava com `fencing_token` superior), além da limpeza segura de `tmp/prep_locks/<key>.lock` e `_prep_locks` no encerramento terminal (`232ab53`, `ad70781`). | `test_f13_08_prepared_lock_cleanup_zero_accumulation_and_reacquire_safety` em [test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py) |

---

## 5. Reprodução anterior às correções

Antes de qualquer alteração no código de produção, todos os achados foram reproduzidos de forma isolada sobre o HEAD inicial `bbfc6263889a634ee4b0ea3fcf64df6c1c83313a`:

1. **`F13-01` (memória, `backend=None`):** reconciliador pausado imediatamente após reivindicar `cand` (`ref_count=0`, `old_key`); upload concorrente substituiu `cand.storage_key = new_key` e promoveu `cand` para `approved`; ao retomar, `cleanup_pending_unlinks` leu `cand.storage_key` e removeu `new_key` do disco (`new_file_exists=False`).
2. **`F13-02` (SurrealDB `v2.7.0` `memory`):** produtor criou obrigação `prep_orig_*` e pausou antes da gravação física; lease expirou (`finished_at <= now`); reconciliador removeu a obrigação vendo arquivo ausente; produtor retomou a cópia criando arquivo em `originals/` sem `file_object` nem `system_state` (`untracked_historical_orphans=[key]`).
3. **`F13-03` (SurrealDB `v2.7.0` `memory`):** `unlink` admitido pausado em disco após claim `deleting`; `get_consistent_backup_readiness()` consultou apenas jobs `running` (`0`) e declarou `drained=True`, permitindo ao backup iniciar cópia de `originals/` concorrentemente ao `unlink`.
4. **`F13-04` (`api/v1/library_router.py`):** purge com erro simultâneo de `unlink` físico e `rt.rag.remove_document_index` engoliu o erro secundário sem gravar evento de auditoria RAG e sem registrar obrigação durável de limpeza posterior.
5. **`F13-05` e `F13-06` (`commands/bucketows_worker.py`):** com backlog de reservas consumindo `10` itens e `5,0s`, a etapa de unlinks ora sofria starvation (`0` execuções por tempo esgotado), ora excedia o orçamento compartilhado executando `1` item adicional via `max(1, 10 - 10)` (`11` itens totais no ciclo).
6. **`F13-07` (benchmark em `bbfc626`):** `inventory_physical_originals()` registrou `500 -> 0,0429s`, `1500 -> 0,1839s`, `3000 -> 0,4895s` (razão `3000/1500 = 2,66`, confirmando crescimento quadrático $O(N^2)$ pela reconstrução das uniões por arquivo).
7. **`F13-08` (SurrealDB `v2.7.0` `memory`):** após 5 preparações e descartes/reconciliações, todos os 5 registros `backup_lock:prep_*` permaneceram na tabela `backup_lock` com `lock_state='released'` porque o predicado antigo do `DELETE` exigia `lock_state='idle'`.
8. **Thread `[23]` (`5051049334`, controle WebSocket SurrealDB):** teste controlado contra socket TCP silencioso (sem resposta nem fechamento) confirmou `BlockingWsSurrealConnection._send` em `surrealdb==1.0.8` bloqueando indefinidamente em `self.socket.recv()` sem timeout (`stalled_query_returned_within_1_5s=False`).

---

## 6. Causas identificadas

1. **Referência mutável fora de seção crítica (`F13-01`):** leitura de `cand.storage_key` fora de `_file_ref_lock` compartilhava instância `StoredFileMetadata` mutada in-place por uploads concorrentes.
2. **Assimetria entre autoridade de lease e publicação física (`F13-02`):** falta de uma fase explícita `prepared_original_publishing` serializada por trava dedicada (`prep_<key>`) com verificação pré-rename no SurrealDB e renovação de lease independente do loop de I/O.
3. **Fronteira incompleta de drenagem do backup (`F13-03`):** a drenagem operacional checava apenas `processing_job` (`running`), ignorando operações físicas já admitidas em `file_object`/`system_state` e sem um registro dedicado `phys_unlink_<ctok>` imune à substituição concorrente do `file_object`.
4. **Exceções secundárias sem protocolo durável (`F13-04`):** `purge_document` e `library_router.py` não separavam falha de `extracted_chunk`, falha de auditoria pós-unlink e falha de índice RAG em exceções tipadas nem mantinham uma fila durável reconciliável por tombstone.
5. **Escalonamento estático e piso `max(1, ...)` (`F13-05`, `F13-06`):** ordem fixa das reconciliações no loop do worker e piso artificial de 1 item rompiam equidade e teto compartilhado.
6. **Uniões redundantes e desalinhamento de máquina de estados de trava (`F13-07`, `F13-08`):** uniões de `set` dentro do loop $O(N)$ geravam $O(N^2)$, e o predicado defeituoso antigo `lock_state = 'idle'` divergia do estado terminal real `'released'` gravado por `DistributedLeaseLock.release()`.

---

## 7. Correções implementadas

### 7.1 Correções dos 8 achados obrigatórios (`109726a`..`232ab53`)

- **`109726a` (`F13-01`):** captura imutável de `(file_object_id, sha256, storage_key, claim_token)` dentro de `_file_ref_lock` tanto em `cleanup_pending_unlinks` quanto em `reconcile_pending_file_unlinks`; finalização e reversão verificam identidade completa antes de mutar ou excluir o `file_object`.
- **`67206b3` (`F13-02`):** `VaultStorage` ganhou suporte a escrita em `.part` + publicação atômica (`os.replace`) com callback pré-publicação; `_create_prepared_original` e `_publish_guard` coordenam publicação sob `DistributedLeaseLock("prep_<key>")` + trava de arquivo local (`tmp/prep_locks/<key>.lock`), transicionam `prepared_original_active -> prepared_original_publishing` validando `backup_lock:singleton` e `finished_at > time::now()`, checam autoridade antes do rename final e preservam fail-closed em falha indeterminada pós-publicação.
- **`97aa143` (`F13-03`):** `api/v1/runtime.py` (`count_inflight_vault_physical_ops`, `get_consistent_backup_readiness`), `api/v1/admin_router.py` (`/admin/backup/quiesce/status`), `open_notebook/backup/service.py` (`_verified_quiesce_state`, `create_consistent_manifest`) e `scripts/backup` (`VAULT_OPS_SQL` + filtro `jq` fail-closed) drenam todas as operações físicas admitidas no Vault antes da cópia do backup, bloqueando novas admissões enquanto `backup_lock:singleton` estiver ativo/pendente.
- **`325cf6d` (`F13-04`):** adicionadas `PurgeChunkCleanupError` e `RagIndexCleanupError`; eliminados os `except Exception: pass` em `purge_document` e `library_router.py`; registrada obrigação durável `system_state:rag_cleanup_<hex>` (`rag_index_pending_cleanup`), endpoint autorizado `POST /api/v1/documents/{document_id}/rag-cleanup` (validando RBAC via tombstone sem exigir documento ativo) e reconciliador periódico `reconcile_pending_rag_cleanups` integrado ao worker.
- **`51a9fd8` (`F13-05`, `F13-06`):** `BucketOWSWorker.run_forever` rotaciona entre as 3 etapas de reconciliação (`reservations`, `unlinks`, `rag_cleanups`) usando `_reconcile_turn`, priorizando sempre `process_one_job()`, respeitando estritamente o limite quantitativo compartilhado (`DEFAULT_RECONCILE_BATCH_SIZE=10`, sem `max(1, ...)`) e aplicando o orçamento temporal cooperativo entre etapas e itens (`DEFAULT_RECONCILE_MAX_SECONDS=5.0`, sem interrupção forçada de operação já em andamento).
- **`232ab53` (`F13-07`, `F13-08`):** pré-cálculo de `all_referenced`, `all_pending_fo`, `all_recoverable` e `all_known` fora do loop de `inventory_physical_originals()`; limpeza condicionada de `backup_lock:prep_*` após `release()` com `WHERE lock_state = 'released' AND holder = NONE AND owner_token = NONE AND (expires_at = NONE OR expires_at <= time::now()) AND ($expected_fence == NONE OR fencing_token == $expected_fence)` (alinhado ao estado terminal real gravado por `DistributedLeaseLock.release()`).

### 7.2 Refinamentos oriundos das 2 rodadas do CodeRabbit CLI (`ad70781`, `251668f`)

- **`ad70781` (9 correções da Rodada 1):**
  - `R1-01`: registro independente `system_state:phys_unlink_<ctok>` (`state='physical_unlink_inflight'`) criado atomicamente no claim do `file_object` e removido no `finally`, contabilizado em `runtime.py`, `backup/service.py` e `scripts/backup` (6 campos), impedindo que substituição concorrente do `file_object` oculte um `unlink` físico antigo em voo.
  - `R1-02`: gerenciador `_physical_op_heartbeat` (thread daemon) renovando leases (`finished_at` / `delete_claim_expires_at` / `lease_until`) mesmo durante syscalls C bloqueantes (`os.fsync`, `os.replace`, `os.unlink`), morrendo automaticamente em `SIGKILL` para preservar recuperação de processos mortos.
  - `R1-03`: invocação incondicional de `_verified_quiesce_state()` em `BackupService.create_consistent_manifest()` também no modo `backend=None`.
  - `R1-04`: coordenação atômica de `reconcile_document_rag_cleanup` e `reconcile_pending_rag_cleanups` contra `backup_lock:singleton` via estado `rag_index_cleaning` (e `_inflight_physical_ops` em memória), contabilizado nos 3 pontos de drenagem e encerrado somente após auditoria.
  - `R1-05`: remoção segura de `tmp/prep_locks/<key>.lock` e entrada `_prep_locks` no `finally` externo após encerramento terminal da obrigação.
  - `R1-06`: revalidação de `get_backup_quiesce_status()` (`active`, `holder`, `owner_token`, `fencing_token`) em `api/v1/runtime.py` **após** consultar jobs e operações do Vault antes de retornar `drained=True`.
  - `R1-07`: nova `PurgeAuditError` para que falha na gravação de `audit_event` após `unlink` físico bem-sucedido retorne `physical_deleted=True, audit_recorded=False` em vez de `physical_deleted=False`.
  - `R1-08` e `R1-09`: endurecimento dos testes (`AST` proibindo `|` no loop + razão estrita sem piso em `test_f13_07`; separação dos cenários 7A e 7B com contagem real de chamadas transacionais em `test_f13_02`).
- **`251668f` (2 correções `minor` da Rodada 2):**
  - `R2-01`: isolamento por item do `DELETE $rid` no `finally` de `reconcile_pending_rag_cleanups` (`try/except Exception` com `logger.warning`), alinhado ao caminho manual em `reconcile_document_rag_cleanup` para nunca abortar o restante do lote nem perder cursor/resumo.
  - `R2-02`: alinhamento condicional das mensagens de erro `HTTP 500` em `api/v1/library_router.py` (`purge_document`) ao booleano `queued`/`rag_queued`, informando explicitamente quando o registro da pendência de reconciliação RAG não pôde ser confirmado.

---

## 8. Invariantes preservados

- **Autorização e RBAC fail-closed:** `POST /api/v1/documents/{document_id}/rag-cleanup` exige permissão de exclusão/reconciliação via `PolicyDecisionPoint` usando metadados do tombstone; usuários sem permissão recebem `403`, documentos ativos `409` e inexistentes sem tombstone `404`; pesquisas RAG não retornam conteúdo de documentos purgados.
- **Fencing, CAS e leases:** `backup_lock:file_sha_<sha>`, `backup_lock:prep_<key>` e `backup_lock:singleton` preservam validação de `holder`, `owner_token`, `fencing_token` e `version`; perda de autoridade falha fechado (`UploadLeaseLostError` / `SHA_GUARD_LOCK_LOST` / `PREPARED_ORIGINAL_LEASE_LOST`).
- **Hash e cópia fora da trava global por SHA-256:** `_create_prepared_original` mantém hash e cópia em disco fora de `_file_sha_distributed_guard`.
- **Cinco transações atômicas de adoção:** `_fenced_repair_file_object`, `approved`, `pending_delete`, `deleting` e `CREATE` preservam consumo atômico de `prep_orig_*` e preservação fail-closed em resultados indeterminados.
- **Inventário estritamente `dry-run`:** `inventory_physical_originals()` nunca exclui arquivos físicos nem órfãos históricos não rastreados.
- **Compatibilidade de backup e restore:** validada integralmente no E2E Coolify real (`test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore`, `exit 0`).
- **Schema `40` e dependências intactas:** zero migrations alteradas/criadas; `pyproject.toml` e `uv.lock` intocados.

---

## 9. Testes de regressão

1. **[tests/security/test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py) (`7` testes determinísticos rápidos — `7 passed`):**
   - `test_f13_01_in_memory_reconcile_and_cleanup_capture_immutable_storage_key`: coordena por `threading.Event` reconciliador e upload concorrente no mesmo `file_object`, comprovando que o novo original e seu SHA-256 permanecem intactos e o antigo é removido.
   - `test_f13_03_in_memory_quiesce_blocks_new_unlinks_and_drains_inflight`: comprova bloqueio de novos unlinks sob quiesce e drenagem efetiva de operação já admitida em modo memória.
   - `test_f13_03_scripts_backup_vault_ops_jq_fail_closed`: executa o filtro `jq` real extraído de [scripts/backup](../../scripts/backup) contra payloads válidos (`0` e `6` operações nos 6 campos) e malformados/incompletos (fail-closed).
   - `test_f13_04_purge_rag_failures_no_silent_swallow_audit_and_authorized_retry`: cobre falha RAG pós-purge, busca fail-closed (usuário não autorizado e superadmin retornam `[]`), retry `403`/`404`/`409` e autorizado via tombstone, falha simultânea `unlink` + RAG preservando `__cause__`, `PurgeAuditError` (`R1-07`) com `physical_deleted=True, audit_recorded=False`, e consistência da mensagem quando `record_pending_rag_cleanup` retorna `False` (`R2-02`).
   - `test_r2_01_reconcile_pending_rag_cleanups_isolates_claim_delete_failure`: comprova que falha transitória no `DELETE` do claim RAG em um item não aborta os itens subsequentes nem impede atualização de cursor e resumo (`R2-01`).
   - `test_f13_05_and_f13_06_worker_fair_rotation_and_strict_shared_budget`: comprova ausência de starvation sob backlog contínuo/latência elevada e respeito estrito ao teto compartilhado (`<= DEFAULT_RECONCILE_BATCH_SIZE`) com prioridade para `process_one_job()`.
   - `test_f13_07_inventory_physical_originals_exact_classification_and_linear_scale`: comprova exatidão dos 5 buckets, preservação de órfãos históricos em `dry_run=True`, verificação AST proibindo `|` no loop `disk_entries` e medição de escala `1000 -> 3000` em mediana de 3 execuções sem piso absoluto (`R1-08`).
2. **[tests/integration/test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py) (`4` suítes integradas em SurrealDB `v2.7.0` `memory` e `rocksdb` — `4 passed` em ambos):**
   - `test_f13_02_prepared_original_lifecycle_and_all_failure_modes`: exercita suspensão pré-cópia, expiração de lease durante preparação, reconciliação concorrente, retomada após perda de autoridade (`_fenced_cleanup_after_revocation`), arquivos `.part`, interrupção de processo, reconciliação de marcador sintético apontando para arquivo referenciado (6A; complementado em `CR37-FINAL-14` com cenário 6B de perda real de resposta após commit da adoção), falha simultânea em descarte (7A) e falha pós-publicação indeterminada (7B) (`R1-09`), e corrida preparação vs limpeza.
   - `test_f13_03_backup_quiesce_drain_admission_gate_and_restore`: exercita backup concorrente com `unlink` admitido (incluindo substituição concorrente do `file_object` rastreada por `phys_unlink_*`, `R1-01`), bloqueio pós-quiesce, perda/expiração de autoridade, recuperação pós-falha e coordenação RAG (`R1-04`).
   - `test_f13_04_rag_cleanup_surreal_restart_and_worker_recovery`: exercita purge + falha RAG em SurrealDB real, reinício completo do runtime (`BucketOWSRuntime`), reconciliação periódica pelo worker, preservação de tombstone, busca não autorizada vazia e trilha de auditoria completa.
   - `test_f13_08_prepared_lock_cleanup_zero_accumulation_and_reacquire_safety`: exercita preparações, descartes e reconciliações repetidas comprovando zero acúmulo de `backup_lock:prep_*` liberados (`lock_state='released'`) e preservação de trava readquirida concorrentemente com `fencing_token` superior.

---

## 10. Resultados CodeRabbit CLI — rodada 1

- **Comando executado:** `coderabbit review --agent --base-commit bbfc6263889a634ee4b0ea3fcf64df6c1c83313a`
- **Ambiente / Ferramenta:** CodeRabbit CLI `v1.20261221.1` (plano Advanced trial, autenticado, `doctor: 13 passed, 0 warnings, 0 failed`; apenas arquivos rastreados do escopo `bbfc626..db6c89d`, sem segredos nem não rastreados).
- **Status / Duração / Escopo:** `status: review_completed`, `exit 0`, duração `5m49s`, `10` arquivos revisados (`api/v1/admin_router.py`, `api/v1/library_router.py`, `api/v1/runtime.py`, `commands/bucketows_worker.py`, `open_notebook/backup/service.py`, `open_notebook/vault/library.py`, `open_notebook/vault/storage.py`, `scripts/backup`, `tests/integration/test_cr37_final_13_integration.py`, `tests/security/test_cr37_final_13.py`).
- **Total de apontamentos:** **`9`** (`0 critical`, **`3 major`**, **`6 minor`**) — todos analisados contra o código, confirmados `VALID` e corrigidos em `ad70781`:

| ID | Severidade original | Arquivo:linha | Resumo do apontamento | Classificação | Tratamento (`ad70781`) |
|---|---|---|---|---|---|
| **R1-01** | `major` | `api/v1/runtime.py:906` (+ `backup/service.py`, `scripts/backup`) | Upload concorrente que substitui `file_object` `deleting` -> `approved` ocultava o `unlink` físico antigo da drenagem do backup. | **`VALID` -> `FIXED`** | Registro independente `system_state:phys_unlink_<ctok>` (`physical_unlink_inflight`) criado na tx de claim e contado nos 3 pontos de drenagem. |
| **R1-02** | `major` | `api/v1/runtime.py:909` (+ `library.py`, `backup/service.py`, `scripts/backup`) | Syscall bloqueante longa (`fsync`/`unlink`) > TTL expirava o lease e fazia a drenagem deixar de contar operação ainda ativa. | **`VALID` -> `FIXED`** | Thread daemon `_physical_op_heartbeat` renovando leases de publicação/unlink/RAG durante I/O bloqueante, sem impedir expiração após `SIGKILL`. |
| **R1-03** | `minor` | `open_notebook/backup/service.py:141` | `create_consistent_manifest()` em `backend=None` não passava por `_verified_quiesce_state()`. | **`VALID` -> `FIXED`** | `_verified_quiesce_state()` chamado incondicionalmente também no caminho `backend=None`. |
| **R1-04** | `major` | `open_notebook/vault/library.py:7073` (+ `7309`) | Limpeza RAG manual e periódica não se coordenava atomicamente com `backup_lock:singleton` e drenagem do backup. | **`VALID` -> `FIXED`** | Transição atômica para `rag_index_cleaning` bloqueada por `backup_lock:singleton`, contada nos 3 pontos de drenagem e encerrada após auditoria. |
| **R1-05** | `minor` | `open_notebook/vault/library.py:1938-1941` | Arquivos locais `tmp/prep_locks/<key>.lock` e entradas em `_prep_locks` podiam sobrar após revogação. | **`VALID` -> `FIXED`** | Limpeza no `finally` externo de `_publish_guard` após liberação de `os_lock_cm` quando encerrado terminalmente. |
| **R1-06** | `minor` | `api/v1/runtime.py:1000` | Trava de quiesce não era revalidada após consultar jobs e operações do Vault em `get_consistent_backup_readiness`. | **`VALID` -> `FIXED`** | Revalidação explícita de `active`, `holder`, `owner_token` e `fencing_token` após todas as consultas. |
| **R1-07** | `minor` | `api/v1/library_router.py:1336` | Falha de auditoria pós-`unlink` em `purge_document` caía no `except Exception` genérico reportando `physical_deleted=False`. | **`VALID` -> `FIXED`** | Introduzida `PurgeAuditError` retornando `physical_deleted=True, audit_recorded=False` e garantindo limpeza RAG. |
| **R1-08** | `minor` | `tests/security/test_cr37_final_13.py:756` | Piso fixo `0.5s` no assert de escala podia ocultar crescimento quadrático em máquinas rápidas. | **`VALID` -> `FIXED`** | Verificação AST proibindo `\|` no loop `disk_entries` + separação de latência absoluta (`< 3,0s`) e razão de medianas (`medians[3000] < medians[1000] * 5.5`). |
| **R1-09** | `minor` | `tests/integration/test_cr37_final_13_integration.py:454-459` | Injeção de falha em `query_with_retry` falhava já na aquisição da trava sem alcançar `run_transaction` de descarte. | **`VALID` -> `FIXED`** | Cenário 7 dividido em 7A (falha na tx de descarte com `discard_tx_calls == 1`) e 7B (falha na tx de confirmação pós-publicação com `post_tx_calls == 1`). |

---

## 11. Resultados CodeRabbit CLI — rodada 2

- **Comando executado:** `coderabbit review --agent --base-commit bbfc6263889a634ee4b0ea3fcf64df6c1c83313a` (sobre `ad70781`).
- **Status / Duração / Escopo:** `status: review_completed`, `exit 0`, duração `7m41s`, `7` arquivos revisados (`api/v1/library_router.py`, `api/v1/runtime.py`, `open_notebook/backup/service.py`, `open_notebook/vault/library.py`, `scripts/backup`, `tests/integration/test_cr37_final_13_integration.py`, `tests/security/test_cr37_final_13.py`).
- **Total de apontamentos:** **`2`** (**`0 critical`, `0 major`, `2 minor`**) — todos os `9` apontamentos da Rodada 1 confirmados sanados sem regressão:

| ID | Severidade original | Arquivo:linha | Resumo do apontamento | Classificação | Tratamento (`251668f`) |
|---|---|---|---|---|---|
| **R2-01** | `minor` | `open_notebook/vault/library.py:7888-7892` | Falha transitória no `DELETE $rid` do claim `rag_index_cleaning` no `finally` de `reconcile_pending_rag_cleanups` interrompia o restante do lote e impedia atualização do cursor/resumo. | **`VALID` -> `FIXED`** | `DELETE` encapsulado em `try/except Exception` com `logger.warning` por item (idêntico ao caminho manual em `7504-7515`); coberto por `test_r2_01_reconcile_pending_rag_cleanups_isolates_claim_delete_failure`. |
| **R2-02** | `minor` | `api/v1/library_router.py:1327` (+ 3 pontos equivalentes em `purge_document`) | Mensagem `HTTP 500` afirmava reconciliação durável registrada mesmo quando `record_pending_rag_cleanup` retornava `False` (`rag_reconciliation_queued=False`). | **`VALID` -> `FIXED`** | Mensagem condicionada a `queued`/`rag_queued` nos 4 handlers `HTTP 500` de `purge_document`; coberto em `test_f13_04_purge_rag_failures_no_silent_swallow_audit_and_authorized_retry` (Cenário 4). |

- **Conformidade de teto:** política `LOCAL-QUALITY-GATE-01` limita a no máximo `2` rodadas por etapa; nenhuma 3ª rodada foi executada. As duas correções `minor` de `251668f` foram validadas por Ruff, Mypy, regressões unitárias dedicadas e pela matriz completa final da Seção 14.

---

## 12. Situação real do SonarQube e Semgrep

Registrado de forma transparente conforme `AGENTS.md` (seção 2.1 e 2.3) e preflight executado antes das edições:

- **Semgrep (`BLOCKED_EXTERNAL` / indisponível como gate local oficial):**
  - O CLI oficial `semgrep` não está instalado no `PATH` do host Windows.
  - Detectou-se apenas o binário interno embutido da extensão VS Code (`semgrep 1.159.0`, invocável somente com `--experimental`), que **não comprova capacidade integral de análise** nem possui cobertura oficial validada para o gate.
  - Nenhuma dependência foi instalada no projeto nem no ambiente global, e **nenhuma aprovação presumida de Semgrep foi declarada**.
- **SonarQube (`BLOCKED_EXTERNAL` / sem autenticação configurada):**
  - Detectou-se `sonar.exe v1.14.0` no ambiente, porém sem conexão autenticada a servidor SonarQube/SonarCloud.
  - Nenhuma tentativa de contorno de autenticação ou criação de credenciais foi realizada, e **nenhuma aprovação presumida de SonarQube foi declarada**; a habilitação depende de configuração explícita pelo mantenedor.
- **Compensação pelos gates oficiais:** todos os gates oficiais do projeto (`Ruff`, `Mypy`, `uv lock --check`, validadores estritos YAML/Compose/docs, suítes de segurança, unitários, integração Memory/RocksDB, stress concorrente, E2E Coolify, `pip-audit` estrito e CodeRabbit CLI local) foram executados integralmente.

---

## 13. Falsos positivos, itens históricos já corrigidos e proposta arquitetural (`5051049334`)

### 13.1 Falsos positivos

- **`0` falsos positivos (`FALSE_POSITIVE`):** todos os `8` achados da PR `#37` (`F13-01..F13-08`), os `9` achados da Rodada 1 e os `2` achados da Rodada 2 do CodeRabbit CLI foram verificados contra o código vigente e confirmados tecnicamente válidos (`VALID`).

### 13.2 Revalidação das 3 threads históricas `OUTDATED` (`ALREADY_FIXED`)

| Thread / Comentário | Local original | Classificação | Evidência verificada no código vigente (`251668f`) |
|---|---|---|---|
| **Thread `[10]`** (`PRRT_kwDOWTXOdc7H6GQw`, `5027145421`) | `open_notebook/processing/queue.py` | **`ALREADY_FIXED`** | Recuperação autenticada de sucessores terminais gera nova geração determinística `:gN` preservando jobs históricos e auditoria; `resume-upload` recusa criação a partir de terminais (`open_notebook/processing/queue.py`). |
| **Thread `[13]`** (`PRRT_kwDOWTXOdc7IEPSc`, `5031568255`) | `docs/BACKUP-RESTORE.md:19` | **`ALREADY_FIXED`** | Runbook documenta o comando completo `recover-restored-upload` com versão aprovada e fornecimento seguro de credenciais via stdin/ambiente protegido (`docs/BACKUP-RESTORE.md`). |
| **Thread `[15]`** (`PRRT_kwDOWTXOdc7IEPSq`, `5031568283`) | `open_notebook/processing/queue.py` | **`ALREADY_FIXED`** | Guarda distribuída por origem/epoch e unicidade transacional da geração ativa garantidas em `ProcessingQueue` e validadas nas suítes `test_cr37_remediation_03_integration.py`. |

### 13.3 Avaliação detalhada e proposta arquitetural — Timeout do transporte WebSocket SurrealDB (Thread `[23]`, `5051049334`)

- **Classificação:** **`DEFERRED`** (fora do escopo desta etapa por exigir alteração transversal de transporte mediante decisão do mantenedor).
- **Reprodução controlada e mecanismo real:** em `surrealdb==1.0.8`, `BlockingWsSurrealConnection._send` (usado por `SurrealBackend` em `open_notebook/database/state_store.py`) executa `self.socket.recv()` de forma síncrona bloqueante **sem `socket.settimeout(...)` nem timeout por RPC**. Em reprodução controlada contra servidor TCP silencioso que aceita conexão sem responder nem enviar `FIN/RST`, a chamada não retornou dentro da janela de `1,5s` (`stalled_query_returned_within_1_5s=False`).
- **Efeitos operacionais concretos:**
  1. **Processamento de jobs:** um stall silencioso de TCP (queda de switch/NAT/firewall sem `RST`) durante `claim_next_job` ou persistência pode bloquear a thread do pool `asyncio.to_thread` até o keepalive TCP do SO (frequentemente minutos ou horas).
  2. **Reconciliação periódica:** o orçamento cooperativo `DEFAULT_RECONCILE_MAX_SECONDS = 5.0` é verificado entre itens; se uma única query/transação travar em `socket.recv()`, o orçamento não interrompe a chamada em curso.
  3. **`SIGTERM` e encerramento cooperativo:** `stop_event` sinaliza parada entre etapas, mas o encerramento gracioso do processo worker aguarda a thread bloqueada até o timeout de parada do container (`stop_grace_period` / `SIGKILL`).
  4. **Resultados transacionais indeterminados:** encerrar um socket por timeout cliente após envio de `COMMIT TRANSACTION` não informa se o servidor efetivou ou abortou a transação; portanto, **qualquer timeout em escrita deve ser tratado como resultado indeterminado** (nunca retentado cegamente como se fosse rollback), dependendo de sondagem idempotente em nova conexão limpa.
  5. **Cache de sessão e reconexão:** uma conexão que sofreu timeout pode estar dessincronizada no protocolo WS-RPC (resposta atrasada da chamada anterior corrompendo o próximo `recv`); ela **precisa ser fechada e descartada** imediatamente antes de reconectar (preservando o cache de JWT em `session_tokens.py` sem invalidar tokens válidos por falha de rede).
- **Por que `asyncio.wait_for` isoladamente NÃO resolve:** envolver `await asyncio.to_thread(fn)` em `asyncio.wait_for(..., timeout=...)` apenas cancela a coroutine aguardando o `Future`; a thread nativa do `ThreadPoolExecutor` continua presa em `socket.recv()` consumindo slots do pool e segurando locks locais/sockets até esgotar o executor.
- **Proposta arquitetural recomendada (para ciclo dedicado após decisão do mantenedor):**
  1. **Camada de transporte no `SurrealBackend` (`open_notebook/database/state_store.py`):** configurar `connect_timeout`, `read_timeout`/`write_timeout` (e `TCP_KEEPIDLE`/`TCP_KEEPINTVL`/`TCP_KEEPCNT` no socket subjacente) via wrapper explícito sobre `BlockingWsSurrealConnection` ou substituição controlada por cliente assíncrono nativo com deadline por RPC.
  2. **Semântica de descarte e indeterminação:** ao ocorrer `TimeoutError`/`socket.timeout`, fechar incondicionalmente a conexão comprometida, classificá-la como `SurrealTransportTimeoutError` (subclasse de erro de transporte indeterminado, **sem** retry automático em `run_transaction` quando `idempotent=False`) e propagar para os caminhos já existentes de sonda pós-commit (`_probe_record_by_rid` / `UploadPersistenceIndeterminateError`).
  3. **Coordenação com `SIGTERM` no worker:** manter orçamento por RPC (`<= 15s` para reconciliação e `<= 30s` para transações regulares) compatível com `stop_grace_period`, garantindo desligamento cooperativo sem `SIGKILL` forçado.
  4. **Critério de validação prévio à adoção:** bateria dedicada com proxy TCP blackhole/half-open em SurrealDB `v2.7.0` `memory` e `rocksdb`, comprovando fechamento de socket, zero vazamento de threads, preservação de invariantes em commit indeterminado e encerramento sob `SIGTERM`.

---

## 14. Matriz de validação completa

Todas as validações abaixo foram executadas integralmente sobre a árvore final de código **`251668f582fa6d455b5a278b15ce67f6cea5b1fe`** (`251668f`) em Windows PowerShell 5.1 + Docker Desktop local (com Git Bash e `jq-1.7.1` no `PATH`), sendo os validadores de escopo e documentação reexecutados novamente após o commit documental final:

| Validação | Comando / Escopo executado | Ambiente | Árvore / Commit | Exit | Resultado (Pass / Fail / Skip / Warn) | Tempo |
|---|---|---|---|---:|---|---:|
| **Escopo Git, arquivos proibidos e segredos** | `git status --short` + filtro oficial `ci.yml` em `git ls-files` + `git grep` de chaves/tokens | Host Windows (Git) | `251668f` (+ revalidado pós-docs) | `0` | `0` arquivos proibidos, `0` segredos, `0` arquivos fora do escopo | `0,18s` |
| **Consistência do lockfile** | `uv lock --check` | Host Windows (`uv`) | `251668f` | `0` | `Resolved 243 packages in 0.94ms` | `0,04s` |
| **Integridade documental** | `uv run python scripts/validate_docs.py` + `uv run pytest tests/test_docs_integrity.py -v -rs` + checagem de links `docs/audits/*.md` | Host Windows (`uv`) | `251668f` (+ revalidado pós-docs) | `0` | `53` docs canônicos OK + `2 passed` + `0` links `file:///` em `docs/audits/*.md` | `1,73s` |
| **YAML estrito e equivalência Compose** | `uv run python scripts/validate_compose.py` | Host Windows (`uv`) | `251668f` | `0` | `16` Compose + `2` workflows validados | `0,52s` |
| **Schemas declarativos (Setup + Coolify)** | `uv run python scripts/setup/cli.py validate` + `uv run python scripts/coolify/validate.py` | Host Windows (`uv`) | `251668f` | `0` | Schema canônico sincronizado (`69` configuráveis, `17` fixas/alias) | `1,69s` |
| **Todas as configurações Compose oficiais** | `16x docker compose -f ... config --quiet` (lista oficial `ci.yml`) | Host Windows + Docker CLI | `251668f` | `0` | **`16/16` configurações válidas** | `4,26s` |
| **Ruff (escopo oficial CI + integração)** | `uv run ruff check <escopo ci.yml> tests/integration` | Host Windows (`uv`) | `251668f` | `0` | `All checks passed!` (`0` falhas) | `0,10s` |
| **Mypy (escopo oficial CI)** | `uv run python -m mypy <escopo ci.yml>` | Host Windows (`uv`) | `251668f` | `0` | `Success: no issues found in 75 source files` | `4,28s` |
| **Mypy (novos testes `CR37-FINAL-13`)** | `uv run python -m mypy tests/security/test_cr37_final_13.py tests/integration/test_cr37_final_13_integration.py` | Host Windows (`uv`) | `251668f` | `0` | `Success: no issues found in 2 source files` | `4,62s` |
| **Suíte completa de segurança** | `uv run pytest tests/security/ -v -rs` | Host Windows + Git Bash + `jq-1.7.1` | `251668f` | `0` | **`320 passed, 0 failed, 2 skipped, 1 warning`** | `148,58s` |
| **Suíte Python completa não-E2E/não-integração** | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -v -rs` | Host Windows + Git Bash + `jq-1.7.1` | `251668f` | `0` | **`1134 passed, 0 failed, 2 skipped, 1 warning`** | `193,90s` |
| **Integração completa SurrealDB `v2.7.0` (`memory`)** | `db bootstrap` + `db migrate` (`v40`) + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v -rs` | Container isolado `bkt-cr37-13-mem` | `251668f` | `0` | **`109 passed, 0 failed, 4 skipped, 7 warnings`** | `404,43s` |
| **Stress concorrente SurrealDB `v2.7.0` (`memory`)** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -v -rs` | Container isolado `bkt-cr37-13-mem` | `251668f` | `0` | **`4 passed, 0 failed, 0 skipped, 0 warnings`** | `140,49s` |
| **Integração completa SurrealDB `v2.7.0` (`rocksdb`)** | `db bootstrap` + `db migrate` (`v40`) + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v -rs` | Container `bkt-cr37-13-rocksdb` (`UID 65532`) + volume `bkt-cr37-13-rocksdb-vol` | `251668f` | `0` | **`109 passed, 0 failed, 4 skipped, 7 warnings`** | `390,83s` |
| **Stress concorrente SurrealDB `v2.7.0` (`rocksdb`)** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -v -rs` | Container `bkt-cr37-13-rocksdb` (`UID 65532`) + volume `bkt-cr37-13-rocksdb-vol` | `251668f` | `0` | **`4 passed, 0 failed, 0 skipped, 0 warnings`** | `91,43s` |
| **E2E Coolify da release** | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | Docker Desktop local (stack isolada removida ao término) | `251668f` | `0` | **`1 passed, 0 failed, 2 deselected`** (`0` resíduos BucketOWS) | `316,45s` |
| **Revisão local CodeRabbit CLI (Rodada 1)** | `coderabbit review --agent --base-commit bbfc6263889a634ee4b0ea3fcf64df6c1c83313a` | CodeRabbit CLI `v1.20261221.1` | `db6c89d` | `0` | `review_completed`: `9` achados (`3 major`, `6 minor`) — todos corrigidos em `ad70781` | `349s` |
| **Revisão local CodeRabbit CLI (Rodada 2)** | `coderabbit review --agent --base-commit bbfc6263889a634ee4b0ea3fcf64df6c1c83313a` | CodeRabbit CLI `v1.20261221.1` | `ad70781` | `0` | `review_completed`: `2` achados (`0 critical`, `0 major`, `2 minor`) — ambos corrigidos em `251668f` | `461s` |
| **`pip-audit` estrito (host Windows)** | `uv export --frozen --no-emit-project --no-hashes` -> `uvx pip-audit -r ... --no-deps --disable-pip` | Host Windows (`uvx`) | `251668f` | **`1`** | **`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`** (`Fix Versions` vazio) | `15,17s` |
| **`pip-audit` estrito (container Linux limpo)** | `docker run --rm python:3.12-slim pip-audit -r /tmp/reqs_final13.txt --no-deps --disable-pip` | Container Linux isolado (`python:3.12-slim`) | `251668f` | **`1`** | **`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`** (`Fix Versions` vazio) | `8,17s` |
| **Verificação de resíduos Docker** | `docker ps -a` + `docker volume ls` | Docker Desktop local | pós-testes | `0` | **`0` containers e `0` volumes `bkt-*` / `bucketows-*` residuais** | < `1s` |

**Transparência sobre reexecuções, skips e warnings:**
- Na primeira tentativa do lote estático (`Batch A`), as suítes `pytest` foram interrompidas por vazamento de `$env:BOOTSTRAP_TOKEN` definido no passo anterior de validação dos Compose na mesma sessão PowerShell e por coleta acidental de uma cópia local antiga não rastreada em `.ai-local/cr37-04/baseline/tests/`. Ambas as suítes (`tests/security/` e `tests --ignore=tests/e2e --ignore=tests/integration`) foram reexecutadas em sessão limpa sem nenhuma alteração no código, passando integralmente (`320 passed` e `1134 passed`).
- **Skips justificados:** os `2` skips em `tests/security/test_cr37_preupgrade_recovery.py:119,142` validam permissões POSIX exclusivas de imagens Linux; os `4` skips na corrida padrão de `tests/integration/` correspondem exatamente aos 4 casos opt-in `BUCKETOWS_RUN_STRESS=1`, todos executados e aprovados em seguida tanto em `memory` quanto em `rocksdb` (`4 passed` em cada).
- **Warnings:** `1` `PydanticDeprecatedSince20` na dependência externa `surreal_commands` e `6` `InsecureSecretWarning` emitidos intencionalmente pelo fixture legado de TOTP de 80 bits em `test_cr37_05_runtime_and_cli_login_with_legacy_openbao_mfa`.
- **Validações não executadas e motivos:** `Semgrep` (CLI padrão ausente; apenas binário experimental da extensão VS Code) e `SonarQube` (CLI sem autenticação configurada), conforme Seção 12; `frontend` (`npm lint`/`test`/`build`) não foi reexecutado pois `git diff bbfc626..HEAD -- frontend` é vazio (`0` arquivos de frontend alterados).

---

## 15. Riscos residuais

1. **P2 / `DEFERRED` — Ausência de timeout no transporte síncrono WebSocket do SurrealDB (`commands/bucketows_worker.py` / `BlockingWsSurrealConnection._send`, Thread `[23]` / `5051049334`):** uma conexão TCP silenciosa sem fechamento pode bloquear `socket.recv()` além do orçamento cooperativo `DEFAULT_RECONCILE_MAX_SECONDS = 5.0` e atrasar desligamento sob `SIGTERM` até `SIGKILL`. Proposta arquitetural detalhada na Seção 13.3 aguardando decisão do mantenedor.
2. **P2 / `BLOCKED_EXTERNAL` — Vulnerabilidade externa `pillow 13.0.0 / CVE-2026-137940`:** bloqueia `pip-audit` (`exit 1`) e impede merge/release até disponibilização oficial de `pillow >= 13.1.0` no PyPI (Seção 16).
3. **P3 — Limite físico de liveness em congelamento total do processo/VM (`SIGSTOP` / pause de hypervisor):** a thread daemon `_physical_op_heartbeat` mantém leases vivos durante syscalls C bloqueantes (`fsync`/`unlink`) em processo ativo e morre automaticamente em `SIGKILL`; contudo, se todo o processo ou VM for congelado por tempo superior ao TTL (`60s`–`90s`) e descongelado depois, o lease pode expirar no servidor antes da retomada (mitigado pela validação de autoridade pré-`os.replace` e isolamento por chave única `UUID`).
4. **P3 — Ausência local de Semgrep e SonarQube autenticados:** análise complementar SAST/qualidade local dessas duas ferramentas permanece pendente de instalação/autenticação autorizada pelo mantenedor.
5. **P3 — Modo não persistente `backend=None` e órfãos históricos pré-`FINAL-12`:** em `backend=None`, estruturas residem apenas na RAM do processo; eventuais arquivos órfãos pré-`FINAL-12` sem metadado continuam preservados e identificados apenas em `dry_run=True` via `inventory_physical_originals()`.

---

## 16. Situação do CVE externo (`pillow`)

- **Pacote afetado:** `pillow 13.0.0` (transitivo via `content-core==2.3.0`, `pdfplumber==0.11.10`, `python-pptx==1.0.2`; zero importações diretas de `PIL`/`ImageMath` no código BucketOWS).
- **Identificador:** `CVE-2026-137940` (`GHSA-rr9w-vmjp-9cg9`).
- **Consulta real ao PyPI em `2026-12-26` (`https://pypi.org/pypi/pillow/json`):**
  - `latest = 13.0.0`
  - `releases_12_13 = ['12.0.0', '12.1.0', '12.1.1', '12.2.0', '12.3.0', '13.0.0']`
  - **`has_13_1_0 = False`** — a versão corretiva `13.1.0` segue indisponível no PyPI.
- **Resultado do `pip-audit` estrito:**
  - Host Windows (`uvx pip-audit -r <frozen-export> --no-deps --disable-pip`): `exit 1` — `Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940` (`Fix Versions` vazio).
  - Container Linux limpo (`python:3.12-slim`): `exit 1` — resultado idêntico (`1` vulnerabilidade em `243` pacotes).
- **Conformidade e estratégia preparada:** nenhum `--ignore-vuln`, downgrade ou alteração de `pyproject.toml`/`uv.lock`/CI foi aplicado. Assim que `pillow >= 13.1.0` for publicado oficialmente no PyPI e autorizado pelo mantenedor, a remediação consistirá em atualizar exclusivamente `pillow` (`uv lock --upgrade-package pillow` + atualização da constraint em `pyproject.toml` se aplicável), validar compatibilidade com os extratores (`pdfplumber`, `python-pptx`, `content-core`) e reexecutar `pip-audit` estrito + suítes afetadas.

---

## 17. Estado técnico e remoto das threads da PR

Nenhuma thread foi alterada, comentada ou resolvida remotamente no GitHub por este agente. Estado completo das **37 review threads** da PR `#37` (capturado via GraphQL):

| Thread(s) | ID GraphQL / Comentário | Local | Estado remoto no GitHub | Estado técnico após `CR37-FINAL-13` |
|---|---|---|---|---|
| `[00]–[09]`, `[11]–[12]`, `[14]`, `[16]–[22]`, `[24]–[29]` | 26 threads já encerradas nas etapas anteriores (incluindo `[27]–[29]` da `FINAL-12`) | Histórico PR `#37` | `RESOLVED` | Preservadas sem alteração. |
| `[10]` | `PRRT_kwDOWTXOdc7H6GQw` (`5027145421`, outdated) | `open_notebook/processing/queue.py` | `OPEN` | **`ALREADY_FIXED`** (reconfirmado). |
| `[13]` | `PRRT_kwDOWTXOdc7IEPSc` (`5031568255`, outdated) | `docs/BACKUP-RESTORE.md` | `OPEN` | **`ALREADY_FIXED`** (reconfirmado). |
| `[15]` | `PRRT_kwDOWTXOdc7IEPSq` (`5031568283`, outdated) | `open_notebook/processing/queue.py` | `OPEN` | **`ALREADY_FIXED`** (reconfirmado). |
| `[23]` | `PRRT_kwDOWTXOdc7IwotZ` (`5051049334`, current) | `commands/bucketows_worker.py:562` | `OPEN` | **`DEFERRED`** (proposta arquitetural e reprodução na Seção 13.3). |
| `[30]` | `PRRT_kwDOWTXOdc7JKTSC` (`5062240136`, current) | `api/v1/library_router.py:1241` | `OPEN` | **`VALID` -> `FIXED`** (`F13-04` + `R1-04`/`R1-07`/`R2-01`/`R2-02`). |
| `[31]` | `PRRT_kwDOWTXOdc7JKTSK` (`5062240147`, current) | `commands/bucketows_worker.py:599` | `OPEN` | **`VALID` -> `FIXED`** (`F13-05`). |
| `[32]` | `PRRT_kwDOWTXOdc7JKTSN` (`5062240152`, current) | `commands/bucketows_worker.py:598` | `OPEN` | **`VALID` -> `FIXED`** (`F13-06`). |
| `[33]` | `PRRT_kwDOWTXOdc7JKTSU` (`5062240162`, current) | `open_notebook/vault/library.py:1600` | `OPEN` | **`VALID` -> `FIXED`** (`F13-02` + `R1-02`/`R1-05`/`R1-09`). |
| `[34]` | `PRRT_kwDOWTXOdc7JKTSb` (`5062240168`, current) | `open_notebook/vault/library.py:4232` | `OPEN` | **`VALID` -> `FIXED`** (`F13-01`). |
| `[35]` | `PRRT_kwDOWTXOdc7JKTSg` (`5062240174`, current) | `open_notebook/vault/library.py:5447` | `OPEN` | **`VALID` -> `FIXED`** (`F13-03` + `R1-01`/`R1-02`/`R1-03`/`R1-04`/`R1-06`). |
| `[36]` | `PRRT_kwDOWTXOdc7JKTSi` (`5062240182`, current) | `open_notebook/vault/library.py:5897` | `OPEN` | **`VALID` -> `FIXED`** (`F13-07` + `R1-08`). |
| *(corpo da revisão)* | Additional Comment em `PRR_kwDOWTXOdc8AAAABhGjxoA` | `open_notebook/vault/library.py:1497` | *(comentário geral)* | **`VALID` -> `FIXED`** (`F13-08`). |

---

## 18. Commits locais

Commits criados exclusivamente na branch local `fix/release-stabilization` sobre `bbfc6263889a634ee4b0ea3fcf64df6c1c83313a` (nenhum enviado ao remoto):

1. `109726a` (`109726a62050b82ada739c0b0c4d6717583c3dcd`) — `fix(vault): captura identidade imutavel no claim de limpeza em memoria` (`F13-01`)
2. `67206b3` (`67206b382bd69f457e11d6749b6d992b1d1a155e`) — `fix(vault): coordena publicacao fisica preparada com autoridade e limpeza` (`F13-02`)
3. `97aa143` (`97aa143d10843338a6aa4fb65f241850fd8d982d`) — `fix(backup,vault): drena operacoes fisicas admitidas antes do snapshot` (`F13-03`)
4. `325cf6d` (`325cf6d2eb7c5dac01b20ebc5cc71b449aea5a63`) — `fix(vault,rag): registra auditoria e reconciliacao duravel para falhas RAG no purge` (`F13-04`)
5. `51a9fd8` (`51a9fd87167c82edea802d6acdc8e0d2704bb2dc`) — `fix(worker): garante equidade entre reconciliacoes e respeita orcamento compartilhado` (`F13-05`, `F13-06`)
6. `232ab53` (`232ab53e65a4eed64a24047c220939336ec4869c`) — `fix(vault): elimina complexidade quadratica no inventario e limpa travas prep liberadas` (`F13-07`, `F13-08`)
7. `db6c89d` (`db6c89ddd52b4dba6772f4636a6dc70ff8787201`) — `test(stabilization): cobre regressoes CR37-FINAL-13 de integridade, backup, RAG e worker`
8. `ad70781` (`ad70781c474aea3bb8d9b070e75733d07242c5f9`) — `fix(vault,backup,rag): corrige apontamentos da rodada 1 do CodeRabbit CLI` (`R1-01`..`R1-09`)
9. `251668f` (`251668f582fa6d455b5a278b15ce67f6cea5b1fe`) — `fix(vault,rag): isola falha ao encerrar claim RAG e alinha mensagem quando pendencia falha` (`R2-01`, `R2-02`)
10. Commit documental final desta etapa — `docs(stabilization): registra fechamento e matriz CR37-FINAL-13`

---

## 19. Arquivos alterados

### Código e scripts (`bbfc626..251668f`)
- [api/v1/admin_router.py](../../api/v1/admin_router.py)
- [api/v1/library_router.py](../../api/v1/library_router.py)
- [api/v1/runtime.py](../../api/v1/runtime.py)
- [commands/bucketows_worker.py](../../commands/bucketows_worker.py)
- [open_notebook/backup/service.py](../../open_notebook/backup/service.py)
- [open_notebook/vault/library.py](../../open_notebook/vault/library.py)
- [open_notebook/vault/storage.py](../../open_notebook/vault/storage.py)
- [scripts/backup](../../scripts/backup)

### Testes
- [tests/security/test_cr37_final_13.py](../../tests/security/test_cr37_final_13.py) *(novo)*
- [tests/integration/test_cr37_final_13_integration.py](../../tests/integration/test_cr37_final_13_integration.py) *(novo)*

### Documentação
- [docs/audits/CR37-FINAL-13.md](./CR37-FINAL-13.md) *(novo)*
- [docs/audits/CR37-FINAL-12.md](./CR37-FINAL-12.md)
- [docs/audits/RELEASE-STABILIZATION.md](./RELEASE-STABILIZATION.md)
- [CHANGELOG.md](../../CHANGELOG.md)
- `.ai-local/status/STATUS.md` e `AGENTS.md` *(arquivos locais de agentes, não versionados e ignorados pelo Git)*

### Confirmados integralmente inalterados (`git diff --name-only bbfc626..HEAD`)
- `pyproject.toml`, `uv.lock`, `.github/workflows/*`, `open_notebook/database/migrations/*`, `deploy/*` e `frontend/*`.

---

## 20. Veredito final e decisões pendentes do mantenedor

- **Veredito final:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`**
- **Resumo de conformidade:** todos os `8` achados obrigatórios (`F13-01..F13-08`), os `9` apontamentos da Rodada 1 e os `2` apontamentos `minor` da Rodada 2 do CodeRabbit CLI foram corrigidos e validados sobre a árvore final `251668f`, com `0` falhas em toda a matriz estática, documental, Compose, segurança (`320`), Python completo (`1134`), integração e stress SurrealDB `v2.7.0` `memory` (`109+4`) e `rocksdb` (`109+4`) e E2E Coolify da release (`1`). A revisão local está concluída com working tree limpa e commits exclusivamente locais.
- **Decisões pendentes do mantenedor:**
  1. **Publicação manual na branch da PR `#37`:** revisar os commits locais (`bbfc626..HEAD`) e executar manualmente `git push origin fix/release-stabilization` quando desejar disparar a CI remota e a revisão remota do CodeRabbit, resolvendo manualmente no GitHub as threads `[10]`, `[13]`, `[15]` e `[30]–[36]` após confirmação.
  2. **Bloqueio de merge (`pillow 13.0.0 / CVE-2026-137940`):** **não realizar merge na `main` nem deploy em produção** enquanto `pillow >= 13.1.0` não for publicado no PyPI e `pip-audit` estrito não retornar `exit 0`.
  3. **Transporte WebSocket SurrealDB (Thread `[23]` / `5051049334`):** aprovar ou agendar em ciclo dedicado a implementação de timeout de socket/RPC no `SurrealBackend` conforme proposta da Seção 13.3.
  4. **Ferramentas locais complementares (`Semgrep` e `SonarQube`):** decidir se deseja instalar o CLI oficial do Semgrep e autenticar o SonarQube CLI para os ciclos futuros da política `LOCAL-QUALITY-GATE-01`.
