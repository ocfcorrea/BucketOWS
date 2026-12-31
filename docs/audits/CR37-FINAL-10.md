# CR37-FINAL-10 — Encerramento técnico da PR #37 *(registro histórico)*

> **Nota histórica (atualizada em 2026-12-25):** este documento preserva o registro de auditoria da etapa `CR37-FINAL-10` e foi sucedido por [CR37-FINAL-11.md](./CR37-FINAL-11.md) e pelo fechamento vigente [CR37-FINAL-12.md](./CR37-FINAL-12.md).
>
> **Veredito histórico da etapa:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** — todos os bloqueadores internos avaliados na `CR37-FINAL-10` (integridade SHA-256 fora da trava, fencing transacional atômico nos reparos/reservas/reconciliação/limpeza, reconciliação limitada de reservas no worker e correções documentais) foram corrigidos, reproduzidos e validados em SurrealDB v2.7.0 (`memory` e `rocksdb`). O impedimento externo para merge permanece **`pillow 13.0.0 / CVE-2026-137940`** (`pip-audit` estrito exit `1`, sem versão oficial `>= 13.1.0` no PyPI).
>
> **Data:** 2026-12-24
> **Repositório / PR:** `ocfcorrea/BucketOWS` · PR `#37` (`OPEN`, `mergeStateStatus=BLOCKED`)
> **Branch:** `fix/release-stabilization`
> **Base `main`:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`

---

## 1. Resumo executivo

A auditoria `CR37-FINAL-10` partiu do HEAD `b04b7c3ecc5568e953bfb633b22994810f46d87b` (sincronizado com `origin/fix/release-stabilization`, `0` atrás / `0` à frente), verificou todas as **23 threads de revisão** (19 resolvidas, 4 abertas) e a revisão CodeRabbit `6498482638` (`b04b7c3`), reproduziu os defeitos reais confirmados no código vigente e aplicou correções mínimas e cirúrgicas sem alterar dependências, `pyproject.toml`, `uv.lock`, migrations (schema vigente `40`), workflows ou regras de proteção.

Os três problemas técnicos confirmados foram corrigidos e cobertos por regressões unitárias e de integração em SurrealDB v2.7.0 real (`memory` e `rocksdb`):

- **`CR37-F10-01` (P1 — Integridade SHA-256 no Vault):** `_upload_original_precheck` passou a validar existência, tipo arquivo, confinamento, leitura e SHA-256 exato também no ramo `approved` (antes verificava apenas `exists()`). Em caso de divergência, ausência ou `OSError`, uma cópia íntegra é preparada fora da trava. Se `storage_key` mudar entre pré-check e entrada na trava (ou na reentrada por lease existente), `_OriginalVerificationRequired` força a verificação fora da seção crítica, mantendo I/O pesado fora da trava de 15 s.
- **`CR37-F10-02` (P1/P2 — Fencing transacional dos reparos):** `_FileShaGuardLease.lock_guard_sql()` passou a validar atomicamente dentro da própria transação (`lock_state='active'`, `holder`, `owner_token`, `fencing_token`, `expires_at > time::now()`) e a incrementar `version` na trava `backup_lock:file_sha_<sha>`, bloqueando qualquer titular obsoleto com `SHA_GUARD_LOCK_LOST` -> `UploadLeaseLostError` mesmo na janela após `ensure_owned()` retornar OK. Reparos em `_existing_lease_reservation`, `approved`, `pending_delete`, `deleting`, `CREATE`, `reconcile_file_object_references` e `_cleanup_single_pending_unlink_surreal` foram integralmente protegidos.
- **`CR37-F10-03` (P2 — Reconciliação limitada de reservas no worker):** `reconcile_abandoned_upload_reservations` ganhou lote máximo (`DEFAULT_RECONCILE_BATCH_SIZE = 10`), orçamento de tempo (`DEFAULT_RECONCILE_MAX_SECONDS = 5.0`), paginação determinística por cursor (`GROUP BY file_id ORDER BY file_id ASC LIMIT $lim`), isolamento de falhas por objeto (sem interromper o restante do lote), interrupção imediata sob `FILE_RECONCILE_BLOCKED` sem avançar cursor sobre o item bloqueado, suporte a `stop_event`, registro explícito de erros de integridade/autorização e resumo estruturado. Em `commands/bucketows_worker.py`, `process_one_job()` roda antes da reconciliação e falhas no lote nunca interrompem o consumo da fila.

## 2. HEAD inicial

- **Local e remoto (`origin/fix/release-stabilization`):** `b04b7c3ecc5568e953bfb633b22994810f46d87b` (`0 29` à frente de `origin/main` `48ed2e639c64424bdefba9d8b7205fdbbde6b919`, working tree limpo).

## 3. HEAD final

- **Commits funcionais e de testes locais (sem push):**
  - `4812f55` — `fix(vault,worker): valida SHA fora da trava, aplica fencing transacional e limita reconciliacao por ciclo`
  - `b0a8b2a` — `test(stabilization): cobre regressoes CR37-FINAL-10 de integridade SHA, fencing e reconciliacao limitada`
- **Commits documentais:** `6b09af3` (relatório inicial `CR37-FINAL-10.md` + qualificações históricas) e commit documental imediatamente posterior contendo esta validação complementar (`E2E Coolify` executado sobre `6b09af3` e inspeção do limite temporal da reconciliação, sem alteração de código).
- **Remoto:** mantido inalterado em `b04b7c3ecc5568e953bfb633b22994810f46d87b` (sem `git push`, conforme `AGENTS.md` #7 e `.ai-local/instructions/GIT-POLICY.md`).

## 4. Estado da PR #37

- **Estado remoto verificado (leitura):** `OPEN`, `baseRefName=main`, `headRefOid=b04b7c3ecc5568e953bfb633b22994810f46d87b`.
- **Checks CI remotos (`run 51619335775` em `b04b7c3`):**
  - **PASS:** `CodeRabbit`, `Frontend Lint, Testes e Build`, `Gate A — Deployment Não-Root Docker-Native & Coolify`, `Integração e Concorrência SurrealDB v2.7.0 (memory)`, `Integração e Concorrência SurrealDB v2.7.0 (rocksdb)`.
  - **FAIL:** `Docs, Lint, Mypy e Testes de Segurança` (falha exclusivamente no passo `uv run --with pip-audit pip-audit` por `pillow 13.0.0 / CVE-2026-137940`, após `All checks passed!` no Ruff e `Success: no issues found in 75 source files` no Mypy) e `Gate Obrigatório de Aprovação (Todos os Gates CI)` (agregado).
- **Threads:** `23` totais (`19` resolvidas, `4` abertas — classificadas na seção 12). Nenhuma thread foi resolvida remotamente.

## 5. Matriz de rastreabilidade dos achados

| ID | Origem | Classificação | Causa raiz confirmada | Correção | Testes |
|---|---|---|---|---|---|
| **CR37-F10-01** | Thread `[22]` (`r5048059395`, `library.py:1360`) | **VALID — FIXED** | `_upload_original_precheck` no ramo `approved` retornava `storage_key` apenas com `target.exists()`, sem verificar leitura/SHA-256; consumidores também não verificavam troca de `storage_key` entre pré-check e trava. | `_verify_original_integrity` (confinamento + `exists` + `is_file` + SHA-256 + captura `OSError`); `_upload_original_precheck` valida SHA em `approved` e `pending_delete`; `_OriginalVerificationRequired` verifica fora da trava em `approved`, `pending_delete` e `_existing_lease_reservation`; reparo dobrado na própria transação protegida. | `test_f10_01_precheck_approved_validates_hash_existence_and_read_errors`, `test_f10_01_precheck_pending_delete_rejects_corrupt_and_unreadable`, `test_f10_01_corrupt_approved_transition_and_storage_key_change_repaired_atomically` (Memory + RocksDB). |
| **CR37-F10-02** | Review `6498482638` Additional Comment #1 | **VALID — FIXED** | `ensure_owned()` rodava em chamada separada antes de `run_transaction`; `UPDATE`s de reparo pós-commit em `approved` (`1788-1791`) e `pending_delete` (`1903-1913`) não verificavam `version`, estado, `storage_key` nem trava; `_existing_lease_reservation` não verificava trava nem estado. | `_FileShaGuardLease.lock_guard_sql()` / `lock_params()` embutidos em todas as transações protegidas pela trava SHA (reserva `approved`/`pending_delete`/`deleting`/`create`, `_fenced_repair_file_object`, `reconcile_file_object_references`, claim/revert/delete de `_cleanup_single_pending_unlink_surreal`). `SHA_GUARD_LOCK_LOST` -> `UploadLeaseLostError`. | `test_f10_02_atomic_fencing_blocks_stale_holder_after_ensure_owned_gap` (Memory + RocksDB) + `test_cr37_09_*`. |
| **CR37-F10-03** | Review `6498482638` Architecture Finding | **VALID — FIXED** | `reconcile_abandoned_upload_reservations` consultava todas as reservas expiradas sem `LIMIT`/ordenação e sem `try/except` por item; `worker.run_forever` executava a varredura antes de `process_one_job()`. | Limites `DEFAULT_RECONCILE_BATCH_SIZE=10` e `DEFAULT_RECONCILE_MAX_SECONDS=5.0`; paginação `GROUP BY file_id ORDER BY file_id ASC LIMIT $lim` com cursor rotativo; isolamento por item e log explícito de erros de integridade/autorização; cursor preservado em `FILE_RECONCILE_BLOCKED`; `stop_event`; worker prioriza `process_one_job()` e isola exceções do lote. | `test_f10_03_reconcile_abandoned_bounded_isolated_no_starvation_and_barriers`, `test_f10_03_worker_processes_jobs_even_when_reconciliation_fails_or_skips_barriers`, `test_f10_03_surreal_bounded_reconciliation_pagination_valid_leases_and_barriers` (Memory + RocksDB). |
| **CR37-F10-04** | Threads `[10]`, `[13]`, `[15]`, `[22]` | **CONCLUÍDO** | Detalhamento completo na seção 12. | Apenas `[22]` exigiu correção de código; `[10]`, `[13]` e `[15]` já estavam corrigidos e foram revalidados. | `test_cr37_03_queue_recovery_generations_preserve_history_and_retry` (Memory + RocksDB) + novos `F10`. |
| **CR37-F10-05** | Review `6498482638` Additional Comments #1, #2, #3 | **VALID — FIXED** | Afirmações excessivas em `CR37-FINAL-09.md` e `CHANGELOG.md` sobre ausência geral de eco, fencing atômico pré-`F10` e exceção de hash na reentrada de lease. | Qualificações explícitas adicionadas em `docs/audits/CR37-FINAL-09.md`, `CHANGELOG.md` e `docs/audits/RELEASE-STABILIZATION.md`, preservando histórico. | `scripts/validate_docs.py` + `tests/test_docs_integrity.py`. |

## 6. Evidências da reprodução (antes das correções)

1. **`CR37-F10-01`:** sonda direta contra `_upload_original_precheck` com `file_object` em `approved` apontando para arquivo com bytes divergentes (`corrupt.bin`):
   - Saída observada: `REPRO_F10_01_PRECHECK: {'needs_copy': False, 'validated_key': 'corrupt.bin', 'expected_sha_matches': False}`.
2. **`CR37-F10-02`:** inspeção direta confirmou que `ensure_owned()` era chamado separadamente antes de `run_transaction` e que os `UPDATE`s de reparo nas linhas `1788-1791` (`approved`) e `1903-1913` (`pending_delete`) não tinham cláusula de trava, `version` ou `quarantine_status`.
3. **`CR37-F10-03`:** sonda direta com dois candidatos `['file_object:bad', 'file_object:good']` onde o primeiro lançava `RuntimeError('falha isolada')`:
   - Saída observada: `REPRO_F10_03_STOPPED: {'seen': ['file_object:bad'], 'error': 'falha isolada'}` (`file_object:good` não foi reconciliado e a exceção abortava a varredura).
4. **Bug adicional encontrado durante a validação real (`test_f10_03_surreal_bounded_reconciliation...`):** na primeira versão do cursor, `last_file_id` avançava antes de `FILE_RECONCILE_BLOCKED`, fazendo o item bloqueado durante manutenção ser pulado após o retorno para `normal` (`assert 11 == 12`). Corrigido para avançar `last_file_id` somente após conclusão/falha efetiva do item, atingindo `total_scanned == 12` em `3` ciclos (`5 + 5 + 2`).

## 7. Causa raiz

- **`CR37-F10-01`:** otimização parcial no pré-check validava SHA-256 apenas em `pending_delete`, assumindo que arquivos `approved` sempre estariam íntegros apenas pela presença no diretório.
- **`CR37-F10-02`:** separação temporal (check-then-act) entre renovação da trava (`ensure_owned()`) e mutação no SurrealDB, agravada por `UPDATE`s de reparo sem predicado CAS completo nem verificação da trava.
- **`CR37-F10-03`:** varredura síncrona ilimitada executada antes de `process_one_job()` sem orçamento, cursor ou isolamento de erro por item.

## 8. Correção implementada

- Em `open_notebook/vault/library.py` (`4812f55`):
  - Adicionados `_verify_original_integrity`, `_OriginalVerificationRequired`, `DEFAULT_RECONCILE_BATCH_SIZE = 10`, `DEFAULT_RECONCILE_MAX_SECONDS = 5.0` e `_UNSET_CURSOR`.
  - `_upload_original_precheck` passou a exigir `_verify_original_integrity` (confinamento + `exists` + `is_file` + SHA-256 + captura `OSError`) em `approved` e `pending_delete`.
  - `_reserve_or_promote_file_object` rastreia `verified_keys` e `corrupt_keys` por chamada (até 6 tentativas), verificando chaves alteradas ou ainda não validadas fora da trava distribuída (incluindo `_existing_lease_reservation`, eliminando também o hash sob trava na reentrada por lease existente).
  - `_FileShaGuardLease.lock_guard_sql()` / `lock_params()` aplicam fencing transacional atômico com incremento de `version` em `backup_lock:file_sha_<sha>` dentro de: reservas (`approved`/`pending_delete`/`deleting`/`create`), `_fenced_repair_file_object` (substituindo os `UPDATE`s de reparo sem predicado), `reconcile_file_object_references` e claim/revert/delete de `_cleanup_single_pending_unlink_surreal`.
  - `reconcile_abandoned_upload_reservations` implementa paginação ordenada por `file_id`, orçamento por lote/tempo, cursor rotativo (preservando item bloqueado por manutenção/backup), isolamento de erros, log `ERROR` para `VaultIntegrityError`/`PermissionError` e retorno estruturado.
- Em `commands/bucketows_worker.py` (`4812f55`):
  - `thread_stop = threading.Event()` acionado junto com `stop_event` em `SIGTERM`/`SIGINT`.
  - `await self.process_one_job()` passou a executar antes da reconciliação limitada de reservas; exceções da reconciliação são capturadas localmente sem impedir o consumo da fila; quando há backlog (`next_cursor` ou `stopped_early`), o próximo lote curto roda com intervalo menor (`max(1.0, min(5.0, poll_interval))`).
- TTL da trava distribuída por SHA mantido exatamente em **`15 s`**.

## 9. Arquivos alterados

- **Código:** `open_notebook/vault/library.py`, `commands/bucketows_worker.py` (`4812f55`, `+606/-122`).
- **Testes:** `tests/security/test_cr37_final_10.py`, `tests/integration/test_cr37_final_10_integration.py` (`b0a8b2a`, `+870`).
- **Documentação (commit documental):** `docs/audits/CR37-FINAL-10.md`, `docs/audits/CR37-FINAL-09.md`, `CHANGELOG.md`, `docs/audits/RELEASE-STABILIZATION.md` (mais `.ai-local/status/STATUS.md` não rastreado).
- **Inalterados (verificado):** `pyproject.toml`, `uv.lock`, `.github/workflows/`, `open_notebook/database/migrations/`, `deploy/`.

## 10. Testes de regressão

- **Unitários ([tests/security/test_cr37_final_10.py](../../tests/security/test_cr37_final_10.py)):** 4 testes cobrindo hash divergente, ausente, `OSError`, path traversal em `approved`/`pending_delete`, lote limitado, isolamento de falhas (`RuntimeError`, `VaultIntegrityError`, `PermissionError`), cursor sem starvation, barreiras `FILE_RECONCILE_BLOCKED`, `stop_event`, orçamento de tempo e prioridade de `process_one_job()` no worker.
- **Integração SurrealDB v2.7.0 Memory e RocksDB ([tests/integration/test_cr37_final_10_integration.py](../../tests/integration/test_cr37_final_10_integration.py)):** 3 testes cobrindo corrupção/ausência/`OSError`/transição concorrente `approved -> pending_delete`/troca de `storage_key`/4x uploads concorrentes/leitura/ausência de leases residuais, perda de trava imediatamente após `ensure_owned()` (reserva e reconciliação) + liberação tardia de A sem afetar B + perda de resposta após commit em reparo, e paginação real `GROUP BY`/`ORDER BY`/`LIMIT` com 12 expirados, 1 lease válido preservado e barreira de manutenção.

## 11. Resultados completos das validações

Ambiente local: Windows PowerShell 5.1, Docker Desktop (containers isolados `bucketows-f10-mem`, `bucketows-f10-rocks` + volume `bucketows-f10-rocks-vol`, `bucketows-f10-mem-s`, todos removidos ao final), Git Bash (`C:\Program Files\Git\bin\bash.exe`) e `jq-1.7.1`.

| Validação | Comando / Escopo | Exit | Resultado | Tempo |
|---|---|---:|---|---|
| **Ruff (escopo CI + novos testes)** | escopo `.github/workflows/ci.yml` + `tests/integration/test_cr37_final_10_integration.py` | `0` | `All checks passed!` | < 1s |
| **Mypy (escopo CI)** | `76 source files` | `0` | `Success: no issues found in 76 source files` | ~30s |
| **Lockfile** | `uv lock --check` | `0` | `Resolved 243 packages in 0.70ms` | < 1s |
| **Validadores docs/Compose/schema** | `validate_docs.py`, `validate_compose.py`, `setup/cli.py validate`, `coolify/validate.py` | `0` | `53 docs`, `16 Compose + 2 workflows`, schema `69+17` | ~2s |
| **Compose `config --quiet`** | todos os perfis CI (CPU, NVIDIA, localhost, bind-interface, Coolify, dev) | `0` | `COMPOSE_CONFIG_OK=1` | ~5s |
| **Backend não-E2E/não-integração** | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -q -rs` (Git Bash + `jq-1.7.1`) | `0` | **`1121 passed, 2 skipped, 1 warning`** | `164,94s` |
| **Segurança completa** | `uv run pytest tests/security/ -q -rs` (Git Bash + `jq-1.7.1`) | `0` | **`307 passed, 2 skipped, 1 warning`** | `119,11s` |
| **Integração SurrealDB v2.7.0 (`memory`)** | `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -q -rs` | `0` | **`100 passed, 4 skipped, 6 warnings`** | `295,03s` |
| **Stress `memory` (geral + CR37)** | `BUCKETOWS_RUN_STRESS=1` em `test_surrealdb_concurrency_stress.py` e `test_cr37_remediation_03_stress.py` | `0` | **`2 passed` (`82,01s`) + `2 passed` (`50,25s`)** | `132,26s` |
| **Integração SurrealDB v2.7.0 (`rocksdb`)** | `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -q -rs` | `0` | **`100 passed, 4 skipped, 6 warnings`** | `297,26s` |
| **Stress `rocksdb` (geral + CR37)** | `BUCKETOWS_RUN_STRESS=1` em `test_surrealdb_concurrency_stress.py` + `test_cr37_remediation_03_stress.py` | `0` | **`4 passed`** | `87,82s` |
| **E2E Coolify da release (HEAD `6b09af3`)** | `$env:BUCKETOWS_RUN_COOLIFY_E2E="1"; uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | `0` | **`1 passed, 2 deselected`** | `320,50s` (`0:05:20`) |
| **`pip-audit` estrito** | `uv run --with pip-audit pip-audit` | **`1`** | **`pillow 13.0.0 / CVE-2026-137940`** (`Fix Versions` vazio); `open-notebook 0.1.1a0` skip esperado | ~4s |

**Skips e warnings transparentes:**
- Nos testes não-E2E/não-integração e de segurança: 2 skips POSIX Linux em `tests/security/test_cr37_preupgrade_recovery.py:119,142`; 1 warning `PydanticDeprecatedSince20` de `surreal_commands`.
- Nas suítes de integração: 4 skips são os testes opt-in `BUCKETOWS_RUN_STRESS=1` (executados separadamente e aprovados em ambos os engines); 6 warnings `InsecureSecretWarning` vêm do fixture sintético TOTP 80-bit de `test_cr37_05_runtime_and_cli_login_with_legacy_openbao_mfa`.
- **E2E Coolify (validação complementar no HEAD `6b09af3`):** executado integralmente o cenário `test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore` contra containers Docker Desktop reais usando `deploy/compose.coolify.yml` + override (`1 passed, 2 deselected in 320.50s`, exit `0`; os `2 deselected` pelo filtro `-k` foram `test_release_003_init_stack_requires_physical_identity_and_space` e `test_coolify_deployment_fix01_self_contained_initializers_and_recovery`). Nenhum container ou volume temporário `bkt-*` permaneceu após a execução.
- **Primeira coleta sem alvo explícito `tests`:** `uv run pytest --ignore=...` capturou cópia histórica local em `.ai-local/cr37-04/baseline/tests/` (`90` erros `import file mismatch`); reexecutado com `uv run pytest tests --ignore=...` (`1121 passed`).

### 11.1 Inspeção técnica do limite temporal da reconciliação (`max_seconds`)

A inspeção conjunta do código vigente (`6b09af3`) e dos testes em `tests/security/test_cr37_final_10.py` e `tests/integration/test_cr37_final_10_integration.py` comprova que **o limite `max_seconds` (`DEFAULT_RECONCILE_MAX_SECONDS = 5.0`) NÃO impede que uma única operação individual lenta bloqueie indefinidamente o consumo da fila no ciclo corrente**:

1. **Checagem cooperativa apenas entre itens (`open_notebook/vault/library.py:3287-3306`):** `deadline = time.monotonic() + time_budget` é avaliado exclusivamente antes do próximo item do lote (`if summary["scanned"] > 0 and time.monotonic() >= deadline: ... break`), não existindo preempção nem interrupção no meio de uma chamada a `reconcile_file_object_references(...)` ou durante a consulta inicial `SELECT ... GROUP BY file_id`. O próprio teste unitário `test_f10_03_reconcile_abandoned_bounded_isolated_no_starvation_and_barriers` (`tests/security/test_cr37_final_10.py:216-235`) reflete esse comportamento ao injetar `ticks = iter([0.0, 10.0])` com `max_seconds=0.1` e validar que o primeiro item é executado integralmente (`scanned=1`, `stopped_early=True` somente antes do segundo).
2. **Await bloqueante no loop do worker (`commands/bucketows_worker.py:553-556`):** `BucketOWSWorker.run_forever` executa `await asyncio.to_thread(self.library.reconcile_abandoned_upload_reservations, stop_event=thread_stop)` diretamente na iteração do loop principal `while not stop_event.is_set()`, sem `asyncio.wait_for(...)` e sem executor isolado para não interromper I/O síncrono por baixo. Se a thread bloqueada demorar ou travar, nem a iteração seguinte de `await self.process_one_job()` nem a verificação do loop para saída cooperativa avançam até o retorno da chamada síncrona.
3. **Ausência de timeout de socket por requisição no driver SurrealDB síncrono (`open_notebook/database/state_store.py:598-625` e `BlockingWsSurrealConnection._send`):** inspeção do conector `surrealdb.connections.blocking_ws.BlockingWsSurrealConnection._send` confirma `ws_sync.connect(self.raw_url, max_size=None, subprotocols=...)` sem `timeout` explícito e `self.socket.recv()` bloqueante. Uma consulta ou transação presa por perda silenciosa de pacote TCP/stall do servidor dentro de `reconcile_abandoned_upload_reservations` ou `reconcile_file_object_references` (ou mesmo nas checagens prévias `_is_backup_quiesce_active` / `_mutations_blocked_by_maintenance` no loop) pode travar a thread indefinidamente até erro de SO/TCP keepalive.
4. **Retries internos por item sem checagem de orçamento (`open_notebook/vault/library.py:3120-3165` e `_file_sha_distributed_guard`):** dentro de um único `reconcile_file_object_references`, a aquisição da trava distribuída (`80` tentativas) e o loop de retry transacional (`8` tentativas com backoff de `0.01 * (attempt + 1)`) não consultam `deadline` nem `stop_event`, podendo fazer um único item sob alta contenção ultrapassar `5,0 s` antes da checagem entre itens (com `reconcile_abandoned_upload_reservations` limitado em banco saudável principalmente por contenção finita, porém sem garantia temporal dura em nível de socket).
5. **Escopo real da mitigação implementada:** a mudança de `4812f55` prioriza `await self.process_one_job()` antes da reconciliação, limita acúmulos a `10` itens / orçamento cooperativo de `5,0 s` entre itens, isola exceções sem derrubar o worker e previne bloqueio entre múltiplos objetos; não resolve, porém, eventual travamento indefinido causado por chamada única bloqueante sem timeout de rede no cliente SurrealDB síncrono.

## 12. Estado de cada thread do CodeRabbit (PR #37)

Total remoto verificado via GraphQL: **23 threads** (`19` resolvidas, `4` abertas — nenhuma alterada remotamente):

| Thread | Local / Origem | Estado remoto | Classificação | Evidência |
|---|---|---|---|---|
| `[10]` `PRRT_kwDOWTXOdc7H6GQw` | `open_notebook/processing/queue.py` (orig `819`, outdated) | `OPEN` | **`ALREADY_FIXED — VERIFIED`** | `resume_upload_document` chama `_list_current_epoch_recovery_jobs` (inclui terminais e recusa reativação sem `recover-restored-upload`); `recover_restored_exhausted_upload` cria gerações `:gN` preservando histórico (`test_cr37_03_queue_recovery_generations_preserve_history_and_retry` PASS em Memory e RocksDB). |
| `[13]` `PRRT_kwDOWTXOdc7IEPSc` | `docs/BACKUP-RESTORE.md` (orig `19`, outdated) | `OPEN` | **`ALREADY_FIXED — VERIFIED`** | `docs/BACKUP-RESTORE.md:19` e `docs/RUNBOOK-UPDATE.md:208` já trazem o comando completo `python -m open_notebook.cli.maintenance recover-restored-upload ...`. |
| `[15]` `PRRT_kwDOWTXOdc7IEPSq` | `open_notebook/processing/queue.py` (orig `795`, outdated) | `OPEN` | **`ALREADY_FIXED — VERIFIED`** | `resume_upload_document` não cria novas gerações; `recover_restored_exhausted_upload` usa `$recovery_lock_rid` com fencing em transação, `$expected_prior_count` (`RECOVER_TERMINAL_CHANGED`) e `$blocking_rec` (`RECOVER_ACTIVE_RECOVERY_EXISTS`); corrida 4x aprovada em Memory e RocksDB. |
| `[22]` `PRRT_kwDOWTXOdc7Ip1zv` | `open_notebook/vault/library.py:1360` (current) | `OPEN` | **`VALID — FIXED`** | Corrigido em `4812f55` (`_verify_original_integrity` no ramo `approved` e verificação fora da trava via `_OriginalVerificationRequired`). |
| Threads `[00]–[09]`, `[11]–[12]`, `[14]`, `[16]–[21]` | 19 threads anteriores | `RESOLVED` | Preservadas | Mantidas resolvidas conforme histórico da PR #37. |

Comentários adicionais / arquitetural da revisão `6498482638` (`b04b7c3`):
- **Architecture Finding (worker / reconciliação ilimitada):** **`VALID — FIXED`** (`CR37-F10-03`, `4812f55`).
- **Additional Comment #1 (fencing dos reparos):** **`VALID — FIXED`** em código (`CR37-F10-02`, `4812f55`) e qualificado em docs (`CR37-F10-05`).
- **Additional Comment #2 (escopo de ausência de eco da CLI):** **`VALID — FIXED`** em docs (`CR37-F10-05`, restrito aos erros tratados pelo `_NoEchoArgumentParser`).
- **Additional Comment #3 (exceção de hash dentro da trava em `_existing_lease_reservation`):** **`VALID — FIXED`** em código (`_OriginalVerificationRequired` em `4812f55`) e qualificado em docs (`CR37-F10-05`).

## 13. Riscos residuais

- **P3 — Engine `memory` do SurrealDB v2.7.0:** usada exclusivamente em CI/testes (`APP_ENV=test`); travas distribuídas continuam proibidas em `memory` sob `production`.
- **P3 — Falhas persistentes na reconciliação limitada:** um item com erro de integridade ou permissão continua sendo registrado em `ERROR` e em `summary["errors"]`, avançando o cursor para não bloquear os demais; a investigação operacional depende da monitoração desses logs.
- **P3 — Eco fora do parser na CLI:** `_NoEchoArgumentParser` garante ausência de eco apenas nos erros do parser `argparse`; exceções de validação lançadas pelos comandos/helpers (ex.: `to_record_id` em `resume-upload --document-id ...`) são impressas em `stderr` pela CLI.
- **P3 — Limite físico do TTL de 15 s e fronteira pré-commit vs. pós-commit (*qualificado em `CR37-FINAL-11`*):** se uma chamada atrasar e o lease de `15 s` expirar ou for assumido por outro titular **antes** que o servidor valide `lock_guard_sql()` e comita a transação, a mutação falha fechada atomicamente com `SHA_GUARD_LOCK_LOST` -> `UploadLeaseLostError` sem alterar `file_object`; diferentemente, se `lock_guard_sql()` ainda era válida no momento em que o servidor executou e concluiu o commit, a mutação já foi persistida e uma perda de resposta/atraso de rede posterior entra pelo caminho idempotente de sonda e recuperação por lease existente (não sendo revertida por `SHA_GUARD_LOCK_LOST`), além de exigir retentativa pelo usuário caso um upload aguarde expiração de lock distribuído cujo titular anterior foi interrompido.
- **P3 — Limite temporal cooperativo da reconciliação no worker:** `max_seconds` (`5,0 s`) atua somente entre itens de `reconcile_abandoned_upload_reservations` e `BlockingWsSurrealConnection._send` realiza `recv()` síncrono sem timeout explícito por requisição; portanto, uma única consulta/transação bloqueada no SurrealDB ou operação individual lenta em `reconcile_file_object_references` (com até 80 tentativas de trava e 8 tentativas transacionais sem preempção) ainda pode bloquear o `await asyncio.to_thread(...)` de `BucketOWSWorker.run_forever` além de `5,0 s` (ou indefinidamente em stall TCP sem erro do servidor/SO). Nenhum código foi alterado nesta validação complementar; eventual timeout de transporte SurrealDB ou execução desacoplada fica registrada como melhoria futura mediante decisão do mantenedor.

## 14. Estado do bloqueio Pillow

- **Consulta PyPI direta (2026-12-24):** `latest=13.0.0`; versões `>= 12` publicadas: `12.0.0`, `12.1.0`, `12.1.1`, `12.2.0`, `12.3.0`, `13.0.0`. **`pillow==13.1.0` segue indisponível.**
- **`uv run --with pip-audit pip-audit`:** exit `1`, único achado `pillow 13.0.0 / CVE-2026-137940` (`Fix Versions` vazio).
- Nenhuma atualização, downgrade, backport, `--ignore-vuln`, `continue-on-error` ou alteração de `pyproject.toml`/`uv.lock`/CI foi realizada.

## 15. Decisões que exigem aprovação do mantenedor

1. **Bloqueio Pillow (`CVE-2026-137940`):** aguardar publicação oficial de `pillow>=13.1.0` no PyPI (recomendado) ou aprovar formalmente plano alternativo de mitigação/exceção temporária auditada.
2. **Publicação manual e revisão remota:** executar `git push origin fix/release-stabilization` quando desejar reexecutar CI/CodeRabbit sobre `4812f55` / `b0a8b2a` + commit documental e encerrar manualmente as threads `[10]`, `[13]`, `[15]` e `[22]` após conferência.

## 16. Confirmação das restrições operacionais

- Sem `git push`, sem merge, sem rebase, sem alteração ou resolução remota na PR #37.
- Sem alterações na `main`, sem deploy, sem acesso ao `OWS-SERVER-03`, sem alterações em Coolify/produção.
- Sem alterações em dependências, `pyproject.toml`, `uv.lock`, workflows, rulesets ou migrations (schema `40`).
- Sem `--ignore-vuln`, sem `continue-on-error`, sem enfraquecimento de RBAC/fencing/CAS/auditoria/testes.
- Nenhum arquivo local de instruções de IA (`AGENTS.md`, `.ai-local/`) ou segredo rastreado no Git.

## 17. Recomendação objetiva do próximo passo

1. Realizar `git push origin fix/release-stabilization` manualmente para atualizar a PR #37 com os commits locais da `CR37-FINAL-10` e confirmar a aprovação da nova revisão do CodeRabbit e dos jobs Memory/RocksDB/Frontend/Gate A.
2. **Manter a PR #37 bloqueada para merge** até que `pillow>=13.1.0` seja publicado no PyPI e `uv run --with pip-audit pip-audit` retorne `exit 0` estrito (momento em que o gate agregado passará e a PR poderá ser integrada).
