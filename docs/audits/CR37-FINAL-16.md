# CR37-FINAL-16 — Encerramento Definitivo de Estabilização, Segurança, Threads e Dependabot (PR #37)

- **Projeto:** BucketOWS (`0.1.1-alpha`)
- **Repositório:** `https://github.com/ocfcorrea/BucketOWS`
- **Pull Request:** `#37` (`fix/release-stabilization` → `main`)
- **Branch de trabalho:** `fix/release-stabilization`
- **Base `origin/main`:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`
- **Baseline inicial (`CR37-FINAL-15`):** `0cc9b1ad64f459ec8eafaf9b9f69430ed30efb20` (`c6e5f1d7` funcional + `0cc9b1ad` documental)
- **HEAD executável final validado:** `578410413d546cb0096f94bcbf778f7b35683e72` (`6` commits locais sobre `0cc9b1ad`; `74` commits à frente de `origin/main`)
- **Schema vigente:** `40` (inalterado; nenhuma migration criada ou editada)
- **SurrealDB:** Server `v2.7.0` · SDK Python `1.0.8` · `surreal-commands` `1.3.1`
- **Política aplicada:** `LOCAL-QUALITY-GATE-01` (sem SonarQube, por decisão vigente do mantenedor em `AGENTS.md`)
- **Data:** `2026-12-28` (`America/Sao_Paulo`)

---

## 1. Inventário Inicial Git, GitHub, CI e Dependabot (`F16-00`)

Antes de qualquer alteração de código ou dependência, foi verificado o estado local e remoto completo em modo somente leitura:

1. **Sincronização Git:**
   - `HEAD == origin/fix/release-stabilization == 0cc9b1ad64f459ec8eafaf9b9f69430ed30efb20` (`0` commits à frente ou atrás do remoto).
   - `origin/main == 48ed2e639c64424bdefba9d8b7205fdbbde6b919` (`68` commits de avanço na branch na chegada; `74` ao fim da parte executável `57841041`).
   - Árvore inicial limpa para alterações rastreadas.
2. **Checks remotos da PR #37 (`run 52307506681` sobre `0cc9b1ad`):**
   - `CodeRabbit`: **PASS**
   - `Integração e Concorrência SurrealDB v2.7.0 (memory)`: **PASS** (`job/161769508778`)
   - `Integração e Concorrência SurrealDB v2.7.0 (rocksdb)`: **PASS** (`job/161769508073`)
   - `Frontend Lint, Testes e Build`: **PASS** (`job/161769508658`)
   - `Gate A — Deployment Não-Root Docker-Native & Coolify (UID 10001 + RocksDB)`: **PASS** (`job/161769508608`)
   - `Docs, Lint, Mypy e Testes de Segurança`: **FAIL** (`job/161769508751`) — Ruff `0` erros, Mypy `75` arquivos `0` erros, falha **exclusiva** em `pip-audit` devido a `pillow 13.0.0` (`CVE-2026-137940`, sem versão corrigida publicada).
   - `Gate Obrigatório de Aprovação (Todos os Gates CI)`: **FAIL** (`job/161771780473`, cascata direta do `pip-audit`).
3. **Alertas Dependabot abertos no repositório (consultados em `2026-12-28`):**
   - Alerta `#37`: `pillow <= 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`, severidade `medium`, `patched=None`, manifesto `uv.lock`) — **ativo na PR #37**.
   - Alerta `#36`: `docutils < 0.23.1` (`CVE-2026-144966` / `GHSA-v94f-35v7-v735`, severidade `medium`, `patched=0.23.1`) — **na `main` antiga**, **já atualizado para `docutils==0.23.1` no `uv.lock` da PR #37**.
   - Alerta `#35`: `docutils < 0.23.1` (`CVE-2026-144963` / `GHSA-c3cf-rq9c-2hg9`, severidade `high`, `patched=0.23.1`) — **na `main` antiga**, **já atualizado para `docutils==0.23.1` no `uv.lock` da PR #37**.
4. **Threads e Revisão `6532591763` (`0cc9b1ad`):**
   - Total na PR `#37`: `52` threads (`41` resolvidas, `11` abertas: `8` `outdated=True` e `3` atuais em `0cc9b1ad`). Confirmado que a thread `5062240174` (`idx=35`) **já está marcada como resolvida (`isResolved=True`) remotamente**.
   - Revisão `6532591763` trouxe os `3` comentários inline correspondentes às threads atuais (`5075650316`, `5075650329`, `5075650338`) e **`4` comentários adicionais `Minor`** (`open_notebook/database/repository.py:204`, `open_notebook/database/state_store.py:714`, `docs/audits/CR37-FINAL-14.md:368` + `docs/audits/RELEASE-STABILIZATION.md:5`, e `CHANGELOG.md:10`).

---

## 2. Matriz de Rastreabilidade dos Achados (`F16-01..F16-09` e Comentários Adicionais)

| ID | Origem | Severidade | Arquivo(s) Afetado(s) | Causa Raiz & Impacto | Correção / Commit | Teste de Regressão | Classificação Final |
|---|---|---|---|---|---|---|---|
| `F16-01` | Thread `5075650316` (`PRRT_kwDOWTXOdc7JpTM-`) / Revisão `6532591763` | Major | `api/v1/admin_router.py`, `api/v1/runtime.py`, `open_notebook/database/state_store.py` | Em `backup_quiesce_renew`, `expected_conn` protegia contra socket substituído, mas não contra reutilização da mesma conexão compartilhada por outra requisição quando `count_inflight_vault_physical_ops` estourava prazo pós-SQL (ex.: sondagem OS em disco), derrubando o transporte de requests/heartbeats concorrentes. | Uso de instâncias dedicadas (`open_independent_backend` + `_scoped_backend` + `_effective_backend`) por etapa (`renew` e `inflight`) em `b586da4a`, fallback com `operation_scope`/`expected_op_token` + `_live_op_tokens` + `_is_op_or_backend_aborted` até espera de `_lock` e pós-handshake em `b586da4a` e `57841041`. | `test_f16_01_backup_renew_post_sql_timeout_uses_dedicated_conn_and_preserves_shared_backend`, `test_f16_01_operation_scope_prevents_cross_operation_abort_and_aborts_connecting_signin`, `test_f16_01_integration_real_surreal_backup_renew_isolates_shared_backend`. | `FIXED` |
| `F16-01-EXT1` | Comentário adicional #1 (`6532591763`) | Minor | `open_notebook/database/repository.py:204` | Em `_install_async_bounded_transport`, `sent_to_wire = True` só era atribuído após retorno de `await db.socket.send(...)`; timeout durante `send()` em `query` devolvia `SurrealTransportTimeoutError(indeterminate=False)` mesmo com gravação parcial no buffer/socket. | Marcação `send_attempted = True` antes de `await asyncio.wait_for(db.socket.send(...))` e classificação `SurrealMutationIndeterminateError` para `process == "query"`, preservando `indeterminate=False` para `connect` (`b586da4a`). | `test_f16_01_repository_send_phase_timeout_is_classified_indeterminate`. | `FIXED` |
| `F16-01-EXT2` | Comentário adicional #2 (`6532591763`) | Minor | `open_notebook/database/state_store.py:714` | Durante `signin`/`authenticate`/`use` em `_connect()`, a conexão ainda não estava publicada em `self._conn`; `abort_connection(permanent=True)` (ou direcionado por `op_token`) não fechava o socket em estabelecimento, obrigando o teardown a esperar o RPC timeout. | Registro atômico de `self._connecting_conns[id(db)] = (db, op_token)` fechado em `abort_connection`, somado ao fencing em `_get_conn()`, `_bounded_send` e `_live_op_tokens` (`b586da4a`, `57841041`). | `test_f16_01_operation_scope_prevents_cross_operation_abort_and_aborts_connecting_signin` (casos 1, 2, 3 e 4). | `FIXED` |
| `F16-02` | Thread `5075650329` (`PRRT_kwDOWTXOdc7JpTNI`) / Revisão `6532591763` | Minor | `open_notebook/vault/library.py`, `open_notebook/vault/storage.py` | `_cleanup_single_pending_unlink_surreal` retornava `1` sem remover `tmp/prep_locks/phys_fobj_<id>.lock` nem sua entrada `_prep_locks`, acumulando arquivos/locks indefinidamente. Além disso, `query_with_retry("BEGIN TRANSACTION; ... DELETE ...; COMMIT TRANSACTION;")` retornava `[]` no SurrealDB `v2.7.0`, mascarando confirmação em `_cleanup_single_replaced_original_surreal` e impedindo retorno real. | Uso de `run_transaction(...)` + flag `db_deleted` nos fluxos `DELETE $frid`, `DELETE $rrid` e `DELETE $prid`; limpeza via `cleanup_prepared_write_lock` no `finally` após sair de `with unlink_os_lock_cm:`; proteção de `tlock` + verificação de inode `(st_dev, st_ino)` em `VaultStorage` (`31bebf85`). | `test_f16_02_fobj_cleanup_lock_lifecycle_failures_and_20_cycles`, `test_f16_02_cleanup_prepared_write_lock_concurrency_and_non_creation`, `test_f16_02_integration_real_surreal_fobj_lock_cleanup_os_race_and_20_cycles` (Memory e RocksDB). | `FIXED` |
| `F16-03` | Thread `5075650338` (`PRRT_kwDOWTXOdc7JpTNN`) / Revisão `6532591763` | Minor | `scripts/backup`, `docs/BACKUP-RESTORE.md`, `docs/RUNBOOK-UPDATE.md`, `docs/audits/CR37-FINAL-15.md` | Orientação contraditória sugerindo backup "offline com todos os writers parados" sendo que `scripts/backup` falha com `BACKUP_REQUIRE_QUIESCE=true` e não gera manifesto consistente sem API compatível; faltavam também timeouts finitos explícitos nas 4 chamadas `curl` internas de `scripts/backup`. | Remoção da falsa alternativa offline em código/runbooks + errata em `CR37-FINAL-15.md`; adição de `--connect-timeout "${BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS}"` e `--max-time` (`BACKUP_HTTP_MAX_TIME_SECONDS` / `BACKUP_RESUME_MAX_TIME_SECONDS`) validados como inteiros positivos em todas as 4 chamadas `curl` (`8fdb87b6`). | `test_f16_03_backup_script_curl_timeouts_positive_validation_and_doc_sync` (inclui timeout inválido e socket blackhole TCP real). | `FIXED` |
| `F16-03-EXT3` | Comentário adicional #3 (`6532591763`) | Minor | `docs/audits/CR37-FINAL-14.md:368`, `docs/audits/RELEASE-STABILIZATION.md:5` | Texto ambíguo citava "`2` execuções por engine" / "`4` execuções de stress concorrente" em vez de distinguir "`1` corrida por engine com `4` testes aprovados por engine (`1` corrida em `memory` e `1` em `rocksdb`)". | Textos corrigidos em `CR37-FINAL-14.md:368` e `RELEASE-STABILIZATION.md:5` (`8fdb87b6`). | Verificado em `test_f16_03_backup_script_curl_timeouts_positive_validation_and_doc_sync` e `validate_docs.py`. | `FIXED` |
| `F16-03-EXT4` | Comentário adicional #4 (`6532591763`) | Minor | `CHANGELOG.md:10` | Frase afirmava ausência genérica de retry após timeout em `SurrealBackend.query`, sem distinguir consultas somente leitura / `idempotent=True` de mutações não idempotentes. | Qualificação explícita restringindo ausência de retry às **mutações não idempotentes** (`8fdb87b6`). | Verificado em `test_f16_03_backup_script_curl_timeouts_positive_validation_and_doc_sync`. | `FIXED` |
| `F16-04` | Backlog PR `#37` | Major/Minor | Ver Seção 4 abaixo | `8` threads abertas desatualizadas remanescentes de revisões anteriores (`41a1a402` e anteriores). | Classificação individual completa contra código vigente `57841041` (7 já corrigidas antes + 1 decisão justificada + thread `5062240174` confirmada já resolvida). | Revalidação em todas as suítes sobre `57841041`. | `ALREADY_FIXED` / `DEFERRED_JUSTIFIED` |
| `F16-05` | Backlog Dependabot | — | `uv.lock`, `frontend/package*.json` | `6` PRs abertas do Dependabot (`#31..#36`). | Auditoria técnica completa de compatibilidade, CI, peers, `engines.node`, AST de símbolos e política `.github/dependabot.yml` (ver Seção 5). | `npm ci`/checks e inspeção oficial de registros/logs. | `SUPERSEDED_BY_PR37` / `INCOMPATIBLE` / `DEFERRED_MAJOR_UPGRADE` |
| `F16-06` | Segurança / Auditorias | High/Med/Low | `frontend/package-lock.json`, `uv.lock` | `semver 6.3.1` (`GHSA-rfgr-cjwv-66j6`, `dev`), `pillow 13.0.0` (`CVE-2026-137940`), e achados Snyk OSS/Code sem patch ou major bloqueado. | `npm audit fix` aplicou patch `semver 6.3.1 -> 6.3.2` em 4 subdependências `dev` (`8fdb87b6`), zerando `npm audit`; `pillow` bloqueado no PyPI (`latest=13.0.0`); demais documentados em Seção 6. | `npm audit` = 0 em todos os níveis; `pip-audit` Linux estrito = `pillow 13.0.0`. | `FIXED` (`semver`) / `BLOCKED_EXTERNAL` (`pillow`) |
| `F16-07` | `AGENTS.md` | — | Revisão Local | Política obrigatória `LOCAL-QUALITY-GATE-01` exige CodeRabbit CLI (até 2 rodadas), Snyk e ferramentas nativas. | CodeRabbit R1 (`cfa84ad3` → `3 minor` → `FIXED` em `9b4418bb`) + R2 `--fresh` (`9b4418bb` → `2 minor` → `FIXED` em `57841041`) + Snyk CLI `v1.1310.0` (`57841041`) + validação estática e suítes completas. | Ver Seções 7 e 8. | `FIXED` |
| `F16-08` | `AGENTS.md` | — | Matriz Final | Validação final integral após última edição de código executável (`57841041`). | Execução integral de CI lint/mypy/docs/compose/security/unitários/Memory+RocksDB (120+120)/Gate A/Coolify E2E/Frontend. | Ver Seção 8. | `FIXED` (exceto `pip-audit` `pillow`) |

---

## 3. Detalhamento Técnico das Correções (`F16-01`, `F16-02`, `F16-03` e Achados CodeRabbit R1/R2)

### 3.1. `F16-01`: Isolamento por Conexão Dedicada, Fencing de `op_token` e Timeout em `send()` (`b586da4a`, `57841041`)

- **`api/v1/admin_router.py` (`backup_quiesce_renew`) e `api/v1/runtime.py` (`_effective_backend`, `_scoped_backend`):**
  - Cada subetapa de `POST /api/v1/internal/backup/renew` — renovação (`renew_dedicated_be`) e contagem opcional (`inflight_dedicated_be`) — agora instancia um `SurrealBackend` independente via `open_independent_backend(connect_timeout=..., rpc_timeout=...)` e vincula a thread via `rt._scoped_backend(...)` (`ContextVar` + `threading.local` em `_op_backend_local`).
  - Se houver timeout na contagem pós-SQL (`BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS`), ou na renovação (`SURREAL_BACKUP_COORD_TIMEOUT_SECONDS`), ou mesmo cancelamento de corrotina (`finally` em torno de `asyncio.wait_for`), o aborto encerra **exclusivamente** o `SurrealBackend` dedicado àquela tarefa (`permanent=True`), preservando a renovação já concluída (`inflight_vault_ops: {"total": -1}`) e **nunca** tocando o socket compartilhado `rt.backend`.
  - No modo fallback sem `open_independent_backend` (mocks parciais ou adaptadores customizados), a operação corre sob `backend_obj.operation_scope(token)` e o aborto passa `expected_op_token=...`.
- **`open_notebook/database/state_store.py` (`operation_scope`, `abort_connection`, `_connecting_conns`, `_live_op_tokens`, `_bounded_send`):**
  - Conexões em fase de estabelecimento (`signin`/`authenticate`/`use`) agora são registradas em `self._connecting_conns[id(db)] = (db, op_token)` antes da autenticação e removidas no `finally` de `_connect()`.
  - `abort_connection(permanent=..., expected_conn=..., expected_op_token=...)` valida ambos os filtros; se `permanent=True` ou se `expected_op_token` corresponder ao registro, encerra também os sockets em `_connecting_conns`.
  - Após apontamentos **R2-01** e **R2-02** do CodeRabbit CLI (`57841041`), foi adicionado `self._live_op_tokens` + `self._aborted_op_tokens` + `_is_op_or_backend_aborted()`: se a operação B tiver seu `op_token` abortado enquanto ainda aguarda `self._lock` (sem tocar a conexão de A) ou imediatamente após `ws_sync.connect(...)` durante o handshake WebSocket, B é encerrada com `SurrealTransportAbortedError` antes de publicar `db.socket` ou enviar `signin`/`use`/`query`.
- **`open_notebook/database/repository.py:204` (`_install_async_bounded_transport`):**
  - `send_attempted = True` é atribuído imediatamente antes de `await asyncio.wait_for(db.socket.send(...))`; assim, timeout durante a escrita em `process == "query"` levanta conservadoramente `SurrealMutationIndeterminateError(indeterminate=True)` sem retry automático, enquanto timeout em `connect` permanece `indeterminate=False`.

### 3.2. `F16-02`: Ciclo de Vida Completo das Travas `phys_fobj_*.lock` e Proteção de Inode (`31bebf85`)

- **`open_notebook/vault/storage.py` (`try_acquire_prepared_write_lock` e `cleanup_prepared_write_lock`):**
  - `try_acquire_prepared_write_lock` re-tenta de forma limitada quando detecta substituição ou remoção concorrente do arquivo de trava entre `open` e `flock` (em POSIX valida `(st_dev, st_ino)` de `fstat(fd)` contra `os.stat(lock_path)` sob `flock`, garantindo que todos os detentores compartilhem o mesmo inode).
  - `cleanup_prepared_write_lock(record_key)` adquire o `tlock` em memória de forma não bloqueante (`acquire(blocking=False)`), abre o caminho **sem `os.O_CREAT`** (nunca recria trava ausente), adquire trava OS exclusiva não bloqueante, confirma correspondência de inode (POSIX), remove o arquivo sob a trava em POSIX (ou após fechar em Windows tratando `OSError` ocupado), e remove `clean_key` de `self._prep_locks` antes de liberar `tlock`.
- **`open_notebook/vault/library.py` (`_cleanup_single_pending_unlink_surreal`, `_cleanup_single_replaced_original_surreal`, `_cleanup_single_prepared_original_surreal`):**
  - **Descoberta crítica validada em SurrealDB real `v2.7.0`:** a execução de `"BEGIN TRANSACTION; ... DELETE ... RETURN BEFORE; COMMIT TRANSACTION;"` via `backend.query_with_retry` (`conn.query`) devolve `[]` em SurrealDB `v2.7.0` + SDK `1.0.8` (porque o `COMMIT TRANSACTION;` zera o último resultado no `conn.query`), fazendo `bool(del_rows)` ser sempre `False` em runtime real e impedindo detecção de confirmação do `DELETE`. A migração das 3 transações finais de confirmação (`DELETE $frid`, `DELETE $rrid`, `DELETE $prid`) para `self.backend.run_transaction(...)` (`query_raw`) devolve efetivamente o registro deletado, preserva eventuais marcadores `THROW` da guarda distribuída de SHA-256 e impede retry cego sobre mutação transacional.
  - Em `_cleanup_single_pending_unlink_surreal`, `db_deleted` só é marcado como `True` após `run_transaction` confirmar a exclusão do `file_object`; a remoção de `phys_fobj_<id>.lock` e `_prep_locks` ocorre no `finally` **após** sair do contexto `with unlink_os_lock_cm:`, preservando integralmente a trava em erros pré-`DELETE` ou resposta perdida (`SurrealMutationIndeterminateError`).

### 3.3. `F16-03`: Coerência Operacional e Timeouts HTTP no Backup (`8fdb87b6`)

- **`scripts/backup`:** adicionadas variáveis `BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS` (`5`s padrão), `BACKUP_HTTP_MAX_TIME_SECONDS` (`25`s padrão) e `BACKUP_RESUME_MAX_TIME_SECONDS` (`10`s padrão) com validação estrita positiva `^([1-9][0-9]*)$`, aplicadas às 4 chamadas `curl` (`/quiesce`, renovação em background, `/renew` de drenagem e `/resume`). Removida a orientação contraditória `"ou com todos os writers parados"` na linha 255+.
- **`docs/BACKUP-RESTORE.md:12`, `docs/RUNBOOK-UPDATE.md:26-34` e `docs/audits/CR37-FINAL-15.md`:** alinhados para exigir execução pré-upgrade com imagem/API compatível em modo live-quiesce (sem alternativa offline incompatível com `BACKUP_REQUIRE_QUIESCE=true`).
- **Erratas de documentação (`6532591763` #3 e #4):** ajustada a descrição de contagem dos testes de stress em `CR37-FINAL-14.md:368` e `RELEASE-STABILIZATION.md:5`, e qualificada a ausência de retry em `SurrealBackend.query` exclusivamente para mutações não idempotentes em `CHANGELOG.md:10`.

---

## 4. Classificação Integral das `11` Threads Abertas da PR #37 (`F16-04`)

Inventário completo obtido via GraphQL `reviewThreads` na PR `#37` em `0cc9b1ad` (`total=52`: `41` já resolvidas no GitHub, incluindo `5062240174` confirmadamente `isResolved=True`; **`11` abertas**):

### 4.1. As `8` Threads Abertas Desatualizadas (`outdated=True`)

| `dbId` | GraphQL ID | Arquivo / Alvo Original | Severidade | Resumo do Apontamento | Verificação Contra Código Vigente (`57841041`) | Classificação |
|---|---|---|---|---|---|---|
| `5027145421` | `PRRT_kwDOWTXOdc7H6GQw` | `open_notebook/processing/queue.py` (`1e50887b`) | Major | Permitir retomar em `resume-upload` job de recuperação em `error`/`cancelled` e em `recover-restored-upload` quando recuperação anterior for terminal. | Corrigido nas etapas `CR37-FINAL-CLOSURE-04`/`06` (`recover-restored-upload` cria nova recuperação em terminal e preserva histórico). Mantido e validado na suíte `test_cr37_remediation.py` / `test_release_stabilization.py`. | `ALREADY_FIXED` |
| `5031568255` | `PRRT_kwDOWTXOdc7IEPSc` | `docs/BACKUP-RESTORE.md` (`6f867eb8`) | Minor | Invocação CLI completa `python -m open_notebook.cli.maintenance recover-restored-upload` e comportamento de `--password-stdin` (`getpass` em TTY). | Já corrigido em etapas anteriores (`python -m open_notebook.cli.maintenance ...` e suporte `getpass` quando `isatty()` em `cli/maintenance.py`). | `ALREADY_FIXED` |
| `5031568283` | `PRRT_kwDOWTXOdc7IEPSq` | `open_notebook/processing/queue.py` (`6f867eb8`) | Major | Selecionar próxima geração em `resume-upload` com guarda transacional de recuperação ativa para evitar duplicação concorrente. | Já corrigido em `CR37-FINAL-CLOSURE-04` com seleção transacional atômica e verificação única por base de recuperação (`BEGIN TRANSACTION` verificando ativo). | `ALREADY_FIXED` |
| `5051049334` | `PRRT_kwDOWTXOdc7IwotZ` | `commands/bucketows_worker.py` (`951a2754` / `bbfc6263`) | Major | Timeout ilimitado em `socket.recv()` de `surrealdb==1.0.8` podendo prender `reconcile` no loop do worker em `SIGTERM`. | Superado estruturalmente em `CR37-FINAL-15` (`F15-05B`, `03a2f411`) com `_install_bounded_transport` (connect/RPC/send/recv timeouts finitos + socket discard), validado em proxy TCP blackhole sem travar loop. | `ALREADY_FIXED` *(histórico de `F15-05B`)* |
| `5063942830` | `PRRT_kwDOWTXOdc7JOOWn` | `open_notebook/vault/library.py` (`c262eeb0`) | Minor | `record_pending_rag_cleanup` sobrescrevia `rag_index_cleaning` ativo de outro executor e limpava `owner`. | Já corrigido em `CR37-FINAL-14` (`b79b1ba` / `97fff89`, `F14-01`), preservando owner, prazo e fence em claim ativo alheio e validado em `test_cr37_final_14_integration.py` (Memory e RocksDB). | `ALREADY_FIXED` |
| `5067127037` | `PRRT_kwDOWTXOdc7JVhiY` | `api/v1/runtime.py` (`41a1a402`) | Major | Sonda de drenagem excluía `prepared_original_pending_unlink` com produtor ainda ativo na escrita física. | Já corrigido em `CR37-FINAL-15` (`F15-01/02`, `03a2f411`), validado por processo OS real em `test_f15_01_02_remote_process_os_locks_and_sigkill_recovery_real_db`. | `ALREADY_FIXED` |
| `5067127046` | `PRRT_kwDOWTXOdc7JVhif` | `api/v1/runtime.py` & `docs/audits/CR37-FINAL-14.md` (`41a1a402`) | Major | Contagem remota de `physical_unlink_inflight` e `replaced_original_deleting` expirados e coerência documental em `CR37-FINAL-14.md:108`. | Já corrigido em `CR37-FINAL-15` (`F15-01/02` e `F15-07`), mantendo trava OS `phys_fobj_*`/`rec_key` ativa e sondada em `runtime.py`/`backup/service.py`. | `ALREADY_FIXED` |
| `5067127076` | `PRRT_kwDOWTXOdc7JVhi2` | `open_notebook/vault/library.py` (`41a1a402`) | Major | `hb_backend.reset_connection()` pós-`join(timeout=2.0)` bloqueava esperando `self._lock` retido por `_beat` travado. | Já corrigido em `CR37-FINAL-15` (`F15-04`, `03a2f411`) com `hb_backend.abort_connection(permanent=True)` non-blocking sob `_socket_ref_lock`. | `ALREADY_FIXED` |

### 4.2. As `3` Threads Abertas Atuais (`outdated=False`)

| `dbId` | GraphQL ID | Arquivo / Linha (`0cc9b1ad`) | Severidade | Achado | Resolução em `CR37-FINAL-16` | Classificação |
|---|---|---|---|---|---|---|
| `5075650316` | `PRRT_kwDOWTXOdc7JpTM-` | `api/v1/admin_router.py:2296` | Major | Restringir aborto em `backup_quiesce_renew` à operação que expirou, sem interromper outras requisições na mesma conexão. | `b586da4a` + `57841041` (instâncias dedicadas + `op_token`/`_live_op_tokens` + pré-handshake). | `FIXED` |
| `5075650329` | `PRRT_kwDOWTXOdc7JpTNI` | `open_notebook/vault/library.py:6438` | Minor | Liberar trava `phys_fobj_*` e `_prep_locks` somente após exclusão confirmada do `file_object`. | `31bebf85` (`run_transaction` + `db_deleted` + `cleanup_prepared_write_lock` fora do lock). | `FIXED` |
| `5075650338` | `PRRT_kwDOWTXOdc7JpTNN` | `scripts/backup:255` | Minor | Remover recomendação offline incompatível com `BACKUP_REQUIRE_QUIESCE=true` em script/runbooks. | `8fdb87b6` (texto corrigido em `scripts/backup`, `BACKUP-RESTORE.md`, `RUNBOOK-UPDATE.md`, errata em `CR37-FINAL-15.md` + timeouts `curl`). | `FIXED` |

### 4.3. Lista Objetiva de Threads Prontas para Resolução Manual Pós-Push

Após o mantenedor executar o `git push` de `fix/release-stabilization` e confirmar o CI/nova revisão do CodeRabbit na PR `#37`, **todas as `11` threads abertas** listadas acima (`5027145421`, `5031568255`, `5031568283`, `5051049334`, `5063942830`, `5067127037`, `5067127046`, `5067127076`, `5075650316`, `5075650329`, `5075650338`) possuem base técnica verificada para resolução manual no GitHub. *(Nenhuma thread foi resolvida remotamente por este agente, em conformidade com `AGENTS.md` e `GIT-POLICY.md`.)*

---

## 5. Decisão Individual Fundamentada sobre PRs do Dependabot (`#31..#36`) (`F16-05`)

Análise individual baseada nos metadados reais do GitHub, logs de falha do GitHub Actions, árvores `pyproject.toml`/`uv.lock`/`frontend/package*.json`, política [`.github/dependabot.yml`](../../.github/dependabot.yml) (que mantém `version-update:semver-major` ignorado durante estabilização), `engines.node` e inspeção AST de símbolos usados em `frontend/src`:

| PR | Branch / HEAD | Pacote e Versão | Status CI Observado | Causa Raiz / Evidência Técnica | Classificação & Ação Recomendada ao Mantenedor |
|---|---|---|---|---|---|
| **#36** | `dependabot/uv/python-security-5338091b9d` (`254566f9`) | `docutils` `0.22.4` → `0.23.1` | FAIL (`run 50976784367` em `main` `48ed2e6`: `pillow` no `pip-audit` + falha concorrente pré-fix de `memory`) | O pacote `docutils==0.23.1` **já está incorporado e travado no `uv.lock` da PR #37** (`0` vulnerabilidades no Snyk OSS). A PR #36 roda contra `main` desatualizada. | **`SUPERSEDED_BY_PR37`** — Fechar PR `#36` após integrar PR `#37` (os alertas `#35`/`#36` de `docutils` desaparecem com a PR `#37`). |
| **#35** | `dependabot/npm_and_yarn/frontend/eslint-10.17.0` (`ea9fdafe`) | `eslint` `9.31.0` → `10.17.0` (`dev`) | FAIL (`run 50724773393`, `npm run lint`: `TypeError: (0 , brace_expansion_1.expand) is not a function` em `minimatch`/`FlatConfigArray`) | Incompatibilidade real no stack `eslint-config-next@16.5.1` / plugins ESLint v9 com `eslint@10.17.0`; ademais é major dev bloqueado pela política `.github/dependabot.yml`. | **`INCOMPATIBLE`** (e `DEFERRED_MAJOR_UPGRADE`) — **Fechar** PR `#35`. |
| **#34** | `dependabot/npm_and_yarn/frontend/vitejs/plugin-react-6.3.1` (`0523cebd`) | `@vitejs/plugin-react` `4.7.0` → `6.3.1` (`dev`) | FAIL (`run 50724753923`, `npm ci`: `ERESOLVE could not resolve`) | Exige `peer vite@"^8.0.0"`, incompatível com `vite@7.3.8` travado no projeto (`ERR! ERESOLVE`). Salto major de devDependency sem vulnerabilidade vinculada. | **`INCOMPATIBLE`** — **Fechar** PR `#34`. |
| **#33** | `dependabot/npm_and_yarn/frontend/typescript-7.0.2` (`63a30112`) | `typescript` `5.8.3` → `7.0.2` (`dev`) | FAIL (`run 50724733878`, `npm ci`: `ERESOLVE`) | `eslint-config-next@16.5.1` declara `peerOptional typescript@">=4.8.4 <6.1.0"`, rejeitando TypeScript `7.x`; mudança de major de toolchain fora de estabilização. | **`INCOMPATIBLE`** — **Fechar** PR `#33`. |
| **#32** | `dependabot/npm_and_yarn/frontend/jsdom-31.3.0` (`feb1349d`) | `jsdom` `26.1.0` → `31.3.0` (`dev`) | FAIL (`run 50724700287`, Frontend `TypeError` em `undici/lib/interceptor/decompress.js`; Memory falhou em `test_rg05_3_fix02` pré-fix da `main` `48ed2e6`, não causado por `jsdom`) | `jsdom@31.3.0` exige `engines.node = "^22.22.2 \|\| ^24.15.0 \|\| >=26.0.0"`, incompatível com Node `22.12` do CI (`.github/workflows/ci.yml`), quebrando o pool Vitest. A falha de `memory` no log dessa PR decorreu exclusivamente do commit antigo `48ed2e6` da `main` (já corrigido na PR #37 desde `94544e4`). | **`INCOMPATIBLE`** — **Fechar** PR `#32`. |
| **#31** | `dependabot/npm_and_yarn/frontend/lucide-react-1.91.0` (`96f3fd8b`) | `lucide-react` `0.525.0` → `1.91.0` (prod) | PASS antigo (`run 50724681803` em `2026-12-21` sobre `48ed2e6`) | Embora os `109` ícones importados em `frontend/src` existam nas definições `.d.ts` da `1.91.0` (`MISSING=0`), o pacote tem `0` CVEs, viola `.github/dependabot.yml` (suspensão de semver-major durante estabilização), está `BEHIND` em relação à PR #37 e não pode furar a fila de congelamento funcional pós-matriz E2E. | **`DEFERRED_MAJOR_UPGRADE`** — **Adiar/fechar** PR `#31` e reavaliar somente em ciclo pós-release dedicado. |

---

## 6. Consolidação de Vulnerabilidades e Auditorias de Segurança (`F16-06`)

### 6.1. Vulnerabilidades Corrigidas Nesta Etapa (`8fdb87b6`)

- **`semver` `6.3.1` → `6.3.2` (`GHSA-rfgr-cjwv-66j6` / ReDoS, moderada, 4 caminhos `dev` em `frontend/package-lock.json`):** corrigida via `npm audit fix` sem `--force` ou alteração de `frontend/package.json`. Após o patch, `npm audit --omit=dev --audit-level=high`, `npm audit --audit-level=high` e `npm audit` passaram integralmente com **`0 vulnerabilities`** (`exit 0`).

### 6.2. Inventário Completo de Pendências e Bloqueios Externos (Estado em `57841041`)

| Ferramenta | Pacote / Regra | Versão | Severidade | IDs / Referência | `fixedIn` / PyPI | Situação e Decisão |
|---|---|---|---|---|---|---|
| `pip-audit` & Snyk Py | `pillow` | `13.0.0` | Medium (`CVE-2026-137940`) | `CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9` / Alerta `#37` | `fixedIn=[]`; PyPI live `latest=13.0.0` (sem `13.1.0` ou `14.x`) | **`BLOCKED_EXTERNAL`** — Bloqueio oficial da PR #37 (`pip-audit` Linux `exit 1`; sem `--ignore-vuln`). |
| Snyk Py OSS | `httpx` | `0.28.1` | 1 High, 1 Medium | `SNYK-PYTHON-HTTPX-23352778`, `SNYK-PYTHON-HTTPX-23352826` | `fixedIn=[]` (`[0,]`, último da série `0.28.x`) | **`BLOCKED_EXTERNAL`** — Transiente e direto sem correção publicada. |
| Snyk Py OSS | `pdfminer.six` | `20260107` | 1 High, 3 Medium | `SNYK-PYTHON-PDFMINERSIX-24223825`, `-24223826`, `-24633350`, `-24633351` | `fixedIn=[]` (versão mais recente no PyPI) | **`BLOCKED_EXTERNAL`** — Transiente via extração PDF sem release corrigida upstream. |
| Snyk Py OSS | `loguru` | `0.7.3` | 1 Medium | `SNYK-PYTHON-LOGURU-22132235` | `fixedIn=[]` | **`BLOCKED_EXTERNAL`** — Sem versão corrigida publicada. |
| Snyk Py OSS | `langgraph` | `1.2.20` | 1 Low | `SNYK-PYTHON-LANGGRAPH-17817813` | `fixedIn=[]` | **`BLOCKED_EXTERNAL`** — Sem versão corrigida publicada. |
| Snyk Py OSS | `fastmcp-slim` | `3.4.11` | 1 Low | `SNYK-PYTHON-FASTMCPSLIM-24745441` | `4.2.8` (exige salto major `3 -> 4` em dependência transitiva de `content-core`) | **`DEFERRED_JUSTIFIED`** — Não importado diretamente pelo runtime do BucketOWS; atualização major congelada durante estabilização. |
| Snyk FE OSS | `axios` | `1.22.0` | 1 Medium | `SNYK-JS-AXIOS-24427179` (`Improper Handling of Case Sensitivity`) | `fixedIn=[]` (sem patch disponível; `npm audit` = 0) | **`BLOCKED_EXTERNAL`** *(mitigado defensivamente no cliente por `assertSafeApiRequestUrl()`)*. |
| Snyk Code (`57841041`) | `python/PT` | — | Error (1 único erro não-teste) | `api/v1/library_router.py:900` | — | **`FALSE_POSITIVE`** — Confinamento duplo `_ensure_confined_original_path` antes da entrega HTTP e coberto por `test_snyk_pt_router_blocks_file_outside_originals_and_symlink`. Nos arquivos modificados em `CR37-FINAL-16`: `0` errors e `0` warnings (`35` `note` em fixtures/testes/caminhos confinados). |
| Snyk IaC | `deploy`, `docker` | — | — | `code=1010` ("Could not find any valid IaC files") | — | **`BLOCKED_EXTERNAL` / N/A** — Repositório usa Docker Compose/Dockerfiles (sem Terraform/K8s/ARM); cobertos integralmente por `scripts/validate_compose.py` e `16` `docker compose config --quiet`. |
| Semgrep CLI | Não instalado | — | — | `which("semgrep") is None` | — | **`BLOCKED_EXTERNAL`** — Ferramenta ausente neste host; sem instalação no projeto por regra do `AGENTS.md`. |
| SonarQube | — | — | — | — | — | **Fora de escopo** por decisão explícita do mantenedor (`AGENTS.md` `LOCAL-QUALITY-GATE-01`). |

> Nota positiva: `docutils 0.23.1`, `httpx2 2.18.2` e `httpcore2 2.18.2` possuem **`0` vulnerabilidades** no Snyk OSS e no `pip-audit`.

---

## 7. Revisões Locais CodeRabbit CLI (`F16-07` — Máximo de `2` Rodadas Respeitado)

Ferramenta: `"C:\Users\ocfco\AppData\Local\Programs\coderabbit\coderabbit.exe"` `v1.20261221.1` · autenticado (`authenticated: true`) · escopo `--agent --base-commit 0cc9b1ad64f459ec8eafaf9b9f69430ed30efb20` (`17` arquivos versionados; `0` segredos/arquivos de agente no escopo).

| Rodada | Tree Revisado | Status / Duração | Achados | Tratamento Realizado | Commit Resultante |
|---|---|---|---|---|---|
| **Rodada 1** | `cfa84ad3` | `review_completed` (`5m39s`) | `0` critical, `0` major, **`3` minor** (exclusivamente em testes `F16`: confirmação de saída/resultado de thread concorrente em `test_cr37_final_16.py:426-427`, prova de alcance efetivo do socket blackhole/mensagem quiesce em `:960-961`, tratamento de `TimeoutExpired` antes de `kill()` em `test_cr37_final_16_integration.py:305-307`). | Todos os `3` confirmados como **`VALID`** e corrigidos mantendo integridade estrita dos asserts. | `9b4418bb` (`FIXED` — `14 passed` imediato) |
| *Execução em cache (ignorada)* | `9b4418bb` (sem `--fresh`) | `reused: true` (`24s`) | `0` (`"No fresh detailed file review was performed in this run"`) | Rejeitada como prova de verificação; reexecutada com `--fresh` na Rodada 2 real. | — |
| **Rodada 2 (`--fresh`)** | `9b4418bb` | `review_completed` (`6m59s`) | `0` critical, `0` major, **`2` minor** em `open_notebook/database/state_store.py`: **`R2-01`** (`:736-739`, registrar cancelamento de `expected_op_token` enquanto B aguarda `_lock` sem tocar a conexão de A) e **`R2-02`** (`:1050-1057` / `_bounded_send`, checar `op_token` abortado imediatamente após `ws_sync.connect` antes de `db.socket = ws_conn` e antes de enviar `signin`/`use`). | Ambos confirmados como **`VALID`** e corrigidos com `_live_op_tokens` + `_is_op_or_backend_aborted()` e novos casos determinísticos na suíte. | `57841041` (`FIXED` — validado por toda a matriz F16-08) |

> Teto estrito de **2 rodadas** respeitado (`AGENTS.md`): não foi executada 3ª rodada; todas as correções finais de `57841041` foram revalidadas integralmente na matriz `F16-08` abaixo.

---

## 8. Matriz Completa de Validação Final (`F16-08`) Sobre `57841041`

Todas as verificações abaixo foram executadas efetivamente sobre a árvore executável final `578410413d546cb0096f94bcbf778f7b35683e72` (com `.ai-local/cr37-04` (`jq 1.7.1`), `C:\Program Files\Git\bin` (`bash.exe`) e `PYTHONUTF8=1` no Windows):

| Gate / Verificação | Comando / Escopo Executado | Resultado | Duração | Exit Code | Observações Reais |
|---|---|---|---|---:|---|
| Git higiene / segredos / migrations | `uv lock --check` · `git ls-files` proibidos · `git grep` segredos · `git diff --check 0cc9b1ad..HEAD` · diff em `migrations/` | `243 pkgs` OK · `0` proibidos · `0` segredos · `0` whitespace · `0` alterações em migrations | `<2s` | `0` | Schema `40` intacto; nenhum `.env` ou arquivo de agente rastreado. |
| Integridade documental | `uv run python scripts/validate_docs.py` · `uv run pytest tests/test_docs_integrity.py -v` | `53 docs` OK · `2 passed` | `0.12s` | `0` | Sem links quebrados ou desvios de variáveis. |
| YAML / Setup / Coolify / Compose | `validate_compose.py` · `setup validate` · `coolify validate` · `16` execuções `docker compose ... config --quiet` (combinadas + standalone base) | `16 Compose + 2 workflows` OK · `69+17` schema OK · `16/16 config` OK | `~5s` | `0` | Os 6 fragmentos de override (`cpu`, `production.cpu`, `nvidia`, `localhost`, `bind-interface`, `test-override`) são validados combinados com seus respectivos arquivos-base como na CI. |
| Ruff (`ci.yml` + modificados) | `uv run ruff check ...` (escopo integral da CI + `repository.py` + `test_cr37_final_16*` + `test_cr37_final_12_integration.py`) | `All checks passed!` | `~1s` | `0` | `0` erros. |
| Mypy (`ci.yml` + modificados) | `uv run python -m mypy ...` (`79 source files`) | `Success: no issues found in 79 source files` | `~6s` | `0` | `0` erros. |
| Testes de segurança Python (Windows host + `jq` + Git Bash) | `uv run pytest tests/security/ -v -rs` | `340 passed, 2 skipped, 1 warning` (`342` itens) | `162.11s` | `0` | Os `2 skipped` são POSIX exclusivos (`test_cr37_preupgrade_recovery.py:119,142`) executados separadamente em Linux abaixo. Nota: sem `C:\Program Files\Git\bin` antes do `WindowsApps` no `PATH`, `test_rg05_3_fix05` falhava ao invocar o stub WSL `WindowsApps\bash.EXE`; com Git Bash nativo passa normalmente. |
| Testes POSIX `test_cr37_preupgrade_recovery.py` (Container Linux `python:3.12-slim`) | `docker run --rm ... pytest tests/security/test_cr37_preupgrade_recovery.py -v -rs` | **`11 passed, 0 skipped`** | `1.76s` | `0` | Cobre integralmente os `2` casos pulados no Windows host (`0` gaps POSIX). |
| Suíte Python completa não-E2E/não-integração | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -v -rs` | **`1154 passed, 2 skipped, 1 warning`** (`1156` itens) | `206.08s` | `0` | Incremento de `+6` casos (`test_cr37_final_16.py`) sobre os `1148 passed` da `CR37-FINAL-15`. |
| SurrealDB `v2.7.0` **`memory`** (`cli.db` + integração) | `cli.db bootstrap` + `cli.db migrate` + `uv run pytest tests/integration/ -v -rs` | `bootstrap=0`, `migrate=0`, **`116 passed, 4 skipped`** | `470.87s` | `0` | Os `4 skipped` correspondem aos 4 testes de stress que exigem `BUCKETOWS_RUN_STRESS=1` (executados logo abaixo). |
| SurrealDB `v2.7.0` **`memory`** stress (`BUCKETOWS_RUN_STRESS=1`) | `uv run pytest test_cr37_remediation_03_stress.py test_surrealdb_concurrency_stress.py -v -rs` | **`4 passed, 0 skipped`** | `142.22s` | `0` | Total efetivo em `memory`: **`120 passed, 0 failed`**. |
| SurrealDB `v2.7.0` **`rocksdb:/mydata/int.db`** (`cli.db` + integração + stress) | `--user 0:0` + `bootstrap` + `migrate` + `BUCKETOWS_RUN_STRESS=1 pytest tests/integration/ -v -rs` | `bootstrap=0`, `migrate=0`, **`120 passed, 0 skipped`** | `549.27s` | `0` | Execução completa (116 integração + 4 stress) numa única passada com volume isolado removido ao final. |
| **Gate A** (CI Deploy Non-Root + RocksDB UID 10001) | `BUCKETOWS_RUN_DEPLOY_RELEASE_GATE=1 uv run pytest tests/e2e/test_coolify_release_gate_nonroot.py -v -rs` | **`2 passed, 1 skipped`** | `53.17s` | `0` | O `1 skipped` corresponde ao Gate B (`BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1` não habilitado no gate rápido de CI, idêntico ao `.github/workflows/ci.yml`). |
| **Coolify Production E2E** | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | **`1 passed, 2 deselected`** | `359.96s` | `0` | Stack completa + Ollama/Whisper + restore isolado validados em Docker Desktop. |
| Frontend (`frontend/`) | `npm audit --omit=dev --audit-level=high` · `npm audit --audit-level=high` · `npm audit` · `npx tsc --noEmit` · `npm run lint` · `npm run test` · `npm run build` | Todos `exit 0`; **`0 vulnerabilities`**, **`0` erros TS/ESLint** (`81` warnings pré-existentes), **`60 files / 726 passed`**, **`32` rotas** | `~2m11s` | `0` | Validação completa pós-patch `semver 6.3.2`. |
| Auditoria Python (`pip-audit`) + PyPI Live | `pip-audit` em container Linux `python:3.12-slim` sobre `uv export --frozen` (`--no-dev` e completo) + `https://pypi.org/pypi/pillow/json` | **`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`** | `~12s` | **`1`** | No host Windows, `uv run --with pip-audit` falhou em `exit 2` por lock de trampoline (`os error -2147024786`); a prova limpa no container Linux reproduz integralmente o CI (`exit 1`, PyPI `latest=13.0.0`). |
| Snyk CLI (`v1.1310.0`) | `snyk code test` (`57841041`); `snyk test` Python OSS & Frontend OSS; `snyk iac test deploy docker` | Code `0` novos achados nos modificados; Python `10` únicos; FE `1` (`axios`); IaC `0` arquivos K8s/TF (`code=1010`) | `~1m21s` + `49s` | `1`/`3` | Ver detalhes e classificações na Seção 6.2. |
| Higiene Docker Desktop | `docker ps -a` · `docker volume ls` após todos os testes | **`0` containers/volumes residuais do BucketOWS** | `<1s` | `0` | Todos os containers e volumes temporários (`f16-ci-*`, E2E) removidos em blocos `finally`. |

> **Observação documental para etapas futuras pós-`CR37-FINAL-16`:** o último commit exclusivamente documental (`CR37-FINAL-16.md`, `RELEASE-STABILIZATION.md`, `CHANGELOG.md` final e `.ai-local/status/STATUS.md` não versionado) foi validado em seguida apenas com os gates documentais/Git (`validate_docs.py`, `test_docs_integrity.py`, checagem de arquivos proibidos e árvore limpa), preservando o SHA `57841041` como referência intacta de código e testes executáveis.

---

## 9. Inventário de Commits Locais e Arquivos Modificados

Commits locais criados sobre `0cc9b1ad` na branch `fix/release-stabilization` (além do commit documental final que inclui este arquivo):

1. `b586da4a` — `fix(database,api): isola abort por operacao e conexao dedicada no renew do backup`
   - `api/v1/admin_router.py`, `api/v1/runtime.py`, `open_notebook/database/repository.py`, `open_notebook/database/state_store.py`
2. `31bebf85` — `fix(vault): remove travas phys_fobj_* pos-DELETE confirmado com protecao de inode`
   - `open_notebook/vault/library.py`, `open_notebook/vault/storage.py`
3. `8fdb87b6` — `fix(backup,deps,docs): adiciona timeouts HTTP no backup, patch semver 6.3.2 e erratas`
   - `scripts/backup`, `frontend/package-lock.json`, `docs/BACKUP-RESTORE.md`, `docs/RUNBOOK-UPDATE.md`, `docs/audits/CR37-FINAL-14.md`, `docs/audits/CR37-FINAL-15.md`, `docs/audits/RELEASE-STABILIZATION.md`, `CHANGELOG.md`
4. `cfa84ad3` — `test(cr37-final-16): adiciona regressoes deterministicas F16-01 a F16-03 e integracao SurrealDB`
   - `tests/security/test_cr37_final_16.py`, `tests/integration/test_cr37_final_16_integration.py`, `tests/integration/test_cr37_final_12_integration.py`
5. `9b4418bb` — `test(cr37-final-16): fortalece assercoes e cleanup de subprocesso apos CodeRabbit R1`
   - `tests/security/test_cr37_final_16.py`, `tests/integration/test_cr37_final_16_integration.py`
6. `57841041` — `fix(database): estende fencing de op_token para espera em lock e pos-handshake`
   - `open_notebook/database/state_store.py`, `tests/security/test_cr37_final_16.py`
7. *(Commit documental final)* — `docs(audit): consolida encerramento e evidencias CR37-FINAL-16`
   - `docs/audits/CR37-FINAL-16.md`, `docs/audits/RELEASE-STABILIZATION.md`, `CHANGELOG.md` *(além de `.ai-local/status/STATUS.md`, mantido estritamente não rastreado)*.

---

## 10. Riscos Residuais, Limitações Reais e Escopo Não Executado

- **Bloqueio de dependência upstream (`pillow 13.0.0 / CVE-2026-137940`):** sem release corrigida publicada no PyPI (`latest=13.0.0`), mantendo o job `Docs, Lint, Mypy e Testes de Segurança` em `exit 1` no `pip-audit` estrito.
- **CVEs externos transitivos/diretos sem `fixedIn` reportados pelo Snyk (`httpx`, `pdfminer.six`, `loguru`, `langgraph`, `axios`) + `fastmcp-slim` (`DEFERRED_JUSTIFIED`):** requerem acompanhamento contínuo de upstream sem pular major instável nesta fase de estabilização.
- **Gate B completo (`14 serviços` via `BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1`) e Semgrep CLI:** não executados nesta etapa (Gate B não faz parte da matriz do `ci.yml`, embora todas as imagens e Gate A + E2E Coolify completo tenham sido aprovados; Semgrep indisponível no ambiente).
- **Operações externas intencionalmente `NOT_EXECUTED`:** `git push`, atualização remota da PR `#37`, resolução remota das threads no GitHub, fechamento das PRs `#31..#36`, merge na `main`, deploy no Coolify ou intervenções no servidor `OWS-SERVER-03`.

---

## 11. Critérios Objetivos para Merge da PR `#37`

A PR `#37` (`fix/release-stabilization` → `main`) estará tecnicamente apta para merge quando, **cumulativamente**:
1. O mantenedor publicar os novos commits locais em `origin/fix/release-stabilization`;
2. Todos os jobs obrigatórios do **BucketOWS CI** estiverem verdes (`success`), o que depende exclusivamente de liberação de versão corrigida de `pillow` no PyPI (seguida de atualização pontual do `uv.lock`) **ou** decisão/exceção formal e registrada pelo mantenedor (jamais supressão silenciosa via `--ignore-vuln`);
3. A nova execução remota do CodeRabbit na PR `#37` não apontar bloqueios abertos e as `11` threads anteriores listadas na Seção 4.3 forem verificadas/resolvidas manualmente no GitHub.

---

## 12. Próximos Passos Manuais do Mantenedor (Fora do Escopo do Agente)

```powershell
# 1. Conferir commits locais antes de publicar
git status
git log -10 --oneline

# 2. Publicar branch atualizada (único comando com escrita remota, exclusivamente manual)
git push origin fix/release-stabilization
```

Em seguida, pela interface do GitHub:
1. Aguardar conclusão dos checks do **BucketOWS CI** e da nova revisão automática do **CodeRabbit** na PR `#37`.
2. Conferir e resolver manualmente as **`11` threads** listadas na Seção 4.3 (`8` desatualizadas já resolvidas no código + `3` atuais corrigidas na `CR37-FINAL-16`).
3. Tratar o backlog Dependabot segundo a Seção 5: fechar `#35`, `#34`, `#33`, `#32` (incompatíveis), adiar/fechar `#31` (`DEFERRED_MAJOR_UPGRADE`) e fechar `#36` após incorporação da PR `#37` (pois `docutils==0.23.1` já está no `uv.lock`).
4. Aguardar publicação do fix de `pillow` para `CVE-2026-137940` (ou registrar decisão administrativa formal de tratamento) antes do **merge** da PR `#37` na `main`.

---

## 13. Veredito Final Fundamentado

**Veredito:** **`INTERNAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`**

- **Aprovação técnica interna completa:** todos os apontamentos internos válidos de `F16-01`, `F16-02`, `F16-03`, comentários adicionais `1..4` da revisão `6532591763`, `3` achados `minor` da Rodada 1 e `2` achados `minor` da Rodada 2 do CodeRabbit CLI local foram reproduzidos, corrigidos, validados em unitários/segurança (`1154 passed`, `340 passed` segurança host + `11 passed` POSIX em Linux, `726 passed` frontend com `npm audit = 0`), em integração real SurrealDB `v2.7.0` **`memory` (`120 passed`)** e **`rocksdb` (`120 passed`)**, **Gate A (`2 passed`)** e **E2E Coolify (`1 passed`)**, sobre `57841041`, sem regressões, sem alteração de schema e sem resíduos Docker.
- **Bloqueio de merge na `main`:** mantido exclusivamente pela dependência externa **`pillow 13.0.0 / CVE-2026-137940`** (`pip-audit` estrito `exit 1`, correção ainda inexistente no PyPI em `2026-12-28`).
