# CR37-FINAL-17 — Encerramento Direcionado da Release (PR #37)

> **Veredito:** **`INTERNAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`**
>
> **Data:** 2026-12-29  
> **Repositório:** `ocfcorrea/BucketOWS`  
> **Branch:** `fix/release-stabilization` (PR `#37`, aberta, sem push automático)  
> **Base (`origin/main`):** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`  
> **HEAD remoto de referência (antes desta etapa):** `c6a2f77908cfa63f84c0716dea012214ed77d26c` (`CR37-FINAL-16`)  
> **HEAD executável final validado (local, sem push):** `72ac537b9e21c9b4765478a2b3a31fe7b93ecda0`  
> **Commits locais desta etapa (`c6a2f779..HEAD`):**
> - `ab68fbba` (`ab68fbba8c4f528de9d518239d5347b951cc7670`) — `fix(vault,database,backup): corrige F17-01 a F17-05 em quiesce, sockets, fchmod, backup e runbook`
> - `f26f8992` (`f26f8992530dc1df86b269f1b6ce1ebbc8052f50`) — `test(cr37-final-17): adiciona regressoes deterministicas e integracao SurrealDB para F17-01 a F17-05`
> - `fe148651` (`fe1486519d4d29b95173bb3f28e397be8f22dcfa`) — `fix(backup,tests): aplica ajustes da rodada 1 do CodeRabbit local`
> - `72ac537b` (`72ac537b9e21c9b4765478a2b3a31fe7b93ecda0`) — `fix(database,backup,tests): preserva geracao CAS no renew e ajusta prazos N-RPC`
> - Commit documental local subsequente contendo este relatório, `CHANGELOG.md` e `docs/audits/RELEASE-STABILIZATION.md` (sem alterações de código executável)  
> **Schema:** `40` (`0` alterações em migrations) · **SurrealDB:** `v2.7.0`

---

## 1. Resumo Executivo

A etapa `CR37-FINAL-17` recebeu escopo estritamente direcionado para validar, reproduzir e corrigir os **cinco novos achados** (`F17-01` a `F17-05`) da revisão remota de `2026-12-29T03:34:21Z` na PR `#37` (revisão `6539648339` sobre `c6a2f779`), reconciliar todas as **13 threads abertas** da PR `#37`, aplicar integralmente a política local `LOCAL-QUALITY-GATE-01` (`AGENTS.md`), revalidar os gates completos de código/containers/SurrealDB sobre a árvore executável final (`72ac537b`) e manter inalterado o encerramento do escopo Dependabot (`#31` a `#36`) definido em [CR37-FINAL-16.md](./CR37-FINAL-16.md).

Todos os cinco achados internos `F17-01..F17-05` e todos os achados válidos identificados nas duas rodadas do CodeRabbit CLI local foram corrigidos e comprovados com testes determinísticos (host Windows e container Linux POSIX real) e testes reais em SurrealDB `v2.7.0` (`memory` e `rocksdb`). O único bloqueio remanescente para merge permanece externo ao repositório: **`pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`)**, sem versão corrigida publicada na PyPI (`latest=13.0.0` em consulta ao vivo em 2026-12-29), mantendo `pip-audit` estrito com `exit 1`.

---

## 2. Tratamento dos Achados F17-01 a F17-05

| ID | Comentário / Thread | Severidade | Arquivo(s) | Classificação | Causa raiz, impacto e correção implementada | Evidência de regressão |
|---|---|---|---|---|---|---|
| **F17-01** | `5081554583` (`PRRT_kwDOWTXOdc7J22Zw`) | Major | [api/v1/admin_router.py](../../api/v1/admin_router.py), [api/v1/runtime.py](../../api/v1/runtime.py) | **`VALID` -> `FIXED`** | `/internal/backup/quiesce` (e `/resume`) executavam aquisição, liberação e `count_inflight_vault_physical_ops()` de forma síncrona direta sobre `rt.backend`, bloqueando o event loop em I/O lento e arriscando queda da conexão compartilhada se abortados. Implementado `_run_isolated_backend_call` + `_isolated_count_inflight_vault_ops` com conexão dedicada (`open_independent_backend` + `_scoped_backend`), orçamento externo para handshake e sequência de RPCs (`coord_timeout * 8.0 + 0.5` em `/quiesce`, `coord_timeout * 2.0` em `/renew`, `coord_timeout * 5.0 + 0.5` em `/resume`), isolamento por `op_token` no fallback, preservação garantida de `owner_token`/`fencing_token`/lease quando só a contagem ou auditoria falham (`{"total": -1}`), além de erro `HTTP 500` explícito se a env `SURREAL_BACKUP_COORD_TIMEOUT_SECONDS` estiver mal configurada (`72ac537b`, `fe148651`, `ab68fbba`). | `test_f17_01_quiesce_acquire_isolates_inflight_preserves_tokens_and_event_loop` (host + Linux); `test_f17_01_real_surreal_quiesce_acquire_preserves_tokens_and_shared_backend_isolation` (`memory` + `rocksdb`). |
| **F17-02** | `5081554587` (`PRRT_kwDOWTXOdc7J22Zy`) | Major | [docs/RUNBOOK-UPDATE.md](../../docs/RUNBOOK-UPDATE.md) | **`VALID` -> `FIXED`** | Inspeção direta de `48ed2e6:scripts/backup` e `48ed2e6:open_notebook/vault/library.py` comprovou que o script legado consultava somente `processing_job WHERE status = 'running'`, ignorando operações físicas de `cleanup_pending_unlinks` em `file_object.quarantine_status = 'deleting'`. Atualizados os passos 5 e 7 de `RUNBOOK-UPDATE.md` com o fluxo validado para origem `48ed2e6`: parar `bucketows-web`/`bucketows-worker`/`bucketows-transcriber` e bloquear tráfego no proxy, entrar em `maintenance`, reiniciar `bucketows-api` `48ed2e6` isolada para drenar handlers in-flight, comprovar diretamente via SurrealDB zero `processing_job running` e zero `file_object` com `quarantine_status = 'deleting'` e claim ativo não expirado (`delete_claim_token != NONE AND delete_claim_expires_at != NONE AND delete_claim_expires_at > time::now()`) antes e após o backup `48ed2e6`, abortar o upgrade se a drenagem física ou o manifesto `consistent=true` falhar, e proibir usar `scripts/backup` novo em live-quiesce contra API antiga (`ab68fbba`). | `test_f17_02_runbook_48ed2e6_pre_upgrade_contract_blocks_insufficient_job_count` (host + Linux c/ `git show 48ed2e6`); `test_f17_02_real_surreal_48ed2e6_vault_drain_gate_and_script_validation` e `test_f17_02_real_surreal_48ed2e6_legacy_backup_script_execution` (`memory` + `rocksdb`). |
| **F17-03** | `5081554592` (`PRRT_kwDOWTXOdc7J22Z0`) | Minor | [open_notebook/database/state_store.py](../../open_notebook/database/state_store.py) | **`VALID` -> `FIXED`** | Em `_bounded_send`, a verificação de aborto (`self._is_op_or_backend_aborted(...)`) e a publicação de `db.socket = ws_conn` aconteciam fora da mesma seção crítica protegida por `_socket_ref_lock`, permitindo corrida na qual um `abort_connection` concorrente ocorria antes da publicação e o socket abortado acabava publicado em `db.socket`. Extraído `_close_ws_transport_obj`, unificada a verificação atômica de `_aborted` + `expected_op_token` + publicação de `db.socket` dentro de `_socket_ref_lock`, mantendo `_close_ws_transport_obj(ws_conn)` sempre fora do lock (sem risco de deadlock) (`ab68fbba`). | `test_f17_03_atomic_abort_check_and_socket_publish_prevents_race_and_deadlock` (barreira pós-`ws_sync.connect` + stress concorrente sem deadlock, host + Linux); `test_f17_03_real_surreal_abort_during_connect_leaves_other_op_intact` (`memory` + `rocksdb`). |
| **F17-04** | `5081554598` (`PRRT_kwDOWTXOdc7J22Z3`) | Minor | [open_notebook/vault/storage.py](../../open_notebook/vault/storage.py) | **`VALID` -> `FIXED`** | Em POSIX, `try_acquire_prepared_write_lock` chamava `os.chmod(lock_path, 0o640)` por caminho após `os.open` e antes de confirmar `(st_dev, st_ino)`, provocando `FileNotFoundError` se outro processo removesse o path em corrida `flock`/`unlink`, além de não usar `O_NOFOLLOW`. Adicionado `_restrict_fd_mode` via `os.fchmod(fd, 0o640)` aplicado diretamente ao descritor aberto (`os.O_NOFOLLOW` adicionado tanto em `try_acquire_prepared_write_lock` quanto em `cleanup_prepared_write_lock`), e aplicado `os.fchmod` também em gravações atômicas/streaming de quarentena e originais, preservando compatibilidade Windows e o hook `_restrict_file_mode` (`ab68fbba`). | `test_f17_04_prepared_write_lock_uses_fchmod_under_posix_and_survives_unlink_race` + `test_f17_04_prepared_write_lock_multiprocess_flock_unlink_stress` (host Windows e container Linux real com `os.fchmod`/`O_NOFOLLOW`/`fcntl.flock`); `test_f17_04_real_surreal_prepared_lock_reconcile_and_fchmod_posix` (`memory` + `rocksdb`). |
| **F17-05** | `5081554602` (`PRRT_kwDOWTXOdc7J22Z6`) | Minor | [scripts/backup](../../scripts/backup), [open_notebook/database/state_store.py](../../open_notebook/database/state_store.py) | **`VALID` -> `FIXED`** | Chamadas simultâneas do subshell de heartbeat e do loop principal de drenagem em `/api/v1/internal/backup/renew` podiam colidir na mesma versão CAS da trava e gerar HTTP `409` transitório. Implementada trava serializadora local em `scripts/backup` (`acquire_renew_lock`/`release_renew_lock` com `flock` FD 9 primário + `mkdir` atômico de fallback, mais limpeza controlada de `SLEEP_PID` no subshell e limites `BACKUP_HTTP_MAX_TIME_SECONDS=45`/`BACKUP_RESUME_MAX_TIME_SECONDS=35`), envio de `X-Backup-Owner-Token` gerado no cliente na aquisição para limpeza de eventual lease órfão via `/resume` em respostas `503`/`000`/malformadas (sem enviar header de fencing vazio e sem tocar `409`), retry limitado a 3 tentativas exclusivamente em HTTP `409` com verificação de `quiesce_active`/`holder`/`fencing_token` e erro imediato em `403`/5xx/drain inválido; no servidor Python (`DistributedLeaseLock.renew`), adicionado retry CAS estritamente limitado por prazo total (`cas_deadline`) e verificação releitura somente quando `owner_token` e `fencing_token` fixados na 1ª leitura confirmam o mesmo titular ativo (`ab68fbba`, `fe148651`, `72ac537b`). | `test_f17_05_distributed_lease_renew_cas_retry_preserves_loss_and_owner_checks`, `test_f17_05_distributed_lease_renew_cas_respects_deadline_under_persistent_bumps`, `test_f17_05_distributed_lease_renew_pins_first_generation_when_tokens_omitted`, `test_f17_05_scripts_backup_serializes_and_retries_409_safely`, `test_f17_05_scripts_backup_owner_token_and_orphan_resume_on_quiesce_failure` (host Windows c/ `mkdir` e Linux real c/ `/usr/bin/flock`); `test_f17_05_real_surreal_parallel_renew_heartbeat_and_drain_preserves_loss` (`memory` + `rocksdb`); E2E Coolify real. |

---

## 3. Reconciliação das 13 Threads Abertas da PR #37

Na verificação inicial da PR `#37` havia **57 threads no total** (`44` resolvidas e **13 abertas**: `8` `isOutdated=true` + `5` `isOutdated=false` da revisão `6539648339`). Conforme regra do repositório, **nenhuma thread foi resolvida remotamente pelo agente**; todas as 13 permanecem reconciliadas na matriz abaixo para revisão e fechamento manual após publicação pelo mantenedor:

| # | Comment ID | Thread ID | Outdated | Severidade | Arquivo / Linha | Síntese | Estado atual | Referência / Commit |
|---|---|---|---|---|---|---|---|---|
| 1 | `5027145421` | `PRRT_kwDOWTXOdc7H6GQw` | `true` | Major | `open_notebook/processing/queue.py` | Retomada de job de recuperação que falhou ou foi cancelado | **`ALREADY_FIXED`** | `c7d93a5` (`CR37-FINAL-04`), reconfirmado `test_release_stabilization.py` |
| 2 | `5031568255` | `PRRT_kwDOWTXOdc7IEPSc` | `true` | Minor | `docs/BACKUP-RESTORE.md` | Comando completo de recuperação | **`ALREADY_FIXED`** | `0d5c6e2` / `f8be51c` (`--api-token-stdin` / `--session-token-stdin`) |
| 3 | `5031568283` | `PRRT_kwDOWTXOdc7IEPSq` | `true` | Major | `open_notebook/processing/queue.py` | Seleção da próxima geração com guarda transacional de recuperação ativa | **`ALREADY_FIXED`** | `c7d93a5` (`CR37-FINAL-04`) |
| 4 | `5051049334` | `PRRT_kwDOWTXOdc7IwotZ` | `true` | Major | `commands/bucketows_worker.py` | Limitar espera WebSocket da reconciliação no loop do worker | **`ALREADY_FIXED`** | `03a2f411` (`CR37-FINAL-15` `_bounded_send` com deadline finito) + `ab68fbba` (`F17-03`) |
| 5 | `5063942830` | `PRRT_kwDOWTXOdc7JOOWn` | `true` | Minor | `open_notebook/vault/library.py` | Preservar claims RAG ativos ao registrar outra falha | **`ALREADY_FIXED`** | `b79b1ba` / `97fff89` (`CR37-FINAL-14`) |
| 6 | `5067127046` | `PRRT_kwDOWTXOdc7JVhif` | `true` | Major | `api/v1/runtime.py` | Contar unlinks remotos até o término da operação física | **`ALREADY_FIXED`** | `34d074d3` (`CR37-FINAL-15`), `124/124` integração |
| 7 | `5067127076` | `PRRT_kwDOWTXOdc7JVhi2` | `true` | Major | `open_notebook/vault/library.py` | Não aguardar lock de renovação após encerrar prazo do `join` | **`ALREADY_FIXED`** | `03a2f411` (`CR37-FINAL-15` heartbeat independente non-blocking) |
| 8 | `5075650316` | `PRRT_kwDOWTXOdc7JpTM-` | `true` | Major | `api/v1/admin_router.py` | Restringir abort à operação que excedeu o prazo | **`ALREADY_FIXED`** | `b586da4a` / `57841041` (`CR37-FINAL-16`) estendido a `/quiesce`, `/renew` e `/resume` em `F17-01` |
| 9 | `5081554583` | `PRRT_kwDOWTXOdc7J22Zw` | `false` | Major | `api/v1/admin_router.py:2246` | `F17-01` — isolamento e timeout em aquisição do quiesce | **`FIXED`** | `ab68fbba`, `fe148651`, `72ac537b` |
| 10 | `5081554587` | `PRRT_kwDOWTXOdc7J22Zy` | `false` | Major | `docs/RUNBOOK-UPDATE.md:28` | `F17-02` — verificação pré-upgrade compatível com origem `48ed2e6` | **`FIXED`** | `ab68fbba` |
| 11 | `5081554592` | `PRRT_kwDOWTXOdc7J22Z0` | `false` | Minor | `open_notebook/database/state_store.py:862` | `F17-03` — checagem de aborto e publicação do socket na mesma seção crítica | **`FIXED`** | `ab68fbba` |
| 12 | `5081554598` | `PRRT_kwDOWTXOdc7J22Z3` | `false` | Minor | `open_notebook/vault/storage.py:656` | `F17-04` — permissões pelo descritor aberto (`os.fchmod`) em POSIX | **`FIXED`** | `ab68fbba` |
| 13 | `5081554602` | `PRRT_kwDOWTXOdc7J22Z6` | `false` | Minor | `scripts/backup:254` | `F17-05` — conflitos transitórios entre heartbeat e drenagem em `scripts/backup` | **`FIXED`** | `ab68fbba`, `fe148651`, `72ac537b` |

> **Observação Dependabot (`#31` a `#36`):** não reaberta nesta etapa, mantendo integralmente a classificação formal registrada em [CR37-FINAL-16.md](./CR37-FINAL-16.md) (`#36` `SUPERSEDED_BY_PR37`; `#35`/`#34`/`#33`/`#32` `INCOMPATIBLE`; `#31` `DEFERRED_MAJOR_UPGRADE`).

---

## 4. Política `LOCAL-QUALITY-GATE-01` — Revisões Locais e Segurança

### 4.1 CodeRabbit CLI (`v1.20261221.1`) — Limite de 2 Rodadas

Executado via `"coderabbit review --agent --base-commit c6a2f77908cfa63f84c0716dea012214ed77d26c"` sobre os 8 arquivos alterados na etapa (`api/v1/admin_router.py`, `api/v1/runtime.py`, `docs/RUNBOOK-UPDATE.md`, `open_notebook/database/state_store.py`, `open_notebook/vault/storage.py`, `scripts/backup`, `tests/integration/test_cr37_final_17_integration.py`, `tests/security/test_cr37_final_17.py`).

#### Rodada 1 (sobre `f26f8992`, 4 achados `minor` — todos `VALID -> FIXED` em `fe148651`)

| Origem | Severidade | Arquivo / Linha | Causa raiz | Impacto | Correção (`fe148651`) e regressão | Classificação |
|---|---|---|---|---|---|---|
| CodeRabbit R1 | Minor | `api/v1/admin_router.py:2236-2238` | Fallback `5.0` em `_resolve_backup_coord_timeout()` era código morto porque `runtime.py` relia `get_surreal_backup_coord_timeout()` e relançava `ValueError`, mapeado como HTTP `400` | Config inválida de servidor reportada como erro de requisição do cliente | Removido fallback morto e mapeada falha de configuração para `HTTP 500` antes do bloco `400` de entrada do chamador; coberto em Subcaso 3C de `test_f17_01_*` | **`FIXED`** |
| CodeRabbit R1 | Minor | `api/v1/admin_router.py:2283-2286`, `open_notebook/database/state_store.py`, `scripts/backup` | Prazo externo de `/quiesce` (`timeout + 0.5`) cobria ~1 RPC embora `acquire` execute sequência de RPCs; `scripts/backup` não enviava `X-Backup-Owner-Token` em `/quiesce` | Timeout `503` após commit na Fase 2 deixaria trava ativa sem token para `/resume` | Adicionado `outer_timeout` em `_run_isolated_backend_call`, prazo `cas_deadline` em `DistributedLeaseLock.renew`, geração de `CLIENT_OWNER_TOKEN` em `scripts/backup` enviando `X-Backup-Owner-Token` em `/quiesce` e `/resume` sem `X-Backup-Fencing-Token` vazio em `503`/`000` (preservando `409`); coberto por `test_f17_05_scripts_backup_owner_token_and_orphan_resume_on_quiesce_failure` | **`FIXED`** |
| CodeRabbit R1 | Minor | `tests/integration/test_cr37_final_17_integration.py:363-365` | `git show 48ed2e6:...` sem guarda de commit em clones rasos (`actions/checkout` padrão) | Falha de ambiente (`CalledProcessError`) fora de defeito de código | Adicionada guarda `git cat-file -e 48ed2e6^{commit}` com `pytest.skip` dentro de `try/finally` liberando manutenção | **`FIXED`** |
| CodeRabbit R1 | Minor | `tests/security/test_cr37_final_17.py:464-471` | `git show 48ed2e6:...` executado antes das asserções do Runbook sem checar existência do commit/binário | Clones rasos não executavam sequer as asserções do Runbook e falhavam antes | Asserções de `RUNBOOK-UPDATE.md` e execução fail-closed de `scripts/backup` movidas antes da guarda `git cat-file -e 48ed2e6^{commit}` + `pytest.skip` | **`FIXED`** |

#### Rodada 2 (`--fresh` sobre `fe148651`, duração `6m52s`, 4 achados — todos `VALID -> FIXED` em `72ac537b`)

| Origem | Severidade | Arquivo / Linha | Causa raiz | Impacto | Correção (`72ac537b`) e regressão | Classificação |
|---|---|---|---|---|---|---|
| CodeRabbit R2 | Major | `open_notebook/database/state_store.py:1807` | Em `DistributedLeaseLock.renew`, quando o chamador omite `owner_token` e `fencing_token` (caminho usado por `renew_gpu_lease`), iteração CAS seguinte relia o registro sem fixar a geração da 1ª leitura | Troca concorrente de titular/geração (`A/5 -> B/6`) entre tentativas CAS seria aceita e renovaria geração errada | Fixados `pinned_owner_token` e `pinned_fencing_token` na 1ª leitura válida e exigidos em todas as iterações e releituras CAS; coberto por `test_f17_05_distributed_lease_renew_pins_first_generation_when_tokens_omitted` | **`FIXED`** |
| CodeRabbit R2 | Major | `api/v1/admin_router.py:2337, 2478`, `scripts/backup:27-28` | Conexão dedicada em `/quiesce` (`connect + signin + use + 5 ops`) e `/resume` (`connect + signin + use + 2 ops`) pode somar mais que `4.0*t+0.5` / `1.8*t` mesmo com cada etapa abaixo de `coord_timeout` | Aquisição saudável em banco lento retornaria `503` prematuramente e deixaria trava ativa até TTL | Dimensionados `acquire_outer_timeout = max(0.2, coord_timeout * 8.0 + 0.5)` e `release_outer_timeout = max(0.2, coord_timeout * 5.0 + 0.5)` mantendo `/renew` (`coord_timeout * 2.0` + `cas_deadline`), e ajustados defaults de `scripts/backup` para `BACKUP_HTTP_MAX_TIME_SECONDS=45` e `BACKUP_RESUME_MAX_TIME_SECONDS=35` para permanecerem acima dos prazos externos padrão; coberto por subcasos multi-etapa de `test_f17_01_*` | **`FIXED`** |
| CodeRabbit R2 | Minor | `tests/integration/test_cr37_final_17_integration.py:363` | Bloco condicional `if bash_exe and curl and jq:` permitia o teste terminar `PASSED` silenciosamente se ferramentas estivessem ausentes | Falso positivo de aprovação da execução legada | Separada a execução de `48ed2e6:scripts/backup` em teste próprio `test_f17_02_real_surreal_48ed2e6_legacy_backup_script_execution` com `pytest.skip` explícito | **`FIXED`** |
| CodeRabbit R2 | Minor | `tests/security/test_cr37_final_17.py:868` | `_race_open` e `_spy_chmod` instanciavam `Path(path_arg)` após `monkeypatch.setattr(os, "name", "posix")`, o que falha com `NotImplementedError` no Python 3.11 no Windows (`requires-python >= 3.11.5`) | Quebra do teste de corrida `fchmod` em Python 3.11 no Windows | Comparação alterada para `os.fspath(path_arg) == str(lock_path)`, removendo construção de `Path` durante `os.name == "posix"` em Windows | **`FIXED`** |

> **Conformidade de governança:** em respeito ao teto de `2` rodadas do CodeRabbit CLI por etapa (`AGENTS.md`), não foi executada 3ª rodada; todas as correções de `72ac537b` foram validadas pela bateria integral abaixo.

### 4.2 Análises Estáticas e de Vulnerabilidades (`Snyk CLI` e `pip-audit`)

- **Snyk Code (`snyk code test --json` em `72ac537b`, `exit 1` sobre base completa):** `461` itens no repositório (`1 error` `python/PT` em [api/v1/library_router.py](../../api/v1/library_router.py#L900), `3 warning` `NoHardcodedPasswords` em [frontend/src/components/auth/LoginForm.tsx](../../frontend/src/components/auth/LoginForm.tsx#L189) e [api/validation_errors.py](../../api/validation_errors.py#L38-L39), `457 note`). **`0` errors e `0` warnings nos arquivos modificados ou criados em `CR37-FINAL-17`** (`note` em `storage.py`, `runtime.py` e fixtures de teste são registros prévios conhecidos sem exposição de segredos ou travessia).
- **Snyk Open Source Python (`snyk test --file=requirements.txt --command=python --skip-unresolved` contra `.venv`, `190` deps, `exit 1`):** `10` vulnerabilidades únicas idênticas à linha de base `CR37-FINAL-16`:
  - `pillow 13.0.0` (`medium`, `SNYK-PYTHON-PILLOW-23049969`, `fixedIn: []`) -> **`BLOCKED_EXTERNAL`** (`CVE-2026-137940`).
  - `fastmcp-slim 3.4.11` (`low`, `SNYK-PYTHON-FASTMCPSLIM-24745441`, `fixedIn: ['4.2.8']` via `content-core`) -> **`DEFERRED`** (exigiria salto major/alteração de dependência fora do escopo congelado).
  - `httpx 0.28.1` (`high` + `medium`, `fixedIn: []`), `pdfminer.six 20260107` (`1 high` + `3 medium`, `fixedIn: []`), `loguru 0.7.3` (`medium`, `fixedIn: []`), `langgraph 1.2.20` (`low`, `fixedIn: []`) -> **`BLOCKED_EXTERNAL`** (sem versão corrigida publicada pelo upstream Snyk).
- **Snyk Open Source Frontend (`snyk test --file=frontend/package.json --json`, `exit 1`):** `1` achado único conhecido (`SNYK-JS-AXIOS-24427179`, `axios@1.22.0`, `medium`, mitigado por `assertSafeApiRequestUrl`).
- **Snyk IaC (`snyk iac test deploy --json`):** `exit 3` (`código 1010`: `Could not find any valid IaC files` — diretório contém exclusivamente arquivos Docker Compose YAML).
- **PyPI `pillow` ao vivo (2026-12-29):** `latest == "13.0.0"` (`['12.0.0', '12.1.0', '12.1.1', '12.2.0', '12.3.0', '13.0.0']`); nenhuma versão `13.1.0` ou corrigida publicada.
- **`pip-audit` em container Linux limpo (`python:3.12-slim` sobre `uv export` sem `-e .`):**
  - `--no-dev` (`187` deps): `exit 1` — única vulnerabilidade **`pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`, `fix_versions: []`)**.
  - `--all-extras` (`206` deps): `exit 1` — única vulnerabilidade **`pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`, `fix_versions: []`)**.
  - Observação de ambiente no host Windows: `uv run --with pip-audit pip-audit` falhou no trampoline do host com `os error -2147024891` (`Acesso negado` em `uv-trampoline-33840.exe`, `exit 2`); a auditoria Linux equivalente em `python:3.12-slim` executou integralmente.
- **Ferramentas não executadas:** `Semgrep` (ausente no ambiente/PATH local); `SonarQube` (excluído por decisão permanente do mantenedor em `AGENTS.md`).

---

## 5. Matriz Completa de Validação sobre o HEAD Executável Final (`72ac537b`)

| Validação / Gate | Comando / Escopo | Resultado exato | Duração | Exit code |
|---|---|---|---|---:|
| Higiene Git e migrations | `git ls-files` de arquivos de agente + `git diff 48ed2e6..HEAD -- open_notebook/database/migrations` | `0` arquivos de agente rastreados; `0` alterações em migrations (schema `40` intacto) | — | `0` |
| Lockfile | `uv lock --check` | `Resolved 243 packages` | — | `0` |
| Integridade documental | `uv run python scripts/validate_docs.py --strict` | `OK: 53 documentos BucketOWS validados` | — | `0` |
| Validador YAML/Compose estrito | `uv run python scripts/validate_compose.py --strict` | `OK: 16 arquivos Compose e 2 workflows` | — | `0` |
| Schemas declarativos | `setup.cli validate` + `scripts.coolify.validate` | `69 variáveis configuráveis/gerenciáveis, 17 fixas/alias` | — | `0` |
| Docker Compose real | `docker compose config --quiet` nos `16` perfis/overlays da CI | `TOTAL_COMPOSE_CONFIG_VALIDATIONS=16` | — | `0` |
| Sintaxe shell backup | `bash -n scripts/backup` | Sem erros de sintaxe | — | `0` |
| Lint Python (escopo CI) | `uv run ruff check ...` | `All checks passed!` | — | `0` |
| Tipagem Python (escopo CI) | `uv run python -m mypy ...` | `Success: no issues found in 75 source files` | — | `0` |
| Suíte Python completa host (não-E2E/não-integração) | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -v -rs` | **`1163 passed, 2 skipped, 1 warning`** (inclui `tests/security/`: **`349 passed, 2 skipped`**; os `2` skips são de POSIX Linux em `test_cr37_preupgrade_recovery.py:119,142`) | `252.58s` | `0` |
| Container Linux POSIX real (`bkt-gate-b8e2da-bucketows-api:latest`) | `pytest tests/security/test_cr37_final_17.py tests/security/test_cr37_final_16.py tests/security/test_cr37_preupgrade_recovery.py -v -rs` c/ `curl`, `jq`, `git`, `/usr/bin/flock` | **`26 passed, 0 skipped, 1 warning`** (`0` skips, cobre `os.fchmod`, `O_NOFOLLOW`, `fcntl.flock` e `/usr/bin/flock` reais) | `33.00s` | `0` |
| SurrealDB `v2.7.0` **`memory`** + Stress | `cli.db bootstrap` + `migrate` (`0->40`) + `BUCKETOWS_RUN_STRESS=1 pytest tests/integration/ -v -rs` | **`124 passed, 0 failed, 0 skipped, 7 warnings`** | `643.35s` | `0` |
| SurrealDB `v2.7.0` **`rocksdb`** + Stress | `cli.db bootstrap` + `migrate` (`0->40`) + `BUCKETOWS_RUN_STRESS=1 pytest tests/integration/ -v -rs` | **`124 passed, 0 failed, 0 skipped, 7 warnings`** | `577.04s` | `0` |
| Gate A Docker não-root | `BUCKETOWS_RUN_DEPLOY_RELEASE_GATE=1 pytest tests/e2e/test_coolify_release_gate_nonroot.py -v -rs` | **`2 passed, 1 skipped`** (Gate B `BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1` não solicitado) | `52.42s` | `0` |
| E2E Coolify produção (backup/quiesce/restore) | `BUCKETOWS_RUN_COOLIFY_E2E=1 pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | **`1 passed, 2 deselected`** | `310.80s` | `0` |
| Frontend (`frontend/`) | `npm audit --audit-level=moderate` · `npx tsc --noEmit` · `npm run lint` · `npm run test` · `npm run build` | `npm audit`: `0` vulns em todos os níveis; `tsc`: `0`; `eslint`: `0 errors, 81 warnings`; `vitest`: **`60` arquivos / `726 passed`**; `next build`: `32/32` páginas | `32.41s` (vitest) | `0` |
| Auditoria Python Linux (`python:3.12-slim`) | `pip-audit -r req_nodev_audit.txt --no-deps --disable-pip` e `req_all_audit.txt` | Exclusivamente `pillow 13.0.0 / CVE-2026-137940` (`fix_versions: []`) | — | `1` |
| Limpeza Docker pós-execução | `docker ps -a` e `docker volume ls` | `0` containers e `0` volumes BucketOWS residuais | — | `0` |

**Validações não executadas e motivos:**
- `Gate B` (`BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1`, 14 serviços) e os `2` outros testes de `tests/e2e/test_coolify_production_gate.py` não integraram a matriz direcionada desta etapa.
- `Semgrep` não executado por indisponibilidade no host; `SonarQube` proibido/excluído por `AGENTS.md`.
- `pip-audit` direto no host Windows falhou com `Access Denied` no executável trampoline do `uv`; substituído pela execução completa equivalente em container Linux `python:3.12-slim`.

---

## 6. Riscos Residuais e Bloqueios Externos

1. **Bloqueio externo único (`pillow 13.0.0 / CVE-2026-137940`):** a CI remota e o gate local `pip-audit` permanecerão bloqueados até a publicação oficial de correção do `pillow` na PyPI (ou decisão formal do mantenedor após liberação oficial). Nenhum `--ignore-vuln`, downgrade ou alteração de gate foi aplicado.
2. **Orçamentos externos configuráveis de `/quiesce`, `/renew` e `/resume` (retificado em [CR37-FINAL-18.md](./CR37-FINAL-18.md) e fechado na `RELEASE-FINAL-CLOSURE-01`):** a estimativa original em `72ac537b` (`45` s) considerava apenas `acquire_outer_timeout` (`coord_timeout * 8.0 + 0.5`). Em `CR37-FINAL-18`, `scripts/backup` passou a enviar `include_inflight=false` em `/quiesce` (preservando a confirmação obrigatória em `/renew`) e elevou o default para `BACKUP_HTTP_MAX_TIME_SECONDS=55`; na `RELEASE-FINAL-CLOSURE-01`, o prazo externo de `/renew` também foi redimensionado para conexão fria + CAS (`coord_timeout * 6.0 + 0.5`). Como `scripts/backup` compartilha `BACKUP_HTTP_MAX_TIME_SECONDS` entre `/quiesce` (`include_inflight=false`) e `/renew` (`_curl_renew_drain` com `include_inflight=true`, que soma `BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS + 0.5`), o operador que ajustar variáveis de timeout deve garantir **`BACKUP_HTTP_MAX_TIME_SECONDS > max(orçamento_/quiesce, orçamento_/renew) + margem`**: `orçamento_/quiesce = BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS + (SURREAL_BACKUP_COORD_TIMEOUT_SECONDS * 8.0 + 0.5) + min(SURREAL_BACKUP_COORD_TIMEOUT_SECONDS + 0.5, 2.0)` (somando `BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS + 0.5` se `include_inflight=true`) e `orçamento_/renew = BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS + (SURREAL_BACKUP_COORD_TIMEOUT_SECONDS * 6.0 + 0.5) + (BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS + 0.5)`. Para `/resume`, mantenha `BACKUP_RESUME_MAX_TIME_SECONDS > BACKUP_HTTP_CONNECT_TIMEOUT_SECONDS + (SURREAL_BACKUP_COORD_TIMEOUT_SECONDS * 5.0 + 0.5) + min(SURREAL_BACKUP_COORD_TIMEOUT_SECONDS + 0.5, 1.0) + margem`. Nos defaults atuais (`5` s connect, `5` s coord, `10` s inflight), `/quiesce` soma `47,5` s e `/renew` (drenagem) soma `46,0` s — ambos cobertos com folga por `BACKUP_HTTP_MAX_TIME_SECONDS=55` — e `/resume` soma `31,5` s sob `BACKUP_RESUME_MAX_TIME_SECONDS=35`.
3. **Resolução manual das threads da PR `#37`:** após revisão manual e eventual `git push` pelo mantenedor, as `13` threads abertas listadas na Seção 3 podem ser conferidas e resolvidas na interface do GitHub.

---

## 7. Veredito Final Fundamentado

**`INTERNAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`**

Todos os cinco achados `F17-01` a `F17-05` da revisão remota `6539648339` e os quatro achados de cada uma das duas rodadas do CodeRabbit CLI local foram efetivamente corrigidos e validados sobre a árvore executável final `72ac537b` sem regressões (`1163 passed` no host, `26 passed / 0 skipped` em container Linux POSIX, `124 passed` em SurrealDB `v2.7.0` `memory` + stress, `124 passed` em SurrealDB `v2.7.0` `rocksdb` + stress, Gate A `2 passed`, Coolify E2E `1 passed`, Frontend `726 passed` e `npm audit = 0`). Não foram executados `git push`, merge, rebase, alteração remota de PR/threads, deploy ou intervenção em produção. A branch permanece bloqueada para merge exclusivamente pela vulnerabilidade externa `pillow 13.0.0 / CVE-2026-137940` sem correção disponível na PyPI.
