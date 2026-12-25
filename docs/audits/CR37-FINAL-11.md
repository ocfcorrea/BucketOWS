# CR37-FINAL-11 — Correções pontuais pós-revisão (`PR #37`) *(registro histórico)*

> **Nota histórica (atualizada em 2026-12-25):** este relatório registra o estado da etapa `CR37-FINAL-11` (`4eabcee` / `d21a276`) e foi qualificado e sucedido pelo encerramento estrutural do ciclo de vida físico do Vault em [CR37-FINAL-12.md](./CR37-FINAL-12.md).
> **Veredito histórico da etapa:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(com ressalva explícita dos riscos residuais mantidos fora do escopo para decisão futura do mantenedor e do bloqueio externo de segurança **`pillow 13.0.0 / CVE-2026-137940`**)*.
> **Data:** 2026-12-24
> **Repositório / PR:** `ocfcorrea/BucketOWS` · PR `#37` (`OPEN`, `mergeStateStatus=BLOCKED`)
> **Branch local:** `fix/release-stabilization` (base `origin/main` `48ed2e639c64424bdefba9d8b7205fdbbde6b919`)
> **HEAD remoto inicial:** `951a2754b9e8f4cbc9dfdf99ee365c6acfd64348`
> **Commit funcional local:** `4eabceeabc4189517f17058ae0c666a4b554db79` (`4eabcee`, sem push)
> **Schema vigente:** `40` (sem alteração de migrations) · **SurrealDB validado:** `v2.7.0` (`memory` e `rocksdb`)

---

## 1. Resumo executivo

A etapa `CR37-FINAL-11` partiu do HEAD `951a2754b9e8f4cbc9dfdf99ee365c6acfd64348` após a revisão CodeRabbit `6502110305` na PR `#37` e resolveu os três pontos corretivos aplicáveis sem alterar schema, dependências, workflows ou ampliar o escopo para redesign de transporte/locks:

1. **Limpeza durável e recuperável de originais substituídos ([open_notebook/vault/library.py](../../open_notebook/vault/library.py)):** nos modos com `SurrealBackend` (`rocksdb` e `memory` enquanto o processo SurrealDB estiver ativo; excluído o modo não persistente `backend=None`, no qual `_pending_replaced_unlinks` reside apenas em memória do processo Python e não sobrevive a reinício), toda substituição confirmada de `storage_key` (`APPROVED`, `PENDING_DELETE`, `DELETING` e `_fenced_repair_file_object`) passou a registrar de forma atômica, dentro da própria transação que altera o `file_object`, um marcador em `system_state` (`state = 'replaced_original_pending_unlink'`) sem exigir nova migration. `cleanup_pending_unlinks()` executa claim exclusivo sob trava CAS distribuída por SHA-256 (`replaced_original_deleting` com lease), recusa excluir qualquer `storage_key` ainda referenciado em `file_object`, preserva ambas as cópias em resultado verdadeiramente indeterminado (`tx` e `probe` falhando simultaneamente) e reverte o claim em `OSError` mantendo `last_error` (*qualificação histórica `CR37-FINAL-12`:* no commit `4eabcee`, os chamadores de produção de `cleanup_pending_unlinks()` estavam associados a `purge_document`, o expurgo estrito ainda percorria marcadores globais e falhas simultâneas `tx + probe` não registravam obrigação própria para a cópia preparada não confirmada — lacunas resolvidas em [CR37-FINAL-12.md](./CR37-FINAL-12.md)).
2. **Correção do teste das barreiras operacionais no worker ([tests/security/test_cr37_final_10.py](../../tests/security/test_cr37_final_10.py)):** o subteste unitário das barreiras mantém o worker ativo durante a primeira iteração de reconciliação, comprova por callbacks instrumentados que o fluxo do worker consulta `_is_backup_quiesce_active` e `_mutations_blocked_by_maintenance`, demonstra bloqueio da reconciliação quando qualquer uma das barreiras simuladas retorna `True` e execução efetiva (`assert_called_once()`) quando ambas retornam `False`, encerrando com `SIGTERM` apenas na iteração seguinte (as barreiras SQL reais no SurrealDB são testadas na suíte de integração).
3. **Ajustes documentais e qualificação do TTL de `15 s` ([CR37-FINAL-10.md](./CR37-FINAL-10.md), [CHANGELOG.md](../../CHANGELOG.md)):** substituídos links absolutos `file:///E:/...` por caminhos relativos válidos no repositório e qualificada a garantia do TTL de `15 s` diferenciando rejeição pré-commit (`SHA_GUARD_LOCK_LOST` -> `UploadLeaseLostError` sem mutação) de resposta perdida após commit efetivado dentro da validade da trava no servidor.
4. **Riscos residuais mantidos fora de implementação (decisão pendente do mantenedor):** ausência de timeout na chamada síncrona ao SurrealDB ([commands/bucketows_worker.py](../../commands/bucketows_worker.py)), necessidade de retentativa pelo usuário em uploads aguardando expiração de lock distribuído e limite cooperativo por item na reconciliação.

---

## 2. Matriz dos apontamentos analisados (revisão `6502110305` e threads abertas da PR #37)

Consulta GraphQL inicial na PR `#37` registrou `27` review threads (`20` resolvidas, `7` abertas — nenhuma thread foi resolvida remotamente pelo agente):

| Origem | Local / ID | Estado remoto | Classificação | Tratamento nesta etapa |
|---|---|---|---|---|
| **CodeRabbit `6502110305` (Minor)** | `open_notebook/vault/library.py:1946` (`r5051049346`) | `OPEN` | **VALID — FIXED** | Substituição de `storage_key` agora cria marcador durável `replaced_original_pending_unlink` em `system_state` dentro da mesma transação em `_lease_gate_sql` (`approved`/`pending_delete`/`deleting`), `_fenced_repair_file_object` e em `_pending_replaced_unlinks` no modo em memória; limpeza recuperável e protegida integrada a `cleanup_pending_unlinks()`; removidas limpezas manuais dos testes e adicionada cobertura Memory/RocksDB (`test_f10_04_durable_cleanup_of_replaced_originals`). |
| **CodeRabbit `6502110305` (Minor)** | `tests/security/test_cr37_final_10.py:291` (`r5051049350`) | `OPEN` | **VALID — FIXED** | Subteste reescrito para manter o worker vivo na 1ª tentativa de reconciliação, verificar chamadas reais às barreiras `_is_backup_quiesce_active` e `_mutations_blocked_by_maintenance`, comprovar bloqueio quando ativas e execução quando ambas inativas, e sinalizar `SIGTERM` apenas na 2ª iteração. |
| **CodeRabbit `6502110305` (Minor)** | `docs/audits/CR37-FINAL-10.md:151` (`r5051049341`) | `OPEN` | **VALID — FIXED** | Risco P3 do TTL de `15 s` qualificado diferenciando perda de autoridade rejeitada antes da escrita no servidor (`SHA_GUARD_LOCK_LOST`) de resposta perdida após commit já validado dentro do TTL (tratada por sonda/reentrada idempotente). |
| **CodeRabbit `6502110305` (Adicional)** | `docs/audits/CR37-FINAL-10.md:89-90` | Comentário da revisão | **VALID — FIXED** | Links locais `file:///E:/...` substituídos pelos caminhos relativos `../../tests/security/test_cr37_final_10.py` e `../../tests/integration/test_cr37_final_10_integration.py`, validados com `0` erros em `check_links_and_assets`. |
| **CodeRabbit `6502110305` (Major)** | `commands/bucketows_worker.py:554` (`r5051049334`) | `OPEN` | **OUT_OF_SCOPE — PENDING_DECISION** | Chamada síncrona ao SurrealDB sem timeout em `BlockingWsSurrealConnection._send` (`recv()`); conforme diretriz desta etapa, **não** foi alterada e permanece registrada na Seção 4 como decisão futura pendente do mantenedor. |
| **CodeRabbit `6502110305` (Arquitetura, Minor)** | Retry de upload aguardando expiração do lock distribuído (TTL `15 s`) | Corpo da revisão | **OUT_OF_SCOPE — PENDING_DECISION** | Necessidade de retentativa pelo usuário após eventual queda do titular anterior até expiração do lock (`15 s`); registrada na Seção 4 para avaliação futura do mantenedor. |
| **Threads legadas outdated `[10]`, `[13]`, `[15]`** | `r5027145421`, `r5031568255`, `r5031568283` | `OPEN` (`OUTDATED`) | **`ALREADY_FIXED — VERIFIED`** | Verificação mantida sem alterações extras (`CR37-FINAL-10`). A antiga thread `[22]` (`r5048059395`) encontra-se marcada como `RESOLVED` (`OUTDATED`) no remoto. |

---

## 3. Implementação e garantias verificadas

### 3.1 Limpeza durável de originais substituídos (sem migration)

- **Estrutura durável sem alteração de schema:** reutilizada a tabela `SCHEMAFULL` `system_state` (definida na migration `38.surrealql`, com índice único em `key`, `state`, `value`, `details` `FLEXIBLE TYPE option<object>`, `owner`, `finished_at`, `last_error` e `version`). Verificado que `async_migrate._verify_schema`, `maintenance.read_system_state` e `tests/integration/test_surrealdb_admin_persistence.py` usam verificação de subconjunto sobre as chaves nominais (`policy`, `maintenance`, `migration`, `runtime`) e que `reconcile_abandoned_upload_reservations` e `reconcile_file_object_references` filtram explicitamente `state = 'upload_reserved'`, sem interferência.
- **Registro transacional atômico antes do unlink:**
  - `_lease_gate_sql` (cobrindo `APPROVED` com `approve_new_key`, `PENDING_DELETE` com `new_key` e `DELETING` com `new_key`) captura `$prev_key` dentro da mesma transação antes do `UPDATE $rid` e, somente quando `array::len($upd) == 1` e `$prev_key != ''` e `$prev_key != $next_key`, grava `system_state:$replaced_key` (`state = 'replaced_original_pending_unlink'`, `value = $prev_key`, `details = {file_object_id, sha256, new_storage_key}`).
  - `_fenced_repair_file_object` (usado por `_existing_lease_reservation` e pelos reparos pós-transação de `APPROVED` e `PENDING_DELETE`) executa a criação equivalente dentro da mesma transação protegida por `lock_guard_sql()` e CAS em `storage_key = $expected_key` e `version = $ver`.
  - Nos desvios em que uma cópia substituta foi preparada e tanto a transação quanto a sonda posterior falham (`not isinstance(probe, list)`), os ramos `APPROVED` e `PENDING_DELETE` agora falham fechado imediatamente (`raise`), alinhados a `_fenced_repair_file_object`, `DELETING` e `CREATE`, preservando ambas as cópias em disco sem alocar cópia extra.
  - Em memória (`backend is None`), `_pending_replaced_unlinks` registra a chave substituída nos fluxos equivalentes (`approved`, `pending_delete` e `deleting`).
- **Execução segura e idempotente (`cleanup_pending_unlinks` / `_cleanup_single_replaced_original_surreal`):**
  - Sob trava distribuída por SHA-256 (`lock_guard_sql()`), checa `SELECT count() AS c FROM file_object WHERE storage_key = $target_key GROUP ALL`; se `c > 0`, audita `vault.cleanup.replaced_still_referenced` (`outcome="denied"`) e recusa a exclusão física.
  - Adquire claim exclusivo (`state = 'replaced_original_deleting'`, `owner = 'repdel:...'`, `finished_at = $lease`), confirma titularidade e zero referências fora da trava antes do `delete_original_if_unreferenced(target_key, 0)`.
  - Em falha de E/S no unlink, reverte atomicamente para `replaced_original_pending_unlink` com `owner = NONE` e `last_error` e audita `vault.cleanup.unlink_failed`.
  - Remove o marcador após conclusão; se o arquivo já foi removido (ex.: worker anterior que concluiu `deleting` ou queda entre unlink e remoção do marcador), limpa apenas o marcador expirado sem erro e retorna `0`.
- **Remoção de workarounds em testes e novas regressões:**
  - Em [tests/integration/test_cr37_final_10_integration.py](../../tests/integration/test_cr37_final_10_integration.py), as chamadas manuais `orig_path_1.unlink(missing_ok=True)` e `...key_3...unlink(missing_ok=True)` em `test_f10_01` foram removidas e substituídas por verificações diretas de `rt.library.cleanup_pending_unlinks()` e `VaultStorage.reconcile(...)["orphans"] == []`.
  - Adicionado `test_f10_04_durable_cleanup_of_replaced_originals` cobrindo substituição confirmada (`APPROVED`, `PENDING_DELETE`, `DELETING`), recuperação pós-queda (claim ativo bloqueado, claim expirado recuperado por novo runtime, crash pós-unlink, `OSError` com rollback e retomada), preservação de arquivos ainda referenciados, rollback pré-commit (`SHA_GUARD_LOCK_LOST`), indeterminação `tx + probe` preservando ambas as cópias, perda de resposta pós-commit e concorrência entre dois cleanups, além de `test_f10_04_memory_replaced_originals_durable_cleanup_and_referenced_preservation` em [tests/security/test_cr37_final_10.py](../../tests/security/test_cr37_final_10.py).

---

## 4. Riscos residuais — Não implementados nesta etapa (decisão pendente do mantenedor)

Os itens abaixo **permanecem abertos intencionalmente** por exigirem decisão arquitetural do mantenedor e não foram alterados em código nesta etapa:

1. **P2/Major — Ausência de timeout explícito na chamada síncrona ao SurrealDB ([commands/bucketows_worker.py](../../commands/bucketows_worker.py#L554) / `BlockingWsSurrealConnection._send`):** o conector WebSocket síncrono realiza `socket.recv()` bloqueante sem timeout explícito por requisição; caso uma consulta de barreira (`_is_backup_quiesce_active` / `_mutations_blocked_by_maintenance`) ou etapa interna da reconciliação sofra stall TCP silencioso, o loop assíncrono em `await asyncio.to_thread(...)` pode aguardar além de `max_seconds`.
2. **P3/Minor — Necessidade de retentativa pelo usuário em uploads sob expiração de lock distribuído:** se o processo titular da trava distribuída por SHA-256 cair imediatamente antes de liberar `backup_lock:file_sha_<sha>`, uploads concorrentes aguardam ou falham após esgotar tentativas até a expiração do TTL de `15 s`, exigindo retentativa controlada pelo cliente/usuário.
3. **P3 — Limite temporal cooperativo da reconciliação por item:** `max_seconds` (`5,0 s`) atua entre itens de `reconcile_abandoned_upload_reservations`; uma chamada individual demorada dentro de `reconcile_file_object_references` não é preempitada no meio da transação.

---

## 5. Resultados de todas as validações executadas após o código final (`4eabcee`)

| Verificação | Comando / Escopo | Exit | Resultado exato | Duração |
|---|---|---:|---|---|
| **Lint Python (CI)** | `uv run ruff check ...` (escopo `ci.yml` + testes de integração F10) | `0` | `All checks passed!` | < 2s |
| **Tipagem Python (Mypy)** | `uv run python -m mypy ...` (escopo `ci.yml`) | `0` | `Success: no issues found in 75 source files` | < 5s |
| **Lockfile** | `uv lock --check` | `0` | `Resolved 243 packages in 0.59ms` | < 1s |
| **Integridade documental** | `uv run python scripts/validate_docs.py` e `uv run pytest tests/test_docs_integrity.py -v` | `0` | `53` documentos validados; `2 passed` (`check_links_and_assets` em `docs/audits/*.md` = `0` erros) | 0,14s |
| **YAML, schemas e Compose** | `validate_compose.py`, `scripts/setup/cli.py validate`, `scripts/coolify/validate.py` e `docker compose config --quiet` (todos os perfis) | `0` | `16 Compose + 2 workflows`; schema `69` configuráveis / `17` fixas; `ALL COMPOSE CONFIG OK` | < 10s |
| **Unitários CR37-F10/F11** | `uv run pytest tests/security/test_cr37_final_10.py -v` | `0` | `5 passed, 1 warning` | 1,93s |
| **Suíte de segurança (Git Bash + `jq-1.7.1`)** | `uv run pytest tests/security/ -v -rs` | `0` | `308 passed, 2 skipped, 1 warning` *(skips POSIX em `test_cr37_preupgrade_recovery.py`, imagem Linux)* | 119,24s |
| **Suíte Python não-E2E/não-integração (`jq-1.7.1` + Bash)** | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -v -rs` | `0` | `1122 passed, 2 skipped, 1 warning` | 163,53s |
| **Integração SurrealDB v2.7.0 `memory`** | `bootstrap` + `migrate` + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v` | `0` | `101 passed, 4 skipped, 6 warnings` *(skips apenas opt-in stress)* | 309,92s |
| **Estresse Vault/Concorrência `memory`** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -v` | `0` | `4 passed` | 131,21s |
| **Integração SurrealDB v2.7.0 `rocksdb`** | `bootstrap` + `migrate` + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -v` | `0` | `101 passed, 4 skipped, 6 warnings` *(skips apenas opt-in stress)* | 311,16s |
| **Estresse Vault/Concorrência `rocksdb`** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -v` | `0` | `4 passed` | 87,19s |
| **E2E Coolify da release** | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | `0` | `1 passed, 2 deselected` | 334,32s |
| **Auditoria de dependências (`pip-audit`)** | `pip-audit -r <uv export --frozen>` em container Linux isolado *(executável efêmero no host bloqueado por PE lock em `%TEMP%`)* | **`1`** | `Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940` (`PyPI latest=13.0.0`, `13.1.0` ausente) | 45s |

> **Observações operacionais:** todos os containers e volumes temporários criados para testes foram removidos; `Gate A` e suíte frontend (`frontend/`) não foram alterados nem reexecutados nesta etapa pontual (`CR37-FINAL-11`).

---

## 6. Restrições cumpridas e próximo passo

- `git push`, merge remoto, rebase, alteração remota da PR `#37`, resolução de threads do CodeRabbit, acesso ao `OWS-SERVER-03`, alterações no Coolify de produção, atualizações de dependências, `pyproject.toml`, `uv.lock`, migrations (`40`) e workflows **não foram executados**.
- Após aprovação manual dos riscos residuais ou publicação controlada pelo mantenedor (quando versão corrigida oficial do `pillow` estiver disponível para liberar o `pip-audit`), o repositório local contém exclusivamente commits organizados na branch `fix/release-stabilization`.
