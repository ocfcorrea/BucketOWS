# CR37-FINAL-12 — Encerramento estrutural do ciclo de vida de arquivos do Vault (`PR #37`)

> **Veredito (histórico — sucedido e qualificado em [CR37-FINAL-13.md](./CR37-FINAL-13.md)):** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** *(com ressalva explícita dos riscos residuais conhecidos mantidos fora do escopo para decisão futura do mantenedor e do bloqueio externo **`pillow 13.0.0 / CVE-2026-137940`**)*.
> **Nota histórica (`CR37-FINAL-13`, 2026-12-26):** garantias descritas neste relatório foram subsequentemente endurecidas em [CR37-FINAL-13.md](./CR37-FINAL-13.md) nos seguintes pontos identificados pela revisão `PRR_kwDOWTXOdc8AAAABhGjxoA`: (i) captura imutável de `storage_key` no claim em memória `backend=None` (`F13-01`); (ii) coordenação da fase de publicação física `prepared_original_publishing` contra escrita tardia pós-expiração de lease (`F13-02`); (iii) drenagem de operações físicas admitidas no Vault antes do snapshot de backup (`F13-03`); (iv) eliminação de descarte silencioso de falhas de limpeza RAG com obrigação durável reconciliável (`F13-04`); (v) equidade round-robin com limite quantitativo compartilhado estrito e orçamento temporal cooperativo no worker (`F13-05`/`F13-06`); (vi) inventário `dry-run` em complexidade linear $O(N)$ (`F13-07`); e (vii) limpeza de `backup_lock:prep_*` com predicado alinhado ao estado terminal real `lock_state = 'released'` (`F13-08`).
> **Não apto para merge na `main` enquanto `pip-audit` permanecer reprovado.**
>
> **Data:** 2026-12-25
> **Repositório / PR:** `ocfcorrea/BucketOWS` · PR `#37` (`OPEN`, `mergeStateStatus=BLOCKED`)
> **Branch local:** `fix/release-stabilization` (base `origin/main` `48ed2e639c64424bdefba9d8b7205fdbbde6b919`)
> **HEAD remoto inicial:** `d21a276c37744ca7be3b808d5d5276b415137b10`
> **HEAD funcional/testes validado:** `ffe1c871a485d5e549785ff7219718240ca42db1` (`ffe1c87`, sem push)
> **Schema vigente:** `40` (nenhuma migration criada ou modificada) · **SurrealDB validado:** `v2.7.0` (`memory` e `rocksdb`)

---

## 1. Resumo executivo

As etapas `CR37-FINAL-09`, `CR37-FINAL-10` e `CR37-FINAL-11` corrigiram sequencialmente a cópia física fora da trava por SHA-256 (`15 s`), a validação de integridade SHA-256 fora da trava com fencing transacional atômico e a persistência de marcadores de originais substituídos (`replaced_original_pending_unlink`). A revisão CodeRabbit `6504559849` sobre o commit `d21a276` e a análise adversarial do ciclo de vida físico do Vault revelaram três lacunas estruturais interligadas no mesmo fluxo de arquivos em `originals/`:

1. **Regressão de acoplamento cruzado em `purge_document` (`CR37-F12-02`, P1):** `purge_document(B)` invocava `cleanup_pending_unlinks(raise_on_unlink_error=True)` sem escopo por documento após remover `B` do mapa persistente. Qualquer `OSError` persistente em um original substituído de outro documento `A` (regressão introduzida na `FINAL-11`) — ou em um `file_object` residual de outro documento `E` (acoplamento preexistente) — propagava exceção durante o expurgo de `B`, abortava a chamada antes de `rt.rag.remove_document_index(B)` na API HTTP (deixando chunks RAG de `B` ativos) e fazia novas tentativas de purge de `B` retornarem `404`.
2. **Janela sem responsabilidade persistente para cópias preparadas (`CR37-F12-03`, P1):** `copy_quarantine_to_original` criava bytes físicos em `originals/<prefix>/<uuid>` antes da aquisição de `_file_sha_distributed_guard`, mantendo a responsabilidade apenas na variável local `prepared_copy`. Interrupções abruptas antes do `finally` — ou falhas simultâneas de transação e sonda (`tx + probe`) — deixavam arquivos físicos em `originals/` sem `file_object` e sem marcador persistente em `system_state`.
3. **Ausência de execução periódica de limpeza física (`CR37-F12-04`, P2):** os chamadores de produção de `cleanup_pending_unlinks()` estavam restritos a `purge_document`; sem um expurgo futuro, obrigações persistidas de originais substituídos ou não adotados podiam permanecer indefinidamente pendentes.

Esta etapa consolidou o ciclo de vida físico do Vault utilizando exclusivamente o schema `40` (`system_state`, `file_object`, `DistributedLeaseLock`, CAS e fencing, sem nova migration):

- **`CR37-F12-02`:** desacoplou a limpeza estrita de `purge_document` (`target_file_object_ids=purged_file_object_ids`) das obrigações globais e blindou a remoção do índice RAG tanto na camada de domínio (`extracted_chunk`) quanto no endpoint `DELETE /api/v1/documents/{document_id}/purge`.
- **`CR37-F12-03`:** implementou pré-alocação opaca (`allocate_original_key` + `preallocated_original_key`) e persistência prévia da obrigação `system_state:prep_orig_<uuid>` (`state = 'prepared_original_active'`) **antes** de criar bytes ou arquivos `.part` em `originals/`, com validação de titularidade/validade (`PREPARED_ORIGINAL_LEASE_LOST` -> `UploadLeaseLostError`) e consumo atômico (`DELETE $prep_rid`) dentro de todas as cinco transações de adoção, preservando bytes e obrigação em resultados indeterminados para reconciliação autoritativa após expiração do lease.
- **`CR37-F12-04`:** adicionou `LibraryService.reconcile_pending_file_unlinks()` com paginação determinística e cursor rotativo sem starvation (`s:<key>` e `f:<sha256>`), isolamento de falhas por item, `stop_event` cooperativo e guardas transacionais `FILE_CLEANUP_BLOCKED` (`system_state:maintenance` e `backup_lock:singleton`), integrado ao ciclo periódico de `BucketOWSWorker.run_forever` após `process_one_job()`.
- **`CR37-F12-05` e `CR37-F12-06`:** implementou inventário somente leitura `dry_run` (`LibraryService.inventory_physical_originals()`) diferenciando órfãos históricos pré-`FINAL-12` sem exclusão destrutiva automática, removeu a limpeza manual residual de `test_cr37_final_10_integration.py` e qualificou com precisão cirúrgica as garantias documentadas em [CHANGELOG.md](../../CHANGELOG.md), [CR37-FINAL-10.md](./CR37-FINAL-10.md), [CR37-FINAL-11.md](./CR37-FINAL-11.md) e [RELEASE-STABILIZATION.md](./RELEASE-STABILIZATION.md).

---

## 2. HEAD inicial e final

- **Base `origin/main`:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`
- **HEAD inicial (local e `origin/fix/release-stabilization`):** `d21a276c37744ca7be3b808d5d5276b415137b10` (`0` atrás / `0` à frente do remoto; `35` commits à frente de `origin/main`, working tree limpo).
- **Commits locais de código e testes adicionados (sem `git push`):**
  1. `ff108fb` — `fix(vault): isola falhas de limpeza do purge`
  2. `3d19615` — `fix(vault): registra responsabilidade duravel de copias preparadas`
  3. `a407f11` — `fix(worker): reconcilia obrigacoes de limpeza por ciclo`
  4. `92161ff` — `test(vault): cobre ciclo de vida e interrupcoes`
  5. `ffe1c87` (`ffe1c871a485d5e549785ff7219718240ca42db1`) — `fix(vault): preserva compatibilidade de sonda pos-commit com backends stub`
- **HEAD documental final:** commit local imediatamente posterior a `ffe1c87` (`docs(stabilization): registra fechamento CR37-FINAL-12`), contendo exclusivamente este relatório e as atualizações documentais correlatas (árvore de código e testes idêntica a `ffe1c87`).
- **HEAD remoto (`origin/fix/release-stabilization`):** permanece inalterado em `d21a276c37744ca7be3b808d5d5276b415137b10`.

---

## 3. Matriz de achados do CodeRabbit (revisão `6504559849` em `d21a276`)

| ID / Thread | Origem na PR `#37` | Severidade | Classificação | Tratamento aplicado |
|---|---|---|---|---|
| **Thread `[29]`** (`PRRT_kwDOWTXOdc7I0lzy`, `r5052789359`) | `open_notebook/vault/library.py:3501, 3595-3596` | Major | **VALID — FIXED** | `cleanup_pending_unlinks` recebeu `target_file_object_ids`; `purge_document` restringe a limpeza estrita aos `file_object`s do documento expurgado e remove `extracted_chunk`; `api/v1/library_router.py` garante `remove_document_index` (`CR37-F12-02`). |
| **Architecture Finding** (corpo da revisão `6504559849`) | `copy_quarantine_to_original` fora da trava SHA com responsabilidade apenas em `prepared_copy` | Minor (elevado a P1 arquitetural) | **VALID — FIXED** | `_create_prepared_original` persiste `system_state:prep_orig_*` antes de gravar bytes/ `.part` em `originals/`, com consumo atômico nas 5 transações de adoção e limpeza recuperável pós-expiração (`CR37-F12-03`). |
| **Thread `[27]`** (`PRRT_kwDOWTXOdc7I0lzu`, `r5052789351`) | `CHANGELOG.md:10` e limpeza manual em `test_cr37_final_10_integration.py:635` | Minor | **VALID — FIXED** | Em código, falhas simultâneas `tx + probe` agora retêm obrigação durável `prepared_original_active` reconciliada após expiração; no teste, removida `delete_original_if_unreferenced(indet_new_keys[0], 0)`; no `CHANGELOG.md`, qualificado o estado histórico da `FINAL-11`. |
| **Thread `[28]`** (`PRRT_kwDOWTXOdc7I0lzx`, `r5052789355`) | `docs/audits/CR37-FINAL-11.md:17` e `CHANGELOG.md:10` (limpeza apenas no `purge_document`) | Minor | **VALID — FIXED** | Em código, `reconcile_pending_file_unlinks` foi integrado ao ciclo periódico de `BucketOWSWorker.run_forever` (`CR37-F12-04`); documentação histórica da `FINAL-11` qualificada (`CR37-F12-06`). |
| **Additional Comment #1** (revisão `6504559849`) | `docs/audits/CR37-FINAL-11.md:17` e `CHANGELOG.md:10` (durabilidade em `backend=None`) | Minor | **VALID — FIXED** | Documentação qualificada explicitamente: `backend=None` (`_pending_replaced_unlinks`) é mantido apenas na RAM do processo Python e **não** sobrevive a queda/reinício, distinguindo-o do engine `memory` do servidor SurrealDB (`CR37-F12-06`). |
| **Additional Comment #2** (revisão `6504559849`) | `CHANGELOG.md:11` (descrição do teste unitário de barreiras) | Minor | **VALID — FIXED** | Esclarecido que `test_f10_03` simula `_is_backup_quiesce_active` / `_mutations_blocked_by_maintenance` para validar o fluxo do worker, enquanto as barreiras SQL reais no SurrealDB são testadas na suíte de integração (`CR37-F12-06`). |
| **Additional Comment #3** (revisão `6504559849`) | `docs/audits/RELEASE-STABILIZATION.md:5, 284-288` (seção `CR37-FINAL-10` ainda marcada como vigente) | Minor | **VALID — FIXED** | Cabeçalho atualizado para `CR37-FINAL-12` vigente e seção final da linha 284 renomeada para `Encerramento técnico histórico (CR37-FINAL-10)` apontando para `CR37-FINAL-12.md` (`CR37-F12-06`). |
| **Thread `[23]`** (`PRRT_kwDOWTXOdc7IwotZ`, `r5051049334`) | `commands/bucketows_worker.py:554` (`BlockingWsSurrealConnection._send` sem timeout) | Major | **OUT_OF_SCOPE — PENDING_DECISION** | Mantido fora de implementação conforme Seção 11; documentado integralmente nas Seções 15 e 17 como decisão arquitetural pendente do mantenedor. |
| **Threads `[10]`, `[13]`, `[15]`** (`OUTDATED`) | `queue.py:819`, `docs/BACKUP-RESTORE.md:19`, `queue.py:795` | Outdated | **ALREADY_FIXED — VERIFIED** | Reconfirmadas no código e documentação vigentes sem alterações remotas. |

---

## 4. Reprodução dos problemas (sobre `d21a276` inalterado)

Antes de qualquer edição funcional, os problemas foram reproduzidos deterministicamente em container isolado SurrealDB v2.7.0 (`memory`, `bucketows-f12-repro`, removido ao término):

1. **`CR37-F12-04` (ausência de limpeza periódica sem `purge_document` posterior):** após corrupção e substituição confirmada do original do Documento A, o ciclo periódico do worker reconciliou reservas (`scanned=0`), mas manteve a obrigação física intocada:
   - Evidência observada: `REPRO_F12_04: {'worker_reconcile_summary_scanned': 0, 'pending_replaced_markers': 1, 'old_key_a_still_on_disk': True}`.
2. **`CR37-F12-02` (regressão `FINAL-11` — original substituído de A abortando `purge` de B e retendo RAG de B):** com `OSError('EACCES persistente em old_key_a')` no original antigo de A, a chamada `DELETE /documents/{B}/purge` removeu o documento B do banco, falhou ao varrer globalmente `old_key_a`, não executou `remove_document_index(B)` e tornou B irrecuperável para novo purge:
   - Evidência observada: `REPRO_F12_02: {'purge_b_error': "OSError('EACCES persistente em old_key_a')", 'doc_b_still_in_db': False, 'b_rag_chunks_left': 1, 'retry_purge_b_error': "KeyError('Documento não encontrado.')"}`.
3. **`CR37-F12-02` (acoplamento preexistente — `file_object` pendente de A abortando `purge` de B):** mesmo sem originais substituídos, um `file_object` em `pending_delete`/`deleting` (`ref_count=0`) de outro documento com `OSError` fazia `purge_document(B)` falhar após remover `B`:
   - Evidência observada: `REPRO_F12_02_PREEXISTING_FILEOBJ: {'purge_b_error': "OSError('EACCES em file_object A')", 'doc_b_still_in_db': False}`.
4. **`CR37-F12-03` (cópia preparada órfã sem registro responsável em falha simultânea `tx + probe`):** quando a transação de adoção e a sonda `SELECT * FROM $rid LIMIT 1` falharam simultaneamente, a cópia física criada antes da trava SHA permaneceu em `originals/` sem nenhum registro em `file_object` ou `system_state`:
   - Evidência observada: `REPRO_F12_03: {'untracked_orphans_after_recovery': ['47/37d7f31183ce4556bf032827df87489b'], 'system_state_obligations': 0}`.

---

## 5. Causas raízes

1. **Mistura entre pós-condição estrita de operação e varredura oportunista global (`CR37-F12-02`):** `cleanup_pending_unlinks(raise_on_unlink_error=True)` não recebia o conjunto de `file_object_id`s afetados pelo `purge_document` corrente, acoplando o sucesso e a limpeza RAG do documento `B` à saúde de E/S de todo o diretório `originals/`.
2. **Ordem invertida entre criação física e persistência de responsabilidade (`CR37-F12-03`):** `copy_quarantine_to_original` gerava o `UUID` da chave internamente durante a cópia em disco antes de qualquer registro no SurrealDB. Assim, entre a criação de `.part`/`dest` em `originals/` e o commit da transação de adoção em `file_object`, o único rastreador existente era a lista em memória `prepared_copy`.
3. **Inexistência de consumidor periódico para obrigações físicas (`CR37-F12-04`):** `BucketOWSWorker.run_forever` executava apenas `reconcile_abandoned_upload_reservations` (que ajusta `ref_count` e transiciona `file_object` para `pending_delete`, mas não executa `unlink` físico nem consome marcadores `replaced_original_*` / `prepared_original_*`).
4. **Imprecisões de escopo documental (`CR37-F12-06`):** descrições resumidas da `FINAL-11` não separavam explicitamente `SurrealBackend` (`rocksdb` / `memory`) do modo sem banco (`backend=None`), não detalhavam que os testes unitários do loop do worker simulavam os callbacks de barreira e mantinham uma seção inferior antiga (`CR37-FINAL-10`) rotulada como "vigente" ao final de `RELEASE-STABILIZATION.md`.

---

## 6. Ciclo de vida físico anterior à correção (`d21a276`)

Antes da `CR37-FINAL-12`:

1. Upload gravava o arquivo recebido em `quarantine/` e validava ClamAV/políticas.
2. `_upload_original_precheck` verificava fora da trava SHA se era necessário criar nova cópia física.
3. `copy_quarantine_to_original` copiava os bytes para `originals/<sha[:2]>/<uuid>` e devolvia `prepared_key` **apenas para a memória da requisição** (`prepared_copy = [prepared_key]`).
4. Se o processo morresse antes do `finally`, ou se `run_transaction` e `probe` falhassem simultaneamente, o arquivo em `originals/<sha[:2]>/<uuid>` permanecia sem `file_object` e sem obrigação persistente em `system_state`.
5. Substituições confirmadas criavam `system_state:replaced_orig_*`, mas nenhum worker periódico consumia esses marcadores fora de `purge_document`.
6. Durante `purge_document(B)`, `cleanup_pending_unlinks(raise_on_unlink_error=True)` varria todos os `file_object`s `ref_count=0` e todos os `replaced_original_*` do Vault, propagando `OSError` alheios após `self.documents.pop(B)` e impedindo `rt.rag.remove_document_index(B)` no router HTTP.

---

## 7. Ciclo de vida físico após a correção (`CR37-F12-01`)

### 7.1 Distinção entre modos de execução

- **`SurrealBackend` com `rocksdb` (produção e persistência em disco):** todas as obrigações (`file_object`, `system_state:upload_lease_*`, `system_state:prep_orig_*`, `system_state:replaced_orig_*` e `backup_lock:*`) sobrevivem tanto ao reinício da API/worker quanto ao reinício do próprio SurrealDB.
- **`SurrealBackend` com `memory` (integração/CI):** o estado reside no servidor SurrealDB `v2.7.0` conectado via WebSocket; sobrevive ao reinício de instâncias `BucketOWSRuntime` / workers enquanto o container SurrealDB estiver ativo, mas não ao desligamento do servidor SurrealDB.
- **Modo não persistente `backend=None` (testes unitários locais / runtime efêmero `persist=False`):** estruturas `_pending_replaced_unlinks`, `file_objects_by_id` e `_inflight_file_reservations` existem exclusivamente na memória RAM do processo Python e **não possuem durabilidade após queda ou reinicialização do processo**.

### 7.2 Matriz completa dos 9 estados conceituais do ciclo de vida físico

| # | Estado lógico | Estado físico | Proprietário da operação | Registro persistente responsável (`SurrealBackend`) | Operação autorizada | Condições para adoção | Condições para limpeza | Comportamento em interrupção | Comportamento em concorrência | Comportamento em resultado indeterminado |
|---:|---|---|---|---|---|---|---|---|---|---|
| **1** | **Arquivo em quarentena** | `quarantine/<arquivo>` (ou `.part` transitório na recepção) | Requisição de upload corrente | Nenhum em `originals/`; confinado à pasta `quarantine/` | Validação ClamAV/formato e leitura como fonte para cópia preparada | Nunca adotado diretamente em `file_object` nos modos `SurrealBackend` | Removido pela própria requisição (`q_path.unlink`) ao concluir/falhar ou em limpeza de quarentena | Não polui `originals/`; nunca referenciado por `document_version` | Isolado por nome único por upload | Não aplicável (pré-transacional) |
| **2** | **Arquivo preparado, ainda não adotado** | `originals/<sha[:2]>/<uuid>` (ou `.<uuid>.part` durante cópia) ou ainda não gravado logo após registro | `owner_token` exclusivo (`prep:<hex>`) da requisição criadora | `system_state:prep_orig_<hex>` (`state = 'prepared_original_active'`, `value = storage_key`, `finished_at = TTL >= 60s`) gravado **antes** do disco | Cópia física fora da trava SHA, renovação de lease pelo titular e consumo atômico na adoção | `state == 'prepared_original_active'`, `owner == $prep_owner`, `value == $nk`, `finished_at > time::now()`, validado sob `backup_lock:file_sha_<sha>` | Descarte imediato no `finally` do titular (`_discard_prepared_original` sob `prep_<key>` e `0` refs em `file_object`) ou reconciliação periódica após `finished_at <= time::now()` | Obrigação já está em `system_state`; após expirar o TTL, worker remove `.part`/`dest` e apaga o marcador | Outro processo não pode adotar (`owner_token` distinto -> `PREPARED_ORIGINAL_LEASE_LOST`); worker não limpa antes da expiração | Transiciona conceitualmente ao estado **9** (`prep.indeterminate = True`), preservando bytes e marcador |
| **3** | **Arquivo adotado por `file_object`** | `originals/<sha[:2]>/<uuid>` íntegro e imutável | `file_object:<id>` (`ref_count >= 1`, `quarantine_status = 'approved'`) + lease `system_state:upload_lease_*` até vínculo da `document_version` | `file_object` (`storage_key`, `ref_count >= 1`) e `document_version` (ou `upload_reserved` ativo); `prep_orig_*` foi deletado atomicamente no commit | Leitura/download autorizado (RBAC), deduplicação verificada por SHA-256 fora da trava, vínculo de versão | Deduplicação incrementa `ref_count` com CAS em `version` após `_verify_original_integrity` fora da trava | **Proibida** enquanto `ref_count >= 1`, houver `document_version` ou houver `upload_reserved` ativo | Permanece referenciado; se upload abortar antes de criar `document_version`, `reconcile_abandoned_upload_reservations` recalcula `ref_count` após expirar `upload_reserved` | Serializado por `backup_lock:file_sha_<sha>` + `lock_guard_sql()` + CAS `version` | Em falha pós-commit de versão, `UploadPersistenceIndeterminateError` preserva `ref_count` sem rollback indevido |
| **4** | **Original substituído** | `originals/<sha[:2]>/<old_uuid>` (ausente, corrompido ou antigo de `deleting`) | Subsistema de reconciliação de limpeza (sem titular ativo: `owner = NONE`) | `system_state:replaced_orig_<hex>` (`state = 'replaced_original_pending_unlink'`, `value = old_key`), criado na mesma transação que trocou `file_object.storage_key` | Reivindicação exclusiva para exclusão física | **Proibida** (`storage_key` antigo nunca é reutilizado) | `0` registros em `file_object` com `storage_key == old_key` + barreiras operacionais inativas + claim exclusivo `replaced_original_deleting` | Marcador persiste em `system_state` e é drenado por `reconcile_pending_file_unlinks` após reinício | Claim atômico sob `backup_lock:file_sha_<sha>` impede dupla exclusão | Se a substituição ficou indeterminada, o marcador só existe no banco se o commit da nova chave efetivamente ocorreu |
| **5** | **Arquivo pendente de exclusão** | `originals/<sha[:2]>/<uuid>` sem referências ativas | Subsistema de limpeza (`delete_claim_token = NONE` ou `owner = NONE`) | `file_object` (`quarantine_status = 'pending_delete'`, `ref_count = 0`) ou `system_state` (`prepared_original_pending_unlink` / `replaced_original_pending_unlink`, com `last_error` se houve falha prévia) | Reivindicação para exclusão (`deleting`) ou readoção segura de `file_object` `pending_delete` íntegro | Para `file_object` `pending_delete`: permitida somente sob `file_sha_<sha>`, `delete_claim_token == NONE` e SHA-256 validado fora da trava; para `system_state` `*_pending_unlink`: **proibida** | `0` referências em `document_version`/`file_object`, `0` leases `upload_reserved` ativos e barreiras operacionais livres | Permanece duravelmente elegível para o próximo ciclo periódico do worker | `backup_lock:file_sha_<sha>` serializa readoção vs claim de exclusão | Falha na transação de claim aborta sem tocar no arquivo físico |
| **6** | **Arquivo reivindicado para exclusão** | `originals/<sha[:2]>/<uuid>` em processo de `unlink` físico | Worker/processo detentor do `claim_token` (`del:<hex>`, `repdel:<hex>` ou `prepdel:<hex>`) | `file_object` (`quarantine_status = 'deleting'`, `delete_claim_token`, `delete_claim_expires_at`) ou `system_state` (`*_deleting`, `owner = claim_token`, `finished_at`) | Exclusão física fora da trava SHA seguida de `DELETE` condicionado ao `claim_token` | **Proibida** para a mesma `storage_key`: novo upload do mesmo SHA em `file_object` `deleting` obrigatoriamente adota **nova** `storage_key` (`del_prep`) e grava `replaced_orig_*` para a antiga | Se `unlink` lançar `OSError`, reverte claim registrando `last_error` e auditoria `vault.cleanup.unlink_failed`; se o titular cair, outro worker assume somente após expiração do lease | Se cair antes do `unlink`, arquivo e claim expiram para retomada; se cair após o `unlink` e antes do `DELETE`, retomada vê arquivo ausente e remove o registro idempotentemente | Segundo worker concorrente observa claim ativo e ignora o item sem erro nem duplo `unlink` | Falha ao confirmar `DELETE` pós-`unlink` mantém `*_deleting` até expirar e fechar idempotentemente |
| **7** | **Arquivo fisicamente excluído** | Ausente em `originals/` | Nenhum (ciclo encerrado) | `file_object` / marcador `system_state` removido (e `deletion_tombstone` + evento `audit_event` preservados quando oriundo de `purge_document`) | Nenhuma sobre a chave encerrada | Nenhuma (chaves usam `uuid4().hex` não reutilizável) | Concluída | Estado terminal estável | Imune a corridas por unicidade de `storage_key` | Não aplicável |
| **8** | **Arquivo órfão histórico sem responsabilidade persistente** | `originals/<prefix>/<arquivo>` presente sem metadado correspondente | Nenhum (gerado antes da `CR37-FINAL-12` ou por intervenção externa) | Nenhum em `file_object` nem em `system_state` (confirmado em snapshots pré e pós-varredura) | Somente listagem diagnóstica em modo `dry-run` (`inventory_physical_originals` / `VaultStorage.reconcile`) | Nunca adotado automaticamente | **Nunca removido automaticamente** pelo worker (requer revisão operacional explícita) | Permanece intocado | Snapshots pré e pós-varredura evitam confundir arquivos concorrentes em voo com órfãos históricos | Não aplicável |
| **9** | **Arquivo com resultado de adoção indeterminado** | `originals/<sha[:2]>/<uuid>` preservado em disco (junto com eventual cópia anterior) | Indeterminado até reconexão e expiração do lease `finished_at` | Se o commit ocorreu no servidor: `file_object` aponta para `new_key`, `prep_orig_*` foi removido e `replaced_orig_*` aponta para `old_key`; se o rollback ocorreu: `file_object` mantém `old_key` e `prep_orig_*` permanece ativo em `system_state` | Preservação estrita imediata (`prep.indeterminate = True`, proibindo descarte no `finally`) | Se o commit ocorreu, já está adotado; se não ocorreu, não será reutilizado após a exceção | Somente após `finished_at <= time::now()`, decidida exclusivamente pela autoridade persistida no SurrealDB sob `file_sha_<sha>` | Sobrevive a queda da requisição e reinício do runtime sem perda de dados e sem órfão permanente | Protegido contra limpeza precoce pelo lease `finished_at` e pela verificação `SELECT count() FROM file_object WHERE storage_key = $target_key` | Converge deterministicamente para o estado **3** (se cometeu, limpando `old_key` via `replaced_orig_*`) ou para o estado **7** (se abortou, limpando `new_key` via `prep_orig_*`) |

---

## 8. Matriz de invariantes e revisão adversarial do diff (`Seção 12`)

Revisão adversarial independente realizada sobre `git diff d21a276..ffe1c87` respondendo às 14 questões obrigatórias:

| # | Questão adversarial | Invariante protegida | Mecanismo de proteção no código e comprovação nos testes |
|---:|---|---|---|
| **1** | *O que acontece se o processo morrer exatamente neste ponto?* | Nenhuma janela entre registro, cópia `.part`, rename `dest`, trava SHA, adoção e `DELETE` pós-unlink perde rastreabilidade. | `_create_prepared_original` comita `system_state:prep_orig_*` antes de tocar `originals/`; `delete_prepared_original_artifacts` remove `.part` e `dest`; claims `*_deleting` têm lease finito. Comprovado nos pontos `1` a `10` de `test_f12_03_prepared_originals_all_13_interruption_and_concurrency_points`. |
| **2** | *O que acontece se o banco confirmar a transação e perder a resposta?* | Commit efetivado com resposta perdida não gera duplicação, não apaga o arquivo adotado e não deixa obrigação órfã. | As 5 transações de adoção consomem `prep_orig_*` atomicamente no commit; `_probe_record_by_rid` reconhece `storage_key == prep.storage_key` e marca `prep.adopted = True`; `_create_prepared_original` é idempotente por `$prid`. Comprovado no ponto `7` de `test_f12_03` e em `test_f10_04` (`4c`). |
| **3** | *O que acontece se o banco ficar indisponível durante a confirmação?* | Falha simultânea de transação e sonda nunca destrói bytes potencialmente adotados. | Quando `probe is None` após erro de transporte, `prep.indeterminate = True` impede `_discard_prepared_original` no `finally`; se o banco cair durante `_discard_prepared_original`, este falha fechado sem `unlink`. Comprovado nos pontos `8a` e `8b` de `test_f12_03`. |
| **4** | *Uma cópia pode existir sem registro responsável?* | Nos modos `SurrealBackend`, zero bytes novos entram em `originals/` sem obrigação prévia persistida em `system_state`. | Verificado por varredura estática: em modo `SurrealBackend`, `_create_prepared_original` (`library.py:1600`) é o único ponto de escrita em `originals/`, sempre precedido pelo commit de `system_state:prep_orig_*`. |
| **5** | *Um marcador pode existir sem arquivo físico?* | Marcadores cujo arquivo físico nunca chegou a ser gravado ou já foi removido são encerrados de forma idempotente sem erro. | `delete_prepared_original_artifacts` e `delete_original_if_unreferenced` retornam `False` sem exceção quando o arquivo não existe, permitindo o `DELETE` seguro do marcador. Comprovado nos pontos `2` e `10` de `test_f12_03`. |
| **6** | *Um arquivo referenciado pode ser reivindicado para exclusão?* | Nenhum arquivo referenciado por `document_version`, `file_object` ou lease `upload_reserved` ativo pode ser excluído. | Verificação SQL dentro da transação cercada por `lock_guard_sql()` (`FILE_STILL_REFERENCED`, `UPLOAD_IN_FLIGHT`, `REPLACED_ORIGINAL_STILL_REFERENCED`, `PREPARED_ORIGINAL_STILL_REFERENCED`) + sonda adicional pré-`unlink`. Comprovado em `test_f10_04`, `test_f12_02` e `test_f12_04`. |
| **7** | *Um arquivo reivindicado pode ser adotado por outro processo?* | Cópia reivindicada para exclusão (`deleting` / `*_deleting`) nunca é adotada nem reutilizada. | Em `file_object` `deleting`, novo upload obrigatoriamente usa nova chave `UUID`; em `prep_orig_*`, o claim muda `state` para `prepared_original_deleting` e troca `owner`, fazendo qualquer adoção falhar com `PREPARED_ORIGINAL_LEASE_LOST`. Comprovado nos pontos `11` e `13` de `test_f12_03`. |
| **8** | *Um lease expirado permite que um titular antigo modifique dados?* | Perda ou expiração de trava/lease bloqueia mutações no servidor antes do commit. | `lock_guard_sql()` valida `lock_state`, `holder`, `owner_token`, `fencing_token` e `expires_at > time::now()` com incremento de `version`; `prep_validate_sql` valida `finished_at > time::now()` no clock do SurrealDB. Comprovado em `test_f10_02` e no ponto `13` de `test_f12_03`. |
| **9** | *Uma falha de limpeza pode interromper outra operação não relacionada?* | `OSError` na limpeza de um documento/marcador nunca aborta o `purge_document` de outro documento nem os demais itens do lote periódico. | `purge_document` filtra `target_file_object_ids=purged_file_object_ids`; `reconcile_pending_file_unlinks` isola exceções por item e avança o cursor. Comprovado em `test_f12_02` e `test_f12_04` (unitários e SurrealDB). |
| **10** | *Um erro pode deixar um documento removido com índice RAG ativo?* | Documento removido de `documents` tem seus chunks RAG removidos mesmo se o `unlink` físico do próprio arquivo falhar depois. | `purge_document` remove `extracted_chunk` no SurrealDB ao remover o documento, e `api/v1/library_router.py` executa `rt.rag.remove_document_index(document_id)` no bloco de exceção quando o documento já foi removido de `rt.library.documents`. Comprovado em `test_f12_02_api_router_purge_cleans_rag_index_*` e `test_f12_02_surreal_purge_*`. |
| **11** | *Uma fila de limpeza pode bloquear o worker indefinidamente além dos riscos de transporte já conhecidos?* | A reconciliação periódica é estritamente limitada em itens e tempo cooperativo e nunca precede `process_one_job()`. | `BucketOWSWorker.run_forever` executa `process_one_job()` primeiro e compartilha `DEFAULT_RECONCILE_BATCH_SIZE=10` e `DEFAULT_RECONCILE_MAX_SECONDS=5.0` entre reservas e unlinks, usando `ORDER BY ... LIMIT ($lim)` em índices únicos (`key` e `sha256`). Comprovado em `test_f12_04`. |
| **12** | *Um restore pode recuperar estado incompatível com os arquivos?* | Durante backup quiesce e manutenção/restore, nenhuma limpeza física concorrente altera arquivos ou marcadores. | `backup_lock:singleton` e `system_state:maintenance != 'normal'` bloqueiam `reconcile_pending_file_unlinks` tanto na pré-checagem quanto atomicamente nas transações de claim (`FILE_CLEANUP_BLOCKED`). Validado em `test_f12_04` e no E2E Coolify de backup/restore isolado. |
| **13** | *Algum teste depende de limpeza manual para obter aprovação?* | Zero limpezas manuais ocultam órfãos nos testes do ciclo de vida. | Removida a chamada manual `rt.storage.delete_original_if_unreferenced(indet_new_keys[0], 0)` de `test_cr37_final_10_integration.py` e verificado por grep em toda a pasta `tests/` (a única chamada direta restante em `test_cr37_remediation_03_integration.py:448` simula intencionalmente o `unlink` atrasado de um worker obsoleto sobre `old_key`). |
| **14** | *Existe alguma garantia declarada na documentação que os testes não comprovam?* | Todas as garantias documentadas refletem exatamente o comportamento demonstrado e qualificam limites reais. | Qualificados explicitamente `backend=None` (sem durabilidade pós-reinício), SurrealDB `memory` vs `rocksdb`, mocks unitários de barreiras vs barreiras SQL reais, órfãos históricos pré-`FINAL-12` em `dry-run` e riscos residuais fora de escopo. |

---

## 9. Fluxos de commit confirmado, rollback e indeterminação

1. **Falha antes da transação de adoção (ex.: erro antes/durante cópia física ou ao adquirir trava SHA):**
   - `system_state:prep_orig_*` já foi persistido antes de qualquer escrita em `originals/` e adicionado a `all_prepared`.
   - Em exceção tratada pelo processo: o bloco `finally` externo (fora de `file_sha_<sha>`) executa `_discard_prepared_original(prep)` sob `backup_lock:prep_<key>`, confirma `0` referências em `file_object`, remove `.part`/`dest` e apaga `prep_orig_*` (ou reverte para `prepared_original_pending_unlink` com `last_error` em caso de `OSError`).
   - Em morte abrupta (`SIGKILL`): `prep_orig_*` expira (`finished_at <= time::now()`) e `reconcile_pending_file_unlinks` remove `.part`/`dest` e o marcador.
2. **Rollback comprovado (`SurrealTransactionError` / `UploadLeaseLostError` / `VaultIntegrityError` / conflito CAS):**
   - O SurrealDB abortou a transação (`status == "ERR"` ou `len(upd_rows) == 0`); `file_object` não adotou `prep.storage_key` e `prep_orig_*` permanece `prepared_original_active`.
   - Em conflito transitório retentável no mesmo loop, o handle ativo é reaproveitado em `available_prepared` sem copiar o arquivo novamente; se a operação encerrar sem adotá-lo, `_discard_prepared_original(prep)` limpa disco e marcador no `finally`.
3. **Commit comprovado:**
   - Na mesma transação SurrealDB cercada por `sha_lock_sql`: `file_object` recebe `storage_key = prep.storage_key`, `system_state:upload_lease_*` é criado (nos fluxos de reserva), `system_state:replaced_orig_*` é criado para a chave anterior substituída (quando aplicável) e `DELETE $prep_rid` consome atomicamente a obrigação da cópia preparada. `prep.adopted = True` preserva o arquivo em disco.
4. **Commit efetivado com resposta perdida:**
   - `run_transaction` lança erro de transporte após o commit no servidor; `_probe_record_by_rid` lê `file_object`, confirma `storage_key == prep.storage_key`, `quarantine_status == 'approved'` e `ref_count >= 1`, marca `prep.adopted = True`, remove o arquivo da quarentena e retorna o `StoredFileMetadata` confirmado. Como o commit já deletou `$prep_rid` e criou `$replaced_rid` (se houve substituição), nenhuma obrigação órfã resta para o novo arquivo.
5. **Resultado indeterminado (`run_transaction` falha por transporte E `_probe_record_by_rid` também falha):**
   - `prep.indeterminate = True` impede qualquer exclusão física imediata no `finally`, preservando os bytes em disco.
   - Após restabelecimento do banco e expiração de `finished_at`:
     - **Subcaso 5a (a transação havia comitado no servidor):** `$prep_rid` já não existe em `system_state` e `file_object.storage_key == prep.storage_key`; o novo arquivo permanece protegido e eventual `replaced_orig_*` limpa apenas a cópia antiga substituída.
     - **Subcaso 5b (a transação havia sofrido rollback no servidor):** `$prep_rid` continua em `system_state` (`prepared_original_active` expirado) e `0` registros `file_object` referenciam `prep.storage_key`; `reconcile_pending_file_unlinks` reivindica `$prep_rid` sob `file_sha_<sha>` + `prep_<key>`, remove os bytes não adotados e apaga `$prep_rid`.
6. **Falha durante a própria reconciliação de limpeza:**
   - Se `unlink` lançar `OSError`, o worker reverte atomicamente o registro para `*_pending_unlink` (ou `file_object` `deleting` com lease expirado e `delete_claim_token = NONE`), grava `last_error`, registra auditoria `vault.cleanup.unlink_failed` (`outcome="denied"`), contabiliza `failed += 1` e avança o cursor para não bloquear os demais itens do lote.
   - Se o worker morrer após o `unlink` físico e antes do `DELETE` persistente do marcador, o claim `*_deleting` expira e o ciclo seguinte conclui o `DELETE` idempotentemente.

---

## 10. Correções implementadas e procedimento dry-run para órfãos históricos

1. **`CR37-F12-02` ([open_notebook/vault/library.py](../../open_notebook/vault/library.py), [api/v1/library_router.py](../../api/v1/library_router.py)):**
   - `cleanup_pending_unlinks` aceita `target_file_object_ids: Optional[Set[str]] = None`. Quando informado por `purge_document`, processa exclusivamente os `file_object`s do documento expurgado e não varre marcadores globais `system_state`.
   - `purge_document` remove `extracted_chunk` do documento no SurrealDB ao remover o registro de `documents` e audita `documents.purge` com `outcome="failure"` caso o `unlink` estrito do próprio documento falhe.
   - `DELETE /api/v1/documents/{document_id}/purge` garante `rt.rag.remove_document_index(document_id)` mesmo quando o `unlink` estrito pós-remoção lógica lança exceção.
2. **`CR37-F12-03` ([open_notebook/vault/storage.py](../../open_notebook/vault/storage.py), [open_notebook/vault/library.py](../../open_notebook/vault/library.py)):**
   - `VaultStorage.allocate_original_key`, `VaultStorage.preallocated_original_key` (`threading.local()`) e `VaultStorage.delete_prepared_original_artifacts` (removendo `.part` e destino final).
   - `_PreparedOriginal`, `_prepared_record_distributed_guard`, `_create_prepared_original`, `_renew_prepared_original_lease`, `_discard_prepared_original`, `_cleanup_single_prepared_original_surreal` e `_probe_record_by_rid`.
   - Consumo atômico `prep_validate_sql` + `prep_delete_sql` em `_fenced_repair_file_object`, `_lease_gate_sql(..., consume_prepared=True)` (`approved`, `pending_delete`, `deleting`) e `CREATE`.
3. **`CR37-F12-04` ([open_notebook/vault/library.py](../../open_notebook/vault/library.py), [commands/bucketows_worker.py](../../commands/bucketows_worker.py)):**
   - Guardas transacionais `FILE_CLEANUP_BLOCKED` (`require_operational=True`) em `_cleanup_single_pending_unlink_surreal`, `_cleanup_single_replaced_original_surreal` e `_cleanup_single_prepared_original_surreal`.
   - `LibraryService.reconcile_pending_file_unlinks` paginado por `key ASC` (`system_state`) e `sha256 ASC` (`file_object`) com cursor rotativo `s:<key>` / `f:<sha256>`, orçamento de itens e tempo, `stop_event` e isolamento por item.
   - Integração no bloco periódico de `60 s` (com follow-up curto `1..5 s` quando há backlog) em `BucketOWSWorker.run_forever`, sempre após `await self.process_one_job()`.
4. **`CR37-F12-05` ([open_notebook/vault/library.py](../../open_notebook/vault/library.py)) — Proposta operacional `dry-run` para eventuais órfãos históricos pré-`FINAL-12`:**
   - O método `LibraryService.inventory_physical_originals()` executa dupla leitura de metadados (pré e pós-varredura de `originals/`) com `dry_run=True` e classifica cada arquivo físico em `referenced_by_file_object`, `pending_file_object_unlink`, `active_prepared_originals`, `recoverable_unlink_obligations`, `transient_concurrent_activity` e `untracked_historical_orphans` (além de `missing_referenced_originals`).
   - **Procedimento operacional proposto para ambientes existentes (somente leitura, nunca executado automaticamente nem executado em produção por esta tarefa):**
     1. Com o ambiente em janela controlada (preferencialmente em modo `maintenance` após drenagem de uploads e sem restore/backup em curso), executar diagnóstico somente leitura invocando `rt.library.inventory_physical_originals()` e salvar o JSON resultante para auditoria.
     2. Confirmar `missing_referenced_originals == []` e `transient_concurrent_activity == []`.
     3. Somente arquivos listados repetidamente em `untracked_historical_orphans` em duas coletas espaçadas após um ciclo completo de `reconcile_pending_file_unlinks` e com backup Restic verificado (`verify-backup`) poderão ser avaliados pelo administrador para quarentena administrativa externa antes de qualquer remoção manual.

---

## 11. Arquivos alterados

### Código de produção
- [api/v1/library_router.py](../../api/v1/library_router.py)
- [commands/bucketows_worker.py](../../commands/bucketows_worker.py)
- [open_notebook/vault/library.py](../../open_notebook/vault/library.py)
- [open_notebook/vault/storage.py](../../open_notebook/vault/storage.py)

### Testes
- [tests/integration/test_cr37_final_10_integration.py](../../tests/integration/test_cr37_final_10_integration.py)
- [tests/integration/test_cr37_final_12_integration.py](../../tests/integration/test_cr37_final_12_integration.py) *(novo)*
- [tests/security/test_cr37_final_12.py](../../tests/security/test_cr37_final_12.py) *(novo)*

### Documentação
- [CHANGELOG.md](../../CHANGELOG.md)
- [docs/audits/CR37-FINAL-10.md](./CR37-FINAL-10.md)
- [docs/audits/CR37-FINAL-11.md](./CR37-FINAL-11.md)
- [docs/audits/CR37-FINAL-12.md](./CR37-FINAL-12.md) *(novo)*
- [docs/audits/RELEASE-STABILIZATION.md](./RELEASE-STABILIZATION.md)
- `.ai-local/status/STATUS.md` *(local e ignorado pelo Git, conforme política do repositório)*

### Confirmados inalterados (`git diff d21a276..HEAD`)
- `pyproject.toml`, `uv.lock`, `.github/workflows/*`, `open_notebook/database/migrations/*`, `deploy/*` e `frontend/*`.

---

## 12. Testes de regressão

1. **[tests/security/test_cr37_final_12.py](../../tests/security/test_cr37_final_12.py) (`5` novos testes rápidos):**
   - `test_f12_02_in_memory_purge_isolates_unrelated_unlink_errors_and_preserves_strict_self_unlink`: comprova isolamento de `OSError` cruzado (original substituído de A e `file_object` de E), preservação de arquivos compartilhados (`ref_count=2`), propagação estrita e auditoria `outcome="failure"` quando o próprio documento falha no `unlink`, e recuperação posterior via `reconcile_pending_file_unlinks`.
   - `test_f12_02_api_router_purge_cleans_rag_index_on_cross_doc_and_self_unlink_failures`: exercita o handler HTTP `DELETE /documents/{id}/purge` comprovando remoção de chunks RAG de B (sucesso `200`), remoção de chunks RAG de D mesmo sob `OSError` no `unlink` físico próprio e retorno `404` determinístico em repetição.
   - `test_f12_04_reconcile_pending_file_unlinks_bounded_isolated_cursor_and_stop_event`: valida lote limitado (`max_items=5` sobre `15` obrigações mistas), cursor rotativo `s:` -> `f:` -> `None`, isolamento de `3` `OSError`s sem starvation, barreiras `maintenance`/`backup_lock` e `FILE_CLEANUP_BLOCKED` preservando cursor, `stop_event` e orçamento temporal `max_seconds`.
   - `test_f12_04_worker_runs_periodic_unlink_reconciliation_preserving_job_priority_and_barriers`: comprova no `BucketOWSWorker.run_forever` prioridade de `process_one_job()`, compartilhamento de orçamento (`DEFAULT_RECONCILE_BATCH_SIZE - reservations_scanned`), isolamento de exceções e respeito às barreiras simuladas.
   - `test_f12_05_inventory_physical_originals_dry_run_in_memory`: valida classificação `dry-run` em modo `backend=None` sem remoção de órfãos históricos.
2. **[tests/integration/test_cr37_final_12_integration.py](../../tests/integration/test_cr37_final_12_integration.py) (`4` suítes integradas executadas em SurrealDB v2.7.0 `memory` e `rocksdb` reais):**
   - `test_f12_02_surreal_purge_isolates_cross_document_unlink_errors_and_cleans_rag_index`: valida isolamento de `purge` + remoção de `extracted_chunk` no SurrealDB + tombstones + `last_error` + recuperação pós-reinício do runtime.
   - `test_f12_03_prepared_originals_all_13_interruption_and_concurrency_points`: exercita explicitamente os **13 pontos obrigatórios** (antes da criação física; após registro persistente e antes da cópia; morte deixando `.part`; após cópia e antes da trava SHA; após trava SHA e antes da transação; rollback transacional; resposta perdida pós-commit; falha simultânea `tx + probe` sem commit `8a` e com commit `8b`; `OSError` na recuperação da obrigação `9`; queda após `unlink` antes de `DELETE $prid` `10`; tentativa de adoção por outro processo com `owner_token` externo `11`; dois workers concorrentes limpando a mesma cópia `12`; expiração/perda de lease e fencing `13`), comprovando `diagnose_integrity()["healthy"] is True` e `orphans == []` sem nenhuma limpeza manual.
   - `test_f12_04_surreal_periodic_worker_reconcile_barriers_backlog_restart_and_concurrency`: comprova limpeza sem `purge` posterior, sobrevivência a reinício de runtime, drenagem concorrente por 2 workers de 12 obrigações em lotes de 4 com falha transitória isolada, barreiras SQL reais (`system_state:maintenance = 'draining'` e `backup_lock:singleton = 'active'`), `stop_event`, ciclo real de `BucketOWSWorker.run_forever` e preservação de cópia preparada vigente em voo.
   - `test_f12_05_surreal_inventory_distinguishes_historical_orphans_without_destructive_cleanup`: comprova distinção exata no SurrealDB real entre original referenciado, cópia preparada ativa, obrigação recuperável e órfão histórico pré-`FINAL-12`, preservando o órfão histórico intocado após `reconcile_pending_file_unlinks`.
3. **[tests/integration/test_cr37_final_10_integration.py](../../tests/integration/test_cr37_final_10_integration.py):**
   - Substituída a limpeza manual `rt.storage.delete_original_if_unreferenced(indet_new_keys[0], 0)` no subcaso `4b` por verificação da obrigação `prepared_original_active` em `system_state`, preservação enquanto vigente e remoção real via `rt.library.reconcile_pending_file_unlinks()` após expiração.

---

## 13. Resultados completos das validações

Todas as validações funcionais, estáticas, de integração, stress e E2E abaixo foram executadas sobre o commit final de código **`ffe1c871a485d5e549785ff7219718240ca42db1`** (`ffe1c87`) em Windows PowerShell 5.1 + Docker Desktop local (com Git Bash e `jq-1.7.1` no `PATH`), e os validadores documentais/escopo foram reexecutados adicionalmente após a gravação deste relatório:

| Validação | Comando executado | Ambiente | Árvore / Commit | Exit | Resultado (Pass / Fail / Skip / Warn) | Tempo |
|---|---|---|---|---:|---|---:|
| **Controle de escopo e arquivos proibidos** | `git ls-files` + `git diff --name-only d21a276..HEAD -- pyproject.toml uv.lock .github/workflows open_notebook/database/migrations deploy` | Host Windows (Git) | `ffe1c87` (+ doc final) | `0` | `SCOPE_CHECK_OK=1` (`0` proibidos, `0` fora de escopo) | < 1s |
| **Ruff (escopo oficial CI + novos testes)** | `uv run ruff check <escopo ci.yml> tests/integration/test_cr37_final_10_integration.py tests/integration/test_cr37_final_12_integration.py` | Host Windows (`uv`) | `ffe1c87` | `0` | `All checks passed!` (`0` falhas) | `0,11s` |
| **Mypy (escopo oficial CI)** | `uv run python -m mypy <escopo ci.yml>` | Host Windows (`uv`) | `ffe1c87` | `0` | `Success: no issues found in 75 source files` | `5,12s` |
| **Mypy (novos e alterados de teste)** | `uv run python -m mypy tests/security/test_cr37_final_12.py tests/integration/test_cr37_final_12_integration.py tests/integration/test_cr37_final_10_integration.py` | Host Windows (`uv`) | `ffe1c87` | `0` | `Success: no issues found in 3 source files` | `4,75s` |
| **Consistência do lockfile** | `uv lock --check` | Host Windows (`uv`) | `ffe1c87` | `0` | `Resolved 243 packages in 1ms` | `0,03s` |
| **Integridade documental** | `uv run python scripts/validate_docs.py` + `uv run pytest tests/test_docs_integrity.py -v` + `check_links_and_assets` em `docs/audits/*.md` | Host Windows (`uv`) | `ffe1c87` (+ revalidado pós-docs) | `0` | `53` documentos canônicos validados + `docs/audits/*.md` (`0` links quebrados, `0` links `file:///`, `2 passed`) | `1,59s` |
| **YAML, schemas e 16 perfis Compose** | `validate_compose.py` + `scripts/setup/cli.py validate` + `scripts/coolify/validate.py` + `16x docker compose ... config --quiet` | Host Windows + Docker CLI | `ffe1c87` | `0` | `16 Compose + 2 workflows`, schema `69+17`, `16/16 config --quiet` OK | `4,87s` |
| **Suíte completa de segurança** | `uv run pytest tests/security/ -q -rs` | Host Windows + Git Bash + `jq-1.7.1` | `ffe1c87` | `0` | **`313 passed, 0 failed, 2 skipped, 1 warning`** | `132,10s` |
| **Suíte Python completa não-E2E/não-integração** | `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -q -rs` | Host Windows + Git Bash + `jq-1.7.1` | `ffe1c87` | `0` | **`1127 passed, 0 failed, 2 skipped, 1 warning`** | `177,51s` |
| **Integração completa SurrealDB v2.7.0 (`memory`)** | `db bootstrap` + `db migrate` + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -q -rs` | Container isolado `bucketows-f12-memory` | `ffe1c87` | `0` | **`105 passed, 0 failed, 4 skipped, 7 warnings`** | `363,28s` |
| **Stress concorrente SurrealDB v2.7.0 (`memory`)** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -q -rs` | Container isolado `bucketows-f12-memory` | `ffe1c87` | `0` | **`4 passed, 0 failed, 0 skipped`** | `132,39s` |
| **Integração completa SurrealDB v2.7.0 (`rocksdb`)** | `db bootstrap` + `db migrate` + `BUCKETOWS_REQUIRE_INTEGRATION=1 uv run pytest tests/integration/ -q -rs` | Container `bucketows-f12-rocksdb` + volume `bucketows-f12-rocks-vol` | `ffe1c87` | `0` | **`105 passed, 0 failed, 4 skipped, 7 warnings`** | `358,75s` |
| **Stress concorrente SurrealDB v2.7.0 (`rocksdb`)** | `BUCKETOWS_RUN_STRESS=1 uv run pytest tests/integration/test_cr37_remediation_03_stress.py tests/integration/test_surrealdb_concurrency_stress.py -q -rs` | Container `bucketows-f12-rocksdb` + volume `bucketows-f12-rocks-vol` | `ffe1c87` | `0` | **`4 passed, 0 failed, 0 skipped`** | `87,99s` |
| **E2E Coolify da release** | `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` | Docker Desktop local (stack isolada `bkt-*` removida ao término) | `ffe1c87` | `0` | **`1 passed, 0 failed, 2 deselected`** (`0` containers/volumes residuais) | `309,05s` |
| **Auditoria estrita `pip-audit` (host Windows)** | `uv run --with pip-audit pip-audit` | Host Windows (`uv`) | `92161ff` / `ffe1c87` (`uv.lock` idêntico) | **`1`** (em `92161ff`) / **`2`** (PE lock `%TEMP%` em `ffe1c87`) | Em `92161ff`: **`pillow 13.0.0 / CVE-2026-137940`** (`31,40s`); em `ffe1c87`: bloqueio de arquivo efêmero `uv-trampoline-*.exe` pelo Windows (`0,68s`) | `31,40s` |
| **Auditoria estrita `pip-audit` (container Linux limpo)** | `uv export --frozen --no-emit-project --no-hashes` -> `docker run --rm python:3.12-slim pip-audit -r /tmp/req.txt` | Container Linux isolado (`python:3.12-slim`) | `ffe1c87` | **`1`** | **`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`** (`Fix Versions` vazio) | `27,21s` |

**Transparência sobre reexecuções, skips e warnings:**
- **Ajuste `92161ff -> ffe1c87`:** na primeira execução da suíte de segurança sobre `92161ff`, `1` de `313` testes falhou (`tests/security/test_cr37_remediation.py::test_cr37_01_post_commit_read_and_adjacent_file_create_with_backend_stub`) porque o `_StubBackend` sintético daquele teste não é instância de `SurrealBackend` e só implementava `SELECT * FROM $rid LIMIT 1` em `query()` (retornando `[]` em `query_with_retry()`). O commit `ffe1c87` alinhou `_renew_prepared_original_lease` e `_probe_record_by_rid` à convenção `isinstance(self.backend, SurrealBackend)` já usada por `_file_sha_distributed_guard` (sem alterar o teste), e **toda a matriz de validação acima foi reexecutada integralmente do zero sobre `ffe1c87`**.
- **Skips (`2` em segurança/unitários, `4` em integração padrão):** os `2` skips em `test_cr37_preupgrade_recovery.py:119,142` são verificações de permissões POSIX exclusivas de Linux; os `4` skips na corrida padrão de `tests/integration/` são os testes opt-in `BUCKETOWS_RUN_STRESS=1`, todos executados e aprovados em seguida nos dois engines (`4 passed` em `memory` e `4 passed` em `rocksdb`).
- **Warnings:** `1` warning `PydanticDeprecatedSince20` na dependência externa `surreal_commands` e `6` warnings `InsecureSecretWarning` emitidos intencionalmente pelo fixture legado de TOTP de 80 bits em `test_cr37_05_runtime_and_cli_login_with_legacy_openbao_mfa`.

---

## 14. Estado das threads da PR #37

Consulta somente leitura via GraphQL na PR `#37` contabiliza **30 review threads** (`23` `RESOLVED` e `7` `OPEN` no GitHub — **nenhuma thread foi resolvida ou modificada remotamente** por esta tarefa):

| Thread | ID GraphQL / Comentário | Local | Estado remoto | Estado técnico após `CR37-FINAL-12` |
|---|---|---|---|---|
| `[00]–[09]`, `[11]–[12]`, `[14]`, `[16]–[22]`, `[24]–[26]` | 23 threads de revisões anteriores (incluindo as 3 da `FINAL-11`) | Histórico da PR `#37` | `RESOLVED` | Preservadas sem alteração. |
| `[10]` | `PRRT_kwDOWTXOdc7H6GQw` (`r5027145421`, outdated) | `open_notebook/processing/queue.py:819` | `OPEN` | **`ALREADY_FIXED — VERIFIED`** (gerações `:gN` e guarda de sucessor terminal). |
| `[13]` | `PRRT_kwDOWTXOdc7IEPSc` (`r5031568255`, outdated) | `docs/BACKUP-RESTORE.md:19` | `OPEN` | **`ALREADY_FIXED — VERIFIED`** (comando completo `recover-restored-upload`). |
| `[15]` | `PRRT_kwDOWTXOdc7IEPSq` (`r5031568283`, outdated) | `open_notebook/processing/queue.py:795` | `OPEN` | **`ALREADY_FIXED — VERIFIED`** (unicidade transacional da geração ativa). |
| `[23]` | `PRRT_kwDOWTXOdc7IwotZ` (`r5051049334`, current) | `commands/bucketows_worker.py:554` | `OPEN` | **`OUT_OF_SCOPE — PENDING_DECISION`** (transporte WebSocket síncrono SurrealDB sem timeout por requisição; Seções 15 e 17). |
| `[27]` | `PRRT_kwDOWTXOdc7I0lzu` (`r5052789351`, current) | `CHANGELOG.md:10` | `OPEN` | **`VALID — FIXED`** localmente (`CR37-F12-03`, remoção da limpeza manual em `test_cr37_final_10_integration.py` e qualificação no `CHANGELOG.md`). |
| `[28]` | `PRRT_kwDOWTXOdc7I0lzx` (`r5052789355`, current) | `docs/audits/CR37-FINAL-11.md:17` | `OPEN` | **`VALID — FIXED`** localmente (`CR37-F12-04` reconciliação periódica no worker e qualificação histórica em `CR37-FINAL-11.md` / `CHANGELOG.md`). |
| `[29]` | `PRRT_kwDOWTXOdc7I0lzy` (`r5052789359`, current) | `open_notebook/vault/library.py:3501` | `OPEN` | **`VALID — FIXED`** localmente (`CR37-F12-02` isolamento estrito de `purge_document` e proteção do índice RAG). |

---

## 15. Riscos residuais

Permanecem explícitos e **não declarados resolvidos** os seguintes itens fora do escopo desta etapa (Seção 11):

1. **P2/Major — Ausência de timeout genérico por requisição no transporte síncrono do SurrealDB (`commands/bucketows_worker.py` / `BlockingWsSurrealConnection._send`):** o conector WebSocket síncrono do SDK `surrealdb` executa `socket.recv()` bloqueante sem timeout por chamada. Em caso de stall silencioso de conexão TCP sem fechamento pelo SO/servidor, uma consulta síncrona executada via `await asyncio.to_thread(...)` no worker pode aguardar além do orçamento cooperativo `DEFAULT_RECONCILE_MAX_SECONDS = 5.0`.
2. **P3/Minor — Orçamento temporal cooperativo entre itens na reconciliação:** `max_seconds` é verificado entre itens consecutivos em `reconcile_abandoned_upload_reservations` e `reconcile_pending_file_unlinks` (sem `asyncio.wait_for` cancelando threads síncronas no meio de I/O).
3. **P3/Minor — Retentativa pelo cliente após perda ou contenção prolongada da trava distribuída por SHA-256 (`15 s`):** se um titular anterior cair abruptamente segurando `backup_lock:file_sha_<sha>`, uploads concorrentes do mesmo SHA-256 que esgotarem a janela de espera falham fechados e dependem de reenvio pelo cliente após a expiração do TTL de `15 s`.
4. **P3 — Modo não persistente `backend=None`:** utilizado apenas em testes unitários ou instâncias efêmeras `persist=False`, mantém obrigações em estruturas em memória do processo e não oferece recuperação após reinício do processo.
5. **P3 — Eventuais órfãos históricos pré-`FINAL-12`:** arquivos porventura gerados antes desta correção sem metadado não são apagados automaticamente pelo worker para evitar exclusão destrutiva sem lastro; são identificados de forma segura via `inventory_physical_originals()` (`dry_run=True`).

---

## 16. Estado do Pillow

- **Dependência / versão bloqueada:** `pillow 13.0.0`
- **Vulnerabilidade:** `CVE-2026-137940` (`GHSA-rr9w-vmjp-9cg9`)
- **Verificação direta no PyPI em 2026-12-25 (`https://pypi.org/pypi/pillow/json`):** `latest = 13.0.0`; versões `12.x/13.x` disponíveis permanecem `12.0.0, 12.1.0, 12.1.1, 12.2.0, 12.3.0, 13.0.0` (`13.1.0` segue ausente).
- **Resultado da auditoria estrita (`pip-audit`):** `exit 1` (`Found 1 known vulnerability in 1 package: pillow 13.0.0 CVE-2026-137940`, nenhuma outra vulnerabilidade reportada nos 243 pacotes do lockfile).
- **Conformidade:** `pyproject.toml`, `uv.lock` e `.github/workflows/ci.yml` não foram modificados; nenhum `--ignore-vuln`, `continue-on-error`, downgrade ou backport não autorizado foi aplicado.

---

## 17. Decisões pendentes do mantenedor

1. **Bloqueio externo `pillow` (`CVE-2026-137940`):** aguardar publicação oficial de `pillow >= 13.1.0` no PyPI para atualizar exclusivamente a dependência e aprovar o `pip-audit` estrito antes do merge da PR `#37`.
2. **Transporte síncrono SurrealDB (Thread `[23]`):** decidir em ciclo futuro dedicado se deseja encapsular timeout de socket no transporte WebSocket síncrono do `SurrealBackend` ou migrar o worker para cliente assíncrono com timeout nativo.
3. **UX de contenção da trava distribuída por SHA-256:** decidir se o comportamento atual fail-closed com retentativa pelo cliente após o TTL de `15 s` é definitivo para a release `0.1.1-alpha`.
4. **Publicação e encerramento de threads na PR `#37`:** revisar os commits locais desta etapa, executar `git push` manual quando oportuno e resolver manualmente no GitHub as threads `[10]`, `[13]`, `[15]`, `[27]`, `[28]` e `[29]` (e decidir o destino da `[23]`).

---

## 18. Confirmação das restrições operacionais

- **Nenhum `git push`**, merge, rebase ou alteração de `main` / `develop` foi executado.
- **Nenhuma modificação remota** em Pull Requests, descrições, comentários ou resolução de threads do CodeRabbit foi realizada.
- **Nenhum deploy**, acesso ao servidor `OWS-SERVER-03`, acesso ao Coolify de produção ou uso de dados de produção ocorreu.
- **Nenhuma alteração** em dependências, `pyproject.toml`, `uv.lock`, versão do SurrealDB (`v2.7.0`), workflows, rulesets ou migrations (schema `40` intacto).
- **Nenhum enfraquecimento** de RBAC, CAS, fencing, auditoria ou asserts de testes.
- **Nenhum arquivo local de agentes** (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai-local/`) nem segredo foi rastreado no Git.
- **Todos os containers e volumes Docker temporários** utilizados nos testes (`memory`, `rocksdb` e E2E Coolify) foram removidos ao término.

---

## 19. Commits locais

Na branch `fix/release-stabilization` (sobre `d21a276c37744ca7be3b808d5d5276b415137b10`):

1. `ff108fb` — `fix(vault): isola falhas de limpeza do purge`
2. `3d19615` — `fix(vault): registra responsabilidade duravel de copias preparadas`
3. `a407f11` — `fix(worker): reconcilia obrigacoes de limpeza por ciclo`
4. `92161ff` — `test(vault): cobre ciclo de vida e interrupcoes`
5. `ffe1c87` — `fix(vault): preserva compatibilidade de sonda pos-commit com backends stub`
6. Commit documental final desta etapa — `docs(stabilization): registra fechamento CR37-FINAL-12`

---

## 20. Recomendação objetiva de encerramento

1. **Classificação final da etapa:** **`FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY`** (com ressalva explícita dos riscos residuais das Seções 15 e 17 pendentes de decisão do mantenedor).
2. **Ação recomendada para validação remota da PR `#37`:** o mantenedor pode publicar manualmente os commits locais (`git push origin fix/release-stabilization`) para submeter o encerramento do ciclo de vida do Vault à CI remota e à revisão do CodeRabbit.
3. **Bloqueio de merge preservado:** **não realizar merge** da PR `#37` na `main` nem promover release de produção enquanto `pillow 13.0.0 / CVE-2026-137940` mantiver `uv run --with pip-audit pip-audit` em `exit 1`.
