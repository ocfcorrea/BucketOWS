# CR37-REMEDIATION-03 — Remediação dos apontamentos do PR #37 (CodeRabbit review 6472563457)

> **Veredito vigente:** `CR37-REMEDIATION-03: BLOCKED`
>
> **Data:** 2026-12-23
> **Branch local:** `fix/release-stabilization` (PR #37)
> **HEAD inicial analisado:** `1e50887b6cd130c78eec4febb473cb5e9e4220e2`
> **Base da PR:** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`
> **Escopo:** correções locais, testes determinísticos em SurrealDB v2.7.0 Memory/RocksDB, estresse direcionado, E2E Coolify afetado e validadores. **Sem** `git push`, merge, deploy, acesso ao OWS-SERVER-03, alteração de produção/Coolify ou alteração de PRs remotas.
> **Bloqueio externo vigente:** `pillow 13.0.0` (`CVE-2026-137940`) permanece sem versão corrigida publicada no PyPI (`pillow==13.1.0` ausente; `latest=13.0.0`); `uv run --with pip-audit pip-audit` continua em exit `1`, sem `--ignore-vuln` e sem enfraquecer o gate.

---

## 1. Inventário e matriz deduplicada (CR37-B01..B12)

Fontes consultadas: 9 threads inline não resolvidos do PR #37 (`review 6472563457`), 4 achados arquiteturais (3 no corpo da revisão + 1 adicional de concorrência, com duplicação do achado de reconciliação/lease), comentários adicionais e logs do CI `run 51233043225` (job `docs-and-python` falhou exclusivamente em `pip-audit` por `pillow 13.0.0 / CVE-2026-137940`; job `Gate Obrigatório` cascadeou; demais jobs verdes).

| ID | Origem | Achado | Constatação no código | Correção e regressão |
|---|---|---|---|---|
| **CR37-B01** | Arquitetura #1 | Cache compartilhado de JWT em modo `auto` decidia tentar `root` antes do escopo de banco | **Confirmado** (`open_notebook/database/repository.py`, `state_store.py`): token root em cache era aceito sem tentar `signin` de banco | Clientes assíncrono e síncrono passam a tentar sempre o escopo de banco primeiro; token root em cache só é usado no fallback autorizado após recusa de autenticação/namespace do login de banco. `tests/security/test_cr37_remediation_03.py::test_cr37_03_async_auto_*` e `test_cr37_03_sync_auto_scope_preference` (4 cenários) |
| **CR37-B02** | Arquitetura #2 (+ comentário adicional duplicado de reconciliação vs. upload suspenso) | Lease expirado durante upload ativo podia permitir persistência tardia após reconciliação/exclusão física | **Confirmado** (`open_notebook/vault/library.py`): persistência não validava lease/titularidade/expiração/estado do `file_object`; lease sem renovação/fencing; ausência confirmada vs. indeterminado sem fencing de escrita | Lease em `system_state` ganha `owner`/`version`/`finished_at`, validação em toda transação de reserva e persistência (`UPLOAD_LEASE_LOST`/`UPLOAD_LEASE_MISMATCH`/`UPLOAD_FILE_INVALID`), renovação `_renew_upload_lease`, persistência sob guarda CAS por SHA e reconciliação com fast-path fail-closed de lease ativo. Testes `test_cr37_03_vault_lease_expiry_blocks_late_persistence_and_renewal_fences`, `...queue_recovery...`, `test_cr37_03_stress_expired_lease_...` (Memory/RocksDB) |
| **CR37-B03** | Arquitetura #3 (adicional: `Preserve deleting enquanto um unlink antigo puder ocorrer`) | Reconciliação convertia `deleting` expirado em `pending_delete`/limpava token; reupload reutilizava `storage_key` e unlink antigo apagava bytes novos | **Confirmado** (`reconcile_file_object_references`, `_cleanup_single_pending_unlink_surreal`): condição só preservava `deleting` com claim ainda não expirado | `deleting` é sempre preservado pela reconciliação (sem conversão/limpeza de claim); falha de unlink também preserva `deleting` com claim expirado para retomada; reupload em `deleting` promove cópia com `storage_key` novo. Teste `test_cr37_03_vault_reconcile_preserves_deleting_and_reupload_new_key` (Memory/RocksDB) |
| **CR37-B04** | Inline `open_notebook/vault/library.py:1217` (+ `1268-1270`) | Reserva repetida pelo mesmo `lease_id` incrementava `ref_count` novamente após resposta perdida (`approved`/`pending_delete`) | **Confirmado** (`_reserve_or_promote_file_object_surreal`): laço reexecutava `UPDATE ref_count` após exceção de transporte pós-commit | Transações de reserva (`APPROVED`, `PENDING_DELETE`, `DELETING`, `CREATE`) consultam o lease dentro da própria transação e retornam o `file_object` confirmado sem novo incremento; `_existing_lease_reservation` reconhece o commit perdido e repara só o original ausente. Rollback também exige lease ativo/titular. Teste `test_cr37_03_vault_reservation_idempotent_by_lease_lost_response` e `test_cr37_03_vault_new_upload_lost_response_after_commit_is_idempotent` |
| **CR37-B05** | Inline `open_notebook/processing/queue.py:819` | Sucessor de recuperação em `error`/`cancelled` era reutilizado como sucesso ou bloqueava `resume-upload` no job histórico | **Confirmado** (`recover_restored_exhausted_upload`, `resume_upload_document`, `_find_current_epoch_recovery_job`): filtro excluía terminais e retornava `reused:true` para sucessor morto | Recuperações ativas são reutilizadas; sucessor terminal (erro/cancelado/bloqueado) cria nova geração determinística `...:gN` preservando todos os jobs anteriores e a outbox; `resume-upload` localiza sucessores ativos/terminais do epoch atual, reutiliza ativos e cria nova geração para terminais; conclusão não reativa. Testes `test_cr37_03_queue_recovery_generations_preserve_history_and_retry` e `...lost_response_after_commit_is_idempotent` (concorrência 4x, resposta perdida, `completed`, `resume-upload`) |
| **CR37-B06** | Inline `open_notebook/processing/queue.py:1187` (CWE-367) | Decisão PDP de `documents.reprocess` não era vinculada à biblioteca/pasta/ancestrais/política/autoridade efetivamente válidas na transação | **Confirmado**: `recover_restored_exhausted_upload` avaliava PDP com snapshot Python e a transação só comparava biblioteca/versão/arquivo, revisão de política sem exigir presença e autoridade sem hierarquia | Snapshot autorizado de documento (pasta, `inherit_permissions`, `owner_id`), biblioteca (`kind`, `deleted_at`), cadeia completa de ancestrais (id/parent/library/inherit/deleted) e escopo de conta de serviço (`library_ids`/`scopes`) é revalidado na mesma transação; política exige linha única e revisão esperada; autoridade runtime/epoch/revisão, manutenção, backup, ator ativo verificados. Teste paramétrico `test_cr37_03_queue_recovery_binds_pdp_hierarchy_and_authority_in_tx` (10 mutações: pasta do documento, reparent, herança, pasta removida, biblioteca, owner, política, revisão, epoch, ator desativado) |
| **CR37-B07** | Inline `open_notebook/cli/maintenance.py:48,55` (2 comentários, mesma raiz) | CLI lia segredos direto do ambiente e criava `KeyRing.from_master_secret`, quebrando arquivo/OpenBao e MFA após rotação de chaves | **Confirmado**: `_build_operator_auth` usava `os.environ` e `KeyRing` sem identificador/chaves anteriores | `_build_operator_auth` usa `get_secret_provider()` do runtime para `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `SESSION_SECRET`, `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` e `OPEN_NOTEBOOK_ENCRYPTION_KEY_ID` (arquivo `*_FILE`, ambiente e OpenBao), e `KeyRing.from_env`. Teste `test_cr37_03_cli_build_operator_auth_uses_provider_files_and_previous_key_mfa` (arquivo + provedor abstrado + TOTP após rotação) |
| **CR37-B08** | Arquitetura #4 (identidade da CLI) | Token de API herdado do ambiente prevalecia sobre credencial explícita; combinações ambíguas não eram recusadas; risco de registrar segredo | **Confirmado** (`_authenticate_cli_operator`): `args or env` misturava fontes e não recusava modalidades múltiplas | Precedência inequívoca: credencial explícita única (`--api-token`, `--session-token` ou senha via `--username`/`--password-stdin`/`--totp-code`) vence o ambiente; sem credencial explícita aceita somente uma modalidade do ambiente (`BUCKETOWS_OPERATOR_API_TOKEN`/`BUCKETOWS_OPERATOR_SESSION_TOKEN`/`BUCKETOWS_OPERATOR_PASSWORD`); combinações ambíguas são recusadas sem valores em mensagens/logs. Teste `test_cr37_03_cli_credential_precedence_ambiguity_and_no_secret_logging` |
| **CR37-B09** | Inline `api/v1/library_router.py:459` | Resposta de upload com `document_state="absent"` confirmado ainda anunciava `recovery_required=true` e comando `resume-upload` inexequível | **Confirmado**: bloco `UploadPersistenceIndeterminateError` retornava sempre `recovery_required=True` e `recovery_command` | Ausência confirmada retorna `recovery_required=false`, omite `recovery_command` (inclusive em `operation`) e informa separadamente `reservation_reconciliation_required=true` + `reservation_reconciliation{file_object_id, operation=reconcile_file_object_references}`; `present`/`unknown` preservam tratamento existente. Testes `test_cr37_03_http_upload_absent_*` e `test_cr37_03_http_upload_present_unknown_keep_recovery_command` |
| **CR37-B10** | Inline `docs/audits/RELEASE-STABILIZATION.md:201` | Relatório misturava veredito histórico `PASS` com estado vigente `BLOCKED` sem marcação | **Confirmado**: cabeçalho e recomendação final antigos permaneciam como vigentes | `RELEASE-STABILIZATION.md` distingue **veredito vigente** `CR37-REMEDIATION-03: BLOCKED` do **veredito histórico** de 2026-12-22 (cabeçalho, encerramento, A.6 e anexo CR37); este relatório é a referência vigente. Regressão documental `test_cr37_03_docs_distinguish_historical_verdict_and_update_runbooks` |
| **CR37-B11** | Inline `docs/BACKUP-RESTORE.md:19` | Runbooks não orientavam identificar/aprovar uploads históricos `error` esgotados, ausentes da listagem de `reconcile-restored` | **Confirmado** nos dois runbooks | Fase A documenta consulta somente leitura ao SurrealDB para identificar `status='error' AND attempts >= max_attempts` históricos e registro da relação aprovada `(document_id, library_id, document_version_id)` antes da Fase C, exclusivamente para `recover-restored-upload` |
| **CR37-B12** | Inline `docs/RUNBOOK-UPDATE.md:200` | Runbooks não exigiam atualizar `operation_revision` antes de cada chamada de recuperação | **Confirmado** nos dois runbooks | Fase C documenta que `reconcile-restored` e cada `recover-restored-upload` incrementam `operation_revision`; obter revisão vigente via `maintenance status` antes de cada chamada ou reutilizar a retornada pela operação anterior, nunca revisão obsoleta, e preservar isolamento externo durante todo o restore (Fases A–D) |

**Duplicidades/deduplicação:** o achado arquitetural de reconciliação de lease expirado e o comentário adicional de upload suspenso versus `pending_delete` têm a mesma causa raiz (CR37-B02); os dois comentários inline da CLI (`maintenance.py:48` e `:55`) compartilham a mesma raiz de construção de autenticação/provedor de segredos (CR37-B07). Total bruto de 13 artefatos → 12 itens deduplicados `CR37-B01..B12`.

---

## 2. Invariantes definidos e demonstrados

| Invariante | Implementação | Demonstração |
|---|---|---|
| **INV-01 — Autoridade de lease na persistência** | Toda transação de persistência exige lease `upload_reserved` ativo, `key`/`owner`/`value` exatamente iguais, `finished_at > time::now()` e `file_object` `approved`, `ref_count>=1`, sem claim de exclusão e com SHA esperado; caso contrário `UPLOAD_LEASE_LOST`/`MISMATCH`/`FILE_INVALID` sem escrita | `test_cr37_03_vault_lease_expiry_...`, `test_cr37_03_stress_expired_lease_...` |
| **INV-02 — Fencing de renovação/titularidade** | Renovação só estende lease ativo do próprio `owner`; expirado não ressuscita; `version` do lease avança monotonicamente | `test_cr37_03_vault_lease_expiry_...` (renovação ativa + recusa após expirar) |
| **INV-03 — Idempotência da reserva pelo `lease_id`** | `APPROVED`, `PENDING_DELETE`, `DELETING` e `CREATE` consultam o lease na própria transação e não repetem incremento/promoção após commit com resposta perdida | `test_cr37_03_vault_reservation_idempotent_by_lease_lost_response`, testes concorrentes existentes |
| **INV-04 — Persistência idempotente pós-commit** | Commit marca lease `upload_committed` com `committed_version_id`/`file_object_id`; retry verifica registros e retorna sucesso sem duplicar | `test_cr37_03_vault_new_upload_lost_response_after_commit_is_idempotent`, `test_release_stabilization.py` |
| **INV-05 — Deleting preservado** | Reconciliação nunca converte `deleting` para `pending_delete`/`approved` nem limpa claim; upload em `deleting` sempre cria `storage_key` novo; falha de unlink preserva `deleting` com claim expirado | `test_cr37_03_vault_reconcile_preserves_deleting_and_reupload_new_key` |
| **INV-06 — Reconciliação respeita upload em voo** | Reconciliador e limpeza contam leases ativos e recusam decrementar/reivindicar; fast-path fail-closed retorna `upload_in_flight` sem esperar trava/transação de upload pausado | `test_cr37_03_vault_lease_expiry_...`, `test_release_stabilization.py` cenário 7 |
| **INV-07 — Recuperação vinculada à autorização efetiva** | Transação de `recover-restored-upload` compara biblioteca, pasta, `owner_id`, `inherit_permissions`, cada ancestral (`id/parent/library/inherit/deleted`), `kind` da biblioteca, política única/revisão, escopos de conta de serviço, ator ativo e autoridade runtime (`restore_epoch`/`operation_revision`); divergência recusa sem criar job | `test_cr37_03_queue_recovery_binds_pdp_hierarchy_and_authority_in_tx` (10 mutações) |
| **INV-08 — Histórico de recuperação preservado e gerações idempotentes** | Job histórico esgotado nunca é alterado; sucessores terminais permanecem imutáveis; nova recuperação usa chave de geração distinta; ativos/concluídos são reutilizados; resposta perdida pós-commit é reconciliada sem duplicar | `test_cr37_03_queue_recovery_generations_preserve_history_and_retry`, `...lost_response_after_commit_is_idempotent` |
| **INV-09 — Escopo de autenticação não ampliado** | Modo `auto` tenta banco primeiro em ambos clientes; cache root só no fallback após falha de banco; cache de banco prevalece; escopos explícitos isolados | Testes `test_cr37_03_async_auto_jwt_prefers_database_scope`, `...both/fallback`, sync 4 cenários |
| **INV-10 — CLI com identidade explícita e segredos do runtime** | Provedor único `get_secret_provider()` para chave/sessão/chaves anteriores e `KeyRing.from_env`; precedência explícita > ambiente; combinações ambíguas recusadas; nenhum token/senha em logs | `test_cr37_03_cli_build_operator_auth...`, `test_cr37_03_cli_credential_precedence...` |
| **INV-11 — Contrato honesto de ausência** | `document_state=absent` confirmado não oferece `resume-upload`/`recovery_required=true`; indica reconciliação da reserva preservada separadamente; `present`/`unknown` preservam comando | `test_cr37_03_http_upload_absent_*`, `...present_unknown_keep_recovery_command` |
| **INV-12 — Documentação fiel ao estado vigente** | Relatório separa vereditos históricos do vigente `BLOCKED`; runbooks cobrem identificação/aprovação de esgotados, revisão por recuperação e isolamento integral | `test_cr37_03_docs_distinguish_historical_verdict_and_update_runbooks` |

---

## 3. Correções e regressões adicionadas

- `open_notebook/database/repository.py` / `open_notebook/database/state_store.py`: seleção de JWT em `auto` corrigida nos clientes assíncrono e síncrono.
- `open_notebook/vault/library.py`: `UploadLeaseLostError`; validação/fencing de lease em reserva, renovação, rollback e persistência; idempotência transacional por `lease_id` nos ramos `approved`/`pending_delete`/`deleting`/`create`; reconciliação preserva `deleting`; falha de unlink preserva `deleting` com claim expirado; fast-path de lease ativo.
- `open_notebook/processing/queue.py`: gerações de recuperação (`:gN`) preservando histórico/auditoria; `resume-upload` localiza sucessores terminais e cria nova geração sem reativar; resposta perdida pós-commit reconciliada; snapshot PDP/hierarquia/escopo/autoridade validado transacionalmente; fallback de outbox e detalhes de geração.
- `open_notebook/cli/maintenance.py`: provedor de segredos do runtime, `KeyRing.from_env` com chaves anteriores, precedência inequívoca de credenciais, recusa de combinações ambíguas e mensagens sem segredos.
- `api/v1/library_router.py`: contrato de `document_state=absent` distingue reconciliação de reserva de recuperação executável; `present`/`unknown` preservados.
- `docs/RUNBOOK-UPDATE.md`, `docs/BACKUP-RESTORE.md`, `docs/audits/RELEASE-STABILIZATION.md`: identificação/aprovação de uploads esgotados, atualização de revisão por recuperação, isolamento contínuo e vereditos históricos versus vigente.
- Testes novos: `tests/security/test_cr37_remediation_03.py` (12 testes, inclui documental), `tests/integration/test_cr37_remediation_03_integration.py` (16 testes; 10 paramétricos de hierarquia + Vault + fila), `tests/integration/test_cr37_remediation_03_stress.py` (2 testes opt-in `BUCKETOWS_RUN_STRESS=1`), além de ajuste do stub de backend em `tests/security/test_cr37_remediation.py` compatível com o protocolo de lease.

---

## 4. Validações finais (commit funcional `ef9e371`)

Todas as validações abaixo foram executadas localmente após a última alteração funcional (`ef9e371` — `fix(stabilization): reforca fencing de leases, recuperacao RBAC e autenticacao CLI`); alterações posteriores restringem-se a documentação/relatório.

| Validação | Resultado |
|---|---|
| Ruff (escopo CI + arquivos novos/testes) | **PASS** — `All checks passed!` |
| Mypy (escopo CI) | **PASS** — `Success: no issues found in 75 source files` (também validado o cliente `repository.py` explicitamente: `6 source files` sem erros) |
| `pip-audit` estrito | **BLOCKED (exit 1)** — `pillow 13.0.0 / CVE-2026-137940`; `pillow>=13.1.0` ausente no PyPI (`latest=13.0.0`); sem `--ignore-vuln` e sem afrouxar o gate |
| Backend não-E2E/segurança com `jq 1.7.1` real | **PASS** — `1069 passed, 1 warning` (`161,24s`; warning de depreciação pydantic de dependência `surreal_commands`) |
| Suíte de segurança completa isolada | **PASS** — `255 passed, 1 warning` (`113,82s`) |
| Integração SurrealDB v2.7.0 Memory | **PASS** — `85 passed, 4 skipped` (`219,17s`); 4 skips são os testes opt-in de estresse |
| Integração SurrealDB v2.7.0 RocksDB | **PASS** — `85 passed, 4 skipped` (`224,12s`); 4 skips são os testes opt-in de estresse |
| Estresse completo + direcionado Memory | **PASS** — `4 passed` (`127,15s`): 2 de concorrência geral + 2 direcionados de reserva concorrente/lease expirado |
| Estresse completo + direcionado RocksDB | **PASS** — `4 passed` (`86,24s`) |
| E2E Coolify afetado (`test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore`) | **PASS** — `1 passed, 2 deselected` (`322,88s`; warning de decodificação cp1252 no leitor de subprocesso do host Windows, sem efeito no contrato) |
| Documentação/schema/YAML/Compose | **PASS** — `validate_docs.py`: 53 documentos sem links/env quebrados; `tests/test_docs_integrity.py`: `2 passed`; `validate_compose.py`: 16 Compose + 2 workflows; setup/Coolify schema sincronizado `69+17`; `docker compose config --quiet`: `16/16` |
| Frontend | Não alterado nesta remediação (nenhum arquivo em `frontend/` mudou); CI do PR já registrava `Frontend Lint, Testes e Build = success` |

**Observações:** o bloqueio externo de `pillow` mantém o veredito global `CR37-REMEDIATION-03: BLOCKED` apesar de todas as correções/validações locais aplicáveis terem passado; não houve push, merge, deploy ou alteração de produção/Coolify. A consulta ao PyPI foi refeita em 2026-12-23 (`https://pypi.org/pypi/pillow/json`: `latest=13.0.0`, `13.1.0` ausente; `pip-audit` exit `1`).

---

## 5. Riscos residuais e dependências

- **Bloqueio externo `pillow`:** `pillow 13.0.0` (`CVE-2026-137940`) sem versão corrigida pública no PyPI; `pip-audit` mantido estrito em exit `1`, sem `--ignore-vuln` e sem afrouxar o gate. Publicação permanece **BLOCKED** até `pillow>=13.1.0` ou decisão explícita do mantenedor.
- **Risco operacional residual:** leases expirados/abandonados podem permanecer como linhas `system_state` até limpeza operacional; são inertes (não contam como ativos nem autorizam persistência) e não bloqueiam reserva/reconciliação. Não há retry indiscriminado de autenticação nem de transações não idempotentes.
- **Risco de concorrência sob `memory`:** mitigado por `DistributedLeaseLock` por SHA-256 e CAS de versão nas transações de reserva/reconciliação, com fast-path fail-closed para upload em voo; estresse nos dois mecanismos confirmado.
- **Escopo negativo:** sem push, merge, deploy, acesso ao OWS-SERVER-03 ou alteração de produção/Coolify.

---

## 6. Comando manual de publicação (proprietário)

Após disponibilidade de `pillow>=13.1.0` (ou decisão explícita do proprietário), atualizar a dependência e revalidar `uv run --with pip-audit pip-audit` com exit `0`; em seguida publicar manualmente a branch local validada:

```powershell
git status
git log --oneline origin/fix/release-stabilization..HEAD
uv run --with pip-audit pip-audit
git push origin fix/release-stabilization
```

O push acima não foi e não deve ser executado pelo agente; publicação, merge e deploy são exclusivamente manuais do proprietário.
