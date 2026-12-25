# CR37-FINAL-09 — Correções pontuais pós-revisão

> **Veredito:** **NÃO APTO PARA MERGE (`BLOCKED_EXTERNAL_DEPENDENCY`)** — os achados vigentes do CodeRabbit (eco de credenciais pelo parser da CLI e trava por SHA durante cópia física lenta) foram corrigidos e validados; o `pip-audit` obrigatório permanece em exit `1` exclusivamente por `pillow 13.0.0 / CVE-2026-137940`, sem versão oficial corrigida publicada.
>
> **Data:** 2026-12-24
> **Branch local:** `fix/release-stabilization` (PR #37)
> **HEAD remoto de referência:** `020258aaa3f3d1e83a1158d9cb1e3ebf7f4e8968`
> **Commits funcionais locais:** `2a8e725bded4655c5e4e1f087b66aa775185a1b6` (CLI) e `bfa0e3153c8fd6fce25163eff7313f0eac3b9e69` (Vault)
> **Commit documental:** imediatamente posterior, contendo este relatório, `CHANGELOG.md` e atualização do veredito em `docs/audits/RELEASE-STABILIZATION.md`.
> **Publicação remota:** não executada pelo agente — política local `AGENTS.md` #7 / `.ai-local/instructions/GIT-POLICY.md` proíbe `git push` por agentes; `origin/fix/release-stabilization` permanece em `020258a`.
> **Escopo:** somente os dois achados da revisão `6488838762` (commit `020258a`) e a investigação da trava por SHA solicitada; sem alterações de dependências, lockfile, gates, Dependabot, produção, merge ou deploy.

---

## 1. Revisão CodeRabbit `6488838762` (commit `020258a`)

### Achado 1 — Eco de credenciais por abreviações/argumentos desconhecidos no argparse (`open_notebook/cli/maintenance.py`)

**Validade confirmada e reproduzida.** A verificação prévia `_contains_legacy_token_flag` cobria apenas `--api-token` e `--session-token` exatos. Com `allow_abbrev` ativo (padrão do `argparse`), formas abreviadas/desconhecidas chegavam ao parser e o erro padrão do `argparse` refletia o valor em `stderr`. Sonda antes da correção confirmou vazamento de credencial fictícia em `--api-t=TOKEN_FICTICIO_CR3709` (`ignored explicit argument 'TOKEN_FICTICIO_CR3709'`).

**Correção implementada (`2a8e725`):**

- Adicionado `_NoEchoArgumentParser(argparse.ArgumentParser)`:
  - `__init__` força `allow_abbrev=False` em toda instância, inclusive nos subparsers (o `add_subparsers` do `argparse` usa `type(self)` como classe dos parsers filhos);
  - `error(message)` ignora a mensagem potencialmente contaminada contendo argv e imprime somente JSON estático em `stderr`, encerrando com exit `2` via `self.exit(2)`. Não imprime linha de `usage` nesse caminho.
- `main` instancia `_NoEchoArgumentParser(..., allow_abbrev=False)`.
- Mantida a verificação prévia de opções legadas exatas (`--api-token`/`--session-token`) com mensagem de migração sem valor; formas abreviadas/desconhecidas são agora barradas pelo parser seguro.
- Preservados: códigos de saída (`2` para erro de argumentos), ajuda (`--help` exit `0`), opções protegidas `--api-token-stdin`/`--session-token-stdin`, precedência, autenticação/RBAC, anti-impersonação, revogação de sessão temporária e fail-closed. Nenhum valor de argumento é impresso em stdout/stderr **nos erros tratados pelo parser `_NoEchoArgumentParser`** (nota `CR37-FINAL-10`: exceções de validação de comandos após o parse, como `to_record_id` em `resume-upload --document-id ...`, continuam sendo impressas em `stderr` pela CLI).
- Testes de regressão em `tests/security/test_cr37_remediation_03.py` usando exclusivamente credenciais fictícias:
  - `test_cr37_03_cli_rejects_token_arguments_without_echoing_secrets`: cobre opções exatas, abreviações (`--api-t`, `--session-t`), nomes desconhecidos (`--apitoken`, `--sessiontoken`), nas formas `--flag valor` e `--flag=valor`, verificando exit `2` sem eco e sem inicializar backend;
  - `test_cr37_03_cli_parser_rejects_abbreviations_without_echoing_values`: cobre `--api-t=...`, `--session-t ...`, `--apitoken=...` e abreviação de subcomando `--document-i=...`, verificando `SystemExit(2)`, mensagem estática sem `usage:` e ausência do valor em stdout/stderr;
  - `test_cr37_03_cli_help_offers_only_stdin_token_options` preserva a verificação da ajuda e das opções seguras.

### Achado 2 — Trava distribuída por SHA mantida durante hash/cópia física lenta (`open_notebook/vault/library.py`)

**Validade confirmada e reproduzida.** `_file_sha_distributed_guard` envolvia `_reserve_or_promote_file_object_surreal`, que chamava `copy_quarantine_to_original` (recalcula SHA-256 do arquivo completo e copia/sincroniza dados quando não há hardlink) dentro da seção crítica. O segundo upload do mesmo SHA fazia até 80 tentativas (~3 s) e falhava com `RuntimeError`, apagando sua cópia em quarentena.

**Reprodução controlada antes da correção (SurrealDB v2.7.0 real, engine Memory):**

- Upload A pausado no primeiro `copy_quarantine_to_original` (simulando cópia lenta de arquivo grande).
- Upload B do mesmo SHA, em outra instância/runtime sobre o mesmo vault, falhou em **3,016 s** com `RuntimeError: Falha ao adquirir trava distribuída de arquivo para SHA ...`, após 80 tentativas; a quarentena de B foi removida pelo tratador de erro e somente o documento de A existia.

**Correção implementada (`bfa0e31`):**

- Trabalho físico pesado retirado da seção crítica:
  - novo `_upload_original_precheck(sha256)` consulta o `file_object` e, fora da trava, decide se há cópia a preparar (ausente, `deleting`, original ausente ou `pending_delete` com hash divergente) e qual `storage_key` de `pending_delete` teve integridade verificada;
  - `_reserve_or_promote_file_object` prepara no máximo uma cópia em `originals` fora de `_file_sha_distributed_guard` (`copy_quarantine_to_original`) e a entrega à seção protegida; cópia não consumida é removida no `finally` com `delete_original_if_unreferenced(..., 0)`;
  - `_reserve_or_promote_file_object_surreal` apenas consome a cópia preparada; se o estado mudar entre o pré-check e a trava e exigir cópia não preparada, lança `_PreparedCopyRequired`, sai da trava, prepara fora dela e repete em até 4 tentativas; nenhuma chamada a `copy_quarantine_to_original` permanece dentro da seção protegida;
  - a verificação de hash de original em `pending_delete` ocorre no pré-check fora da trava; a transação de reserva só usa o resultado validado;
  - limpezas em falha removem a cópia preparada quando a mutação ainda não foi confirmada, evitando órfãos.
- TTL mantido exatamente em **15 segundos** (`_FILE_SHA_GUARD_LEASE_SECONDS`), sem aumento arbitrário; a espera de aquisição continua com 80 tentativas.
- Nova `_FileShaGuardLease.ensure_owned()` chama `DistributedLeaseLock.renew(ttl_seconds=15)` com `holder`, `owner_token` e `fencing_token` originais antes de mutações/retentativas protegidas:
  - renova a validade a cada etapa, permitindo operações de banco multi-etapas que avançam dentro do TTL;
  - valida titularidade, token e fencing; lease expirado, ausente ou assumido por outro titular gera `UploadLeaseLostError` (fail-closed) antes de nova mutação;
  - a liberação tardia com token/fencing antigo continua sem limpar uma trava viva de novo titular;
  - `reconcile_file_object_references` valida/renova a cada tentativa de transação.
- O docstring documenta que o TTL de 15 s cobre apenas seções curtas de banco e que hash/cópia física ficaram fora da trava.

**Reprodução controlada após a correção (SurrealDB Memory e RocksDB):**

- `test_cr37_09_vault_slow_copy_same_sha_concurrent_uploads_dedup`: A pausado na cópia física; B conclui enquanto A está pausado (sem esperar pela cópia de A); ambos os uploads terminam; um único `file_object` com `ref_count=2`, um único original com SHA-256 correto, quarentena vazia, sem leases ativos, duas versões/documentos legíveis com bytes exatos e trava final `released`.
- `test_cr37_09_vault_sha_guard_ttl_renewal_expiry_and_fencing`: TTL observado compatível com 15 s; `ensure_owned()` estende `expires_at` e incrementa versão mantendo fencing; expiração forçada permite B adquirir com `fencing_token` superior; `ensure_owned()` de A falha com `UploadLeaseLostError`; liberação tardia de A não limpa a trava viva de B; B renova e libera normalmente.
- `test_cr37_09_vault_stale_sha_guard_upload_fails_closed_and_cleans_resources`: A pausado já dentro da trava com lease expirado; B (outra instância) assume a trava e conclui upload; A retoma e falha fechado com `UploadLeaseLostError`; estado final mantém um único `file_object` com `ref_count=1`, um documento/versão de B, único original íntegro, quarentena vazia, sem leases e trava liberada.

**Risco residual documentado (P3, sem corrupção):** a trava mantém TTL de 15 s e a espera por aquisição em até 80 tentativas; em uma paralisação extrema do banco dentro de uma única chamada DB, o lease pode expirar durante a chamada. *Qualificação `CR37-FINAL-10`:* no estado deste commit (`bfa0e31`), `ensure_owned()` rodava em chamada separada antes das mutações, e os `UPDATE`s de reparo pós-commit (`approved`/`pending_delete`) não checavam `version` nem a trava atomicamente; além disso, na reentrada de reserva existente (`_existing_lease_reservation`), o hash completo do original ainda era recalculado sob a trava. Ambas as lacunas foram corrigidas posteriormente em `docs/audits/CR37-FINAL-10.md` (commit `4812f55`, com `lock_guard_sql()` atômico dentro de cada transação e `_OriginalVerificationRequired` fora da trava). O engine Memory continua proibido para travas em produção.

---

## 2. Bloqueio externo Pillow — mantido

- `pip-audit` estrito reexecutado: **exit `1`**, único achado `pillow 13.0.0` / `CVE-2026-137940`, `Fix Versions` vazio; `open-notebook 0.1.1a0` apenas não auditável por não estar no PyPI.
- PyPI JSON reconfirmado em 2026-12-24: `latest=13.0.0`; única versão 13 publicada é `13.0.0`; `13.1.0` ausente.
- Nenhum downgrade, backport, substituição de biblioteca, `--ignore-vuln`, exceção ou alteração em `pyproject.toml`/`uv.lock` foi aplicado. `uv lock --check` OK e lockfile inalterado.

---

## 3. Validações executadas sobre o código final

| Validação | Resultado |
|---|---|
| CLI direcionada (`tests/security/test_cr37_remediation_03.py -k cli`) | **PASS** — `5 passed, 10 deselected` (`2,29s`) |
| Regressão específica do parser sem eco | **PASS** — `1 passed` (`1,73s`) |
| Arquivos direcionados CLI/remediação/procedência | **PASS** — `50 passed` (`11,16s`) |
| Suíte completa de segurança (`tests/security/`) | **PASS** — `303 passed, 2 skipped, 1 warning` (`122,46s`; skips POSIX esperados no Windows) |
| Backend não-E2E/não-integração (`tests` com ignores) | **PASS** — `1117 passed, 2 skipped, 1 warning` (`167,62s`) |
| Integração SurrealDB v2.7.0 (`memory`) — `tests/integration/` | **PASS** — `97 passed, 4 skipped, 6 warnings` (`263,30s`; skips são stress opt-in `BUCKETOWS_RUN_STRESS=1`) |
| Stress concorrente de reserva/lease (`memory`) | **PASS** — `2 passed` (`47,07s`) |
| Integração SurrealDB v2.7.0 (`rocksdb`) — `tests/integration/` | **PASS** — `97 passed, 4 skipped, 6 warnings` (`267,91s`) |
| Stress concorrente de reserva/lease (`rocksdb`) | **PASS** — `2 passed` (`38,81s`) |
| Ruff (escopo CI + scripts) | **PASS** — `All checks passed!` |
| Mypy (escopo CI + scripts) | **PASS** — `Success: no issues found in 76 source files` |
| `pip-audit` estrito | **BLOCKED (exit 1)** — `pillow 13.0.0 / CVE-2026-137940` |
| Lockfile/`pyproject.toml` | **PASS** — `uv lock --check` OK; sem diff em `pyproject.toml`/`uv.lock` |
| Documentação/schema/Compose | **PASS** — `validate_docs.py` 53 documentos; `test_docs_integrity.py` `2 passed`; `validate_compose.py` 16 Compose + 2 workflows; setup/Coolify `69+17` (reexecutados após o commit documental) |

Containers e volume temporários de integração (`bucketows-cr3709-mem`, `bucketows-cr3709-rocks`, `bucketows-cr3709-rocks-vol`) foram removidos ao final.

---

## 4. Git, publicação manual e encerramento

- **Commit funcional CLI:** `2a8e725bded4655c5e4e1f087b66aa775185a1b6` — `fix(security): endurece parser da CLI contra eco de credenciais`.
- **Commit funcional Vault:** `bfa0e3153c8fd6fce25163eff7313f0eac3b9e69` — `fix(vault): prepara copia fisica fora da trava SHA e renova autoridade`.
- **Commit documental:** imediatamente posterior, contendo este relatório, `CHANGELOG.md` e `docs/audits/RELEASE-STABILIZATION.md`; `.ai-local/status/STATUS.md` atualizado localmente (ignorado pelo Git).
- **HEAD remoto:** `020258aaa3f3d1e83a1158d9cb1e3ebf7f4e8968` — inalterado; sem push, merge, deploy, acesso ao OWS-SERVER-03, Coolify de produção, alterações Dependabot ou modificações de produção pelo agente.
- **Estado remoto da PR #37:** `OPEN`, `mergeStateStatus=BLOCKED`; checks Memory/RocksDB/Frontend/Gate A/CodeRabbit `SUCCESS`; `Docs, Lint, Mypy e Testes de Segurança` e `Gate Obrigatório de Aprovação` `FAILURE` por `pip-audit` (Pillow). O push manual do proprietário revalidará o novo HEAD.
- **Veredito final:** **NÃO APTO PARA MERGE (`BLOCKED_EXTERNAL_DEPENDENCY`)** enquanto não houver `pillow>=13.1.0` oficial e `pip-audit` estrito exit `0`. Os achados de CLI e concorrência do Vault estão corrigidos, com regressões Memory/RocksDB e risco residual documentado.

Comandos manuais do proprietário:

```powershell
git status
git log --oneline origin/fix/release-stabilization..HEAD
git push origin fix/release-stabilization
```
