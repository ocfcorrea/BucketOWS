# CR37-FINAL-08 — Encerramento de segurança da CLI e documentação

> **Veredito:** **NÃO APTO PARA MERGE (`BLOCKED_EXTERNAL_DEPENDENCY`)** — os dois achados vigentes do CodeRabbit (exposição de tokens em argumentos da CLI e inconsistência documental sobre push/bloqueio) e o nitpick de cobertura de provedor legado foram corrigidos e validados; o `pip-audit` obrigatório permanece em exit `1` exclusivamente por `pillow 13.0.0 / CVE-2026-137940`, sem versão oficial corrigida publicada.
>
> **Nota histórica (CR37-FINAL-09):** relatório do ciclo encerrado em `020258a`; o parser da CLI e a trava por SHA foram endurecidos em `docs/audits/CR37-FINAL-09.md`, com `pip-audit` ainda bloqueado por Pillow.
>
> **Data:** 2026-12-23
> **Branch local:** `fix/release-stabilization` (PR #37)
> **HEAD remoto de referência:** `ed24535ee8735b11ae130fd2f546aa71a4fc2843`
> **Commit funcional local:** `f8be51cefd9a779d85dc864240bbbc4af86c550e`
> **Commit documental:** imediatamente posterior, contendo este relatório, `CHANGELOG.md` e alinhamentos documentais.
> **Publicação remota:** não executada pelo agente — política local `AGENTS.md` #7 / `.ai-local/instructions/GIT-POLICY.md` proíbe `git push` por agentes; `origin/fix/release-stabilization` permanece em `ed24535`.
> **Escopo:** somente leitura no GitHub/CI remoto; sem merge, deploy, Coolify de produção, OWS-SERVER-03, alterações Dependabot, downgrade/backport de Pillow ou relaxamento do `pip-audit`.

---

## 1. Revisão CodeRabbit vigente (review `6485017461`, commit `ed24535`)

- Revisão consultada em 2026-12-23: um achado arquitetural **Minor** (tokens em argumentos da CLI), um inline **Minor** em `docs/audits/RELEASE-STABILIZATION.md` (orientação de push na seção B.2), um **Nitpick** e um comentário adicional sobre a cobertura de provedor legado em `tests/security/test_cr37_key_provenance.py` / `docs/audits/CR37-FINAL-07.md`.
- Estado remoto no início e no encerramento deste ciclo: `OPEN`, `mergeStateStatus=BLOCKED`, HEAD `ed24535`; Memory, RocksDB, Frontend, Gate A e CodeRabbit `SUCCESS`; `Docs, Lint, Mypy e Testes de Segurança` e `Gate Obrigatório de Aprovação` `FAILURE` exclusivamente por `pip-audit` (`pillow 13.0.0 / CVE-2026-137940`).

### Achado 01 — Exposição de tokens na CLI (`open_notebook/cli/maintenance.py`)

**Validade confirmada.** `--api-token` e `--session-token` eram argumentos argparse e podiam expor credenciais reutilizáveis na lista de processos e no histórico de comandos.

**Correção implementada (`f8be51c`):**

- Removidas as opções `--api-token` e `--session-token` do parser de `recover-restored-upload`. O comando faz uma verificação prévia dos argumentos brutos (`--api-token`, `--session-token` e formas `--flag=valor`) e retorna exit `2` com mensagem genérica de migração, sem inicializar backend/autenticação e sem refletir o valor do token em stdout/stderr.
- Chamadas diretas a `_authenticate_cli_operator` com atributos legados `api_token`/`session_token` também são recusadas fail-closed, sem incluir o segredo em mensagens.
- Novas opções seguras: `--api-token-stdin` e `--session-token-stdin`. O token é lido de uma linha do stdin; em terminal interativo (`isatty()`), a leitura usa `getpass.getpass` (prompt sem eco). Token vazio falha fechado.
- Precedência preservada: uma única modalidade explícita (`--api-token-stdin`, `--session-token-stdin` ou senha) vence variáveis de ambiente herdadas; sem modalidade explícita, aceita apenas uma modalidade de `BUCKETOWS_OPERATOR_API_TOKEN`, `BUCKETOWS_OPERATOR_SESSION_TOKEN` ou `BUCKETOWS_OPERATOR_PASSWORD`; combinações ambíguas são recusadas sem valores em mensagens.
- Preservados autenticação de usuários/contas de serviço, validação de escopos e interseção de escopos, bloqueio de impersonação via `--actor-id`, revogação da sessão temporária ao final do comando, validação de identidade do operador e comportamento fail-closed.
- Mensagem operacional de `open_notebook/processing/queue.py` atualizada para indicar `--session-token-stdin`/`--api-token-stdin`; `docs/RUNBOOK-UPDATE.md` e `docs/BACKUP-RESTORE.md` atualizados com migração explícita e aviso de que as antigas opções em argumentos foram removidas e são recusadas.
- Nenhum token/senha é registrado em logs, mensagens de erro ou arquivos.

**Regressões adicionadas/atualizadas:**

- `tests/security/test_cr37_remediation_03.py`: precedência explícita × ambiente por stdin, ambiguidades explícitas/ambiente, interseção de escopos, impersonação, token vazio fail-closed, prompt TTY sem eco, recusa direta de atributos legados, recusa de `--api-token`/`--session-token` em argumentos sem vazamento, e `--help` sem as opções antigas.
- `tests/security/test_cr37_remediation.py`: fronteira CLI atualizada para `--session-token-stdin`/`--api-token-stdin` e recusa de argumento legado.

### Achado 02 — Inconsistência documental (`docs/audits/RELEASE-STABILIZATION.md`, seção B.2)

**Validade confirmada.** A seção B.2 atribuía o bloqueio ao `git push`, enquanto o relatório vigente permitia ao proprietário publicar manualmente a branch para validação remota.

**Correção implementada no commit documental:**

- A seção B.2 agora distingue explicitamente:
  - **Permitido:** push manual do proprietário para publicar a branch e validar a CI remota, mesmo com o gate vermelho;
  - **Proibido:** push automatizado executado por agentes (política local `AGENTS.md` #7 / `.ai-local/instructions/GIT-POLICY.md`);
  - **Bloqueados:** merge na `main` e publicação em produção enquanto o gate de segurança estiver vermelho.
- A orientação histórica anterior da seção foi marcada como substituída por essa distinção; o restante do relatório e dos relatórios históricos foi preservado com identificação de histórico.
- O anexo de fronteira de confiança da CLI também recebeu nota histórica sobre a remoção das opções de token em argumentos.

### Nitpick / comentário adicional — cobertura de provedor legado

**Validade confirmada.** O teste anterior substituía apenas `KeyRing`, mantendo `OpenBaoSecretProvider` atual com `get_secret_with_source`; portanto não exercitava `_legacy_previous_source`.

**Correção implementada (`f8be51c`):**

- Adicionado `test_resolve_origin_legacy_provider_without_source_api_classifies_sources` em `tests/security/test_cr37_key_provenance.py`, com provedor legado independente sem `get_secret_with_source` e `KeyRing` legado sem `from_secret_provider`.
- O novo teste cobre `openbao_kv`, `openbao_fallback_ambiente`, `openbao_fallback_arquivo`, além de provedor de ambiente legado (`ambiente`/`arquivo`), sem exposição de segredos.
- A afirmação de cobertura em `docs/audits/CR37-FINAL-07.md` foi corrigida e identificada como histórica, apontando a cobertura complementar deste ciclo.

---

## 2. Discussões antigas do CodeRabbit marcadas como outdated

Consulta GraphQL em 2026-12-23: 17 threads `isOutdated=true`; 13 estavam resolvidas no GitHub e 4 permaneciam não resolvidas, todas outdated. As quatro foram conferidas no código atual e já estavam efetivamente corrigidas, sem necessidade de reabrir auditorias ou alterar código:

| Discussão | Conteúdo | Evidência da correção vigente |
|---|---|---|
| `5027145421` | Retomar sucessor de recuperação terminal sem dead-end e criar nova recuperação em estado terminal preservando o histórico | `open_notebook/processing/queue.py`: `resume_upload_document` localiza sucessores do epoch atual inclusive terminais e encaminha explicitamente para `recover-restored-upload`; `recover_restored_exhausted_upload` reutiliza recuperações ativas/concluídas e cria nova geração determinística (`:gN`) para `error`/`cancelled`/`blocked_by_security`, preservando o job histórico e a auditoria. Correções em `ef9e371` e `c7d93a5`; cobertura em `tests/integration/test_cr37_remediation_03_integration.py::test_cr37_03_queue_recovery_generations_preserve_history_and_retry` (gerações g1–g4, concorrência e preservação). |
| `5031568255` | Runbook de restore deve trazer o comando CLI completo de recuperação | `docs/BACKUP-RESTORE.md` e `docs/RUNBOOK-UPDATE.md` contêm o comando completo `python -m open_notebook.cli.maintenance recover-restored-upload --document-id ... --library-id ... --version-id ... --expected-epoch ... --expected-operation-revision ...`; correção documental em `cb38c76`/`0d5c6e2`. |
| `5031568283` | Evitar gerações ativas duplicadas em chamadas concorrentes de recuperação | `open_notebook/processing/queue.py`: trava distribuída `DistributedLeaseLock` por base de recuperação, revalidação transacional de lock/fencing, contagem esperada de gerações e bloqueio `RECOVER_ACTIVE_RECOVERY_EXISTS`; correções em `ef9e371` e `c7d93a5`. Cobertura no teste de gerações (interleaving em que A observa g3 terminal, B cria g4 e A não cria g5; 4 chamadas concorrentes resultam em exatamente 1 vencedora). |
| `5033865118` | Pré-verificação criptográfica deve comparar todo o anel histórico e não apenas o ID ativo | `scripts/verify_crypto_upgrade.py` usa prova de desafios aleatórios cifrados por chave na origem e verificados pela candidata isolada, exigindo igualdade exata do conjunto de IDs e decriptação de cada desafio; `ee73684` preservou identidade/chaves legadas no `KeyRing`, `1554d1b` introduziu a prova integral e `ba40e19` documentou o procedimento. Cobertura em `tests/security/test_cr37_preupgrade_recovery.py`, `test_cr37_crypto_compatibility.py` e `test_cr37_key_provenance.py`. |

As demais 13 threads outdated constam como resolvidas no GitHub e não apresentaram problema vigente no código atual.

---

## 3. Bloqueio externo Pillow — mantido sem alteração

- `uv run --with pip-audit pip-audit` reexecutado em 2026-12-23: **exit `1`**, único achado `pillow 13.0.0` / `CVE-2026-137940`, `Fix Versions` vazio; `open-notebook 0.1.1a0` apenas não auditável por não estar no PyPI.
- PyPI JSON reconfirmado: `latest=13.0.0`, única versão 13 publicada é `13.0.0`; `13.1.0` ausente.
- Nenhum downgrade, backport, substituição de biblioteca, `--ignore-vuln`, exceção de auditoria ou alteração em `pyproject.toml`/`uv.lock` foi aplicado. `uv lock --check` OK e `git diff --exit-code -- pyproject.toml uv.lock` sem alterações.
- O bloqueio de merge/publicação em produção permanece explícito; o push manual da branch pelo proprietário é permitido para validação remota, conforme distinção documentada na seção B.2.

---

## 4. Validações locais após a última edição funcional (`f8be51c`)

| Validação | Resultado |
|---|---|
| Testes direcionados da CLI | **PASS** — `test_cr37_remediation_03.py -k cli`: `4 passed, 10 deselected` (`3,05s`); `test_cr37_02_cli_authenticate_operator_blocks_spoofing_and_impersonation`: `1 passed` (`1,26s`) |
| Testes direcionados combinados (CLI, remediação e procedência) | **PASS** — `49 passed` (`11,58s`) |
| Suíte completa de segurança (`tests/security/`) | **PASS** — `302 passed, 2 skipped, 1 warning` (`151,91s`; skips POSIX esperados no Windows; aviso é depreciação Pydantic de `surreal_commands`) |
| Backend não-E2E/não-integração (`pytest tests --ignore=tests/e2e --ignore=tests/integration`) | **PASS** — `1116 passed, 2 skipped, 1 warning` (`190,46s`) |
| Ruff (escopo CI + scripts) | **PASS** — `All checks passed!` |
| Mypy (escopo CI + scripts) | **PASS** — `Success: no issues found in 76 source files` |
| `pip-audit` estrito | **BLOCKED (exit 1)** — `pillow 13.0.0 / CVE-2026-137940`, sem versão corrigida; não alterado/ignorado |
| Lockfile/`pyproject.toml` | **PASS** — `uv lock --check` OK; arquivos inalterados |
| Documentação/schema/Compose | **PASS** — `validate_docs.py` 53 documentos; `test_docs_integrity.py` `2 passed`; `validate_compose.py` 16 Compose + 2 workflows; setup/Coolify `69+17` (reexecutados após o commit documental) |

Não foram executados nesta rodada testes de integração/E2E/frontend: a alteração funcional de fila limitou-se à mensagem de erro, o restante do diff funcional é CLI/testes e os documentos operacionais; a CI remota do HEAD anterior já aprovava Memory, RocksDB, Frontend e Gate A, e o push manual do proprietário revalidará o novo HEAD.

---

## 5. Git, riscos residuais e publicação manual

- **Commit funcional local:** `f8be51cefd9a779d85dc864240bbbc4af86c550e` — `fix(security): remove tokens de argumentos da CLI de recuperacao`.
- **Commit documental:** imediatamente posterior, contendo este relatório, `CHANGELOG.md`, `docs/audits/RELEASE-STABILIZATION.md` e `docs/audits/CR37-FINAL-07.md`; `.ai-local/status/STATUS.md` atualizado localmente (ignorado pelo Git).
- **HEAD remoto:** `ed24535ee8735b11ae130fd2f546aa71a4fc2843` — inalterado; nenhum push, merge, deploy, acesso ao OWS-SERVER-03, Coolify de produção ou alteração nas PRs Dependabot foi realizado pelo agente.
- **Riscos residuais:** bloqueio externo Pillow (principal); tokens ainda podem ser fornecidos por variáveis de ambiente `BUCKETOWS_OPERATOR_*` em canal protegido, conforme documentado, ou por stdin/prompt sem eco; operadores que tentarem as opções antigas recebem recusa explícita com exit `2`; OpenBao externo permanece experimental/homologação manual; nenhuma regressão de autenticação, RBAC, impersonação ou revogação de sessão temporária foi observada.
- **Veredito final:** **NÃO APTO PARA MERGE (`BLOCKED_EXTERNAL_DEPENDENCY`)** até publicação oficial de `pillow>=13.1.0` e `pip-audit` estrito exit `0`. As pendências de CLI/documentação/cobertura legada estão encerradas.

Comandos manuais do proprietário para publicação e validação remota:

```powershell
git status
git log --oneline origin/fix/release-stabilization..HEAD
git push origin fix/release-stabilization
```
