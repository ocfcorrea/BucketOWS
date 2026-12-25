# CR37-FINAL-CLOSURE-04 — encerramento técnico local da PR #37

Data: 2026-12-23. Branch `fix/release-stabilization`. Base da PR e merge-base local: `48ed2e639c64424bdefba9d8b7205fdbbde6b919`. HEAD inicial local e remoto: `6f867eb86ca7b40ed89c6c4b285833eec2cb6454`. A árvore inicial estava limpa, sem commits locais à frente ou atrás do remoto. PR aberta e revisão de referência `6478042739` consultadas somente para leitura. CI `51314257105` falhou no job de segurança e no gate agregado; integração Memory/RocksDB, frontend e Gate A aprovados naquela execução.

## 1. Veredito

**FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY.** Remediação funcional validada por toda a bateria local aplicável, incluindo concorrência e integração reais em SurrealDB 2.7.0 Memory e RocksDB, stress opt-in e restore isolado no Docker Desktop. A vulnerabilidade Pillow continua bloqueando integração, merge e release. Nenhuma publicação ou alteração remota foi realizada.

## 2. Matriz de rastreabilidade

Origem: [comentários e revisão da PR #37](https://github.com/ocfcorrea/BucketOWS/pull/37#pullrequestreview-6478042739). As seis discussões pendentes foram confirmadas por consulta aos `reviewThreads` da PR; os demais onze comentários inline estavam resolvidos. A classificação abaixo se refere à implementação no HEAD inicial. Os relatos históricos detalhados permanecem em `CR37-REMEDIATION-03.md` e `RELEASE-STABILIZATION.md`.

| ID/origem | Arquivo e execução | Invariante e impacto | Estado inicial e evidência | Correção e regressão |
|---|---|---|---|---|
| 5027145421 (pendente antigo) | `queue.py`, `recover_restored_exhausted_upload` / `resume_upload_document` | Terminal preservado, retomada somente com autorização atual | Parcialmente confirmado: a recuperação autenticada já criava gerações; a retomada genérica criava uma nova geração com a autoridade histórica | `resume-upload` recusa terminal; nova recuperação pelo comando autenticado. `test_cr37_03_queue_recovery_generations_preserve_history_and_retry` |
| 5027145428 (pendente antigo) | `queue.py`, decisão PDP → transação | Hierarquia e política autorizadas devem permanecer válidas | Já corrigido: comparações do documento, biblioteca, ancestralidade, revisão PDP, ator e runtime na transação | Preservadas; `test_cr37_03_queue_recovery_binds_pdp_hierarchy_and_authority_in_tx` (10 mutações) |
| 5031568255 (pendente) | `BACKUP-RESTORE.md`, fase C | Comando operacional executável | Confirmado: exemplo omitia o módulo | Comando completo e `--version-id` explícito, também no runbook de atualização; validação de documentação |
| 5031568266 (pendente) | `maintenance.py`, `_build_operator_auth`; `runtime.py`, inicialização | Identificador e material criptográfico equivalentes | Confirmado: CLI consultava o provedor para o ID, runtime consultava o ambiente diretamente | `KeyRing.from_secret_provider`; teste de interoperabilidade do TOTP cifrado pelo runtime e verificado pela CLI, incluindo arquivo e chave anterior |
| 5031568283 (pendente) | `queue.py`, seleção de sucessor e admissão | Máximo de uma geração ativa por origem e epoch | Confirmado: caminho de retomada relia gerações e podia criar outra chave após criação concorrente | Retirada da criação genérica; guarda distribuída por base, fencing e conferência transacional das gerações, estado e revisão; concorrência e replay em `test_cr37_03_queue_recovery_generations_preserve_history_and_retry` e `...lost_response_after_commit_is_idempotent` |
| 5031568295 (pendente) | `queue.py`, `reconcile_upload_admission` / `enqueue` | Histórico terminal imutável | Confirmado: a admissão genérica excluía `error`/`cancelled` pela mesma chave | Chaves de recuperação reservadas na admissão genérica; proteção dentro da transação, inclusive no ramo de substituição; injeção de cancelamento entre leitura e admissão |
| Revisão, arquitetura 1 | `library.py`, exceção de persistência → reserva | Ausência confirmada deve permitir compensação; resultado desconhecido deve manter lease | Confirmado: ausência soltava lease sem ajuste do contador e não havia chamador operacional de reconciliação | Compensação guardada por SHA e lease; worker usa `reconcile_file_object_references` nos marcadores expirados, com verificação de manutenção/backup na transação; `test_cr37_03_vault_lease_expiry_blocks_late_persistence_and_renewal_fences` e cenário de timeout em `test_release_stabilization.py` |
| Revisão, arquitetura 2 | `queue.py`, `resume_upload_document` | Identidade vigente na criação de trabalho histórico | Confirmado, mesma raiz de 5027145421/5031568283/5031568295 | Autoridade única de criação em `recover_restored_exhausted_upload`; testes de histórico, cancelamento e RBAC |
| Revisão, arquitetura 3 | `repository.py` / `state_store.py`, conexão com JWT | Disponibilidade e isolamento de credenciais | Risco residual documentado: cliente recebe erro de método genérico, sem código exclusivo de rejeição de JWT que distinga transporte/protocolo/revogação com segurança | Preservada propagação da rejeição e fechamento; nova abertura usa cache vigente ou faz signin. Sem retry de autenticação na abertura rejeitada |
| Revisão, adicional | `session_tokens.py`, `invalidate_token` e seis chamadores | Rejeição tardia de T0 não pode apagar T1 | Confirmado: `pop(key)` incondicional | Comparação e remoção sob o mesmo lock; `test_late_rejection_preserves_replacement_token` e regressões async/sync de autenticação |
| Revisão, documentação | `maintenance.py`, `--password-stdin` | Orientação fiel ao comportamento de entrada | Confirmado: `readline()` não desativa eco | Ajuda e runbooks orientam prompt protegido ou stdin de fonte protegida; credenciais não precisam constar nos argumentos |
| 5023203174 | `RUNBOOK-UPDATE.md`, fases A–C | Outbox histórica bloqueia reentrada de manutenção | Já corrigido no runbook anterior, com distinção schema 38/39/40 | Preservado; regressão documental e integração de restore |
| 5023203184 | `repository.py`, autenticação assíncrona | Conexão fechada em falha | Já corrigido: `except BaseException` fecha antes de propagar | Preservado; testes de conexão e cache |
| 5023203189 | `state_store.py`, autenticação síncrona | Conexão fechada em rejeição | Já corrigido: `except BaseException` fecha antes de propagar | Preservado; testes de conexão e cache |
| 5023203193 | `library.py`, append confirmado | Não compensar commit confirmado | Já corrigido: ramo `persisted_confirmed` preserva referência | Preservado; testes de resposta perdida e append |
| 5027145371 | `library_router.py`, erro de upload | Ausência não oferece retomada | Já corrigido; HTTP 503 ausente sem comando | Mantido e sinalizada compensação efetiva; `test_cr37_03_http_upload_absent_reports_reservation_reconciliation_only` |
| 5027145382 | `RELEASE-STABILIZATION.md` | Veredito vigente explícito | Já corrigido no CR37-03 | Histórico mantido e referência de fechamento atualizada |
| 5027145391 | `BACKUP-RESTORE.md`, fase A | Aprovação explícita de esgotados | Já corrigido: consulta somente leitura | Preservado; critérios da fase A mantidos |
| 5027145398 | `RUNBOOK-UPDATE.md`, fase C | Revisão operacional vigente a cada recuperação | Já corrigido: status antes de cada recuperação | Preservado; teste documental |
| 5027145405 | `maintenance.py`, segredos | Mesmo provedor do runtime | Já corrigido: `get_secret_provider()` | Compartilhado também para a configuração do `KeyRing` |
| 5027145412 | `maintenance.py`, chaves versionadas | Chave antiga continua utilizável | Parcialmente confirmado: CLI preservava chaves anteriores, divergência do ID com o runtime permanecia | Resolvido junto a 5031568266; teste com MFA e as duas gerações de chave |
| 5027145436 | `library.py`, reserva de arquivo | Resposta perdida não duplica incremento | Já corrigido por lease e verificação dentro das transações de reserva | Preservado; `test_cr37_03_vault_reservation_idempotent_by_lease_lost_response`, stress e teste de novo upload |

## 3. Fronteiras e decisões

- A admissão histórica conserva a decisão PDP e seus guardas de revisão, hierarquia e ator. A trava distribuída usa a tabela de locks existente e uma chave derivada do SHA-256 da base de recuperação. A transação confere titularidade, fencing, expiração e estado dos sucessores antes de criar. Uma seleção obsoleta é recusada; chamadas com revisão desatualizada devem consultar a revisão vigente antes de repetir. A revisão explícita continua sendo CAS operacional obrigatório.
- A admissão genérica tem proteção no SQL mesmo quando uma leitura anterior identificou um sucessor ativo. Nenhum registro terminal é substituído por esse caminho. Gerações concluídas podem ser consultadas e reutilizadas, e canceladas ou bloqueadas exigem uma recuperação explicitamente autorizada.
- `KeyRing.from_secret_provider` aplica a mesma estratégia de precedência do provedor nos dois consumidores. O parser de chaves anteriores existente rejeita IDs inválidos, duplicados e configuração incompatível. Nenhuma rotação automática foi adicionada.
- A compensação do Vault consome a reserva titular somente com ausência da versão na transação. A reconciliação interna do worker seleciona leases expirados, reconta versões sob a trava existente e mantém arquivos referenciados, além de preservar o estado `deleting`. Reservas desconhecidas conservam proteção até expiração; arquivos sem referência ficam elegíveis à limpeza física pelo caminho já existente.
- O cliente SurrealDB Python instalado fornece `SurrealDBMethodError` com mensagem genérica e também usa exceções genéricas em respostas RPC. Não há classificação inequívoca suficiente para implementar uma segunda autenticação segura após falha de `authenticate`. A disponibilidade de uma abertura pode ser afetada, com erro propagado e conexão fechada; a próxima abertura faz a avaliação usual. O diagnóstico anterior de Argon2 intermitente no Docker Desktop Windows permanece registrado.

## 4. Dependências e bloqueio externo

Consulta em 2026-12-23 do JSON oficial do [PyPI](https://pypi.org/pypi/pillow/json): versão corrente `13.0.0`, chave `13.1.0` ausente da relação de releases e `13.0.0` única versão da série 13. A [publicação do mantenedor](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) e a [base de advisories](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) confirmam a vulnerabilidade de overflow em divisão/módulo inteiro de ImageMath (DoS). A API do mantenedor indica faixa afetada `<= 13.0.0` e versão corrigida prevista `13.1.0`; a API da base global reporta `first_patched_version=null`. O `uv.lock` fixa `13.0.0`; `uv run --with pip-audit pip-audit` retornou exit 1 com `CVE-2026-137940` e campo de versões corrigidas vazio. A auditoria também identificou o pacote local `open-notebook` como indisponível no PyPI (skip esperado). Classificação **BLOCKED_EXTERNAL_DEPENDENCY**; nenhuma exceção, alteração de pin ou relaxamento da política.

## 5. Evidências de validação

A reprodução retrospectiva utilizou uma cópia extraída de `git archive 6f867eb` com testes novos, no SurrealDB RocksDB descartável. `test_cr37_03_queue_recovery_generations_preserve_history_and_retry` falhou na expectativa de que `resume-upload` recusasse um terminal (nenhuma exceção), e `test_cr37_04_cli_authenticates_runtime_mfa_with_provider_key_id` falhou com versão de chave desconhecida `k1` (2 falhas em 8,30 s, exit 1). `test_cr37_01_vault_post_commit_read_retry_exhaustion_rollback_and_file_create` falhou ao encontrar `ref_count=1` em vez de zero para a ausência confirmada. Um teste isolado da implementação inicial de `invalidate_token` demonstrou a eliminação de T1 após rejeição de T0. A reprodução específica das duas corridas na cópia inicial (teste local `test_baseline_interleaving_creates_two_active_and_replaces_terminal`, 4,32 s, exit 0 por confirmar ambos os defeitos) demonstrou que A criou g3 depois de B criar g2, deixando dois sucessores ativos, e que a admissão genérica excluiu e substituiu um sucessor cancelado entre leitura e admissão. Os testes correspondentes e verificações reais de MFA na CLI passaram na implementação corrigida (Memory 7,41 s e RocksDB 7,13 s para as regressões combinadas de gerações e MFA). A última regressão de gerações inclui os dois interleavings determinísticos, garantindo que A não cria g5 e que o cancelado permanece com a identidade e o histórico originais.

As primeiras execuções direcionadas (antes dos ajustes finais de fencing e teste do worker) retornaram 30 aprovados em cada engine (Memory 105,02 s e RocksDB 107,04 s), 39 testes de segurança aprovados em 9,74 s. A primeira regressão do reconciliador automático falhou porque `SELECT VALUE value ... GROUP BY value` retornava um objeto sem o identificador esperado. Consulta independente em banco descartável confirmou a diferença de representação e foi corrigida para `SELECT \`value\` AS file_id ... GROUP BY file_id`. Reexecução direcionada nos dois engines aprovou o cenário de lease expirado (Memory 5,95 s; RocksDB 6,23 s). A primeira execução completa de segurança encontrou duas falhas de ambiente pela seleção de `bash.exe` do WSL sem distribuição funcional. A execução final usa o Bash do Git for Windows e jq 1.7.1 oficial, sem alterar os testes ou tolerâncias por causa dessas falhas.

O primeiro ciclo completo de backend/segurança sem Git Bash apresentou, respectivamente, `1068 passed, 2 failed` (206,85 s) e `254 passed, 2 failed` (153,60 s), ambos exit 1. As duas falhas ocorreram nos scripts backup/restore, devido à seleção de WSL sem distribuição operacional. A execução completa posterior em ambos os motores, antes de preparar a base de CI, retornou `81 passed, 8 failed` em Memory (308,01 s) e RocksDB (311,28 s). A análise mostrou schema 0 em `bucketows_int` e falhas de autenticação dos usuários de integração. Recriar os dois containers isolados e executar `open_notebook.cli.db bootstrap` seguido de `migrate` reproduziu a preparação da CI até schema 40. O primeiro gate Coolify E2E retornou `1 passed, 2 deselected, 1 warning` (377,53 s); o hash do código no container confirmou que uma alteração de fila posterior à primeira construção ficou de fora daquela imagem, portanto o gate foi repetido para a árvore final.

| Comando final e escopo | Resultado |
|---|---|
| Ruff, escopo CI e arquivos adicionais modificados | PASS, exit 0 |
| `uv run python -m mypy` (escopo CI + repository/session_tokens) | PASS, 77 arquivos, exit 0 |
| `uv run pytest --ignore=tests/e2e --ignore=tests/integration -q` (Git Bash e jq oficiais, UTF-8) | 1070 passed, 1 warning (Pydantic de dependência), 186,84 s, exit 0 |
| `uv run pytest tests/security -q` (mesmo ambiente) | 256 passed, 1 warning (Pydantic), 134,04 s, exit 0 |
| `uv run pytest tests/integration -v`, Memory, bootstrap/migrate + `BUCKETOWS_RUN_STRESS=1` | 90 passed, 0 skipped, 397,39 s, exit 0 |
| `uv run pytest tests/integration -v`, RocksDB, bootstrap/migrate + `BUCKETOWS_RUN_STRESS=1` | 90 passed, 0 skipped, 365,68 s, exit 0 |
| Stress opt-in nos dois motores (na suíte integral acima) | 4/4 por motor: reserva concorrente com mesmo SHA, lease expirado, 1.000 rodadas de clientes e configurações, multiprocesso independente |
| `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -q`, `PYTHONUTF8=1` | 1 passed, 2 deselected, 332,63 s, exit 0. Hashes de fila, Vault, worker, crypto, cache JWT e runtime confirmados dentro dos containers de teste. |
| `uv run python scripts/validate_docs.py`; `uv run pytest tests/test_docs_integrity.py -q`; CLI `recover-restored-upload --help` | PASS, 53 documentos; 2 testes; opções conferidas, exit 0 |
| `uv run python scripts/validate_compose.py`; `uv run python scripts/setup/cli.py validate`; `uv run python scripts/coolify/validate.py` | PASS, 16 Compose e 2 workflows; 69 variáveis e 17 fixas/aliases, exit 0 |
| `docker compose config --quiet` em todos os conjuntos aplicáveis da CI | 16/16, exit 0 |
| Frontend `npm run lint`, `npx tsc --noEmit`, `npm run test`, `npm run build` | PASS, lint 0 erros/81 warnings (reexecução 15,98 s), 724 testes / 59 arquivos em 55,31 s, build exit 0; warnings de chamadas simuladas no jsdom |
| `npm audit --omit=dev --audit-level=high`; `npm audit --audit-level=high` | PASS na política da CI, 0 vulnerabilidades runtime; 1 moderada em `semver` de dependência de desenvolvimento, exit 0 |
| `uv run --with pip-audit pip-audit` | BLOCKED_EXTERNAL_DEPENDENCY, exit 1, Pillow 13.0.0, reexecução final 9,25 s |

Logs de execução local em `.ai-local/cr37-04/` (ignorados pelo Git).

## 6. Commits, revisão do diff e riscos residuais

HEAD funcional final `686eab983013e65f7b05e8913345eef00c655180`. Commits locais, ordenados por domínio:

- `c7d93a5` — admissão autorizada de recuperação e regressões de concorrência/histórico.
- `fdb37b0` — resolução criptográfica unificada e MFA real.
- `25195ad` — reservas do Vault, leases e reconciliação.
- `686eab9` — compare-and-invalidate de JWT.
- Commit documental de fechamento (este relatório, changelog e runbooks). O SHA desse commit é registrado no status interno e no resultado de execução após gravá-lo, pois o próprio conteúdo faz parte de seu hash.

Diff funcional revisado entre `6f867eb` e `686eab9`: 10 arquivos de produção, +202/-104 linhas; 5 arquivos de teste, +158/-20 linhas. As migrations existentes e o lockfile de dependências permanecem intactos. Os mecanismos de admissão de upload ordinário, revisão de restore, fencing e reconciliação de referência continuam compartilhados com os fluxos preexistentes. Conferência documental e estatística final de toda a atividade abaixo.

Documentação: 5 arquivos, +116/-5 linhas; total da atividade: 20 arquivos, +476/-129 linhas. A árvore final prevista contém apenas os commits locais listados e o commit documental.

| Severidade | Risco residual |
|---|---|
| Moderada (bloqueio de release) | CVE-2026-137940, Pillow sem distribuição corrigida publicada oficialmente. |
| Baixa (disponibilidade) | JWT localmente válido recusado pelo servidor encerra a abertura atual. Não existe classificação de erro suficientemente inequívoca no cliente instalado; a nova abertura pode se autenticar pelo fluxo usual. |
| Baixa (operação) | Chamadas concorrentes com revisão desatualizada precisam reler status e repetir a operação autorizada. A trava distribuída expira se houver perda de processo. |
| Baixa (armazenamento) | Após compensação/reconciliação, o original sem referências fica `pending_delete` para a limpeza física existente. Marcadores expirados são reconciliados pelo worker durante operação normal. |
| Moderada (dependência de desenvolvimento) | `semver` transitivo do frontend, advisory GHSA-rfgr-cjwv-66j6. Política NPM da CI exige ausência de high/critical; nenhum ajuste de dependência frontend foi incluído nesta remediação. |

## 7. Escopo e publicação

Nenhuma migration editada. Sem acesso a servidor, Coolify ou dados de produção. Consultas externas limitadas à PR/CI/advisory e dependências públicas, sem mutação remota. Nenhum push, merge, deploy ou alteração da PR. A publicação manual para integração, merge e posterior release permanece bloqueada até a disponibilidade da correção oficial da dependência, atualização mínima do lockfile e revalidação do `pip-audit` estrito e dos gates aplicáveis. A homologação funcional local não autoriza implantação em produção.
