# CR37-FINAL-07 — Encerramento das pendências da PR #37

> **Veredito:** **NÃO APTO PARA MERGE (`BLOCKED_EXTERNAL_DEPENDENCY`)** — a observação arquitetural de procedência das chaves foi corrigida e validada, mas a auditoria obrigatória `pip-audit` permanece reprovada por `pillow 13.0.0 / CVE-2026-137940` sem versão corrigida publicada oficialmente.
>
> **Nota histórica (CR37-FINAL-08):** relatório do ciclo encerrado em `ed24535`; a cobertura de provedor legado independente sem `get_secret_with_source` foi adicionada no ciclo CR37-FINAL-08 e a orientação de push foi alinhada em `docs/audits/CR37-FINAL-08.md` e `docs/audits/RELEASE-STABILIZATION.md` (B.2).
>
> **Data:** 2026-12-23
> **Branch local:** `fix/release-stabilization` (PR #37)
> **Commit remoto de referência:** `dbe1539ceeded7f2dbe4a0c3121e82eb81dc1145`
> **Commit funcional local:** `182fa2da6bd9c4c6146cdb421aa438f734fc2954`
> **Commit documental:** imediatamente posterior, apenas documentação/relatório/changelog/status
> **Publicação remota:** não executada pelo agente — política local `AGENTS.md` #7 / `.ai-local/instructions/GIT-POLICY.md` proíbe `git push` por agentes; `origin/fix/release-stabilization` permanece em `dbe1539`.
> **Escopo:** somente leitura no GitHub/CI remoto; sem merge, deploy, Coolify de produção, OWS-SERVER-03, migrations ou alteração de PRs Dependabot #31–#36.

---

## 1. Verificação inicial

- `git fetch origin` confirmou HEAD local e `origin/fix/release-stabilization` em `dbe1539ceeded7f2dbe4a0c3121e82eb81dc1145`, árvore limpa.
- CI remota `51372207972` (HEAD `dbe1539`): `Integração e Concorrência SurrealDB v2.7.0 (rocksdb)`, `(memory)`, `Frontend Lint, Testes e Build`, `Gate A — Deployment Não-Root Docker-Native & Coolify` e `CodeRabbit` **SUCCESS**; job `Docs, Lint, Mypy e Testes de Segurança` **FAILURE** exclusivamente no passo `uv run --with pip-audit pip-audit`; `Gate Obrigatório de Aprovação` **FAILURE** por consequência (`docs-and-python=failure`, demais gates `success`).
- Revisão CodeRabbit `dbe1539`: achado arquitetural trivial confirmado — a prova pré-upgrade informava apenas `provedor` para o mapa histórico, sem distinguir leitura direta do KV OpenBao de fallback interno via ambiente ou arquivo.
- Log do CI `51372207972` confirma: `pillow 13.0.0 CVE-2026-137940`, `Fix Versions` vazio, exit `1`.
- Quatro threads antigas continuam marcadas não resolvidas no GitHub, porém referem-se a correções já incorporadas nos commits anteriores (`queue.py`, runbook CR37-04/05 e pré-verificação criptográfica CR37-05); nenhuma nova alteração nelas foi necessária nesta atividade.

## 2. Vulnerabilidade Pillow — investigação e bloqueio externo

### Validade e disponibilidade

- **PyPI JSON** (`https://pypi.org/pypi/pillow/json`) consultado em 2026-12-23: `latest = 13.0.0`; única versão da série 13 publicada é `13.0.0`; `13.1.0` ausente. Releases GitHub do projeto: última `13.0.0` (2026-10-16).
- **OSV / GitHub Advisory `GHSA-rr9w-vmjp-9cg9` / `CVE-2026-137940`:** confirmada vulnerabilidade real de overflow inteiro em `ImageMath` (`INT32_MIN / -1` e `INT32_MIN % -1`, CWE-190, crash/SIGFPE via TIFF malicioso). Faixa afetada OSV: `introduced: 0` até `last_affected: 13.0.0` (inclui `12.3.0` e anteriores). A correção upstream existe apenas em código/PR não publicado como release oficial; o advisory indica correção em `13.1.0`, ainda ausente do PyPI.
- **Dependência:** `pillow` é transitiva, fixada no lock em `13.0.0`; `content-core 2.3.0`, `pdfplumber 0.11.10` e `python-pptx 1.0.2` a declaram; `pyproject.toml` a mantém em `[tool.uv] constraint-dependencies` com piso `pillow>=13.0.0`. O código do BucketOWS não importa `PIL`/`ImageMath` diretamente; o uso é indireto na extração de documentos/imagens via `content-core`/parsers.
- **Conclusão:** não existe versão oficial publicada comprovadamente não afetada. Downgrade para `12.3.0` também é afetado pelo OSV; remover Pillow quebraria dependências declaradas de extração; usar commit Git não lançado ou wheel privado exigiria decisão explícita do mantenedor e revisão de cadeia de suprimentos. Nenhuma alteração em `pyproject.toml`/`uv.lock`, nenhum `--ignore-vuln`, nenhum relaxamento de gate ou exceção de auditoria foi aplicado. `uv run --with pip-audit pip-audit` permanece em **exit 1**.

### Alternativas para decisão do mantenedor

1. **Recomendada:** aguardar publicação oficial de `pillow>=13.1.0`; atualizar `uv.lock`/piso, executar `uv lock`, `uv run --with pip-audit pip-audit` (exit `0`) e revalidar imagens/extração.
2. **Backport corporativo autorizado:** decisão explícita do proprietário para construir wheel interna a partir do commit upstream corrigido, com hash/reprodutibilidade e revisão de supply chain; não implementado por não ser distribuição oficial e não ser possível comprovar pelo `pip-audit` padrão sem mudar o critério do gate.
3. **Aceitação de risco explícita e documentada pelo proprietário:** somente decisão humana fora do agente; não altera o resultado vermelho do gate atual e não deve ser confundida com correção.

## 3. Procedência das chaves na prova pré-upgrade

### Causa raiz

`resolve_origin()` devolvia apenas `"provedor validado"`, `"provedor"` ou `"ambiente legado"`. `SecretProvider.get_secret()` retornava somente o valor, perdendo a informação de fonte. Em OpenBao com `OPENBAO_ALLOW_ENV_FALLBACK=true`, uma chave histórica ausente do KV podia vir do ambiente ou de `_FILE` e ainda era rotulada como `provedor`, induzindo o operador a não saber se precisava transferir o valor ao KV estrito antes do upgrade.

### Correção implementada (`182fa2d`)

- `open_notebook/security/secrets.py`: adicionado `SecretProvider.get_secret_with_source(name, default)` com retorno `(valor, procedência_categórica)`; `DockerSecretsProvider` distingue `arquivo`, `ambiente`, `ausente` e `padrao`; `OpenBaoSecretProvider` distingue `openbao_kv`, `openbao_fallback_arquivo`, `openbao_fallback_ambiente`, `ausente` e `padrao`, mantendo `get_secret()` compatível e o comportamento fail-closed existente.
- `scripts/verify_crypto_upgrade.py`: `resolve_origin()` usa a procedência do provedor atual; para imagens antigas sem `get_secret_with_source` faz classificação segura por cache KV/arquivo/ambiente sem imprimir valores; `ausente`/`ambiente legado` são reportados corretamente. A saída imprime somente categoria, nunca chave, senha, token ou ciphertext.
- `docs/installation/secrets.md`: documentados os rótulos e a ação operacional correspondente (transferir fallback ao KV, não copiar valor obsoleto quando `openbao_kv`, transferir `ambiente legado`, etc.), mantendo a exigência de prova, leitura histórica e MFA antes da promoção.
- `tests/security/test_cr37_key_provenance.py`: regressões cobrindo provedor de ambiente/arquivo, OpenBao KV × fallback ambiente/arquivo × ausência/padrão, `resolve_origin` em imagem atual e legada com `KeyRing` sem `from_secret_provider`, e saída sem vazamento de segredos; a cobertura complementar de provedor legado independente sem `get_secret_with_source` foi adicionada em CR37-FINAL-08 (`test_resolve_origin_legacy_provider_without_source_api_classifies_sources`).
- `tests/security/test_cr37_preupgrade_recovery.py`: expectativa atualizada de `provedor` para `openbao_kv` no caso KV legado.

## 4. Validações locais (árvore funcional `182fa2d`)

| Validação | Resultado |
|---|---|
| Testes direcionados (`test_cr37_key_provenance.py`, `test_cr37_crypto_compatibility.py`, `test_cr37_preupgrade_recovery.py`) | **PASS** — `43 passed, 2 skipped` (`8,71s`; skips POSIX esperados no Windows) |
| Suíte de segurança completa (`tests/security/`) | **PASS** — `299 passed, 2 skipped, 1 warning` (`123,69s`) |
| Backend não-E2E/não-integração (`pytest tests --ignore=tests/e2e --ignore=tests/integration`) | **PASS** — `1113 passed, 2 skipped, 1 warning` (`165,73s`; skips POSIX esperados; o aviso é depreciação Pydantic de `surreal_commands`; a coleta direta na raiz fora de `tests/` encontra o arquivo histórico `.ai-local/cr37-04/baseline`, portanto usou-se `tests` explícito como nas execuções anteriores) |
| Ruff (escopo CI + `scripts/verify_crypto_upgrade.py` + novos testes) | **PASS** — `All checks passed!` |
| Mypy (escopo CI + script de prova) | **PASS** — `Success: no issues found in 76 source files` |
| `pip-audit` estrito | **BLOCKED (exit 1)** — `pillow 13.0.0 / CVE-2026-137940`, sem versão corrigida; não alterado/ignorado |
| Lockfile/`pyproject.toml` | **PASS** — `uv lock --check` OK; `git diff --exit-code -- pyproject.toml uv.lock` sem alterações |
| Docs/schema/YAML/Compose | **PASS** — `validate_docs.py` 53 documentos; `test_docs_integrity.py` 2 passed; `validate_compose.py` 16 Compose + 2 workflows; setup/Coolify schema `69+17` (reexecutados após o commit documental) |

## 5. Git, CI e encerramento

- Commit funcional local: `182fa2da6bd9c4c6146cdb421aa438f734fc2954` — `fix(security): distingue procedencia do historico criptografico no pre-upgrade`.
- Commit documental posterior contém este relatório, `CHANGELOG.md`, `docs/audits/RELEASE-STABILIZATION.md` e `.ai-local/status/STATUS.md`.
- `origin/fix/release-stabilization` permanece em `dbe1539`; nenhum push foi executado pelo agente (política `AGENTS.md` #7 / `GIT-POLICY.md`). O proprietário deve publicar manualmente quando decidir, ciente de que o gate remoto continuará vermelho por Pillow até a correção oficial:

```powershell
git status
git log --oneline origin/fix/release-stabilization..HEAD
git push origin fix/release-stabilization
```

- Estado dos checks remotos permanece o de `dbe1539`: Memory/RocksDB/Frontend/Gate A/CodeRabbit PASS; `Docs, Lint, Mypy e Testes de Segurança` FAIL por `pip-audit`; Gate Obrigatório FAIL por consequência.
- Riscos residuais: bloqueio externo Pillow (principal); OpenBao externo continua experimental/homologação manual; marcadores `upload_committed` P3 já documentados em CR37-06 sem alteração; nenhuma regressão de autenticação/MFA foi observada.
- **Veredito final: NÃO APTO PARA MERGE** enquanto `pillow 13.0.0 / CVE-2026-137940` não tiver correção oficial publicada e a auditoria estrita não passar. A pendência CodeRabbit de procedência está corrigida e coberta por regressões.
