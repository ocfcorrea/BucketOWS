# RELEASE-FINAL-CLOSURE-01 — Encerramento Controlado da Release (PR #37)

- **Data:** 2026-12-30
- **Repositório:** `https://github.com/ocfcorrea/BucketOWS`
- **Pull Request:** `#37` (`fix/release-stabilization` -> `main`)
- **Base (`origin/main`):** `48ed2e639c64424bdefba9d8b7205fdbbde6b919`
- **HEAD inicial / remoto de referência:** `aaaa46745f6ea0b9225886a39c4658ae48fae3c8` (`CR37-FINAL-18`)
- **Commit executável / dependências validado:** `8065aba30bf31be05d37b4a9ae31287993c2d616` (`305fd2cc3ed5e18a4fbe0a9bde05c266d920758f` + `8065aba30bf31be05d37b4a9ae31287993c2d616`)
- **Schema SurrealDB:** `40` (`0` alterações em migrations)
- **SurrealDB validado:** `v2.7.0` (`memory` e `rocksdb`)
- **Veredito:** **`BLOCKED_EXTERNAL_DEPENDENCY`**

---

## 1. Resumo Executivo

A etapa `RELEASE-FINAL-CLOSURE-01` validou integralmente os `3` apontamentos atuais do CodeRabbit na PR `#37` (revisão de `2026-12-30T06:09:25Z`), aplicou correções pontuais para os `3` itens confirmados como `VALID`, remediou as vulnerabilidades de dependências npm (`js-yaml` e `minimatch`) preservando `docutils@0.23.1` e `semver@6.3.2`/`7.8.6`, e executou a matriz completa de testes e gates de segurança sobre o commit `8065aba3`.

Nenhuma pendência técnica interna remanesce em aberto. A publicação da release permanece bloqueada **exclusivamente** pela vulnerabilidade externa `pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`), que ainda não possui versão corrigida publicada na PyPI (`latest = 13.0.0`), mantendo `pip-audit` em container Linux com `exit 1` sob a política estrita do repositório (sem `--ignore-vuln` ou bypass de auditoria).

---

## 2. Bloqueadores Corrigidos e Segurança de Dependências

### 2.1. Apontamentos atuais do CodeRabbit na PR `#37`

Do total de `63` threads da PR `#37`, `51` já estavam resolvidas e `12` permaneciam abertas na leitura inicial (`9` `outdated=true` pré-existentes já tratadas em relatórios anteriores e `3` atuais com `outdated=false` em `2026-12-30T06:09:25Z`):

| Thread ID | Arquivo / Linha | Classificação | Causa e correção implementada (`8065aba3`) |
|---|---|---|---|
| `5094909864` | [admin_router.py](../../api/v1/admin_router.py) (`2597`) | `VALID` -> `FIXED` | O limite externo de `/internal/backup/renew` (`coord_timeout * 2.0`, `10,0 s` no padrão) não comportava conexão fria + `authenticate` + `use` + leitura inicial + `UPDATE` + releitura de confirmação (`state_store.py`). Redimensionado para `max(0.2, coord_timeout * 6.0 + 0.5)` (`30,5 s` com `coord_timeout=5.0 s`), mantendo o pior caso de `/renew` com drenagem em `5 + 30,5 + 10,5 = 46,0 s < 55 s` (`BACKUP_HTTP_MAX_TIME_SECONDS`). Regressões: `_slow_renew` determinístico com `threading.Event` em [test_cr37_final_16.py](../../tests/security/test_cr37_final_16.py) (`outer_timeout=3.5 s`) e `test_f18_04_backup_quiesce_renew_cold_connect_multi_rpc_succeeds_without_premature_503` em [test_cr37_final_18.py](../../tests/security/test_cr37_final_18.py) (`5 * 0,28 s = 1,40 s -> 200 OK`). |
| `5094909870` | [CR37-FINAL-17.md](./CR37-FINAL-17.md) (`142`) | `VALID` -> `FIXED` | Retificada a fórmula de dimensionamento operacional para `BACKUP_HTTP_MAX_TIME_SECONDS > max(orçamento_/quiesce, orçamento_/renew) + margem`, contemplando explicitamente `/renew` com `_curl_renew_drain` (`BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS + 0.5`, total `46,0 s` no padrão) além de `/quiesce` (`47,5 s`). |
| `5094909876` | [test_cr37_final_18_integration.py](../../tests/integration/test_cr37_final_18_integration.py) (`416`) | `VALID` -> `FIXED` | Em `_SurrealAuditDelayProxy`, substituída a espera fixa `await asyncio.sleep(0.2)` por sincronização determinística: o proxy agora sinaliza `tx_response_received` e captura `tx_response_payload` imediatamente após `upstream.recv()`, e `_run_late` aguarda `tx_response_received` e valida `BACKUP_AUDIT_ABORTED` antes de consultar o banco. |

### 2.2. Segurança de Dependências (`frontend/` e backend Python)

- **`js-yaml` e `minimatch` (commit `305fd2cc` em [package-lock.json](../../frontend/package-lock.json), `11+/11-`):**
  - `js-yaml`: `4.3.2 -> 4.3.3` (corrige `GHSA-2xrw-5p2q-h55j`, severidade `high`, CVSS `7.5`).
  - `minimatch`: `11.0.13 -> 11.0.31` em `node_modules/@typescript-eslint/typescript-estree/node_modules/minimatch` (junto com `@isaacs/nonrecursive-glob-match` `1.1.0 -> 1.1.14`, mantendo `minimatch@3.1.5` no nível raiz; corrige `CVE-2026-162207` / `GHSA-p9q2-3w37-w9wr`, severidade `moderate`, CVSS `5.9`, alerta Dependabot `#38` e PR `#39`).
  - **`semver` e `docutils` preservados:** confirmados `semver@6.3.2` (subdependências Babel/ESLint), `semver@7.8.6` (nível raiz em [package-lock.json](../../frontend/package-lock.json)) e `docutils==0.23.1` em [uv.lock](../../uv.lock) e nas auditorias `--no-dev`/`--all-extras`.
- **`pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9` — bloqueador externo):**
  - Consulta direta à PyPI confirmou `latest = 13.0.0` (`VERS_12_PLUS = ['12.0.0', '12.1.0', '12.1.1', '12.2.0', '12.3.0', '13.0.0']`), sem pacote corrigido disponível.
  - Executado `pip-audit` em container Linux (`python:3.12-slim`): `--no-dev` (`187` dependências) retornou `exit 1` e `--all-extras` (`206` dependências) retornou `exit 1`, ambos reportando exclusivamente `pillow 13.0.0 / CVE-2026-137940` (`fix_versions: []`). Mantido sem supressão ou contorno (`--ignore-vuln` proibido).

---

## 3. Resultado dos Gates (sobre `8065aba3`)

| Gate / Verificação | Escopo e Condições | Resultado | Exit Code |
|---|---|---|---|
| Integridade Git & Lockfile | Zero arquivos de agentes rastreados (`git ls-files`), zero diff em `migrations/`, `uv lock --check` (`243` pacotes) | `PASS` | `0` |
| Documentação & Schemas | `validate_docs.py --strict` (`53` docs), `validate_compose.py --strict` (`16+2`), `scripts.setup.cli validate` (`69+17`), `scripts.coolify.validate` (`69+17`), `16/16 docker compose config --quiet`, `bash -n scripts/backup` | `PASS` | `0` |
| Qualidade estática Python | `ruff check` e `mypy` (`75` arquivos-fonte CI) | `PASS` | `0` |
| Revisão local CodeRabbit CLI | `coderabbit review --agent --fresh --base-commit aaaa46745f6ea0b9225886a39c4658ae48fae3c8` (`6` arquivos, `1m31s`) | `review_completed` (`0` findings) | `0` |
| Frontend (`frontend/`) | `npm audit` (`958` deps), `npx tsc --noEmit`, `npm run lint` (`0` errors, `81` warnings), `npm run test` (`60` arquivos / `726 passed` em `32,06s`), `npm run build` (`32/32` rotas) | `PASS` (`0` vulnerabilidades npm) | `0` |
| Backend unitário + segurança (host Windows) | `pytest tests --ignore=tests/e2e --ignore=tests/integration -v -rs` (`257,02s`; subset `tests/security/`: `355 passed, 2 skipped`) | `1169 passed, 2 skipped, 1 warning` *(skips POSIX Linux-only em `test_cr37_preupgrade_recovery.py`)* | `0` |
| Segurança POSIX em container Linux real | `bkt-gate-b8e2da-bucketows-api:latest` (`--user 0:0`, `test_cr37_final_18.py`, `test_cr37_final_17.py`, `test_cr37_final_16.py`, `test_cr37_preupgrade_recovery.py`, `40,71s`) | `32 passed, 0 skipped, 1 warning` | `0` |
| Integração SurrealDB `v2.7.0` (`memory`) | `bootstrap` + `migrate` `0->40` + `pytest tests/integration/ -v -rs` (`BUCKETOWS_REQUIRE_INTEGRATION=1`, `BUCKETOWS_RUN_STRESS=1`, `675,15s`) | `128 passed, 0 failed, 0 skipped, 7 warnings` | `0` |
| Integração SurrealDB `v2.7.0` (`rocksdb`) | `bootstrap` + `migrate` `0->40` + `pytest tests/integration/ -v -rs` (`BUCKETOWS_REQUIRE_INTEGRATION=1`, `BUCKETOWS_RUN_STRESS=1`, `626,36s`) | `128 passed, 7 warnings` | `0` |
| Gate A Docker Compose / non-root | `BUCKETOWS_RUN_DEPLOY_RELEASE_GATE=1 pytest tests/e2e/test_coolify_release_gate_nonroot.py -v -rs` (`56,19s`) | `2 passed, 1 skipped` *(Gate B opt-in)* | `0` |
| Coolify E2E (`release_002_to_008`) | `BUCKETOWS_RUN_COOLIFY_E2E=1 pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -v -rs` (`380,76s`), `0` resíduos Docker | `1 passed, 2 deselected` | `0` |
| Auditoria Python `pip-audit` (Linux) | `python:3.12-slim`, `--no-dev` (`187` deps) e `--all-extras` (`206` deps) | `FAIL` exclusivo: `pillow 13.0.0 / CVE-2026-137940` (`fix_versions: []`) | `1` |
| Snyk CLI | Frontend OSS: `1` (`SNYK-JS-AXIOS-24427179` medium, `fixedIn: []`); Python OSS: `10` únicos externos (`docutils` limpo); Snyk Code: `464` total (`1 error`, `3 warning`, `460 note`, `0` novos erros/avisos nos arquivos alterados) | Informativo / sem bloqueio novo introduzido | N/A |
| Ferramentas ausentes / excluídas | `Semgrep` indisponível no ambiente local; `SonarQube` removido/proibido por política em `AGENTS.md` | Não executadas *(sem aprovação presumida)* | N/A |

---

## 4. Riscos Residuais e Backlog

1. **Bloqueio externo único de release — `pillow 13.0.0` (`CVE-2026-137940`):**
   - Dependabot alert `#37` em `main`, Issue `#38`. Aguardar publicação oficial na PyPI (`>= 13.1.0` ou versão equivalente corrigida), atualizar `pillow` em [pyproject.toml](../../pyproject.toml)/[uv.lock](../../uv.lock) e reexecutar `pip-audit` e os testes impactados.
2. **Reconciliação remota pós-push manual na PR `#37`, PR `#39` e PR `#36`:**
   - As `12` threads ainda abertas na PR `#37` (`9` `outdated=true` pré-existentes e `3` corrigidas em `8065aba3`: `5094909864`, `5094909870`, `5094909876`) aguardam push manual do mantenedor e confirmação/resolução na interface do GitHub.
   - PR `#39` (`minimatch 11.0.13 -> 11.0.31`) teve a atualização incorporada em `305fd2cc` ([package-lock.json](../../frontend/package-lock.json)); alerta Dependabot `#38` será encerrado após integração à `main`.
   - PR `#36` (`docutils 0.22.4 -> 0.23.1`) permanece aberta apontando para `main`, já superada em [uv.lock](../../uv.lock) (`docutils == 0.23.1`).
3. **Itens Snyk não bloqueantes e débitos operacionais conhecidos:**
   - Frontend: `SNYK-JS-AXIOS-24427179` (`axios 1.22.0`, `medium`, `fixedIn: []` no Snyk, já mitigado por allowlist `assertSafeApiRequestUrl`).
   - Backend Python OSS (`10` achados externos): `9` sem `fixedIn` (`httpx 0.28.1`, `pdfminer.six 20260107`, `loguru 0.7.3`, `langgraph 1.2.20`, `pillow 13.0.0`) e `1` adiado por salto major (`fastmcp-slim 3.4.11 -> 4.2.8`, `low`).
   - Snyk Code baseline fora do diff desta etapa: `1 error` (`python/PT` em `api/v1/library_router.py`, já protegido por `_ensure_confined_original_path`) e `3 warnings` (`NoHardcodedPasswords` em rótulos de UI/validação em `frontend/src/components/auth/LoginForm.tsx` e `api/validation_errors.py`).
   - Dimensionamento operacional de backup: ao aumentar `SURREAL_BACKUP_COORD_TIMEOUT_SECONDS` ou `BACKUP_INFLIGHT_QUERY_TIMEOUT_SECONDS`, ajustar `BACKUP_HTTP_MAX_TIME_SECONDS > max(orçamento_/quiesce, orçamento_/renew) + margem` (`47,5 s` e `46,0 s` no padrão vs. `55 s`).
   - Gate B completo de `14` serviços standalone (`BUCKETOWS_RUN_PRODUCTION_COMPOSE_E2E=1`) permanece execução manual opt-in.

---

## 5. Veredito Final

**`BLOCKED_EXTERNAL_DEPENDENCY`** *(0 bloqueadores técnicos internos remanescentes; único impedimento externo à release permanece `pillow 13.0.0 / CVE-2026-137940` sem versão corrigida na PyPI).*
