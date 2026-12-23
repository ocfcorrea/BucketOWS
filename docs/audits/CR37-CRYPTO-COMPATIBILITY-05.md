# CR37-CRYPTO-COMPATIBILITY-05 — compatibilidade de chaves no upgrade

Data: 2026-12-23. Branch `fix/release-stabilization`, PR #37. Base e `main` remoto: `48ed2e639c64424bdefba9d8b7205fdbbde6b919`. HEAD inicial local e remoto: `0d5c6e25557804e85d3c2deab7309c9eadbbfcd2`, árvore limpa e sem divergência. Revisão CodeRabbit `6478835765`, consultada somente para leitura. CI remota `51324271962`: Memory, RocksDB, frontend e Gate A aprovados no HEAD inicial; gate de segurança e agregado reprovados devido ao Pillow.

## Veredito

**FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY.** A compatibilidade criptográfica foi comprovada com ciphertext real da versão anterior, inclusive autenticação MFA persistente pela API/runtime e CLI em SurrealDB 2.7.0 Memory/RocksDB. A validação obrigatória impede uma configuração incompatível antes de iniciar a autenticação, mantendo a política do provedor. Os gates funcionais aplicáveis passaram; a CVE do Pillow permanece como bloqueio externo à publicação, ao merge e à release.

## Causa raiz e reprodução

O comentário [5032199128](https://github.com/ocfcorrea/BucketOWS/pull/37#discussion_r5032199128) foi confirmado. O runtime da `main` chamava `KeyRing.from_env(active_secret=..., previous_raw=provider.get_secret(...))`. O método lia o ID do ambiente e, quando o provedor retornava `None` para chaves anteriores, também lia o material histórico do ambiente. A CR37-04 passou a substituir a ausência de valores pelo ID padrão `k1` e pela coleção vazia. A CLI compartilhava essa resolução, mas os dois consumidores podiam perder acesso ao ciphertext anterior.

Antes da alteração funcional, foi extraído o módulo `open_notebook/security/crypto.py` do commit real `48ed2e6` via `git show`. A implementação extraída executou o mesmo caminho de configuração da origem com `SECRET_PROVIDER=openbao`, provedor OpenBao real sobre `httpx.MockTransport`, segredo ativo no KV, fallback desativado e metadados/chave histórica sintéticos no ambiente. Produziu TOTP cifrado sob `k2` e sob a chave histórica `k0`, além do caso padrão `k1`. O anel da origem leu `k2` e `k0`; o HEAD inicial selecionou `k1` e falhou explicitamente com `Versão de chave desconhecida: k2` e `Versão de chave desconhecida: k0`. O fixture `tests/fixtures/cr37_legacy_crypto.json` registra o ciphertext efetivamente emitido pela revisão anterior, com segredos exclusivamente sintéticos. SHA-256 local do fixture: `117638aa7c1d79c7ff42df3d37856c2e300b1cb5f8ee9c3886b0083d4954b1de`. A regressão afeta disponibilidade e integridade da identidade criptográfica, sem demonstrar bypass MFA ou divulgação do TOTP.

## Correção delimitada

`KeyRing.from_secret_provider` permanece como ponto compartilhado entre API e CLI. O identificador do ambiente era usado pela implementação antiga: quando explicitado e incompatível com o identificador efetivo do provedor, a construção é recusada com `SecretConfigurationError`. Se o provedor tiver retornado ausência, a configuração personalizada deve ser alinhada previamente ao provedor. Quando o OpenBao estrito estiver selecionado, as chaves históricas legadas no ambiente devem estar disponíveis no KV com os mesmos IDs e bytes, inclusive espaços. O material histórico divergente não é adicionado ao anel por fallback inseguro. A validação compara mapas de chaves, não a representação JSON (diferenças de formatação equivalentes são aceitas).

O resolvedor ordinário continua aplicando a precedência implementada por `SecretProvider`. Para chaves anteriores no ambiente/arquivo e no OpenBao com fallback explicitamente habilitado, o valor obtido pelo provedor mantém a prioridade que já existia na `main`. ID explícito divergente continua sendo bloqueado, pois esse conflito poderia mudar a identidade anteriormente utilizada. Quando todas as fontes opcionais são ausentes ou vazias, permanece `k1` e coleção histórica vazia; IDs e mapas inválidos são recusados pelo parser existente. Não há alteração da configuração global de fallback, tipo de cifra, derivação de chave, formatos de envelope ou rotação. A validação compartilhada ocorre antes de inicializar PDP/serviço de autenticação; o runbook exige pré-verificação da identidade efetiva da origem e transferência protegida para o KV antes do upgrade, quando necessária. Para origem sem ID explícito, o identificador era `k1`; o procedimento exige compará-lo ao candidato mesmo se um ID personalizado for fornecido exclusivamente pelo novo provedor.

## Matriz de compatibilidade

| Configuração | Comportamento validado |
|---|---|
| Padrão sem ID e/ou valores opcionais vazios | `k1`, leitura do ciphertext `k1` anterior. |
| ID personalizado no ambiente | `k2`, leitura `k2` e histórico `k0`. |
| ID e chave histórica em `_FILE` | Leitura `k2`/`k0`, precedência de arquivo de históricos preservada. |
| ID e histórico no KV OpenBao | Leitura `k2`/`k0`, sem recorrer a segredos genéricos do ambiente. |
| ID legado apenas no ambiente, OpenBao estrito | Inicialização explicitamente bloqueada; após transferir ID para KV, mesma cifra legada é legível. |
| Histórico apenas no ambiente, OpenBao estrito | Inicialização bloqueada; após transferência exata ao KV, leitura de `k0` restaurada. |
| OpenBao com fallback explicitamente habilitado | Legado proveniente do ambiente ou `_FILE` continua legível pela política do provedor; KV presente prevalece sobre arquivo histórico divergente. |
| ID conflitante entre fontes | Falha explícita (inclui arquivo versus ambiente), sem escolher silenciosamente uma nova identidade. |
| Histórico faltando, vazio, conflitante ou inválido no KV estrito | Falha explícita se houver material histórico legado a preservar; sem expor valores. |
| JSON histórico semanticamente equivalente | Aceito preservando bytes exatos, inclusive espaços e símbolos. |
| MFA e CLI | Testes de login persistente em API/runtime e CLI com ciphertext de `k2` e `k0` gerado pela main; ausência de código continua recusada e ciphertext lido permanece inalterado. |

## Discussões CodeRabbit

| Origem | Classificação e evidência |
|---|---|
| 5032199128 | Confirmado, corrigido com guardas descritos e regressões de ciphertext legado. |
| 5032199117 | Confirmado: `RELEASE-STABILIZATION.md` tinha referências vigentes contraditórias à CR37-03 (linhas 5, 107, 113 e 200 do HEAD inicial). Atualizado para este fechamento, preservando os vereditos históricos e esclarecendo a recusa de `resume-upload` para terminal. |
| 5027145421 | Já corrigido pelo CR37-04 (`c7d93a5`): `queue.py` recusa criar uma geração por `resume-upload` após sucessor terminal e encaminha à recuperação autenticada. Testes de gerações/histórico e replay da CR37-04. |
| 5031568255 | Já corrigido pelo CR37-04: `BACKUP-RESTORE.md`, fase C, invocação completa por módulo e `--version-id` aprovado. |
| 5031568283 | Já corrigido pelo CR37-04 (`c7d93a5`): criação histórica sob guarda distribuída, fencing e confirmação transacional de sucessores; rota genérica não cria geração. Regressões determinísticas de criação concorrente e cancelamento (relatório CR37-04). |
| Achado arquitetural trivial `upload_committed` | Confirmado como P3, dívida técnica não bloqueante. `_release_upload_lease` é best-effort, e `reconcile_abandoned_upload_reservations` seleciona `upload_reserved`; um marcador `upload_committed` pode ficar persistido após perda de resposta ou falha de liberação. Versões/referências já confirmadas permanecem válidas. Não foi demonstrada perda física, corrupção ou exposição. Nenhuma alteração no Vault ou no worker nesta atividade. |

As cinco discussões constavam abertas na consulta do HEAD inicial. O mantenedor pode usar as evidências para resolução manual; nenhuma discussão ou PR foi alterada pelo agente.

## Dependência externa

Em 2026-12-23 o [advisory do mantenedor](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) indica correção da CVE-2026-137940 em 13.1.0. A API do [PyPI](https://pypi.org/pypi/pillow/json) informa versão 13.0.0 e ausência da release 13.1.0. O `pip-audit` local confirmou Pillow 13.0.0 com a mesma CVE e sem versão corrigida (exit 1); o log do job de segurança da CI remota confirma a mesma falha. O lockfile permanece intacto, bem como a auditoria original.

## Evidências finais

O primeiro ciclo de regressões direcionadas retornou 31 aprovados (5,07 s), e a primeira suíte de segurança terminou com 275 aprovados (122,47 s, 1 warning Pydantic). O backend completo inicialmente foi interrompido na coleta (89 erros, exit 2, 15,89 s): o diretório de reprodução da CR37-04 arquivado em `.ai-local/cr37-04/baseline/tests` era descoberto junto com os testes do candidato, produzindo `import file mismatch`. Nenhum teste do candidato foi excluído para contornar a falha; a reexecução usa explicitamente `tests/`, que contém todos os testes versionados do projeto, com as mesmas exclusões de E2E e integração da CI. A primeira execução de Ruff apontou dois imports fora de ordem, corrigidos antes da validação final; o escopo oficial passou após isso.

| Comando | Resultado |
|---|---|
| `uv run pytest tests/security/test_cr37_crypto_compatibility.py -q` | 25 passed, 3,80 s, exit 0. Inclui os cenários adicionais de precedência e fallback. |
| Segurança completa `uv run pytest tests/security -q` | 281 passed, 1 warning Pydantic, 125,30 s, exit 0. |
| Backend completo `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -q` | 1095 passed, 1 warning Pydantic, 170,61 s, exit 0. |
| Ruff, escopo oficial da CI + integração alterada | PASS, exit 0. |
| Mypy, escopo oficial da CI | PASS, 75 arquivos, exit 0. |
| SurrealDB Memory 2.7.0 Docker Desktop, bootstrap/migrations até schema 40 | 21 passed, 24 deselected, 56,45 s, 6 warnings, exit 0. |
| SurrealDB RocksDB 2.7.0 Docker Desktop, bootstrap/migrations até schema 40 | 21 passed, 24 deselected, 57,26 s, 6 warnings, exit 0. A primeira sondagem `isready` antes do serviço estar disponível falhou e a seguinte confirmou prontidão. |
| `uv run python scripts/validate_docs.py`; `uv run pytest tests/test_docs_integrity.py -q` | 53 docs validados, 2 passed, exit 0. |
| `uv run python scripts/validate_compose.py`; `uv run python scripts/setup/cli.py validate`; `uv run python scripts/coolify/validate.py` | 16 Compose e 2 workflows, 69+17 variáveis canônicas, exit 0. |
| `BUCKETOWS_RUN_DEPLOY_RELEASE_GATE=1 uv run pytest tests/e2e/test_coolify_release_gate_nonroot.py -v` | Gate A 2 passed, 1 skipped (Gate B opt-in), 54,80 s, exit 0. |
| `uv run --with pip-audit pip-audit` | BLOCKED_EXTERNAL_DEPENDENCY, exit 1. |

As integrações selecionaram `queue_recovery`, `cli_authenticates`, `runtime_and_cli`, `auth_bootstrap`, `cli_resume`, `restore_pending_historical_outbox` e `historical_exhausted_upload_recovery` nas suítes `test_cr37_remediation_03_integration.py`, `test_final_01_security_integration.py`, `test_release_operational_closure_integration.py` e `test_release_stabilization.py`. O OpenBao foi simulado no transporte HTTP, com o provedor real; SurrealDB e login/MFA foram executados de verdade. Os seis avisos PyOTP em cada engine referem-se somente ao tamanho de 80 bits do TOTP sintético preservado do fixture; não se alterou a geração de segredos do produto.

Não foram repetidos os testes de stress, a suíte geral de integração dos componentes não alterados, o frontend ou o E2E completo de restore/Coolify. Última evidência local válida: CR37-FINAL-CLOSURE-04, HEAD `0d5c6e2` (90 integrações por engine, quatro stress em cada, E2E completo 1 passed em 332,63 s, frontend 724 passed e Compose config 16/16). CI remota correspondente `51324271962` também aprovou integração nos dois motores, frontend e Gate A. A CR37-05 reexecutou o Gate A pela construção da imagem API e o fluxo de configuração e autenticação persistente por ser afetado. Gate B é manual, fora da política obrigatória da CI. Nenhuma mudança em Compose, frontend, fila, Vault ou mecanismos transacionais justifica repetir suas baterias exclusivas nesta correção pontual.

Logs locais em `.ai-local/cr37-05/`, ignorados pelo Git.

## Encerramento e escopo

Riscos residuais e pré-condições operacionais:

- **P3, não bloqueante:** possibilidade de acúmulo de `upload_committed`, registrada na matriz; nenhuma alteração de integridade ou autorização foi comprovada.
- **Configuração de upgrade:** é obrigatória a comparação da identidade efetiva da origem com a do candidato e a transferência das chaves legadas para o KV estrito quando necessário. O Compose canônico injeta `k1` quando o ID não é informado, tornando explícito o conflito com uma configuração de provedor divergente. Em outros ambientes com variáveis ausentes, a pré-verificação exige informar a identidade efetiva anterior. Não avance diante de divergência.
- **OpenBao:** os testes usam o provedor real com transporte HTTP simulado e dados sintéticos; a homologação da instalação OpenBao externa e sua topologia de rede permanece fora desta correção, conforme `docs/installation/secrets.md`.
- **Bloqueio externo:** a integração e publicação da release permanecem impedidas pelo Pillow sem correção oficial disponível.

HEAD funcional final `ee736843e9fdf6ac4ebf279513f435e9c89cb7c1` (`fix(crypto): preserva identidade e chaves legadas no upgrade`). Diff funcional: 3 arquivos de produção, +41/-10; 3 arquivos de testes e fixture, +328/-0. Commit documental de fechamento contém este relatório, runbook, changelog e correções das referências; seu SHA é registrado externamente ao conteúdo auto-referente, no status local e na entrega final.

Sem acesso a OWS-SERVER-03, bases, secrets ou Coolify de produção. Sem push, merge, deploy, mudanças de PR/issues ou migrations. Fila, Vault, fencing, restore e cache JWT permanecem sem mudanças nesta atividade. A mudança na CLI de manutenção restringe-se à resolução criptográfica e à validação antes de iniciar os serviços de autenticação. Foram removidos os containers exclusivos `cr37-05-memory` e `cr37-05-rocks` após a execução. A publicação manual para integração continua bloqueada até haver distribuição oficial corrigida do Pillow, atualização mínima e nova auditoria estrita aprovada. A validação funcional não autoriza implantação em produção.

Diff documental: 5 arquivos, +137/-5 linhas. Diff acumulado: 11 arquivos, +506/-15 linhas. Branch final `fix/release-stabilization`, 2 commits locais sobre o HEAD remoto de referência, com árvore de trabalho verificada após o commit documental.
