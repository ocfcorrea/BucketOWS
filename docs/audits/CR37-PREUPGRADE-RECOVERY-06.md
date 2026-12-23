# CR37-PREUPGRADE-RECOVERY-06 — prova de compatibilidade e resultado de uploads

Data: 2026-12-23. Branch `fix/release-stabilization`, PR #37, base e `main` remoto `48ed2e639c64424bdefba9d8b7205fdbbde6b919`. HEAD inicial local/remoto `ba40e19d9dc88f9b8f4fe3506ff6fc051e1a60e1`, árvore limpa. Revisão de referência `6481014088` e CI `51353451779` consultadas somente para leitura: Memory, RocksDB, frontend e Gate A aprovados no HEAD inicial; gate de segurança e gate agregado falharam por Pillow.

## Veredito

**FUNCTIONAL_PASS / BLOCKED_EXTERNAL_DEPENDENCY.** As validações funcionais obrigatórias do escopo foram concluídas com aprovação. O gate de publicação permanece bloqueado pelo resultado da auditoria de dependências (Pillow, CVE-2026-137940, exit 1). O encerramento é local e não autoriza integração, merge, deploy ou promoção da release.

## Achados e causas fundamentais

| Origem | Situação e evidência |
|---|---|
| [5033865118](https://github.com/ocfcorrea/BucketOWS/pull/37#discussion_r5033865118) | **Confirmado.** O preflight documental comparava apenas `active_key_id`. Mesmo ID não implica mesmo material AES-GCM e tampouco a presença das chaves históricas. Com o módulo criptográfico extraído da `main` (`48ed2e6`) e secrets sintéticos, a checagem antiga aprovou material ativo divergente, chave histórica ausente e material histórico divergente. Em cada caso a descriptografia da cifra da origem falhou na chave correspondente. A origem utilizava chave histórica fornecida exclusivamente pelo KV OpenBao. |
| Arquitetura, OpenBao estrito | **Confirmado.** A origem antiga preferia `provider.get_secret(PREVIOUS)` quando diferente de `None`, inclusive mapa vazio. A variável de ambiente obsoleta não integrava o anel, mas o guard da CR37-05 recusava o candidato estrito com essa configuração divergente. A reprodução mostrou o anel efetivo `k2` e `k0` no KV e a rejeição pelo guard do HEAD inicial diante de uma chave de ambiente ignorada. O guard permanece fail-closed; o procedimento saneia apenas a configuração candidata, após comprovar a precedência e comparar o anel integral. |
| Arquitetura, commit tardio do upload | **Confirmado.** `_inspect_persisted_upload_state` observava ausência antes da compensação. Se a tentativa tardia confirmasse, `_rollback_file_reservation` recusava reverter a referência, mas a exceção permanecia `absent`; o HTTP 503 informava `recovery_required=false`. A falha de comunicação durante a compensação produzia o mesmo falso estado. Em Memory e RocksDB reais, as quatro novas regressões do HEAD inicial falharam (4 failed em 20,81 s e 21,11 s, respectivamente), cobrindo criação e append com commit tardio ou compensação indisponível. Injeção controlada guardou o SQL/parâmetros/lease originais, devolveu timeout e executou a transação real por conexão independente após a leitura inicial. A compensação então encontrou a versão e recusou sua reversão. |
| Ajustes documentais da revisão | **Confirmados.** O runbook não explicitava a execução na candidata isolada, nem o caráter bloqueante da leitura de dados e teste MFA. Ordem e gate foram tornados explícitos. |
| 5027145421, 5031568255, 5031568283 | **Já corrigidos** pela CR37-04. `resume-upload` recusa criação a partir de terminal, comando completo com versão consta do runbook e geração é cercada pela autoridade transacional existente. Provas determinísticas e testes constam em `CR37-FINAL-CLOSURE-04.md`. Nenhuma mudança na fila ou restore nesta atividade. |
| Marcadores `upload_committed` | **P3 documentado, não bloqueante.** Falha de liberação pode acumular metadados de commits válidos. Nenhuma alteração nesse mecanismo. |

## Prova criptográfica pré-upgrade

O script `scripts/verify_crypto_upgrade.py`, montado somente para leitura nas duas imagens isoladas, utiliza a implementação do `KeyRing` e `SecretCipher` da imagem em execução. Para imagem sem `from_secret_provider`, aplica `KeyRing.from_env(active_secret=..., previous_raw=provider.get_secret(...))`, reproduzindo o runtime antigo e sua precedência real. Informa somente a fonte efetiva do mapa histórico (`provedor` ou `ambiente legado`); isso permite distinguir uma variável obsoleta do material que realmente precisa ser preservado. A configuração original permanece intacta, e a remoção de uma variável obsoleta limita-se à candidata depois da identificação da origem.

Gera uma cifra AES-GCM de desafio aleatório por chave efetiva, com contexto específico do run e do ID, usando o mesmo mecanismo de criptografia do BucketOWS. A candidata resolve seu anel pela configuração normal do provedor, com o guard da CR37-05, e exige ID ativo idêntico, conjunto de IDs exatamente igual (inclusive históricos), envelope correspondente a cada chave e descriptografia autenticada de cada desafio. Material ativo divergente, histórico ausente, material histórico divergente, ID ativo divergente, mapa extra e prova incompleta são recusados. Não há exportação de chaves, fingerprints determinísticos, recifragem nem rotação. A prova contém apenas desafios aleatórios e ciphertexts de teste. Ela é um artefato sensível e local, criado exclusivamente em diretório POSIX 0700, arquivo 0600, sem links simbólicos, sobrescrita ou leitura por outro UID; o arquivo regular é consumido antes da verificação, e o procedimento prevê limpeza mesmo em falha. O comando apenas imprime sucesso ou erro sanitizado. As imagens são executadas sem entrypoint de produção ou migrations.

| Cenário | Resultado exigido |
|---|---|
| Mesmo ID ativo e todas as chaves equivalentes | Aprovação da prova criptográfica. |
| Material ativo diferente, ID idêntico | Recusa na descriptografia autenticada. |
| Chave histórica ausente ou adicional | Recusa por conjunto divergente. |
| Material histórico divergente | Recusa na descriptografia autenticada. |
| ID ativo diferente | Recusa antes de descriptografar. |
| Origem antiga com KV histórico prioritário e ambiente obsoleto | Prova representa apenas o KV efetivo; candidato saneado, sem a variável ignorada, é aprovado; cópia indevida do mapa obsoleto é recusada. |
| Origem antiga com KV sem histórico e fallback legado no ambiente | Prova contém as chaves efetivamente usadas; candidato estrito sem transferência é recusado; transferência exata ao KV permite aprovação. |
| Prova modificada, reutilizada ou com permissões inadequadas | Recusa. |

O teste em Docker Desktop montou o módulo `crypto.py` real extraído da `main` (`48ed2e6`) numa imagem de teste local, e o módulo atual no segundo container, ambos em rede desativada, UID 10001, com dados sintéticos. A prova foi gravada em volume exclusivo, modo 0600 confirmado, validada e consumida. Compatível: exit 0. Material ativo errado, material histórico errado e histórico ausente: exit 1. Tentativa de reutilização em cada caso: exit 1. O volume temporário foi removido. Os testes do provedor OpenBao usam a classe de produção sobre transporte HTTP simulado, sem conexão a cofre real.

O runbook exige, antes da promoção, executar a prova na candidata isolada, comprovar leitura dos dados históricos de uma cópia protegida da origem e login MFA (aplicação e CLI). Qualquer falha bloqueia a troca da imagem ou migrations de produção. OpenBao permanece experimental; sua topologia e política de fallback/TLS não foram modificadas.

## Resultado final de persistência do upload

A ausência inicial é provisória. Após tentativa de compensação sob a guarda existente, a leitura é repetida. Se a versão for encontrada, o resultado é `present`, sem decrementar a referência, e a API fornece a recuperação do processamento. Se a compensação for confirmada e a segunda leitura confirmar ausência, o lease foi consumido na transação existente e o resultado é `absent`. Se não houver confirmação de compensação ou a nova leitura for desconhecida, o resultado é `unknown`, mantendo a proteção remanescente. As exceções de domínio permanecem nos casos de rollback e ausência confirmados. Fora da ausência confirmada, o HTTP 503 preserva os identificadores e comando de recuperação, sem `Retry-After` que induza o reenvio do upload; estado indeterminado inclui orientação explícita de verificar antes de retomar ou reenviar. Nenhum SQL de persistência/compensação, estado de lease, worker ou protocolo de fila foi alterado.

As regressões utilizam as transações existentes em banco real, para novo documento e append. Validam `ref_count`, elegibilidade e bytes físicos, versão/identidade do comando de retomada, compensação recusada quando a versão existe, falha de comunicação antes ou depois da compensação, e recusa da tentativa original quando o lease já foi consumido. O teste anterior `test_cr37_01_vault_post_commit_read_retry_exhaustion_rollback_and_file_create` mantém a cobertura de commit anterior à leitura, resposta perdida, resposta indeterminada persistente, ausência confirmada, limpeza e rollback de domínio. O novo teste acrescenta o interleaving que faltava e preserva a capacidade de admitir o processamento de forma idempotente, sem repassar alterações na fila.

## Dependência externa

Consulta ao [advisory oficial do mantenedor](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) e ao JSON do [PyPI](https://pypi.org/pypi/pillow/json) em 2026-12-23 confirmou versão 13.0.0 (13.1.0 indicada como corrigida, mas ainda ausente na distribuição oficial). CI remota `51353451779` reportou `pillow 13.0.0 CVE-2026-137940`, exit 1. Nenhuma mudança no lockfile ou exceção de auditoria.

## Validações

Recuperadas as execuções concluídas e seus exit codes. As últimas alterações nos arquivos funcionais e de teste ocorreram em 23/12, entre 11h46 e 11h47 (horário local), antes da conclusão das suítes de backend (11h50), Memory/RocksDB (11h52), E2E Coolify (11h55) e segurança isolada (12h05). Os logs de integração registram as seis regressões finais de upload (criação e append em três cenários), todas aprovadas. Os hashes SHA-256 dos dois arquivos funcionais dentro da imagem de API do E2E Coolify foram comparados com os respectivos arquivos locais, com correspondência byte a byte; a mesma correspondência foi confirmada para o módulo Vault na imagem do worker. A prova em Docker foi repetida com o script final montado somente para leitura. Todos os testes de aplicação foram encerrados; apenas os documentos de encerramento foram atualizados após as execuções finais.

| Validação e comando | Resultado |
|---|---|
| `uv run pytest tests/security/test_cr37_preupgrade_recovery.py tests/security/test_cr37_crypto_compatibility.py tests/security/test_cr37_remediation_03.py -q` | 46 passed, 2 skipped (proteções POSIX no host Windows), 8,16 s, exit 0; execução direcionada anterior ao último incremento de regressões HTTP. |
| Prova criptográfica em Docker Desktop, origem com módulo `48ed2e6` e candidata com módulo atual | Compatível exit 0; três configurações divergentes exit 1; todos os artefatos consumidos e reutilização recusada (exit 1). Modo 0600 confirmado; teste Linux adicional de exclusividade, links e permissões de arquivo/diretório, exit 0. Os dois casos POSIX foram assim exercitados no ambiente Linux. Reexecução com o script final, registro `docker-proof-recheck.log`, exit 0. A primeira tentativa de rechecagem foi interrompida por erro de aspas no comando de inspeção do modo do arquivo no shell Windows (exit 1); o comando de teste foi corrigido, sem alteração no código. |
| `uv run ruff check` (escopo CI, script e testes alterados) | PASS, exit 0; primeiras verificações identificaram erros de sintaxe/importação de testes, corrigidos antes da bateria final. |
| `uv run python -m mypy` (escopo CI e script de prova) | PASS, 76 arquivos, exit 0; primeiro typecheck do script apontou atributos POSIX ausentes nos stubs Windows; corrigido antes da execução final. |
| `uv run pytest tests --ignore=tests/e2e --ignore=tests/integration -q` | 1104 passed, 2 skipped (POSIX), 1 warning de Pydantic em dependência, 192,73 s, exit 0. |
| `uv run pytest tests/security -q`, primeira bateria completa | 289 passed, 1 failed, 2 skipped (POSIX), 1 warning de Pydantic, 144,50 s, exit 1. O teste `test_final02_readiness_singleflight_coalesces_concurrent_checks` observou duas execuções em vez de uma sob execução simultânea das suítes e builds. O mecanismo de readiness não foi alterado. O mesmo teste passou no backend completo. Rechecagem direcionada isolada: 1 passed, 7 deselected, 1,25 s, exit 0. |
| `uv run pytest tests/security -q`, reexecução isolada | 290 passed, 2 skipped (POSIX), 1 warning de Pydantic, 122,11 s, exit 0. Nenhuma falha reproduzida. |
| `uv run pytest tests/integration -v`, SurrealDB 2.7.0 Memory | 94 passed, 4 skips de stress opt-in, 6 warnings PyOTP do fixture sintético histórico, 298,73 s, exit 0. |
| `uv run pytest tests/integration -v`, SurrealDB 2.7.0 RocksDB | 94 passed, 4 skips de stress opt-in, 6 warnings PyOTP do fixture sintético histórico, 308,63 s, exit 0. |
| `BUCKETOWS_RUN_DEPLOY_RELEASE_GATE=1 uv run pytest tests/e2e/test_coolify_release_gate_nonroot.py -v` | Gate A 2 passed, 1 skipped (Gate B opt-in), 60,90 s, exit 0. |
| `BUCKETOWS_RUN_COOLIFY_E2E=1 uv run pytest tests/e2e/test_coolify_production_gate.py -k test_release_002_to_008_coolify_compose_ollama_whisper_and_isolated_restore -q` | 1 passed, 2 deselected, 323,35 s, exit 0. |
| `uv run python scripts/validate_docs.py`; `uv run pytest tests/test_docs_integrity.py -q` | 53 documentos e 2 testes, ambos exit 0; rechecagem após a consolidação do relatório também aprovada (2 passed, 0,12 s). |
| `uv run python scripts/validate_compose.py`; `uv run python scripts/setup/cli.py validate`; `uv run python scripts/coolify/validate.py` | 16 Compose, 2 workflows, schema 69+17, exit 0. |
| `uv run --with pip-audit pip-audit` | Exit 1 por `pillow 13.0.0 / CVE-2026-137940`, campo de versão corrigida vazio; pacote local `open-notebook` não consta no PyPI. |

O primeiro ciclo direcionado de Vault pós-correção passou em ambos os motores (5 passed, 13 deselected, 32,34 s Memory e 32,63 s RocksDB). A bateria integral posterior incluiu ainda a perda de resposta após compensação, a recusa de repetição sem lease, a verificação HTTP e a preservação do arquivo. Os logs das execuções estão em `.ai-local/cr37-06/` e não são rastreados pelo Git. Não se repetem os stress opt-in dos componentes transacionais cujo SQL não foi modificado. Evidência anterior: CR37-04, 90 aprovações por engine, incluindo os quatro stress, e CI remota do HEAD inicial com Memory, RocksDB, frontend e Gate A aprovados. O frontend permanece sem alterações e não houve mudança no contrato de IDs; as validações remotas no HEAD inicial continuam como evidência para esse escopo. Gate B é manual, fora das condições obrigatórias da CI comum.

## Riscos residuais e encerramento

- **Dependência externa:** publicação, integração, merge e release continuam bloqueados até a correção oficial de Pillow e nova auditoria estrita aprovada.
- **P3:** marcadores `upload_committed` podem permanecer quando a liberação falha; a integridade do arquivo e versão não foi alterada, e o débito anterior permanece registrado.
- **Operacional:** a prova exige ambiente isolado protegido e os valores efetivos de ambas as imagens. As verificações de leitura real, MFA e CLI continuam obrigatórias; OpenBao permanece experimental e não houve homologação de cofre externo nesta atividade.

Nenhum acesso a OWS-SERVER-03, Coolify ou bases/segredos de produção. Nenhum push, merge, deploy, alteração de PR/issues/comentários ou migrations. Conforme a instrução de encerramento, nenhum commit foi criado. HEAD final `ba40e19d9dc88f9b8f4fe3506ff6fc051e1a60e1`, com 0 commits à frente ou atrás da referência remota local, working tree intencionalmente modificado (8 arquivos rastreados e 3 novos). O diff funcional e documental foi revisado, restrito ao escopo original; não foram alterados migrations, lockfile ou protocolos de fila, restore e fencing.

Estatística final: 11 arquivos, 628 inserções e 56 exclusões, incluindo os três arquivos novos. `git diff --check` exit 0; verificação de whitespace dos arquivos novos sem ocorrências (exit 1 do `--no-index` pela existência de diferenças). Os dois containers exclusivos de integração e os volumes temporários de prova foram removidos; nenhum processo de testes desta atividade permaneceu em execução. O CHANGELOG e o status interno registram o encerramento.
