# Registro de Decisões Arquiteturais — BucketOWS

Todas as decisões aprovadas no Master Blueprint (DEC-001 a DEC-030) e na Ordem Definitiva de Desenvolvimento (DEC-031 a DEC-048), além de decisões técnicas adicionais de implementação.

## Decisões Fundamentais e de Arquitetura

| ID | Título | Status | Resumo |
|---|---|---|---|
| DEC-001 | Projeto-base Open Notebook | Aprovada | Aproveitar UI, LangGraph, `content-core`, `esperanto` e base SurrealDB de `lfnovo/open-notebook`. |
| DEC-002 | Identidade BucketOWS | Aprovada | Plataforma própria em português brasileiro com identidade visual e marca BucketOWS. |
| DEC-003 | Frontend Next.js e TypeScript | Aprovada | Manter Next.js + TypeScript + Tailwind no `bucketows-web`. |
| DEC-004 | Backend Python e FastAPI | Aprovada | Manter Python 3.12 + FastAPI no `bucketows-api`. |
| DEC-005 | Banco SurrealDB inicial | Aprovada | Manter SurrealDB v2 inicialmente, avaliando limites sob carga antes da produção. |
| DEC-006 | Volumes persistentes | Aprovada | Dados críticos e arquivos persistidos fora de volumes anônimos. |
| DEC-007 | Coolify e Docker Compose | Complementada (`DEC-058`) | Implantação oficial em Docker Compose independente de plataforma (`compose.production.yml`), com Coolify como integração opcional (`compose.coolify.yml`). |
| DEC-008 | Ollama para IA local | Aprovada | Execução prioritária via `bucketows-ollama`. |
| DEC-009 | Gemma 4 E2B QAT candidato | Aprovada | Avaliar `gemma4:e2b-it-qat` como primeiro modelo local. |
| DEC-010 | EmbeddingGemma candidato | Aprovada | Avaliar `embeddinggemma` como primeiro modelo de indexação. |
| DEC-011 | Faster Whisper | Aprovada | Transcrição local via Faster Whisper (Whisper Small multilíngue). |
| DEC-012 | FFmpeg | Aprovada | Processamento multimídia isolado com FFmpeg. |
| DEC-013 | Autenticação individual | Aprovada | Login individual com usuário e senha (Argon2id). |
| DEC-014 | Preparação Google OIDC | Aprovada | Entidades desacopladas (`user` / `user_identity`) e tela admin preparada para OIDC. |
| DEC-015 | Permissões granulares | Aprovada | RBAC + escopos por sistema, biblioteca, diretório, subdiretório e documento. |
| DEC-016 | Sem cadastro público | Aprovada | `ALLOW_PUBLIC_REGISTRATION=false`; criação somente por administrador autorizado. |
| DEC-017 | Bloqueio de saída não autorizada | Aprovada | Redes internas + `EgressPolicyGuard` + provedores externos desligados por padrão. |
| DEC-018 | Backup 3-2-1 | Aprovada | Restic criptografado com manifestos SHA-256 e testes de restauração. |
| DEC-019 | OWASP ASVS 5.0 nível 2 | Aprovada | Referência principal de segurança da aplicação. |
| DEC-020 | API REST `/api/v1` e MCP | Aprovada | Endpoints versionados com OpenAPI e preparação MCP read-only. |
| DEC-021 | Preservação de originais | Aprovada | Arquivos originais imutáveis e preservados com SHA-256. |
| DEC-022 | Auditoria de segurança | Aprovada | Trilha append-only encadeada por hash para eventos críticos. |
| DEC-023 | Prioridade local e privacidade | Aprovada | Classificação padrão `Interna` com processamento estritamente local. |
| DEC-024 | Processamento assíncrono | Aprovada | Fila persistente no SurrealDB com idempotência e recuperação após reinício. |
| DEC-025 | Controle de GPU | Aprovada | Semáforo e fila para `NVIDIA T1000` (4 GB VRAM). |
| DEC-026 | Preparação OpenBao | Aprovada | Interface `SecretProvider` preparada para OpenBao. |
| DEC-027 | Segregação de privilégios | Aprovada | Administradores técnicos não recebem acesso automático ao conteúdo privado. |
| DEC-028 | Isolamento multi-tenant | Aprovada | Isolamento estrito entre usuários e bibliotecas em banco, disco, RAG e cache. |
| DEC-029 | Preparação MFA | Aprovada | Arquitetura preparada para TOTP e WebAuthn/Passkeys. |
| DEC-030 | Autonomia offline básica | Aprovada | Funcionamento básico sem dependência de serviços externos. |

## Decisões Complementares (Ordem Definitiva de Desenvolvimento)

| ID | Título | Status | Resumo |
|---|---|---|---|
| DEC-031 | Separação dos containers | Aprovada | Decomposição em `web`, `api`, `worker`, `transcriber`, `db`, `ollama`, `clamav`, `backup`, `egress`. |
| DEC-032 | Histórico de conversas no DB | Aprovada | Eliminação do SQLite global; persistência isolada e autorizada no SurrealDB. |
| DEC-033 | Credenciais de IA isoladas | Aprovada | Remoção da mutação de `os.environ` em runtime; injeção isolada por requisição/tarefa. |
| DEC-034 | Transcriber dedicado | Aprovada | Serviço/worker dedicado com FFmpeg + Faster Whisper (CPU inicial, GPU opcional). |
| DEC-035 | Comunicação externa controlada | Aprovada | Redes internas dedicadas + serviço `bucketows-egress` sem proxy aberto. |
| DEC-036 | Suporte a MOBI sem DRM | Aprovada | Conversão isolada via `ebook-convert`/Calibre sem remoção de DRM. |
| DEC-037 | Backup com Restic | Aprovada | Restic como ferramenta padrão de backup criptografado 3-2-1. |
| DEC-038 | Commit upstream congelado | Aprovada | `214788ab66734d9e17d30a3a6c851472eaf0b382` em `upstream-sync`. |
| DEC-039 | SurrealDB v2.7.0 | Aprovada | Fixar linha v2 (`v2.7.0` candidata), usuário de runtime sem root, sem migração automática para v3/v4. |
| DEC-040 | ClamAV obrigatório | Aprovada | Quarentena retém arquivos se ClamAV estiver indisponível ou falhar. |
| DEC-041 | Segredos via SecretProvider | Aprovada | Coolify/env secrets iniciais por trás de `SecretProvider` abstrato. |
| DEC-042 | Ambiente privado por padrão | Aprovada | Sem acesso anônimo, sem cadastro público, sem compartilhamento público inicial. |
| DEC-043 | Caminho persistente host | Complementada (`DEC-058`) | Exemplo de referência do mantenedor (`/mnt/storage-dockers/SISTEMAS/bucketows`); código e instalação exigem apenas `STORAGE_HOST_ROOT` genérico dedicado. |
| DEC-044 | Autenticação e Google OIDC | Aprovada | Usuário/senha inicial + OIDC Google preparado + conta local de emergência. |
| DEC-045 | Idioma pt-BR | Aprovada | Interface, mensagens, erros e documentação em português brasileiro com base i18n. |
| DEC-046 | Execução autônoma | Aprovada | Registro contínuo de decisões técnicas rotineiras neste arquivo. |
| DEC-047 | Caminhos opacos no vault | Aprovada | Storage endereçado por UUID/SHA-256, nunca por nome enviado pelo usuário. |
| DEC-048 | Modelos locais iniciais | Aprovada | Ollama com `gemma4:e2b-it-qat`, `qwen3:1.7b`/`4b`, `embeddinggemma` e controle `GPU_CONCURRENCY=1`. |

## Decisões Técnicas Adicionais de Implementação

| ID | Título | Data | Justificativa |
|---|---|---|---|
| DEC-049 | Criptografia de aplicação AES-256-GCM versionada | 2026-12-14 | Substituir Fernet legado em novas gravações por AES-256-GCM com `key_id` versionado (mantendo leitor compatível para tokens `pbkdf2v1:` durante migração), atendendo rotação de chaves e ASVS 5.0 L2. |
| DEC-050 | Prefixação versionada `/api/v1` + compatibilidade interna controlada | 2026-12-14 | Expor a nova API autenticada/autorizada em `/api/v1/*`, mantendo apenas rotas de saúde (`/health`) e remoção/substituição explícita dos endpoints legados inseguros. |
| DEC-051 | Preservação de localização em `extracted_chunk` | 2026-12-14 | Estender metadados dos chunks no SurrealDB para registrar `page_number`, `chapter`, `section`, `start_ms`, `end_ms` e `document_version_id`, garantindo referências clicáveis verificáveis. |
| DEC-052 | Atualização atômica seletiva de `system_flag:singleton` e trava exclusiva de backup | 2026-12-15 | Eliminar condição de corrida TOCTOU (`get_by_id` → `CREATE`) usando migration idempotente `33.surrealql`, `UPSERT ... SET` seletivo (sem `CONTENT`) com retry para conflitos transitórios e máquina de estados atômica (`acquire`/`renew`/`release`) na trava de quiesce por proprietário. |
| DEC-053 | Cadeia de suprimentos CI/Dependabot pinada e consolidada em `develop` | 2026-12-15 | Fixar GitHub Actions `v7` (`node24`) por commit SHA verificável nos workflows e aplicar atualizações compatíveis de Dependabot incrementalmente sobre `develop` preservando lockfiles regenerados e overrides de segurança. |
| DEC-054 | Separação `system_setting:*`, trava `backup_lock:singleton` com fencing CAS e matriz CI `rocksdb`+`memory` | 2026-12-15 | Eliminar interferência cruzada e divergências do engine `mem://` no SurrealDB v2.7.0 movendo configurações independentes para `system_setting:*`, isolando `backup_lock:singleton` e `gpu_lease:t1000` sob `DistributedLeaseLock` em duas fases com `owner_token` + `fencing_token` monotônico (migration `34.surrealql`), validando ambos os engines `rocksdb` e `memory` no CI. |
| DEC-055 | Hierarquia administrativa centralizada, *step-up* e governança `service_account` (`RG05-001`, `RG05-002`) | 2026-12-15 | Bloquear recuperação de contas superiores (`system_admin` → `superadmin`), exigir reautenticação recente (`last_step_up_at`), consumir tokens de recuperação atomicamente após validar senha, iniciar `service_account` com acesso a zero bibliotecas e impedir desativação de `local_auth_enabled` sem OIDC completo. |
| DEC-056 | CSP com nonce criptográfico por requisição, sanitização SVG Mermaid e proxy anti-internal (`RG05-011`–`RG05-013`) | 2026-12-15 | Eliminar `'unsafe-inline'`/`'unsafe-eval'` de scripts em produção via nonce por requisição em `frontend/src/proxy.ts` + `RootLayout`, vincular CSRF ao `UserSession.csrf_token`, exigir `TRUSTED_PROXY_IPS` explícito (sem `*`), bloquear `/api/*/internal/*` no proxy web e sanitizar SVGs do Mermaid. |
| DEC-057 | Fencing monotônico em workers/transcrição, `RocksDB` obrigatório em produção e remoção de `orjson` (`RG05-008`, `RG05-009`, `RG05-017`) | 2026-12-15 | Persistir `processing_job.fencing_token` e `user_session.last_step_up_at` via migration `35.surrealql`, exigir barreira `verify_ownership` pré-publicação e heartbeat assíncrono em `worker`/`transcriber`, proibir `memory` engine em produção/staging e atualizar `langsmith >= 0.16.12` eliminando `orjson` vulnerável. |
| DEC-058 | Docker-Native First e independência de plataformas de gerenciamento | 2026-12-15 | Adotar Docker Engine + Docker Compose (`deploy/compose.production.yml`) como contrato principal com perfis independentes (`compose.production.cpu.yml`, `compose.production.nvidia.yml`), núcleo de provisionamento agnóstico (`scripts/setup/`) sobre schema único (`deploy/variables.schema.json`), adaptadores isolados (`docker_compose`, `coolify`), derivação e verificação automatizada de equivalência para `deploy/compose.coolify.yml`, portabilidade sem caminhos/domínios do mantenedor e testes dedicados de implantação standalone. |
| DEC-059 | Migration 38 — estado operacional persistente, revisão de política e superadmin canônico (`P0.4`) | 2026-12-17 | Adicionar migration 38 sem alterar silenciosamente a 37 publicada: `system_state` SCHEMAFULL (`policy`, `maintenance`, `migration`, `audit_verification`), funções SQL de superadmin com normalização canônica de IDs (`record::id` + `string::concat`, cobrindo IDs numéricos escapados por `type::string(id)`) e reparo idempotente de `user_group.version`/`updated_at`; `MIN_SUPPORTED_SCHEMA_VERSION = MAX_SUPPORTED_SCHEMA_VERSION = 38`; runtime novo falha fechado para schema `< 38` ou `> 38`. |
| DEC-060 | Autorização transacional vinculada à revisão de política e ao estado de manutenção (`P0.4`) | 2026-12-17 | Toda mutação de política (grupos/membros, papéis, atribuições, regras allow/deny, status de usuário e contas de serviço) valida e incrementa `system_state:policy.version` e exige `system_state:maintenance.state == 'normal'` na MESMA transação SurrealDB; conflito de revisão retorna `PolicyRevisionConflictError` (HTTP 409) e manutenção retorna `MaintenanceModeError`/`503` + `Retry-After: 5`; retentativas só reavaliam SQL condicional no banco, nunca reaproveitam decisão obsoleta; middleware global bloqueia mutações `/api/` em manutenção (exceto login/logout) e workers/transcriber checam compatibilidade antes de reivindicar jobs. |
| DEC-061 | Migrations atômicas/recuperáveis e downgrade guardado 38→37 (`P0.4`) | 2026-12-17 | Migrations `>= 37` usam fronteira transacional explícita (DDL + backfills + índices + funções + marcador `_sbl_migrations:<v>` + estados normal/completed na mesma transação), pré-marca persistente `migrating`, detecção de estado pendente na inicialização, `recovery_required` em falha e roll-forward determinístico (`run_migration_up` repara/reverifica); downgrade suportado apenas `38 -> 37` via `perform_guarded_schema_downgrade` (manutenção/drenagem da outbox, verificação integral da cadeia, transação atômica com marcador `ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`); abaixo de 37 é bloqueado/roll-forward/restauração explícita; imagens históricas v37 não podem ser bloqueadas retroativamente — controle operacional exige parar v38, downgrade guardado e nunca subir v37 sobre schema 38. |
| DEC-062 | Integridade auditável baseada em evidência manual persistida + cauda + outbox (`P0.4`) | 2026-12-17 | A verificação integral (`verify_chain_full`) valida sequência, prev-hash/hash, persiste evidência manual em `system_state:audit_verification` com `checked_at`/`last_seq`/`last_event_id`/`tail_hash` e não grava evento na própria cadeia; `integrity_report` compara evidência manual com a cauda atual (`current_chain_tail`) e `outbox_status` produzindo estados canônicos `intact`, `intact_with_pending`, `verification_required`, `compromised`, `unavailable` (`chain_status_version = "p0.4"` e `legacy_chain_status` mapeando `compromised->violated`, `verification_required/unavailable->unknown`); nunca declarar `intact` para eventos não verificados; a comparação de cauda é explicitamente limitada e não substitui verificação criptográfica integral dos históricos. |
| DEC-063 | Exportação consistente com snapshot/watermark e outbox no escopo (`P0.4`) | 2026-12-17 | `AuditLogger.export_snapshot` lê eventos filtrados, total, cauda e pendências da outbox em uma única transação SurrealDB (ou `memory_lock` em memória), retornando `consistency` (`complete`, `reason`, `boundary_seq`, `boundary_event_id`, `boundary_tail_hash`, `outbox_pending_in_scope`, `outbox_pending_total`, `snapshot`), `reference_time` e `outbox_snapshot`; preserva `occurred_at` (`timestamp_utc`) separado de `published_at`; truncamento/pendência no escopo/erro de banco são explícitos e nunca silenciosos. |
| DEC-064 | Ciclo de vida do reconciliador, readiness separado de liveness e áreas graváveis por processo (`P0.4`) | 2026-12-17 | Remover drenagem síncrona do startup (`start_audit_reconciliation` apenas inicia background; primeiro ciclo executa em task, sem bloquear `yield`); `stop(timeout)` sinaliza parada cooperativa entre linhas (`stop_requested`/Event), não cancela thread e aguarda conclusão (timeout gera erro explícito); outbox usa claim com lease + revalidação de `next_attempt_at`, dedup por `correlation_id` preservando `published_at` existente, backoff e limpeza de erro em sucesso sem publicação; `GET /health/live` e `/health/ready` separam liveness de prontidão (schema, manutenção, outbox); `VaultStorage` aceita `writable_areas` por processo (API não exige `W_OK` em `derivatives`/`extracted`/`transcripts`/`previews`; workers preservam escrita conforme função) com override `BUCKETOWS_STORAGE_WRITABLE_AREAS`. |
| DEC-065 | CLI de manutenção e runbook de atualização com 20 itens (`P0.4`) | 2026-12-17 | Expor `python -m open_notebook.cli.maintenance` (`status`, `enter`, `leave`, `downgrade`, `roll-forward`) e documentar procedimento seguro em `docs/RUNBOOK-UPDATE.md` preservando `.env`/segredos, volumes, storage `/mnt/storage-dockers/SISTEMAS/bucketows`, porta `3010` e domínio `https://bucket.ows`, proibindo modo `new` e regeneração de segredos. |
| DEC-066 | Testes P0.4 em CI: integração Memory/RocksDB + documentação de porta 18001 | 2026-12-17 | Incluir `tests/integration/test_p04_migrations_maintenance.py` e `tests/integration/test_p04_integrity_outbox_admin.py` no job `surrealdb-persistence` (Memory/RocksDB) e `open_notebook/database/{async_migrate,maintenance}.py` no lint/mypy; documentar que `INT_SURREAL_PORT=18001` seleciona o container RocksDB local de integração e que o CI usa `18000` no mapeamento do container. |
| DEC-067 | Revisão transversal de policy revision/epochs: PDP nativo, tokens e operações indiretas (`P0.4 FINAL-VALIDATION`) | 2026-12-17 | Toda transação de política (`_append_policy_guard`) incrementa atomicamente `system_state:policy.version` **e** `system_setting:permission_epoch` (cache RAG/epochs coerentes sem depender de pós-commit best-effort); sementeira e migração idempotente de papéis nativos no `PolicyDecisionPoint.__init__` passam a usar transação guardada em vez de `upsert` direto; `revoke_api_token` e atribuições indiretas de `POST /admin/users` (`role_ids`) usam revisão/manutenção/outbox transacionais com reautorização fresca; workers/transcriber validam schema/manutenção antes de construir o PDP; restauração é snapshot completo (offline) incluindo `system_state:policy` e `permission_epoch`, exigindo reinício dos processos para descartar caches em memória. Inclui ainda: atualização parcial atômica de `last_used_at` em `authenticate_api_token` (sem regravar escopos/revoked), parâmetros únicos de outbox por evento na mesma transação, exigência de `roles.assign` na criação de usuário com papéis e campos de metadados de migração (`last_error/target_version/from_version/owner/started_at/finished_at`) no schema 38. |
| DEC-068 | Autoridade operacional `system_state:runtime`, fila finish-current com deadline, backup consistente e restore em nova linha temporal (`FINAL-02`) | 2026-12-19 | Autoridade persistente única em `system_state:runtime` (`operation_revision`/`restore_epoch`, migration 39) compartilhada por transições, claims, heartbeat, publicação, cancelamento, outbox e restore; claims/admissões só em `normal` sem backup quiesce e com epoch atual, finish-current permitido em `draining` antes de `drain_deadline_at`, e `enter_full_maintenance` interrompe jobs após o deadline com `pause_reason=drain_deadline_exceeded`/claim/lease limpos. Backup oficial só declara `consistent=true`/`quiesce_coordinated=true` após confirmar `backup_lock` (holder/fence real), zero jobs running, `system_state:runtime` e lock ainda pertencente ao backup; manifestos sem quiescência são classificados como `unquiesced_manifest_count`/status `unquiesced_snapshot` e nunca promovem saúde. Restore (`scripts/restore` e `BackupService`) exige destino isolado/parado (`BUCKETOWS_RESTORE_DESTINATION_STOPPED=true`), transação em linha única compatível com `surreal sql`, calcula `restore_epoch` estritamente maior, incrementa `operation_revision`, mantém manutenção até validação, revoga sessões, incrementa `permission_epoch`, reaplica tombstones via `type::record(target_id)` e preserva jobs/outbox antigos sem reexecução/publicação automática (erros `JOB_RESTORE_EPOCH_MISMATCH`/`OUTBOX_RESTORE_EPOCH_MISMATCH`). Evidência real local em containers descartáveis RocksDB + Restic + API de quiesce registrada em `docs/audits/FINAL-02-REPORT.md`. |
| DEC-069 | Readiness bounded com singleflight/saturação fail-closed, liveness independente e resposta pública mínima (`FINAL-02`) | 2026-12-19 | Sondas/readiness síncronas rodam em executores limitados com semáforo, deadline real e singleflight (sem retry storm nem bloqueio do event loop); saturação/timeout retornam `not_ready` fail-closed. `/health/live` e `/health` não dependem do banco; `/health/ready` expõe apenas `status`/`ready`/`liveness`/`reason_code` (sem schema, estado, contagens ou exceções internas), enquanto `/api/v1/admin/system/health` e `/api/v1/admin/security-center` mantêm diagnóstico detalhado autenticado com estado persistente `maintenance_state`/`migration_state`/readiness. |

## Padrão de Documentação e Apresentação (`DEC-DOC-001` a `DEC-DOC-010`)

| ID | Decisão | Estado | Justificativa |
|---|---|---|---|
| DEC-DOC-001 | Identidade visual própria em azul petróleo/tecnológico/ciano (`#0F172A`, `#2563EB`, `#06B6D4`) | Aprovada | Estabelecer identidade própria BucketOWS em SVG vetorial, banner, social preview e PWA sem dependência externa ou cópia de identidade de terceiros. |
| DEC-DOC-002 | Documentação bilíngue inicial (`README.md` em `pt-BR` e `README.en.md` em inglês) | Aprovada | Manter `pt-BR` como idioma oficial do produto e oferecer porta de entrada clara em inglês para colaboração open source. |
| DEC-DOC-003 | Documentação modular em Markdown compatível com GitHub e MkDocs | Aprovada | Organizar guias por perfil (início rápido, instalação, guia do usuário, administração, arquitetura, segurança, desenvolvimento, API, operações e referência) sem dependência obrigatória de portal estático. |
| DEC-DOC-004 | Diagramas técnicos em Mermaid versionados | Aprovada | Renderizar arquitetura, fluxos de autenticação/OIDC, RBAC, RAG, quarentena e backup diretamente no GitHub. |
| DEC-DOC-005 | Catálogo de variáveis de ambiente sincronizado com `.env.example` | Aprovada | Impedir deriva entre código, Compose e documentação por meio de verificação automatizada (`scripts/validate-docs`). |
| DEC-DOC-006 | Registros ADR em `docs/architecture/decisions/` | Aprovada | Consolidar histórico técnico resumido e rastreável por tema arquitetural. |
| DEC-DOC-007 | Screenshots e demonstrações somente com dados sintéticos e UI real | Aprovada | Proibir capturas simuladas, credenciais reais ou dados privados na documentação pública. |
| DEC-DOC-008 | Badges rigorosamente fiéis ao estado verificado | Aprovada | Exibir apenas badges de versões, licenças e tecnologias reais, sem reivindicar certificações ou coberturas fictícias. |
| DEC-DOC-009 | Preservação integral de avisos MIT e `THIRD-PARTY-NOTICES.md` | Aprovada | Garantir conformidade com a licença MIT do Open Notebook e licenças de dependências. |
| DEC-DOC-010 | Separação estrita entre documentação pública e instruções/relatórios locais | Aprovada | Ignorar `.ai-local/` e `reports/` no Git para evitar vazamento de contexto privado ou artefatos temporários. |

## Estratégia de Qualidade e Testes (`DEC-TEST-001` a `DEC-TEST-014`)

| ID | Decisão | Estado | Justificativa |
|---|---|---|---|
| DEC-TEST-001 | Docker Desktop local (`desktop-linux`) como ambiente principal de pré-validação | Aprovada | Validar builds, containers, SurrealDB, processamento e E2E antes da implantação no servidor Coolify. |
| DEC-TEST-002 | Isolamento rigoroso por projetos Compose (`bucketows-dev`, `bucketows-test`, `bucketows-integration`, `bucketows-e2e`) | Aprovada | Evitar interferência com outros projetos Docker no host e proibir comandos globais como `docker system prune`. |
| DEC-TEST-003 | Separação de perfis CPU e GPU (`compose.cpu.yml`) | Aprovada | Garantir execução completa dos testes funcionais sem depender da presença da NVIDIA T1000 na estação local. |
| DEC-TEST-004 | Prioridade de serviços reais nos testes de integração | Aprovada | Validar SurrealDB v2.7.0, migrations, RAG e fluxos HTTP/sessão contra instâncias reais em containers isolados. |
| DEC-TEST-005 | Pirâmide de testes em camadas (unitários, segurança, integração, contrato e E2E) | Aprovada | Cobrir regras de domínio, regressões de autorização/isolamento e jornadas completas. |
| DEC-TEST-006 | Fixtures 100% sintéticas e determinísticas | Aprovada | Proibir uso de documentos pessoais ou dados de produção em testes e fixtures. |
| DEC-TEST-007 | Suíte automatizada de segurança (21+ cenários de ataque e abuso) | Aprovada | Verificar continuamente bloqueio de cross-tenant, SSRF, CSRF, força bruta, DRM, quarentena e vazamento de credenciais. |
| DEC-TEST-008 | Testes reais de backup e restauração com manifestos SHA-256 | Aprovada | Assegurar integridade, invalidação de sessões restauradas e preservação de tombstones de exclusão. |
| DEC-TEST-009 | Testes de compatibilidade de upgrade e migrations (`1..30`) | Aprovada | Confirmar migração idempotente e preservação de dados existentes ao evoluir o schema. |
| DEC-TEST-010 | Automação padronizada de desenvolvimento e CI com permissões mínimas | Aprovada | Padronizar comandos via `scripts/bucketows.ps1`, `Makefile` e `.github/workflows/ci.yml` sem publicação/deploy automático. |
| DEC-TEST-011 | Auditoria estática e higiene de código (`ruff`, `mypy`, `eslint`, `tsc`) | Aprovada | Capturar regressões de tipagem e linting antes dos builds de container. |
| DEC-TEST-012 | Transparência sobre escopo de hardware local vs. produção | Aprovada | Registrar explicitamente que métricas locais em CPU não representam benchmarks da NVIDIA T1000. |
| DEC-TEST-013 | Validação automatizada de integridade documental | Aprovada | Verificar links internos, referências de imagens, blocos Mermaid e paridade de variáveis de ambiente em CI. |
| DEC-TEST-014 | Critério objetivo de evidência antes da liberação | Aprovada | Nenhuma funcionalidade ou controle de segurança é marcado como validado sem execução verificável pós-edição. |

## Política de Versionamento e Repositório (`DEC-GIT-001` a `DEC-GIT-017`)

| ID | Decisão | Estado | Justificativa |
|---|---|---|---|
| DEC-GIT-001 | Repositório oficial `ocfcorrea/BucketOWS` | Aprovada | Centralizar o código-fonte do projeto no repositório oficial próprio. |
| DEC-GIT-002 | Remote `origin` destinado ao BucketOWS | Aprovada | Apontar `origin` para `https://github.com/ocfcorrea/BucketOWS.git`. |
| DEC-GIT-003 | Remote `upstream` destinado ao Open Notebook | Aprovada | Preservar `https://github.com/lfnovo/open-notebook.git` como referência controlada. |
| DEC-GIT-004 | Commits locais autorizados | Aprovada | Permitir versionamento local granular e contínuo sem bloqueios intermediários. |
| DEC-GIT-005 | Push exclusivamente pelo proprietário | Aprovada | Reter revisão e publicação no GitHub sob controle humano exclusivo. |
| DEC-GIT-006 | Operações remotas de escrita proibidas aos agentes | Aprovada | Bloquear `git push`, releases automáticos, PRs automáticos e deploys não autorizados. |
| DEC-GIT-007 | Arquivos de agentes exclusivamente locais | Aprovada | Manter `AGENTS.md`, `CLAUDE.md`, `.claude/`, `.codex/` e `.ai-local/` fora do Git e Docker. |
| DEC-GIT-008 | `.gitignore` obrigatório | Aprovada | Proteger segredos, caches, dados operacionais e contexto privado de agentes. |
| DEC-GIT-009 | `.dockerignore` obrigatório | Aprovada | Impedir inclusão de `.git`, `.env`, dados privados e arquivos de agentes nas imagens. |
| DEC-GIT-010 | Verificação de segredos antes dos commits | Aprovada | Auditar alterações e remover ou evitar qualquer chave/token real antes de versionar. |
| DEC-GIT-011 | Conventional Commits em português brasileiro | Aprovada | Manter histórico rastreável por tipo (`feat`, `fix`, `security`, `docs`, `build`, `test`, `chore`). |
| DEC-GIT-012 | Semantic Versioning (`MAJOR.MINOR.PATCH`) | Aprovada | Adotar versionamento incremental `0.1.0-alpha` → `0.1.1-alpha` alinhado ao ciclo de hardening controlado do produto. |
| DEC-GIT-013 | Preservação de alterações do proprietário | Aprovada | Proibir comandos destrutivos (`reset --hard`, `clean -fd`, `checkout -- .`, `branch -D`). |
| DEC-GIT-014 | Implantação no Coolify sob controle do proprietário | Aprovada | Fluxo controlado via revisão → push manual → Coolify (`deploy/compose.coolify.yml`). |
| DEC-GIT-015 | Dados operacionais nunca versionados | Aprovada | Manter conteúdo de `/mnt/storage-dockers/SISTEMAS/bucketows` exclusivamente em storage/Restic. |
| DEC-GIT-016 | Proteção dos históricos locais | Aprovada | Preservar commits e refs locais sem reescrita destrutiva não autorizada. |
| DEC-GIT-017 | Separação entre documentação técnica e de agentes | Aprovada | Manter documentação do produto em `docs/` e acompanhamento de agentes em `.ai-local/`. |
