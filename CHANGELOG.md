# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1-alpha] — 2026-12-17 (`FULL-SYSTEM-AUDIT-01-P0.3` — correções pós-revisão do PR #24)

### Fixed & Security
- **Schema/migration 37 (`open_notebook/database/migrations/37.surrealql`, `37_down.surrealql`, `async_migrate.py`, `state_store.py`):** `user_group.version`/`updated_at` persistidos em `SCHEMAFULL` com backfill de linhas v36; `audit_outbox` tipada (`SCHEMAFULL`, campos explícitos, índices de pendência e unicidade de `correlation_id`, `event_id` record, `payload` legado preservado); `audit_event.published_at` e índice de `timestamp_utc`; funções SQL `fn::bucketows_active_superadmin_ids` e `_after_group`; upgrade v36→v37 testado com dados/segredos/outbox legada; rollback 37→36 bloqueado com outbox pendente e sem apagar trilha de auditoria.
- **Concorrência/transações reais (`rbac.py`, `state_store.py`, `admin_router.py`):** novo `SurrealTransactionError` e `SurrealBackend.run_transaction` via `query_raw`; PATCH/DELETE de grupos validam versão e membros dentro da transação (`GROUP_VERSION_CONFLICT`/`GROUP_MEMBERS_CONFLICT` → 409), sem `query_with_retry` para mutações condicionais; conflitos otimistas do banco são reavaliados pelo SQL; DELETE remove grupo, atribuições e regras vinculadas (`subject_id` textual) na mesma transação, retorna contagens reais e não deixa órfãos; epochs individuais dos usuários afetados são incrementados no mesmo commit; exclusão repetida retorna 404.
- **Outbox durável e reconciliação (`audit.py`, `runtime.py`, `main.py`, `admin_router.py`):** `UPSERT` com `RecordID` tipado e normalização canônica de IDs (`_record_id_to_text`); `occurred_at` (hora original da operação) separada de `created_at`/`published_at` e usada em `audit_event.timestamp_utc` (filtros temporais pelo intervalo original); publicação atômica por claim/lease, deduplicação por `correlation_id`, verificação da cauda da cadeia e retry/backoff (`attempts`, `next_attempt_at`, `last_error`); linha inválida permanece pendente; `AuditOutboxReconciler` drena no startup do runtime (`BucketOWSRuntime`) e periodicamente em task de background (`AUDIT_OUTBOX_RECONCILE_INTERVAL_SECONDS`) com start/stop no lifespan da API; identidade de mutação única por operação (`uuid4().hex`, nunca derivada da versão do grupo); indicadores em `/api/v1/admin/audit`, novo `GET /api/v1/admin/audit/outbox`, `/api/v1/admin/system/health` e Central de Segurança (`chain_status` em `intact`/`intact_with_pending`/`violated`/`unknown`).
- **Autorização de grupos e último superadmin (`rbac.py`, `service.py`, `runtime.py`, `admin_router.py`):** regras explícitas `allow`/`deny` do grupo entram em `group_granted_permissions` e são validadas no nó real do recurso via resolvedor do PDP; regra privilegiada (allow/deny) exige Superadmin; remoção de membro/exclusão com `deny` exige autoridade para conceder a permissão restaurada no recurso; PATCH simula o conjunto `after` completo; guarda SQL unificada (diretos e herdados de grupo, somente usuários ativos, IDs normalizados) usada por `revoke_assignment`, `set_user_status` e `persist_group_change` com linha de guarda `system_setting:superadmin_guard` e retry condicional; cálculo de sobreviventes expande grupos uma única vez.
- **Contas de serviço (`admin_router.py`, `service.py`, frontend):** escopos de sistema classificados exclusivamente por `SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES` em `delegable-scopes` e na validação de delegação de `create_service_token`/`update_service_account`; página de contas de serviço carrega `/v1/libraries` sempre que o operador pode criar tokens (sem exigir `libraries.read` global).
- **Auditoria/segurança e saúde (`audit.py`, `admin_router.py`, `admin_health.py`, `storage.py`, `rag/engine.py`):** busca textual em memória inclui `actor_id`; `parse_utc_datetime` trata `OverflowError` de datas extremas; Central de Segurança executa verificação atual da cadeia (sem apresentar cache como atual) e mantém `last_chain_verification`; `probe_ollama` exige a chave `models`; sondas de armazenamento usam o resultado de `os.access` (`R_OK`/`X_OK` e `W_OK` em áreas graváveis); `document_chunks_page` lê contagem e página no mesmo snapshot transacional; `/api/v1/admin/system/health` expõe `audit_outbox_*` e `audit_chain_status`.
- **Frontend (`service-accounts`, `roles`, `audit`, `StepUpDialog`, `SecretRevealDialog`):** `StepUpDialog`/`SecretRevealDialog` usam pilha de foco compartilhada (`dialog-focus.ts`) com filtro de controles desabilitados, contenção de Tab no contêiner e restauração do acionador original inclusive no fluxo step-up → revelação de segredo; papéis carregam seções com `Promise.allSettled` e exibem erro apenas na seção afetada; listagem de auditoria não sobrescreve verificação manual mais recente com cache ausente/antigo.
- **Gates E2E e correções menores:** `tests/e2e/test_full_stack_persistence.py` e `test_coolify_production_gate.py` usam `GET /api/v1/admin/audit/chain-verify` + `outbox.pending_count == 0` + `chain_status == intact`, preservando checagens de eventos; testes de bissexto (`timedelta`), isolamento de documentos nas bibliotecas A/B, `pages.render.test.tsx` (`/jobs/page` + fallback 404→`/jobs`), e documentação corrigida (`/api/v1/admin/jobs/page` como contrato paginado e distinguindo exigência da UI do contrato da API no CHANGELOG).
- **ClamAV flaky fix (CI):** servidor falso de `test_clamav_scan_file_streams_over_socket_and_rejects_infected` agora lê exatamente o comando (`zINSTREAM\0`) e cada enquadramento com `recv_exact`, evitando deadlock quando comando + chunks chegam coalescidos em um único segmento TCP; timeout do cliente e fail-closed preservados (executado 10× sem falha local).
- **Integração persistente e CI (`tests/integration/test_surrealdb_admin_persistence.py`, `.github/workflows/ci.yml`, `test_surrealdb_migrations_and_rag.py`):** nova suíte com cenários 01–22 em SurrealDB real (instalação limpa, upgrade v36→v37, PATCH/leitura/PATCH por conexões distintas, conflito 409 concorrente, epochs transacionais, exclusão com contagens reais/sem órfãos, último superadmin em todos os fluxos e concorrência real, regras explícitas allow/deny, outbox pendente/publicação/falha/restart/reconciliação/dedup/data original/`intact_with_pending`/`violated`); CI `surrealdb-persistence` executa a nova suíte em Memory e RocksDB junto à suíte de migrações/RAG (versão esperada 37); evidências e matriz P0.3 em `docs/FULL-SYSTEM-AUDIT-01.md` e `docs/TESTING.md`.

## [0.1.1-alpha] — 2026-12-17 (`FULL-SYSTEM-AUDIT-01-P0.2` — correções pós-merge do PR #23)

### Fixed & Security
- **P0 — Hierarquia administrativa e grupos (`open_notebook/auth/rbac.py`, `api/v1/admin_router.py`):** `PDP.authorize_group_change`/`persist_group_change` centralizam as regras de domínio: grupos com papéis protegidos/permissões privilegiadas só podem ser alterados/excluídos por Superadmin; operador delegado não pode incluir conta privilegiada, gerenciar grupo que concede permissão além da sua autoridade, nem remover/alterar membros privilegiados. Grupo comum permanece administrável.
- **P0 — Último superadministrador ativo:** invariante unificada `PDP.active_superadmin_user_ids` (papéis diretos e herdados via grupo, somente usuários `ACTIVE`) usada em `set_user_status`, `revoke_assignment` e `authorize_group_change`; guarda transacional `LAST_SUPERADMIN` no SurrealDB contra concorrência.
- **P0 — Revogação de regra de negação:** `remove_rule` para `effect=deny` não-superadmin exige o mesmo predicado de `add_rule` (recurso/permissão restaurada) — impede autoelevação indireta.
- **P0 — Atomicidade/auditoria:** `revoke_assignment`, `remove_rule` e `persist_group_change` (exclusão de grupo + atribuições + `permission_epoch`) executam em transação; outbox durável `audit_outbox` gravada na mesma transação e reconciliada de forma idempotente por `AuditLogger.drain_outbox()` (`correlation_id`).
- **P0 — Concorrência de grupos:** `Group.version`/`updated_at`; `PATCH /admin/groups/{id}` aceita `expected_version`/`expected_member_user_ids` e `DELETE` aceita `expected_version`, retornando HTTP 409 em conflito.
- **P0 — Migração de papéis nativos:** `PolicyDecisionPoint` aplica migração idempotente/versionada de permissões canônicas (ex.: `api.tokens.read`) apenas em papéis nativos (`is_system_role`), sem tocar papéis personalizados.
- **P0 — Armazenamento:** `check_path_disk_status` para áreas exige diretório existente/acessível (não sobe ao pai), retorna `available=False`/`critical` e bloqueia escrita; `filesystem_report` não usa o filesystem do pai para área ausente e, ao consolidar mesmo `st_dev`, usa as métricas da amostra de maior gravidade; reserva do stream inclui o bloco atual no pendente; `storage_report(include_logical=False)` + cache TTL para uso lógico.
- **P1 — Saúde:** `build_health_report` executa sondas paralelas com `asyncio.wait_for` por componente (backup/worker em thread); `probe_workers` usa `ProcessingQueue.list_running_jobs()` e captura `now` após a consulta; `probe_backup` reporta `unavailable` com `repository_available=false`; Ollama com corpo inválido é `degraded`; contagens de `/system/health` isoladas (falha → `null`/`*_available=false`, nunca zero); relatório expõe `unknown_components`/`unavailable_components`/`degraded_components`; centro de segurança usa relatório físico sem varrer o vault.
- **P1 — Streaming:** `resolve_document_file` (inclui `preview`) executado via `asyncio.to_thread`; `VaultStorage.verify_original_integrity` usa cache por assinatura (tamanho/mtime_ns/ino/dev) com TTL e concorrência limitada (`INTEGRITY_CACHE_TTL_SECONDS`, `INTEGRITY_MAX_CONCURRENT`), invalidando ao detectar alteração; `document_chunks_page` pagina no backend sem carregar embeddings.
- **P1 — Auditoria:** `parse_utc_datetime` normaliza filtros para UTC (minuto `until` inclusivo), params `datetime` no SurrealDB, comparação temporal em memória, validação de datas invertidas (400); `actor_username` casa nome ou `actor_id`; verificação integral separada (`GET /admin/audit/chain-verify`, `chain_verification` com horário/duração) sem recalcular na consulta/exportação; `AUDIT_EXPORT_MAX_EVENTS` validado (inteiro ≥1).
- **P1 — Contas de serviço:** `GET /admin/permissions/catalog` aceita `api.tokens.read/create` via PDP; novo `GET /admin/tokens/delegable-scopes`; a interface exige ao menos uma biblioteca para escopos documentais, enquanto `create_service_token` e `update_service_account` aceitam `library_ids=[]` e, nesse caso, o PDP nega o acesso em modo fail-closed (RG05-002); frontend exibe erro de catálogo, seleciona bibliotecas, guarda a validade criada no diálogo e usa escopos delegáveis.
- **P1 — Compatibilidade `/admin/jobs`:** rota restaurada ao contrato histórico em array; novo `GET /api/v1/admin/jobs/page` (totais/contadores); frontend usa `/jobs/page` com fallback 404 → `/jobs`, proteção contra respostas antigas e seleção por ID.
- **P1 — Frontend:** geração de requisição em health/audit/jobs; `Promise.all` nas consultas obrigatórias de papéis; `StepUpDialog`/`SecretRevealDialog` com contenção/restauração de foco; rota de stream preserva `Content-Range`/`Accept-Ranges` em 416; cartão de disco exibe "Indisponível" quando `disk_available=false`.
- **Testes e CI:** `tests/security/test_full_system_audit_p0_2.py` (19 testes) e mocks restritos em `test_full_system_audit_p0.py`; `open_notebook/admin_health.py` incluído no ruff/mypy do CI; `docs/FULL-SYSTEM-AUDIT-01.md` com matriz P0.2 e fallbacks das sondas.

## [0.1.1-alpha] — 2026-12-17 (`FULL-SYSTEM-AUDIT-01` — P0/P1 críticos)

### Fixed, Security & Added
- **DEF-001/002 — Armazenamento por filesystem real (`open_notebook/vault/storage.py`, `api/v1/admin_router.py`):** `VaultStorage` mede cada subdiretório do vault (`/data/vault/originals`, `quarantine`, `tmp`, …) com `shutil.disk_usage`/`os.stat().st_dev` em vez do overlay de `/data/vault`; deduplica capacidade física por dispositivo (`filesystem_report`), expõe `storage_report` (físico + lógico + origem + horário) e `logical_usage`; `assert_writable`/upload/promoção consultam a área real e reservam o restante declarado; novo `GET /api/v1/admin/storage`; `/admin/system/health` e `/admin/security-center` usam a área documental real.
- **DEF-003 — Saúde real dos serviços (`open_notebook/admin_health.py`, `api/v1/admin_router.py`):** sondas reais com timeout curto e paralelas (SurrealDB, Ollama `/api/tags`, ClamAV `ping_and_version`, egress gateway `/health`, storage, backup, heartbeats de fila para worker/transcriber, frontend `unknown` honesto) e agregação conservadora; `/admin/system/health` deixa de retornar `healthy` fixo; página `/admin/health` exibe status/origem/latência/horário por componente.
- **DEF-004/005 — Fila real (`open_notebook/processing/queue.py`, `api/v1/admin_router.py`):** `count_jobs_by_status()` (`GROUP BY status`), `count_jobs()` (`GROUP ALL`) e listagem paginada com filtros/busca/ordenação; `GET /admin/jobs` retorna `{items,total,counts,limit,offset}`; `/admin/jobs` com cartões por estado oficial, filtros, paginação e detalhes.
- **DEF-007 — Autorização fail-closed no frontend:** removidas 29 ocorrências de `permissions.length === 0 || …` em páginas administrativas, dashboard e configurações.
- **DEF-008/009/010 — Permissões, papéis e simulador (`open_notebook/auth/permission_catalog.py`, `rbac.py`, `state_store.py`, `api/v1/admin_router.py`):** catálogo oficial derivado de `PermissionCatalog.all_permissions()` (categoria + descrição pt-BR, 84 permissões) em `GET /admin/permissions/catalog`; `GET/DELETE /admin/roles/assignments`; `GET/DELETE /admin/permissions/rules`; `revoke_assignment` protege o último superadmin e a hierarquia; `simulate_access` valida usuário/permissão/escopo/coerência e autorização do operador no recurso (sem fallback silencioso a `system`), com auditoria; UI de papéis reescrita com catálogo oficial, seletores e revogação; Central de Segurança usa catálogo e seletores.
- **DEF-011/012 — Credenciais e step-up:** `StepUpDialog` (type=password, validação, loading, erro, Escape, limpeza) substitui `window.prompt`; `SecretRevealDialog` (copiar, ocultar, fechar, uso único/validade) para token de recuperação e de conta de serviço; nenhum segredo persistido no navegador.
- **DEF-013/014/015 — Streaming, transcrições e preview (`api/v1/library_router.py`, `open_notebook/rag/engine.py`, `frontend/.../transcripts/page.tsx`, Route Handler Next):** `GET/HEAD /api/v1/documents/{id}/stream` com HTTP Range (206/416), allowlist MIME, CSP `sandbox`, `nosniff`, permissão de download; Route Handler `/api/v1/documents/[documentId]/stream` sem buffering; transcrições usam streaming (`preload=metadata`) com `AbortController`/sequência e edição vinculada ao documento; `GET /documents/{id}/content` (chunks ativos paginados, `documents.preview` ou `documents.read`); `/preview` retorna `preview_kind`/`stream_url`/`content_url`.
- **DEF-017/018/020 — Auditoria, contas de serviço e grupos:** `AuditLogger.query/count` com filtros (ação, usuário, resultado, recurso, período, busca, ordem) e paginação; `GET /admin/audit` paginado; `GET /admin/audit/export` (`audit.export`, limitado e auditado); página de auditoria com filtros/paginação/exportações; nova permissão `api.tokens.read` para `GET /admin/tokens` e nova página `/admin/service-accounts`; `PATCH/DELETE /admin/groups/{id}` com edição de membros e remoção de atribuições vinculadas; `scripts/setup/secrets.py` sem colisão com o módulo stdlib `secrets` (`os.urandom`).
- **Testes:** `tests/security/test_full_system_audit_{p0,rbac,stream_preview,audit_groups}.py` (21 testes novos); backend não-e2e `943 passed`; frontend `708 passed`, `tsc`/`lint`/`build` OK; auditoria completa e pendências em `docs/FULL-SYSTEM-AUDIT-01.md`.

## [0.1.1-alpha] — 2026-12-17 (`FRONTEND-COMPLETE-01` — Fases 00, 01 e 03)

### Added, Changed & Security
- **FASE 00 — Auditoria e matriz (`docs/FRONTEND-COMPLETE-01.md`):** inventário de telas, rotas Next.js, endpoints v1, dependências legadas, problemas de segurança/navegação, matriz de funcionalidades, estratégia de migração, plano de branches/PRs e dependências entre fases (referência `main` `e6681d8`; `UPLOAD-LARGE-FILES-01` preservado em `feature/large-file-upload-01`).
- **FASE 01 — AppShell central e navegação (`frontend/src/app/(dashboard)/layout.tsx`, `AppShell.tsx`, `AppSidebar.tsx`, `lib/navigation/registry.ts`, `CommandPalette.tsx`):** layout autenticado centralizado com sidebar persistente recolhível (tooltips + persistência), cabeçalho global, breadcrumbs, menu mobile, tema, idioma, menu do usuário e logout; instanciações duplicadas de `AppShell` removidas das páginas; registro central de navegação com visibilidade condicionada a permissões (`permissions`); módulos legados ocultos em produção (não reabilita `ENABLE_LEGACY_UNSCOPED_ROUTERS`); `CommandPalette` passa a derivar do registro central; rota raiz e pós-login unificados em `/dashboard`; validação de `redirectAfterLogin` contra open redirect; páginas de administração navegáveis por permissão.
- **FASE 03 — Autenticação e erros seguros (`api/validation_errors.py`, `api/main.py`, `api/bucketows_app.py`, `api/v1/auth_router.py`, `frontend/src/lib/utils/error-handler.ts`, `auth-policy.ts`, `LoginForm.tsx`):** handler global de `RequestValidationError` sanitiza resposta HTTP 422 em pt-BR sem ecoar `input`/`ctx`/segredos (detail sempre string); `normalizeApiDetail`/`formatApiError`/`getApiErrorMessage` no frontend cobrem `detail` string/array/objeto e códigos 400–504 sem erro React; novo endpoint público `GET /api/v1/auth/policy` alinhado a `PasswordService` (senha 15–256, usuário 3–64, nome 2–120, TTL de bootstrap, idle timeout, `legacy_unscoped_routers_enabled=false`); `LoginForm` valida antecipadamente bootstrap/login, confirmação de senha, token e evita envios duplicados.
- **FASE 04/12/13/14/15/16/17 (adiantadas nesta entrega):** páginas funcionais com dados reais da API v1 — `/dashboard`, `/account` (perfil, senha, step-up, sessões, preferências), `/admin` (visão geral), `/admin/users`, `/admin/groups`, `/admin/roles`, `/admin/security` (Central + simulador + controles emergenciais), `/admin/audit` (filtros + export JSON), `/admin/egress`, `/admin/credentials`, `/admin/jobs` (atualização automática), `/admin/health`, `/admin/backup`, `/settings` (valores efetivos A/B/C) e `/transcripts` (listagem da biblioteca, player, busca, edição e export TXT/MD/SRT/VTT). Adicionados `GET /api/v1/admin/groups` e `GET /api/v1/admin/tokens` (sem exposição de segredo).
- **Testes:** `tests/security/test_validation_errors_and_frontend_v1.py` (422 sanitizado, `auth/policy`, grupos v1, contas de serviço sem token, RBAC e bloqueio sem sessão); atualizado `AppSidebar.test.tsx`; suíte Python não-e2e `922 passed`; frontend `673 passed`; `tsc`/`lint`/`build` verdes.

## [0.1.1-alpha] — 2026-12-17 (`UPLOAD-LARGE-FILES-01` — Uploads Seguros de até 2000 MiB)

### Added, Security & Fixed
- **Configuração canônica de upload e ClamAV (`open_notebook/upload_limits.py`, schema, Compose, docs):**
  - `MAX_UPLOAD_SIZE_MB` passa a ter padrão `2000` MiB e faixa validada `1..2000` em `open_notebook/upload_limits.py`, `api/middleware.py`, `open_notebook/vault/quarantine.py`, `deploy/variables.schema.json`, `deploy/defaults.env`, `.env.example`, `scripts/setup` (via schema), `deploy/compose.production.yml`, `deploy/compose.coolify.{yml,cpu.yml}`, `deploy/compose.development.yml`, `deploy/compose.e2e.yml` e documentação; API, worker, transcriber e frontend recebem a mesma variável (sem limites independentes conflitantes).
  - Adicionada `CLAMAV_MAX_STREAM_BYTES` (padrão `2097152000`, teto interno ClamAV de 2 GiB) sincronizada entre cliente, API/worker/transcriber e diretivas `CLAMD_CONF_{MaxFileSize,MaxScanSize,StreamMaxLength}` do `clamav/clamav:1.5.5-debian13-slim`; configuração efetiva inclui `AlertExceedsMax=yes`, `MaxScanTime=600000`, `ReadTimeout=600`, `CommandReadTimeout=30`, `TemporaryDirectory=/var/lib/clamav` e permanece `CLAMAV_REQUIRED=true`.
  - Upload de metadados temporários redirecionado para o volume persistente: `TMPDIR`/`TEMP`/`TMP=/data/vault/tmp` em API/worker/transcriber (com bind `/data/vault/tmp` também na API) e `TemporaryDirectory` do ClamAV em `/var/lib/clamav`.
- **Streaming real no backend e no Next.js (`api/v1/library_router.py`, `frontend/src/app/api/v1/documents/upload/route.ts`):**
  - Nova rota binária incremental `POST /api/v1/documents/upload/stream` e suporte a corpo binário bruto em `POST /api/v1/documents/upload` (rota multipart mantida para compatibilidade), gravando em quarentena via `write_quarantine_from_stream` com limite exato em bytes, SHA-256 incremental, verificação de `Content-Length`/upload incompleto, validação de espaço livre antes e durante a escrita, limpeza de `.part` em erro/cancelamento/desconexão, semáforo de concorrência (`MAX_CONCURRENT_UPLOADS`) e nenhum job/documento criado para uploads rejeitados ou incompletos.
  - Frontend Next.js ganhou Route Handler dedicado em `/api/v1/documents/upload` que encaminha o corpo em streaming para a API interna fixa com `duplex: "half"`, sem buffering integral em memória, encaminhando cookies, CSRF, Authorization e somente query params permitidos; proteção contra uso como proxy aberto, limite de `Content-Length` e repasse seguro de status/headers.
  - `GET /api/config` e `/config` expõem `maxUploadMb`/`maxUploadBytes` a partir da fonte canônica; `next.config.ts`, `docker/web.Dockerfile`, `upload-limits.ts`, `upload-proxy.ts`, `upload-client.ts` e `AddSourceDialog` foram alinhados ao limite `2000 MiB` (`+4 MiB` de overhead multipart no proxy).
- **ClamAV fail-closed (`open_notebook/vault/quarantine.py`):**
  - `ClamAVClient` usa streaming direto do disco, valida o teto interno de 2 GiB, separa indisponibilidade de conexão de erros de análise incompleta/limite excedido/timeouts e nunca aprova resposta ambígua, `ERROR`, `LIMIT EXCEEDED` ou `Heuristics.Limits.Exceeded`; `QuarantinePipeline` mantém `AWAITING_ANALYSIS` fail-closed mesmo com ClamAV opcional em dev para análise incompleta.
- **Processamento e acesso a arquivos grandes (`open_notebook/processing/extractors.py`, `open_notebook/transcriber/service.py`, `open_notebook/vault/library.py`, `open_notebook/vault/storage.py`):**
  - Extração de TXT/MD/HTML/CSV/RTF passou a ler em blocos incrementais; MOBI verifica DRM lendo apenas cabeçalho/registro 0 (sem `read_bytes()` do arquivo inteiro); JSON mantém limite de segurança explícito.
  - Transcriber entrega o caminho WAV ao `faster-whisper` em vez de carregar toda a faixa PCM em `numpy` na RAM; FFmpeg recebe `-nostdin` e usa diretório temporário no vault.
  - Promoção de arquivos da quarentena para `originals` tenta hardlink atômico no mesmo volume persistente antes do fallback de cópia, reduzindo duplicação de disco em arquivos de até 2 GiB; download e preview usam `StreamingResponse`/`stat()` sem carregar o arquivo integralmente em memória.
- **Interface de upload da biblioteca (`frontend/src/app/(dashboard)/library/page.tsx`, `UploadProgressPanel.tsx`):**
  - Exibe o limite máximo permitido, valida o tamanho antes do envio, mostra barra de progresso/percentual/bytes/velocidade/ETA, cancelamento e etapas distintas (Enviando, Verificando integridade, Em quarentena, Analisando pelo antivírus, Aprovado, Rejeitado, Aguardando processamento, Processando, Concluído, Falha) e mensagens específicas por causa em vez do aviso genérico de bloqueio.
- **Testes e documentação:** adicionados `tests/security/test_large_file_upload.py`, `tests/e2e/test_large_file_upload_real.py`, testes Vitest de limites/proxy/rota de streaming/UI, schema/docs sincronizados e procedimento de atualização/redeploy seguro via Coolify em `docs/DEPLOYMENT-COOLIFY.md` e `docs/installation/coolify.md`.

## [0.1.1-alpha] — 2026-12-16 (`HOTFIX-COOLIFY-03.2` — Verificação de Storage em Container e Limpeza Isolada)

### Fixed & Security
- **Gate A Linux sem `PermissionError` no runner (`tests/e2e/test_coolify_release_gate_nonroot.py`):**
  - Substituídas as verificações diretas `Path.is_dir()` no filesystem do runner após o `bucketows-init` por contrato executado em containers isolados com os UIDs/GIDs reais dos consumidores: `10001:10001` para diretórios da aplicação, `1000:1000` para ClamAV e `0:0` para Ollama.
  - O contrato valida, para vault, database, models, ClamAV, logs, backups e config: existência sem symlink, proprietário, grupo, modo `750` (e `755` em `models`), acesso efetivo, escrita real com sonda temporária removida e preservação dos dados/sentinelas preexistentes, sem capturar ou ignorar `PermissionError`.
  - Limpeza dos diretórios temporários restrita à raiz exclusiva de cada execução, removida em container isolado antes da eliminação das imagens, evitando que o runner precise atravessar diretórios pertencentes a UID 10001/1000.
  - Falha de `STORAGE_HOST_ROOT` inexistente validada com imagem de init construída para a execução e `docker compose up --no-build --no-start bucketows-db`, garantindo ausência de mutação fora da raiz autorizada inclusive durante a criação dos containers consumidores anterior ao init.
- **Prevenção de falhas equivalentes (`tests/e2e/test_coolify_production_gate.py` e `tests/security/test_coolify_volume_parser.py`):**
  - Leituras diretas do vault após `init-stack` no gate E2E de produção passaram a ocorrer em container como UID `10001:10001`, acompanhadas de limpeza isolada dos diretórios temporários das stacks.
  - Equivalência de volumes reforçada com regressões explícitas para `bind.selinux` e `consistency`, preservando todas as opções semânticas sem descarte pelo validador.

## [0.1.1-alpha] — 2026-12-16 (`HOTFIX-COOLIFY-03` & `03.1` — Compatibilidade Real do Parser e Inicialização Coolify)

### Fixed & Security
- **Compatibilidade real dos volumes Coolify e falha na CI (`deploy/compose.coolify.yml`, `deploy/compose.coolify.cpu.yml`):**
  - Removidas expressões `${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}` da seção `volumes:` nos arquivos Compose específicos do Coolify (rejeitadas pelo validador `validateDockerComposeForInjection` / `validateComposeArrayVolumeSource` do Coolify com `contains forbidden character '${'`), preservando o Compose Docker-Native (`deploy/compose.production.yml`) inalterado e estrito.
  - Transferida a obrigatoriedade em tempo de resolução para `bucketows-init.environment` (`- STORAGE_HOST_ROOT=${STORAGE_HOST_ROOT:?Defina STORAGE_HOST_ROOT}`), garantindo falha imediata em `docker compose config --quiet` (Docker Compose v2 e v5) mesmo com `STORAGE_HOST_ROOT` ausente ou vazio.
  - Mantida sintaxe longa explícita (`type: bind`, `${STORAGE_HOST_ROOT}` / `${STORAGE_HOST_ROOT}/<subcaminho>`, `read_only: true` quando aplicável) nos volumes Coolify, restringindo `bind.create_host_path: false` exclusivamente ao bind principal `/storage-root` de `bucketows-init` para que instalações novas contendo somente a raiz e `.bucketows-storage-identity` não falhem durante a criação dos containers consumidores antes de `bucketows-init` preparar os subdiretórios.
  - `scripts/init-stack`: adicionada validação estrita de `STORAGE_HOST_ROOT` quando presente no ambiente (não vazio, caminho absoluto, bloqueio de `/` e `/./`, `..`, caracteres de controle e metacaracteres de shell sem nunca executá-lo).
  - `scripts/setup/environment.py`: normalização POSIX com `posixpath.normpath` antes da rejeição de `/` / raiz de unidade e bloqueio explícito de `..` e metacaracteres em `STORAGE_HOST_ROOT`.
  - `scripts/validate_compose.py`, `tests/security/test_coolify_volume_parser.py` e `tests/e2e/test_coolify_release_gate_nonroot.py`: validação do parser Coolify (`validate_coolify_compose_parser_compatibility`), preservação completa de opções semânticas (`bind.propagation`, `selinux`, `consistency`, modos curtos) na equivalência (`_canonicalize_volumes_for_equivalence`), testes isolados com `--env-file` vazio e validação real em Docker Desktop de instalação nova apenas com raiz + identidade.
  - Documentação (`docs/DEPLOYMENT-COOLIFY.md`, `docs/installation/{coolify,compatibility-matrix}.md`, `docs/TESTING.md`): requisito explícito Coolify `v4.5.0`+ (`#7127` e `#12135`) e registro da validação PHP upstream (`php:8.3-cli-alpine`).

## [0.1.1-alpha] — 2026-12-16 (`FINAL-03`..`FINAL-07` — Fechamento Docker-Native, Política de Produção, OpenBao, Whisper Recovery & CodeRabbit PR #18)

### Security, Reliability & Fixed
- **Variáveis Docker-Native sem acoplamento (`FINAL-03`):**
  - `scripts/setup/environment.py`: substituída a filtragem por `coolify_managed` por `is_configurable_env_var` (`FIXED_OR_ALIAS_CATEGORIES`) em `validate_env_bundle`, `build_env_bundle` e `format_dotenv_file`, garantindo validação, preservação (`recover`/`update`) e exportação de `WEB_BIND_HOST`, `NVIDIA_GPU_COUNT` e demais variáveis exclusivas de Docker Compose.
- **Política obrigatória de produção e OpenBao experimental (`FINAL-04`, `FINAL-05`):**
  - `scripts/setup/adapters/coolify.py`, `deploy/compose.{production,coolify,coolify.cpu}.yml`, `open_notebook/security/secrets.py`, `api/v1/runtime.py` e `scripts/init-stack`: política obrigatória `enforce_production_policy=True` / `BUCKETOWS_ENFORCE_PRODUCTION_POLICY=true` impedindo que `APP_ENV=development` ou `test` relaxe HTTPS (OpenBao/FQDN), ClamAV, montagem dedicada ou validação de segredos em planejamento, preflight, Compose e runtime.
  - `docs/installation/secrets.md`, `docs/NETWORK.md`, `docs/RISKS.md`, `deploy/variables.schema.json`, `scripts/setup/adapters/{coolify,docker_compose}.py`: `SECRET_PROVIDER=openbao` externo documentado explicitamente como **experimental / pendente de homologação** por isolamento `internal: true` das redes Compose (sem liberar acesso irrestrito à internet na API).
- **Recuperação offline do Whisper após queda entre renomes (`FINAL-06`):**
  - `open_notebook/transcriber/model_store.py` e `scripts/prepare-whisper-model`: adicionada `recover_interrupted_whisper_swap` e pós-verificação em `_atomic_swap_directory`, restaurando atomicamente `.previous-local-<modelo>-*` íntegro offline caso ocorra interrupção entre `os.replace`, sem remover modelos anteriores antes de confirmar o novo modelo ativo.
- **Endurecimentos do CodeRabbit (`7ddeaaa`) & Guia Unificado (`FINAL-07`):**
  - Escrita não-sobrescrita sem fallback para `os.replace` (`environment.py`), parsing de comentários no `.env` (`schema.py`), captura de falha do `openssl` (`secrets.py`), escrita temporária + publicação atômica em `create_storage_identity` (`storage.py`) e `_load_or_init_dev_secrets` (`runtime.py`), verificação estrita de `remote_host_probe` / endpoint Docker remoto em `docker_compose.py`, ordenação de confirmação pré-cópia e prioridade `resolved_known_values` em `cli.py`/`coolify.py`, verificação Whisper via container no Gate B (`test_coolify_release_gate_nonroot.py`), instrução `--require-dedicated-mount` em `scripts/init-stack` e alinhamento de `README.md`, `README.en.md`, `docs/installation/{docker-compose,storage,nvidia,reverse-proxy,secrets}.md`.

## [0.1.1-alpha] — 2026-12-16 (`STAB-01`..`STAB-28` — Estabilização Docker-Native, Escopos de Preflight, Gate B Real e Hardening Snyk)

### Security, Reliability & Fixed
- **Escopos objetivos de preflight e perfis CPU/NVIDIA (`STAB-01`, `STAB-02`):**
  - `scripts/setup/preflight.py`, `scripts/setup/adapters/docker_compose.py` e `scripts/setup/cli.py`: introduzidos `--validation-scope` (`configuration`, `local-host`, `remote-host`), `--require-host-ready` (exit code `3` / `HOST VALIDATION REQUIRED` sem promover configuração pura para pronta para deploy) e `_check_hardware_profile` validando YAML e `docker compose config --format json` para `cpu` vs. `nvidia`.
- **CI desacoplada, Gate A+B reais e armazenamento físico (`STAB-03`..`STAB-08`):**
  - `.github/workflows/ci.yml` e `.github/workflows/e2e-manual.yml`: remoção de dependência oculta em `surrealdb-persistence` e `coolify-deploy-gate`, adição do agregador `release-readiness-gate` (`if: always()`), checagem estrita `git ls-files` para `deploy/private/` e `.coolify.generated.env`, e job manual `docker-native-cpu-e2e` (Gate B).
  - `scripts/setup/storage.py` e `scripts/init-stack`: classificação de identidade física (`missing|valid|invalid|empty|divergent|inaccessible|duplicate|symlink`), criação exclusiva (`O_CREAT|O_EXCL|O_NOFOLLOW`), validação estrita booleana/numérica e correção do posicionamento de argumentos no `su` do BusyBox via `BKT_PROBE_UID`/`BKT_PROBE_GID` sem fallback para root.
  - `tests/e2e/test_coolify_release_gate_nonroot.py`: Gate B completo validado contra Docker Desktop real (14 serviços CPU não-root sem Coolify, `PREPARE_MODELS_STRICT=true`, `local-tiny/SHA256SUMS`, `ollama list`, bootstrap, login, upload, áudio PT-BR `fala_ptbr_bucketows.wav`, busca híbrida, SSE chat `"type": "done"` e restart RocksDB).
- **Segredos pré-ACL atômicos, round-trip `$$` Compose, perfis Coolify/loopback e reconciliação (`STAB-09`..`STAB-21`, `STAB-23`, `STAB-28`):**
  - `scripts/setup/environment.py`, `schema.py`, `secrets.py`, `api/v1/runtime.py`, `.gitignore`, `.dockerignore` e `deploy/private/.gitkeep`: DACL `icacls` aplicada ao arquivo temporário vazio antes de gravar credenciais no Windows, escrita sem sobrescrita (`overwrite=False` com `os.link` atômico), escape/desescape fiel de `$`/`$$` entre Compose e Coolify, preservação de variáveis desconhecidas, correção de `manual_generation_snippet()` para `deploy/private/.env`, persistência atômica `0600` de segredos dev no `STORAGE_ROOT` não-prod (`_load_or_init_dev_secrets`) e bloqueio contra escrita dentro de diretórios rastreados.
  - `deploy/compose.coolify.cpu.yml`, `deploy/compose.production.localhost.yml`, `deploy/compose.production.bind-interface.yml` e `scripts/validate_compose.py`: suporte explícito Coolify CPU sem NVIDIA, binding estrito em `127.0.0.1` no `localhost.yml` separado de `bind-interface.yml`, comandos multiplataforma POSIX/PowerShell/`argv` com `shlex.quote`, e reconciliação Coolify verificando `flags_confirmed` vs. `content_confirmed`, `Preview`, `fqdn`, duplicatas e preservação de backups antes do lock `is_shown_once`.
- **Hardening pós-varredura Snyk e fronteiras (`STAB-22`, `STAB-24`, `STAB-25`, `STAB-26`):**
  - `.snyk` reduzido exclusivamente a `frontend/src/lib/locales/*/index.ts` (removendo exclusão de `tests/**`), mantendo `0` alertas High/Medium em `snyk code test --severity-threshold=medium`.
  - `docker/transcriber.Dockerfile` + `open_notebook/processing/extractors.py` + `tests/security/test_stab24_security_boundaries.py`: `defusedxml==0.7.1`, `MAX_XML_EXTRACT_BYTES`, testes XXE/Billion Laughs, allowlist SQLi em `notebooks.py`, contenção de cleanup em `sources.py` e verificação de ausência de rotas legadas/Swagger em `create_bucketows_app` produção.
  - `frontend/src/lib/utils/{prism-init,prism-languages}.ts` + `frontend/src/components/ui/markdown-renderer.tsx` (+ `markdown-renderer.test.tsx`): inicialização idempotente de `globalThis.Prism`, cobertura explícita das `25` linguagens e aliases (`c++`, `c#`, `sh`, `shell`, `dockerfile`, `yml`, etc.), `<pre className="... whitespace-pre overflow-x-auto">` preservando indentação, botão Copiar código, limite `MAX_SYNTAX_HIGHLIGHT_CHARS` (`100.000` chars), plugin `remarkMermaidFence` sem acesso a `ref` no render e `sanitizeMarkdownUrl` alinhado à CSP (`img-src 'self' data: blob:`).
  - Documentação (`README.md`, `README.en.md`, `docs/installation/{docker-compose,storage,reverse-proxy,troubleshooting,compatibility-matrix,coolify}.md` e `docs/TESTING.md`): remoção de reticências em comandos copiáveis, correção para `--storage-root` e `deploy/private/.env`, proteção anti-sobrescrita da identidade, fluxo de atualização em 14 etapas, identificação física de rede Docker de proxy reverso e matriz de compatibilidade baseada em evidências.
- **Hardening anterior da varredura Snyk (`Snyk Code` e `Snyk Test`):**
  - `api/v1/runtime.py`: substituídos os fallbacks fixos de desenvolvimento/teste (`OPEN_NOTEBOOK_ENCRYPTION_KEY` e `SESSION_SECRET`) por tokens gerados dinamicamente com `secrets.token_hex(32)` (preservando a falha fechada obrigatória em `production`/`prod`/`staging`).
  - `open_notebook/processing/extractors.py` + `pyproject.toml`: substituído `xml.etree.ElementTree` por `defusedxml.ElementTree` para bloquear XXE e entity expansion na extração de `.xml`.
  - `frontend/src/components/ui/mermaid-block.tsx` (+ teste): bloqueio explícito de todos os esquemas `data:*` em atributos de URL durante a sanitização de SVGs Mermaid.
  - `api/routers/notebooks.py` e `api/routers/sources.py`: eliminação de interpolação residual em `ORDER BY` (uso de consultas literais/allowlist estática) e restrição do cleanup de upload falho a entradas enumeradas diretamente dentro de `UPLOADS_FOLDER`.
  - `frontend/package.json` / `package-lock.json` + `frontend/src/components/ui/markdown-renderer.tsx`: atualização de `postcss-selector-parser` (`6.1.6`) e `parse5` (`8.1.1`) e substituição de `react-syntax-highlighter` (que trazia `highlight.js@10.7.3` apenas transitivamente, embora o app só utilizasse `prism-light`) por `prism-react-renderer@2.4.1` + `prismjs@1.30.0` (`frontend/src/lib/utils/prism-init.ts`), zerando **todas** as vulnerabilidades no `snyk test` do frontend (`0` Critical/High/Medium/Low em `446` dependências).
  - `.snyk` + `.gitignore`: exclusão explícita (`exclude.code`) exclusiva dos falsos positivos de rótulos i18n em `frontend/src/lib/locales/**` (`apiKey`/`getApiKey`/etc.) e fixtures de teste em `tests/**`, zerando alertas `High`/`Medium` em `snyk code test --severity-threshold=medium` sem ocultar código de runtime.

## [0.1.1-alpha] — 2026-12-16 (`INC-01`..`INC-24` — Hardening de Transporte, Escrita Atômica, Reconciliação e Gate Sem Falsos Positivos)

### Security & Fixed
- **Transporte seguro e credenciais (`INC-01`, `INC-04`, `INC-05`, `INC-23`):**
  - `load_coolify_token` rejeita arquivos permissivos (`0644`/`0666`), symlinks, vazios e ACLs `Everyone` no Windows (`tests/security/test_coolify_provisioner.py` atualizado para preparar token `chmod 0o600` na CI Linux).
  - `CoolifyClient` exige exclusivamente `https://` em todas as chamadas autenticadas (desabilitando envio de `Authorization: Bearer` por HTTP plano, mantendo `--ca-bundle` e direcionando instâncias HTTP para o modo offline Developer View), bloqueia redirecionamentos `3xx` sem encaminhar tokens, aceita apenas status `2xx` (tratando `400/401/403/404/409/422/429/500/503`/timeout/JSON parcial) e higieniza erros contra eco de segredos.
  - `OpenBaoSecretProvider` (`open_notebook/security/secrets.py`) passa a exigir `https://` para `OPENBAO_ADDR` em `production`/`prod`/`staging`, suporta `OPENBAO_CA_BUNDLE` e bloqueia redirecionamentos `3xx` antes de transmitir `AppRole` ou `X-Vault-Token`.
- **Escrita atômica pré-restrita, round-trip e recuperação (`INC-02`, `INC-03`, `INC-09`, `INC-12`):**
  - `write_protected_env_file` cria arquivo temporário já em modo `0600` (`O_CREAT|O_EXCL|O_NOFOLLOW`) no mesmo diretório (e DACL `icacls` no Windows) **antes** de gravar credenciais, limpa temporários em qualquer falha/interrupção, recusa symlinks e sobrescrita silenciosa sem `--force`, e `generate` não imprime segredos em stdout sem `--print-manual`/`--stdout`.
  - Parsers separados `.env` / Developer View / JSON (`parse_dotenv_text`, `parse_coolify_developer_view_text`) com round-trip lossless para espaços, `\`, `'`, `"`, `$`, `#`, `=` e Unicode; fluxo `build_plan` separa valor remoto, importado e recuperação explícita (`--recover-empty-secrets`) validando exclusivamente o estado efetivo pós-aplicação.
- **Preflight unificado, reconciliação, locks e contratos (`INC-06`–`INC-08`, `INC-10`, `INC-13`–`INC-18`, `INC-22`, `INC-24`):**
  - `run_coolify_preflight` unifica as regras do `validate_env_bundle` (OIDC, `REQUIRE_DEDICATED_MOUNT` em produção, OpenBao, `KeyRing` em `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS`, identificadores SurrealDB `^[a-zA-Z_][a-zA-Z0-9_]{1,63}$`, `MODEL_PREP_RETRIES`/`MODEL_PULL_RETRIES` e `WEB_PORT` configurável `1024..65535`).
  - Vereditos objetivos em `scripts/setup/preflight.py` (`NOT READY`, `MANUAL ACTION REQUIRED`, `HOST VALIDATION REQUIRED`, `READY FOR CONTROLLED DEPLOYMENT`): controles obrigatórios como `Auto Deploy` (`UNSUPPORTED`) ou `Preview` (`None`/chaves vazias auto-criadas) nunca retornam código `0`.
  - `apply_plan` detecta drift antes de mutar (`CoolifyPlanDriftError`) e reconcilia falhas parciais consultando estado remoto (`CoolifyPartialApplyError`) sem retries cegos; `build_plan` planeja `is_shown_once=true` isolado sem `value`, verifica identidade do app (`--adopt-existing-app`), `--non-interactive` sem `--yes` falha sem `input()`, e placeholders `<UUID>`/`<...>` de documentação corrigidos para sintaxe Bash segura (`INC-19`).
- **Release Gate Não-Root sem falsos positivos (`INC-11`):**
  - `tests/e2e/test_coolify_release_gate_nonroot.py` usa `/bin/sh -ec` (com regressão negativa comprovando interrupção em falha intermediária), valida diagnósticos exatos + exit code `1` em Ollama/Whisper offline estrito, reproduz o bind mount real de produção `database:/mydata` em `UID 10001:10001` + `cap-drop ALL` + `no-new-privileges:true` e inclui o teste integrado dos 14 serviços de produção CPU sem Coolify.

## [0.1.1-alpha] — 2026-12-15 (`DOCKER-NATIVE FIRST` — Docker Engine + Docker Compose como método principal)

### Added & Changed
- **Arquitetura de implantação Docker-Native First (`DEC-058`):**
  - Criados [`deploy/compose.production.yml`](deploy/compose.production.yml) (14 serviços, CPU-safe por padrão, sem dependência do Coolify, usando `${STORAGE_HOST_ROOT:?}`), [`deploy/compose.production.cpu.yml`](deploy/compose.production.cpu.yml), [`deploy/compose.production.nvidia.yml`](deploy/compose.production.nvidia.yml) e [`deploy/compose.production.localhost.yml`](deploy/compose.production.localhost.yml).
  - Reestruturado [`deploy/compose.coolify.yml`](deploy/compose.coolify.yml) como derivado direto e verificado em equivalência 1:1 com `compose.production.yml` + perfil `nvidia` via `scripts/validate_compose.py`.
  - Promovido catálogo único em [`deploy/variables.schema.json`](deploy/variables.schema.json) e [`deploy/defaults.env`](deploy/defaults.env) (removidas duplicatas em `deploy/coolify/`), com neutralidade de caminhos (`STORAGE_HOST_ROOT=/srv/bucketows/storage` sugerido em [`.env.example`](.env.example), sem caminhos específicos do mantenedor no núcleo genérico nem em `scripts/init-stack`).
  - Criado provisionador universal sem acoplamento de plataforma em `scripts/setup/` (`cli.py`, `schema.py`, `secrets.py`, `storage.py`, `environment.py`, `preflight.py`) com adaptadores isolados `docker_compose.py` e `coolify.py`, mantendo `scripts/coolify/*.py` como wrappers compatíveis.
  - Adicionados guias completos em `docs/installation/` (`docker-compose.md`, `cpu.md`, `nvidia.md`, `coolify.md`, `secrets.md`, `storage.md`, `reverse-proxy.md`, `compatibility-matrix.md`, `troubleshooting.md`), atualizados [`README.md`](README.md), [`README.en.md`](README.en.md), [`llms.txt`](llms.txt), [`docs/DECISIONS.md`](docs/DECISIONS.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/NETWORK.md`](docs/NETWORK.md), [`docs/DEPLOYMENT-COOLIFY.md`](docs/DEPLOYMENT-COOLIFY.md), [`docs/ROADMAP.md`](docs/ROADMAP.md), [`docs/FAQ.md`](docs/FAQ.md) e [`docs/TESTING.md`](docs/TESTING.md).
  - Adicionados testes unitários/segurança (`tests/security/test_docker_native_setup.py`) e E2E real sem Coolify (`test_standalone_docker_compose_production_cpu_and_nvidia_without_coolify` em `tests/e2e/test_coolify_release_gate_nonroot.py`), além de validações na CI para todas as combinações `compose.production*.yml`.

## [0.1.1-alpha] — 2026-12-15 (`COOLIFY-OPS-02` — Provisionamento Declarativo e Hardening Deployment)

### Added & Security
- **Schema declarativo e assistente oficial (`COOLIFY-OPS-02.1`–`02.9`):**
  - Criados [`deploy/variables.schema.json`](deploy/variables.schema.json) (originalmente em `deploy/coolify/`), [`deploy/coolify/application.defaults.json`](deploy/coolify/application.defaults.json), [`deploy/defaults.env`](deploy/defaults.env) e [`deploy/coolify/README.md`](deploy/coolify/README.md) sincronizados com os arquivos Compose, `.env.example`, `docker/*.Dockerfile` e `docs/reference/environment-variables.md` (validados via [`scripts/setup/cli.py`](scripts/setup/cli.py) / [`scripts/coolify/validate.py`](scripts/coolify/validate.py) na CI).
  - Criado assistente [`scripts/coolify/configure.py`](scripts/coolify/configure.py) (`generate`, `plan`, `apply`, `verify`/`preflight` e menu interativo `1..6`) + [`scripts/coolify/generate_env.py`](scripts/coolify/generate_env.py) + [`scripts/coolify/client.py`](scripts/coolify/client.py) para gerar os 11 segredos independentes com `secrets.token_hex(32)`, exportar bloco oficial **Developer View** (`# coolify: literal buildtime=false runtime=true`), preservar segredos existentes/trancados (`is_shown_once=true`), isolar **Production** de **Preview**, configurar flags de aplicação via API oficial (`/api/v1/applications/{uuid}` e `/envs/bulk` com fallback unitário) sem jamais disparar deploy automático, e emitir relatório preflight (`PASS`/`WARN`/`FAIL`/`NOT VERIFIED`/`UNSUPPORTED`).
- **Pendências da PR #16 (`FIX-08`–`FIX-12`) e Release Gate não-root (`COOLIFY-OPS-02.10`):**
  - `scripts/init-stack`: iteração segura por quebra de linha preservando caminhos com espaços/apóstrofos (`FIX-08`) e sondagem `verify_uid_rw` dentro do próprio diretório-alvo sem depender de travessia em raiz `chmod 700` (`FIX-09`).
  - `open_notebook/transcriber/model_store.py` & `scripts/prepare-whisper-model`: `prepare_whisper_model` exige `SHA256SUMS` na verificação de reuso (`require_checksums=True`) para encaminhar diretórios legados incompletos à recuperação em staging preservando a cópia anterior em falha (`FIX-10`).
  - `scripts/validate_compose.py`: normalização de separadores e componentes de caminhos antes de rejeitar bind mounts de checkout (`FIX-11`).
  - Adicionados [`tests/security/test_coolify_provisioner.py`](tests/security/test_coolify_provisioner.py), [`tests/e2e/test_coolify_release_gate_nonroot.py`](tests/e2e/test_coolify_release_gate_nonroot.py) e job obrigatório `coolify-deploy-gate` em [`.github/workflows/ci.yml`](.github/workflows/ci.yml) executando `bucketows-init`, inicializadores autocontidos, `bucketows-db-migrate` e SurrealDB `v2.7.0` RocksDB estritamente em **UID `10001:10001` não-root**.
  - Atualizados [`docs/DEPLOYMENT-COOLIFY.md`](docs/DEPLOYMENT-COOLIFY.md) (`FIX-12`: ativação explícita de `BACKUP_ENABLED=true` após homologação), [`docs/TESTING.md`](docs/TESTING.md), [`docs/RISKS.md`](docs/RISKS.md) (`R-11`), [`.env.example`](.env.example), [`deploy/compose.coolify.yml`](deploy/compose.coolify.yml) e [`.gitignore`](.gitignore).

## [0.1.1-alpha] — 2026-12-15 (Coolify Deployment Fix 01 + Porta Web 3010)

### Fixed & Security
- **Inicializadores autocontidos sem bind mounts de scripts (`FIX-01`–`FIX-06`):** Eliminados todos os bind mounts relativos `../scripts/*` dos arquivos `deploy/compose.coolify.yml`, `deploy/compose.coolify.test-override.yml` e `deploy/compose.model-preload.yml` (causa raiz da criação de diretórios vazios `root:root` no Coolify e encerramento silencioso com `ExitCode=0` via `/bin/sh <dir>`).
  - Adicionados [`docker/init.Dockerfile`](docker/init.Dockerfile) (base `alpine:3.21`, capabilities restritas `CHOWN`/`DAC_OVERRIDE`/`DAC_READ_SEARCH`/`FOWNER`/`SETUID`/`SETGID`) e [`docker/model-init.Dockerfile`](docker/model-init.Dockerfile) (`ollama/ollama:0.40.22`, `cap_drop: ALL`), e incorporado `scripts/prepare-whisper-model` em [`docker/transcriber.Dockerfile`](docker/transcriber.Dockerfile) (`USER 10001:10001`).
  - Pós-condições obrigatórias nos scripts inicializadores: validação de existência/propriedade/permissões (`10001:10001` e `1000:1000` em `clamav`, modo `750`, pai `models/` `755` para travessia) e escrita efetiva via troca real para UID `10001` e UID `1000` em `scripts/init-stack`; verificação obrigatória de `ollama show` e `validate_local_model_dir(..., require_checksums=True)` com erro explícito em modo estrito (`PREPARE_MODELS_STRICT=true`) e detecção imediata de diretório `/models/whisper` não gravável.
  - `scripts/validate_compose.py` passou a rejeitar qualquer volume apontando para `../scripts` ou código-fonte do checkout nos arquivos Compose.
- **Porta configurável do frontend (`WEB_PORT=3010`):** Alterada a porta interna padrão do `bucketows-web` de `3000` para `3010` (`PORT=${WEB_PORT:-3010}`, `docker/web.Dockerfile`, `frontend/start-server.js`, healthchecks dinâmicos e documentação).
- **Documentação e riscos operacionais:** Atualizados `docs/DEPLOYMENT-COOLIFY.md` (primeiro deploy, redeploy, recuperação de deploy interrompido, runtime-only secrets, verificação de permissões/modelos e critérios de prontidão) e `docs/RISKS.md` (`R-09` RAM/disco/RocksDB ~6,64 GiB em `OWS-SERVER-03`; `R-10` cópia de backup independente pendente).

## [0.1.1-alpha] — 2026-12-15 (Release Gate 05.3 — Estabilização final direcionada)

### Security
- **Tokens de serviço (`FIX-01`):** permissão efetiva = escopos da conta ∩ escopos do token ∩ recursos autorizados ∩ política vigente; `token_scopes` ausente para `service_account` nega (antes era tratado como escopo da conta); propagação em `library.py`, `chat/service.py` e routers; operações exclusivas de humanos negadas a contas de serviço; `DOCUMENTS_PREVIEW`/`EXPORT`/`READ_METADATA` na hierarquia de recuperação e `API_TOKENS_REVOKE` na desativação.
- **Chaves de criptografia (`FIX-08`):** `OPEN_NOTEBOOK_ENCRYPTION_KEY` e `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` preservam os bytes exatos (sem `.strip()`), com formato JSON canônico, rejeição de chaves duplicadas/vazias/IDs inválidos e leitura de `*_FILE` removendo apenas `\r\n` finais.
- **Proxies e limitador (`FIX-04`):** `TRUSTED_PROXY_HOSTS` (DNS interno, `/32`/`/128`, cache de 30 s, sem `*`), cadeia `Coolify/Traefik → Next.js → FastAPI`, remoção de headers internos `X-Backup-*` na borda e `LoginRateLimiter` com memória limitada e poda periódica.

### Fixed & Changed
- **Cofre (`FIX-02`):** coordenação persistente entre deduplicação, reserva de `ref_count`, `pending_delete` e exclusão física exclusiva (`deleting` + `delete_claim_token` + lease), sem simular reserva local quando o `UPDATE` não confirma; decremento de `ref_count` agora lê e atualiza na mesma transação com `WHERE ref_count == $cur.ref_count` (o `UPDATE` com expressões de `ref_count` no `SET` abortou a transação em SurrealDB v2.7.0 real nos testes de integração e foi reescrito com leitura prévia na mesma transação); `purge_document` propaga falha de unlink e mantém o registro recuperável.
- **Cache RAG distribuído (`FIX-03`):** `permission_epoch` incrementado dentro da transação de `publish_and_complete`; chave de cache inclui `generation_id` ativo.
- **Backup (`FIX-05`):** manifesto só atualiza o último backup saudável com `restic_snapshot_confirmed` e `restic_snapshot_id` reais; manifestos legados ficam como não verificados até `scripts/verify-backup` conferir o Restic; estágios `attempt_started` → `manifest_created` → `snapshot_confirmed` → `integrity_verified`/`failed`; `RESTIC_PASSWORD` nunca exposto à API.
- **Whisper (`FIX-06`):** preparação por diretório `.staging-*` com troca atômica e preservação do modelo anterior em falha, validação offline obrigatória no `TranscriberService`, `deploy/compose.model-preload.yml` e `compose.e2e.yml` alinhados, GPU somente com `WHISPER_ALLOW_EXPERIMENTAL_GPU=true`. O `SHA256SUMS` é local pós-download (`local_post_download_only`), não verificação contra assinatura upstream.
- **Migrations (`FIX-07`):** `35.surrealql` publicada preservada; nova `36.surrealql` + `36_down.surrealql`; rollback automático da `v35` bloqueado (`IrreversibleMigrationError`). O executor de migrations passou a inspecionar o resultado de cada statement (migrations `>= 30`) em vez de ignorar erros silenciosos; as migrations legadas do upstream continuam no modo tolerante original.

### Tests
- `849` testes Python (`49` de segurança, incl. `test_rg05_3_stabilization.py`), `615` testes Vitest, `Mypy` em `54` arquivos, SurrealDB v2.7.0 `memory` (`10`) e `rocksdb` (`12` com estresse `1.200x`), E2E de persistência + Playwright Chromium e gate Coolify (`2/2`) aprovados.

## [0.1.1-alpha] — 2026-12-15 (Release Gate 05 + 05.2 — Hardening)

### Security
- **Hierarquia administrativa, *step-up*, bootstrap e governança `service_account` (`RG05-001`, `RG05-002`, `RG05.2`):** Impedida recuperação/alteração de contas privilegiadas por operadores inferiores (`role:system_admin` bloqueado sobre `role:superadmin`), incluído `DOCUMENTS_EXPORT` na verificação documental de recuperação, revalidado `USERS_RESET_PASSWORD` do emissor no consumo do token, exigida reautenticação recente (`user_session.last_step_up_at`) com gravação condicional `WHERE revoked = false`, validada política de senha antes do consumo atômico de tokens de recuperação, tornada atômica a substituição de token de recuperação, validados todos os campos + delegação por biblioteca/escopo no PATCH de `service_account` em operação única, propagado `token_scopes` ao Vault/busca e imposto acesso a **zero** bibliotecas por padrão para `service_account`.
- **CSP com nonce por requisição, sanitização SVG Mermaid, proxy, CSRF e criptografia (`RG05-011`–`RG05-013`, `RG05-015`, `RG05.2`):** Implementado nonce criptográfico por requisição em `frontend/src/proxy.ts` + `RootLayout`, `connect-src` preservando `API_URL` configurada, sanitização SVG `sanitizeMermaidSvg`, bloqueio `403` no proxy web para `/api/*/internal/*`, limite `MAX_SSE_REQUEST_BYTES` validado estritamente (finito/positivo) em `_sse-proxy.ts`, distinção entre sessão inválida (`401`) e divergência CSRF (`403`), validação estrita de `TRUSTED_PROXY_IPS` (rejeita `*`, padrão `127.0.0.1/32` em `deploy/compose.coolify.yml`), `KeyRing` AES-256-GCM rejeitando `:` em `kid`, colisão com chave ativa e formatos inválidos, preservação de `provider` persistido no AAD de leitura, validação real do novo `client_secret` OIDC e registro de `R-08` (HTTP interno `bucketows-web <-> bucketows-api` em `bucketows-edge-net`) em `docs/RISKS.md` e `docs/NETWORK.md`.
- **Egress, anti-SSRF, SSE e revalidação ao vivo RAG (`RG05-004`, `RG05-016`, `RG05.2`):** Bloqueio SSRF para IPs decimais/octais/hexadecimais, rejeição de `local_whisper` como provedor local de chat, escapamento de contexto RAG em tags XML, revalidação ao vivo de classificação e `indexing_allowed` mesmo em *cache hit* além de revalidação no ponto de envio SSE ao provedor externo, rejeição de resposta Ollama sem `done=true` ou com campo `error`, fechamento explícito com `contextlib.aclosing`, persistência atômica dos turnos no SurrealDB com erro SSE em falha, citações omitidas quando rejeitadas por evidência insuficiente e cabeçalho `Cache-Control: no-store`.
- **Cadeia de suprimentos limpa (`RG05-017`, `RG05.2`):** Atualizados `langgraph-sdk >= 0.4.17` e `langsmith >= 0.16.12`, removendo `orjson` de `uv.lock` e do `.venv` (`0` CVEs conhecidas no `pip-audit` e no `npm audit`), fixação de revisões HuggingFace em `scripts/prepare-whisper-model` (inclusive modelo `base` e fluxo principal + fallback com cache por revisão) e qualificação transparente em `docs/RISKS.md` (`R-07`, `R-02`).

### Fixed & Changed
- **Streaming upload, download seguro, contratos frontend/v1 e `purge_document` (`RG05-003`, `RG05-005`, `RG05-006`, `RG05-014`, `RG05.2`):** Corrigido `size_bytes=content_size` via `quarantined_file`, validação finita/unificada de `MAX_UPLOAD_SIZE_MB` em `api/middleware.py` e `open_notebook/vault/quarantine.py`, propagação runtime de `maxUploadMb` (`/config`) para `upload-proxy.ts`, decremento atômico de `ref_count` + remoção de versão + fila durável de `unlink` em `purge_document` (`deletion_tombstone`), adaptação completa de `chat.ts`/`source-chat.ts`/`search.ts` aos contratos v1 (`question`, `token.delta`, `done`, `error.detail`, `hits`, `limit <= 50`), preservação de `notebook_ids`/sinal de cancelamento e isolamento reativo por sessão/biblioteca + `authGeneration` + `data-libraries-loaded` em `/library` e `auth-store.ts`.
- **Fencing transacional de workers, migration 35 e backup operacional (`RG05-007`–`RG05-010`, `RG05-021`, `RG05-022`, `RG05.2`):** Backfill na migration `35.surrealql` para `processing_job.fencing_token = 0`, `generation_id`/`fencing_token` em `IndexedChunk` e segmentos de transcrição, exigência de lease ativo nas gravações `complete`/`fail`, encerramento de subprocesso/fila GPU antes da liberação do lease, publicação atômica `publish_and_complete`/`quarantine_and_fail` com recuperação pendente de `READY` e revalidação pós-transação, validação de `WORKER_HEARTBEAT_INTERVAL_SECONDS < lease_seconds`, verificação de backend persistente em `open_notebook.cli.db regenerate-bootstrap-token`, coordenação de backup aguardando gravações em curso + marcadores separados para manifesto iniciado vs. snapshot confirmado Restic, exposição somente leitura de `/backup/manifests` e propagação de `BACKUP_ENABLED`/`BACKUP_MAX_AGE_HOURS` para a API (sem `RESTIC_PASSWORD`), renovação contínua do heartbeat no `scripts/backup-loop` e compatibilidade retroativa para manifestos antigos em `scripts/restore`.
- **Frontend sem ruído legado:** Condicionada a montagem de diálogos legados em `use-create-dialogs.tsx` e `useNotebooks(..., open)` em `CommandPalette.tsx`, zerando chamadas `404` em segundo plano nas rotas `/library`, `/admin/security` e `/transcripts`.

### Tests & CI (`RG05-018`–`RG05-020`, `RG05-023`, `RG05-024`, `RG05.2`)
- Adicionadas suítes `tests/security/test_rg05_hardening.py`, `tests/security/test_rg05_2_hardening.py` (`6` testes), `tests/integration/test_surrealdb_migrations_and_rag.py` (incluindo `test_rg05_2_migration_34_to_35_backfills_legacy_jobs_and_recovers` e `test_rg05_2_real_surrealdb_atomic_worker_zombie_chat_turn_and_purge`), `frontend/src/app/api/_sse-proxy.test.ts`, `frontend/src/lib/upload-proxy.test.ts`, `frontend/src/app/(dashboard)/notebooks/components/SourcesColumn.test.tsx` e `frontend/src/lib/rg05_2_contracts.test.ts`; movidos `34` arquivos legados (`546` casos) para `tests/legacy_upstream/` e ampliado `tests/e2e/playwright_rg05_browser.mjs`: `843` testes Python aplicáveis (`43` de segurança) + `54` arquivos no `Mypy` + `614` testes Vitest (`50` arquivos) + `7` Memory + `9` RocksDB + estresse `1.200x` + `test_full_stack_persistence.py` + `PLAYWRIGHT_RG05_E2E_OK` + `test_coolify_production_gate.py` (`2/2`) aprovados.

## [Unreleased] — Release Gate 04

### Fixed
- **Separação de configurações e eliminação de lost updates entre `memory` e `rocksdb` (`RG04-001`–`RG04-003`):** Reproduzida empiricamente a diferença do mecanismo SurrealDB v2.7.0 `memory` (`mem://`) vs. `rocksdb` sob escrita concorrente; substituído o registro monolítico `system_flag:singleton` por registros chaveados independentes na tabela `system_setting` (`maintenance_mode`, `uploads_blocked`, `permission_epoch`) via migration `34.surrealql`, com leitura pós-escrita verificada e reset seguro para `False` em `_load_system_flags` quando registros estiverem ausentes.
- **Trava distribuída de backup com 2-phase fenced CAS (`RG04-004`–`RG04-006`):** Isolada a coordenação de backup na tabela dedicada `backup_lock:singleton` com `DistributedLeaseLock` em duas fases (`pending` → estabilização → `active`), `owner_token` exclusivo por aquisição, `fencing_token` monotônico crescente, verificação estrita de registro único (`validate_single_record`), rejeição de renovação/liberação por detentores antigos (`HTTP 409`/`403`) e propagação completa em `/api/v1/internal/backup/{quiesce,renew,resume}`, `scripts/backup` e `scripts/restore`.
- **Endurecimento de SDK, fila, GPU lease e auditoria (`RG04-005`, `RG04-010`):** Endurecido `SurrealBackend.query` contra retornos `None`/erros silenciosos e bloqueada retentativa automática de socket em escritas não idempotentes; migrados `gpu_lease:t1000`, `ProcessingQueue.claim_next_job` (`claim_token` + read-back), `AuditLogger.record` (`16` tentativas contra conflito de sequência), `bootstrap_state:singleton`, `revoke_session_by_id` e `file_object.ref_count` (corrigido atributo `self.backend` + `_normalize_from_surreal` em `open_notebook/vault/library.py`).

### Added
- **Suíte de estresse 1.000x + matriz CI RocksDB e Memory (`RG04-007`, `RG04-008`):** Criado `tests/integration/test_surrealdb_concurrency_stress.py` cobrindo `1.000` rodadas multi-cliente (`2`, `4`, `8` conexões independentes) e `200` rodadas multi-processo OS (`multiprocessing`) tanto em SurrealDB `memory` quanto em `rocksdb`; atualizado `.github/workflows/ci.yml` com matriz obrigatória `rocksdb` + `memory` sem `continue-on-error` e `deploy/compose.integration.yml` parametrizado por `SURREAL_STORAGE_URI` (padrão `rocksdb:/mydata/int.db`).

## [Unreleased] — Release Gate 03

### Fixed
- **Eliminada condição de corrida TOCTOU em `system_flag:singleton` (`RG03-001`):** Substituído o padrão não atômico `get_by_id` → `CREATE` em `set_system_flag` e `set_backup_quiesce` (`api/v1/runtime.py`) por inicialização idempotente via migration `33.surrealql` (`UPSERT ... updated_at = updated_at ?? time::now()`), `UPSERT ... SET` estritamente seletivo por campo (sem `CONTENT`) e `SurrealBackend.query_with_retry` com recuo exponencial e jitter contra conflitos transitórios de escrita/transação; também aplicado a `IsolatedRAGEngine._bump_remote_epoch`.
- **Coordenação exclusiva e segura de trava de backup (`RG03-002`):** Implementados `acquire_backup_quiesce`, `renew_backup_quiesce` e `release_backup_quiesce` com identificação única do titular (`holder`), bloqueio de backups concorrentes (`HTTP 409`), renovação exclusiva por proprietário (`POST /api/v1/internal/backup/renew`), liberação restrita ao proprietário (`HTTP 403`), recuperação segura de travas expiradas e proteção contra liberação acidental por toggles de manutenção.
- **Resiliência fail-closed em `scripts/backup`:** Adicionado loop em segundo plano de renovação contínua da trava (`/api/v1/internal/backup/renew`) com aborto caso expiração ocorra durante a captura, e removidos fallbacks silenciosos (`|| echo '0'` / `|| echo '[[]]'`) na verificação de `processing_job`, `file_object` e contagens do SurrealDB.

### Added
- **Regressão determinística de concorrência (`RG03-003`):** Adicionado `test_surrealdb_system_flag_and_backup_quiesce_concurrency_regression_50x` em `tests/integration/test_surrealdb_migrations_and_rag.py` (50 rodadas sincronizadas por `threading.Barrier` com 4 clientes SurrealDB/runtimes independentes e 5º runtime pós-reinício) além de `test_rg03_backup_quiesce_endpoints_exclusive_lock_renew_and_script_fail_closed` em `tests/security/test_release_gate_controls.py`.

### Changed & Security (Dependabot + Auditoria `RG03-004`–`RG03-012`)
- **GitHub Actions (PR #1):** Atualizados `actions/checkout` (`v4` → `v7.0.1`), `astral-sh/setup-uv` (`v5` → `v7`) e `actions/setup-node` (`v4` → `v7.2.0`) fixados por commit SHA verificável (`node24`) em `.github/workflows/ci.yml` e `.github/workflows/e2e-manual.yml`; adicionado passo `always()` de limpeza do `ci-surrealdb` e checagem `npm audit --omit=dev --audit-level=high`.
- **Next.js e Vitest (PR #3, PR #2):** Atualizados `next` e `eslint-config-next` (`16.4.5` → `16.5.1`), `vitest`, `@vitest/coverage-v8` e `@vitest/ui` (`5.1.0` → `5.1.2`).
- **Jest DOM (PR #6):** Atualizado `@testing-library/jest-dom` (`7.0.1` → `8.0.0`, compatível com `vitest 5.1.2` e `@testing-library/dom 10.4.1`, aprovado em `tsc`, `eslint` e `601/601` testes).
- **Grupo NPM (PR #4 — 28 pacotes compatíveis):** Atualizados `@hookform/resolvers` (`7.0.19`), componentes `@radix-ui/*`, `@tanstack/react-query` (`5.108.7`), `@uiw/react-md-editor` (`4.2.7`), `axios` (`1.22.0`), `i18next` (`27.2.12`), `i18next-browser-languagedetector` (`8.3.1`), `mermaid` (`12.4.1`), `react-hook-form` (`7.93.0`), `react-i18next` (`18.0.3`), `tailwind-merge` (`3.7.3`), `@types/node` (`22.20.8`) e `@types/react` (`19.3.4`), preservando override `ws` (`8.23.2`).
- **Vulnerabilidades transitivas (`RG03-010`, `RG03-011`):** Preservado `filelock == 4.6.0` (superando `4.3.0` do PR #7) com `0` alertas no `uvx pip-audit --local`; atualizado `@typescript-eslint/*` (`8.72.2` → `8.76.0`) / `minimatch` (`10.2.6` → `11.0.13`) via `npm audit fix`, alcançando `found 0 vulnerabilities` em `npm audit` completo e `--omit=dev`.

## [Unreleased] — Release Gate 02

### Added
- **Override oficial de testes Coolify e CI endurecido:** Adicionado `deploy/compose.coolify.test-override.yml` e `scripts/validate_compose.py` com parser YAML estrito contra chaves duplicadas e tags `!override`/`!reset`; `.github/workflows/ci.yml` atualizado e workflow manual `.github/workflows/e2e-manual.yml` adicionado (`RELEASE-001`, `RELEASE-002`, `RELEASE-011`).
- **Identidade física de armazenamento (`RELEASE-003`):** `scripts/init-stack` passa a exigir `.bucketows-storage-identity` (`BUCKETOWS_STORAGE_ID`), correspondência com `EXPECTED_STORAGE_ID`, espaço mínimo configurável (`MIN_FREE_SPACE_MB`) e `create_host_path: false` no `deploy/compose.coolify.yml`, sem nunca criar o sentinela automaticamente.
- **Backup coordenado consistente e restauração em 2ª stack (`RELEASE-004`, `RELEASE-005`):** Adicionada migration `32.surrealql` (`backup_quiesce_until`), endpoints internos `/api/v1/internal/backup/{quiesce,resume}`, pausa cooperativa nos workers, reconciliação SHA-256 no `scripts/backup` e suíte `tests/e2e/test_coolify_production_gate.py` validando restauração completa via Restic em uma segunda stack Docker isolada.
- **Preparação automática dos modelos e fala PT-BR real (`RELEASE-006`, `RELEASE-007`, `RELEASE-008`):** Removido o profile manual `init-models` de `deploy/compose.coolify.yml`, adicionados `scripts/prepare-ollama-models` e `scripts/prepare-whisper-model` (com verificação prévia, retries, modo degradado opcional e isolamento de volumes) além da fixture sintetizada `tests/fixtures/fala_ptbr_bucketows.wav` para validar Ollama + Faster Whisper reais em CPU no Docker Desktop.

### Fixed
- **Correção estrutural do Compose de produção (`RELEASE-001`):** Removido bloco corrompido de `bucketows-whisper-init` dentro de `bucketows-web.depends_on` e removida duplicação de `bucketows-api` em `deploy/compose.coolify.yml`, adicionando healthchecks em todos os serviços principais.
- **Consistência atômica da persistência (`RELEASE-010`):** Adicionados `SurrealBackend.patch_fields`, `renew_gpu_lease`, `PersistentModelMap.patch`, incremento atômico de `permission_epoch`, decréscimo atômico de `ref_count`, proteção `WHERE revoked = false` / `deleted_at = NONE` / `worker_id` e correção do nome de tabela `user_session` em `open_notebook/auth/service.py`, cobertos por `tests/security/test_release_gate_controls.py`.

### Security
- **Credenciais independentes sem fallback (`RELEASE-009`):** Removidos fallbacks de senha entre `SURREAL_ROOT_PASSWORD`, `SURREAL_MIGRATION_PASSWORD`, `SURREAL_PASSWORD`, `SURREAL_BACKUP_PASSWORD`, `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`, `BOOTSTRAP_TOKEN`, `RESTIC_PASSWORD`, `EGRESS_SHARED_TOKEN` e `BACKUP_COORD_TOKEN`, com validação estrita no startup (`open_notebook/security/secrets.py` e `open_notebook/cli/db.py`).
- **Atualizações de dependências (`RELEASE-012`):** `filelock` atualizado de `4.2.9` para `4.6.0` (`pyproject.toml` / `uv.lock`), `cryptography==50.0.0` / `python-dotenv==1.2.2` / `pyotp==2.12.5` em `docker/transcriber.Dockerfile` e override `ws` atualizado para `8.23.2` em `frontend/package.json` (`0` vulnerabilidades high/críticas no `npm audit --audit-level=high` e no `pip-audit`).

## [Unreleased] — Auditoria Corretiva

### Added
- **Persistência integral em SurrealDB v2 (Migration `31.surrealql`):** Adicionadas tabelas `bootstrap_state`, `system_flag`, `google_auth_config`, `oidc_pending_state`, `processing_job`, `gpu_lease`, `ai_provider_credential`, `egress_policy`, `ai_usage_log`, `restore_execution` e sequência monotônica `audit_event.seq` com índice único (`open_notebook/database/state_store.py`).
- **Bootstrap único protegido por `BOOTSTRAP_TOKEN`:** Controle atômico em banco (`WHERE initialized = false`), expiração por TTL, rate-limit/bloqueio persistido contra força bruta e suporte na UI de `/login`.
- **Workers compartilhados pela fila `processing_job`:** Implementado `commands/bucketows_worker.py` (extração multi-formato/OCR/MOBI + embeddings Ollama + indexação em `extracted_chunk`) e conectado `commands/transcriber_worker.py` (FFmpeg + Faster Whisper offline por WAV 16 kHz PCM + indexação de segmentos).
- **Adaptadores externos e anti-DNS rebinding no `bucketows-egress`:** Implementada execução real via gateway para OpenAI, compatíveis (OpenRouter, DeepSeek, OpenCode Zen, Mistral, Groq, xAI, Together, Fireworks, Azure OpenAI), Anthropic Claude e Google Gemini (substituindo `HTTP 501` em `api/v1/rag_chat_router.py`), com fixação do IP validado em `open_notebook/security/egress_gateway.py`.
- **Implantação integrada Coolify (`deploy/compose.coolify.yml`):** Provisionamento autossuficiente de `init` (validação de montagem real via `/proc/self/mountinfo`), `db`, `db-migrate` (papéis separados `DB:OWNER`, `DB:EDITOR`, `ROOT:VIEWER`), `ollama:0.40.22` (`OLLAMA_NO_CLOUD=1`), `clamav-updater` + `clamav:1.5.5-debian13-slim` isolado, profile `init-models`, `api`, `worker`, `transcriber`, `egress`, `backup` (Debian Trixie glibc compatível com `surreal` CLI) e `web`, com todos os serviços internos restritos a redes `internal: true`.

### Security
- Desabilitados por padrão todos os routers legados sem escopo do Open Notebook em `api/main.py` (`ENABLE_LEGACY_UNSCOPED_ROUTERS=false`), mantendo apenas `/api/v1/*`, `/api/config`, `/health` e `/`, além de inventário em `/api/v1/admin/security/routes-inventory`.
- Removida a conectividade não interna de `bucketows-edge-net`, impedindo saída direta da API para a internet; corrigida restauração idempotente no script `scripts/restore` para importação Restic + SurrealDB em banco limpo.

## [Unreleased] — BucketOWS (Base Inicial)

### Added
- **Identidade e Governança BucketOWS:** Fork endurecido do Open Notebook congelado no commit `214788ab66734d9e17d30a3a6c851472eaf0b382`, com paleta própria, logotipos SVG (`docs/assets/branding/` e `frontend/public/`), banner bilíngue (`README.md` em `pt-BR` e `README.en.md` em inglês) e estrutura documental completa em `docs/`.
- **Autenticação Individual e Sessões Revogáveis:** Argon2id com política mínima de 15 caracteres (`open_notebook/security/passwords.py`), bootstrap de uso único do primeiro superadministrador, cookies `HttpOnly`/`SameSite`, proteção CSRF e limitação contra força bruta, preparação para Google OIDC (`UserIdentity`, `sub`, PKCE, sem vinculação automática por e-mail) e MFA TOTP com códigos de recuperação em hash (`open_notebook/auth/`).
- **Autorização Granular (RBAC + Escopo + Herança):** Papéis padrão incluindo `SystemAdmin` sem acesso automático ao conteúdo das bibliotecas (`DEC-027`), papéis personalizados, políticas por biblioteca/diretório/documento, simulação de impacto de movimentação e verificação de permissões exclusivamente no backend.
- **Cofre de Arquivos, Quarentena e Processamento:** Endereçamento opaco por UUID/SHA-256 (`open_notebook/vault/storage.py`), proteção de disco em 75%/85%/90%, deduplicação com contagem de referências, lixeira com retenção de 30 dias e `DeletionTombstone`, integração ClamAV fail-closed + anti-ZIP bomb (`quarantine.py`), extratores multi-formato com rejeição de MOBI DRM (`open_notebook/processing/extractors.py`) e fila com controle `GPU_CONCURRENCY=1`.
- **Transcrição, RAG Isolado, Egress Guard e Backup:** Transcrição local via FFmpeg + Faster Whisper com exportação TXT/MD/SRT/VTT (`open_notebook/transcriber/`), pesquisa híbrida `pt-BR` + vetorial com pré/pós-filtragem sem busca global em escopo vazio (`open_notebook/rag/engine.py`), cliente de IA sem mutação de `os.environ` (`open_notebook/ai/isolated_client.py`), `EgressPolicyGuard` com DLP e anti-SSRF, auditoria encadeada por SHA-256 (`open_notebook/security/audit.py`), criptografia AES-256-GCM versionada (`KeyRing`) e serviço de backup Restic com manifestos SHA-256 (`open_notebook/backup/service.py`).
- **Infraestrutura Containerizada e Automação:** Dockerfiles não-root (`docker/`), stacks Compose para Coolify, desenvolvimento, testes, integração, E2E e CPU (`deploy/`), migração SurrealDB `30.surrealql` e scripts operacionais (`scripts/`).
- **Interface Web BucketOWS (`frontend/`):** Localização padrão `pt-BR`, remoção de senha em `localStorage`, telas de biblioteca, transcrições sincronizadas e central administrativa de segurança (`/library`, `/transcripts`, `/admin/security`).

### Fixed
- **Autenticação de banco não-root no SurrealDB v2:** Atualizado `open_notebook/database/repository.py` (`db_connection`) para enviar `namespace` e `database` no `signin()` quando usando usuário de escopo de banco (`bucketows_app`), preservando fallback controlado para credenciais root durante bootstrap e migrations.
- **Bootstrap e registro da migration 30:** Corrigida sintaxe de `DEFINE USER ... PASSWORD` literal em `open_notebook/cli/db.py` e adicionada a migration `30.surrealql` / `30_down.surrealql` em `AsyncMigrationManager`.
- **Execução não-root sem SQLite global (`DEC-032`):** Ajustado `open_notebook/config.py` para usar caminhos graváveis sob `STORAGE_ROOT/tmp` com fallback seguro e substituído `sqlite3.connect(LANGGRAPH_CHECKPOINT_FILE)` por `MemorySaver` nos grafos legados (`open_notebook/graphs/chat.py`, `source_chat.py`), eliminando `PermissionError` e `OperationalError` em containers `USER 10001`.
- **Conectividade Web ↔ API e inicialização de sessão no frontend:** Exposto `/api/config` como rota pública mínima de diagnóstico, definido `API_URL=/api` + `ARG INTERNAL_API_URL` no build standalone (`docker/web.Dockerfile`), corrigida condição de corrida de `authInitialized` / `isCheckingAuth` em `auth-store.ts` / `use-auth.ts` que redirecionava reloads frios antes de `/api/v1/auth/me`, e corrigido ajuste responsivo mobile na tela `/library`.

### Security
- Removida autenticação por senha compartilhada, Bearer estático global, documentação Swagger pública fora de desenvolvimento e verificação automática de versão no GitHub em runtime (`ALLOW_EXTERNAL_TELEMETRY=false` por padrão).
- Adicionados middlewares `EnforceSessionGuardMiddleware`, `CSRFProtectionMiddleware` e `SecurityHeadersMiddleware` na API FastAPI (`/api/v1/*`).

---

## [Upstream Reference - Open Notebook Unreleased prior to fork]

### Changed
- **Docling options follow the document engine.** In Settings → Content Processing, OCR, formulas, image descriptions and the vision endpoint fields are disabled while the document engine is **Simple**, which never uses them, with a hint explaining why. Their saved values are kept (#1651)

### Fixed
- **Retry is refused while a source's job is still waiting in the queue.** `POST /api/sources/{id}/retry` checked for a `queued` command status, which surreal-commands never reports: a job waiting in the queue is `new`. A retry was therefore accepted while the original job was still queued, and the source could be processed twice in parallel. The check now refuses the retry while the command is `new` or `running`, and concurrent retries of one source are serialised so two of them can no longer both pass the check and queue two jobs (#1697)
- The source installation guides now use `127.0.0.1` for SurrealDB started with `make database`, matching the address published by Docker Compose (#1664).
- **The back button on a source page is translated.** It always read "Back to Sources" in English, whatever the interface language; it now uses the translated "Back" label (#1685)
- **Collapsing a column on desktop no longer hides it on mobile.** A Sources or Notes column collapsed on desktop opened as a narrow strip in the notebook's mobile tabs, and expanding it there changed the desktop preference. The mobile tabs now always show the full list (#1689)
- **More of the interface follows the selected language.** The validation messages of the Add Source form, the tooltips for collapsing and expanding the notebook columns, and the "Select credential" placeholder in the delete-credential dialog were always in English (#1687)
- **The Add Existing Source picker says when search fails.** A failed search used to be swallowed: the list silently fell back to the newest 100 sources, so typing appeared to do nothing and older sources were unreachable while search was down. The dialog now keeps the query, shows "Search failed. Try again." instead of the list, and ignores results or failures from stale requests. A later successful search, clearing the query, or reopening the dialog clears the error (#1695)
- **Citations in a note are now clickable.** A note written by a model, or saved from a chat answer, kept showing its `[source:abc123]` / `[note:xyz]` markers as plain text while the same text rendered as a link in the chat. The note editor's preview now renders those markers as compact citations (`[source]`, `[note]`, `[insight]`) that open the referenced source, note or insight, and a note card shows the compact marker instead of the raw id. Markdown inside code blocks is left alone (#1647)
- **Text search no longer scans the whole library.** The notebook scope added in migration 24 made SurrealDB ignore the full-text indexes, so every text search read every row of the tables it searches, embeddings included, even when nothing matched. Migration 29 restores the indexes for scoped and unscoped searches; results and their order are unchanged (#1636)
- **`make stop-all` and `make worker-restart` work on Linux.** Their `pkill -f` lines also matched the `sh -c` shell running them, so make stopped at the first one: `stop-all` left the worker and the API running and never ran `docker compose down`, and `worker-restart` never started the worker again. The patterns now use the bracket form `make status` already uses
- **A provider with no credit left no longer blocks the queue.** When the AI provider reports exhausted credit or quota (OpenAI `insufficient_quota`, Anthropic "credit balance is too low", …), source processing, transformations and embeddings fail on the first attempt with a message saying so, instead of retrying for minutes as if it were a rate limit. Plain rate limits, including Gemini's per-minute quota, are still retried (#1660)

## [1.16.0] - 2026-11-29

### Added
- **Download a podcast episode.** Completed episodes have a **Download** button on their card and in **Details**, which saves the audio as an `.mp3` file named after the episode. This gives Safari users a way to save an episode, since Safari's player has no download option. The button saves the audio the card has already loaded with the auth header, so no second request is made (#1632)
- **Notebook chat streams its answer.** `POST /api/chat/execute/stream` runs the same chat graph as `/api/chat/execute` and returns the reply as Server-Sent Events: `user_message`, then a `token` event per delta, then `complete` with the cleaned answer that was checkpointed. The chat column renders tokens as they arrive, shows a **Stop** button during a turn, and a stopped turn keeps its partial answer. `thinking` blocks are filtered out of the token stream, and the turn is still checkpointed exactly like the buffered endpoint. Turns on the same session queue behind each other instead of generating from a stale history (#1412)
- **Mermaid diagrams in answers.** A ` ```mermaid ` block in a chat, Ask or insight answer now renders as a diagram that follows the light/dark theme, with a **Show code** / **Show diagram** toggle. Invalid or still-streaming syntax stays as a regular code block. Mermaid is loaded only when a diagram appears, in strict security mode (#1625)
- **Set the Docling vision endpoint in Settings.** While **Describe images and charts** is on, Settings → Content Processing shows **Vision endpoint URL**, **Vision model** and an optional **Image description prompt**, so pointing image descriptions at your own vision model no longer means editing the compose file. An empty field keeps the matching `CCORE_DOCLING_VISION_*` worker variable in effect. The API key stays in `CCORE_DOCLING_VISION_API_KEY`, since settings are stored unencrypted. The URL is checked like every other user-supplied URL when it is saved and again before each extraction; migration 28 adds the fields (#1561)
- **Image descriptions through your own vision model.** With **Describe images and charts** on, Docling can now send images to any OpenAI-compatible endpoint (vLLM, Ollama, LM Studio, a hosted API) instead of its small built-in model: set `CCORE_DOCLING_VISION_URL` and `CCORE_DOCLING_VISION_MODEL` for the worker, plus optional `_API_KEY`, `_PROMPT`, `_MAX_TOKENS`, `_TIMEOUT` and `_TOKEN_PARAM`. Requires content-core 2.3. Without the URL nothing changes and nothing leaves the machine (#1478)
- **Arabic README.** An Arabic translation of the README is at [docs/i18n/ar/README.md](docs/i18n/ar/README.md), linked from the README's language bar (#1551)
- **Turkish README.** A Turkish translation of the README is at [docs/i18n/tr/README.md](docs/i18n/tr/README.md), linked from the README's language bar (#1549)
- **Duplicate source warning.** Adding a single source now checks whether it looks like one you already have: the same link (ignoring tracking parameters, trailing slashes and similar noise), the same pasted text, or the same file name or title. If so, a dialog lists the matches and lets you cancel or add it anyway. The check never blocks: if it fails, the source is added as before. Batch adds are not checked (#257)
- **Save an insight as a note from the UI.** The insight dialog has a **Save as Note** button: pick a notebook (preselected when you have only one) and the insight becomes a note in it, without a reload. This was possible only through the API since the move to the Next.js UI (#1469)

### Changed
- **Running from source now needs Node.js 22.12 or newer** (was 20.9). The frontend moved to i18next 27 and vitest 5, which dropped Node 20; Node 20 itself reached end of life in April 2026. Docker installs are unaffected: the image already builds on Node 22 (#1611)
- **Docker Compose reads the encryption key and password from `.env`.** The shipped `docker-compose.yml`, and the example compose files, interpolate `OPEN_NOTEBOOK_ENCRYPTION_KEY` and `OPEN_NOTEBOOK_PASSWORD` the same way the shipped file already does for `SURREAL_USER` and `SURREAL_PASSWORD`. Other settings still go in the `environment:` block. The key still defaults to `change-me-to-a-secret-string` when it is unset, and an empty password still leaves authentication off. **If you changed the key in an older copy of the compose file, carry that key into `.env` (or into the new file) before `docker compose up -d`.** Otherwise the placeholder comes back and stored credentials cannot be decrypted. An install that keeps its edited compose file is unaffected (#1476)

### Security
- **The app now warns about the public example encryption key and a missing password.** When `OPEN_NOTEBOOK_ENCRYPTION_KEY` is still `change-me-to-a-secret-string`, the fallback in the shipped compose files, the API logs a warning at startup and **Manage → Models** shows a banner with how to replace it. **Settings** shows a banner when no password is set. Each banner can be dismissed and comes back after an upgrade while the condition holds (#1475)
- **Dependency security updates.** Python: `pillow` 13.0.0, `filelock`, `virtualenv`, `authlib`, `aiohttp`, `pyasn1`, `mcp`, `fastmcp`, `tornado`, `certifi`, `dnspython`, `fsspec`, `multidict`, `opentelemetry-api` and the `langgraph` packages move to versions with the published fixes, and the new floors are pinned in `constraint-dependencies` so a future lock can't resolve back. Frontend: `katex` 0.19, `vite` 7.3.7, `vitest` 4.1.12, `follow-redirects` 1.16.2 and `postcss-selector-parser` 6.1.5 (#1563)
- **Without a password, the API only answers browser pages on its own host.** When `OPEN_NOTEBOOK_PASSWORD` and `CORS_ORIGINS` are both unset, the API used to accept cross-origin requests from any web page, so a page you visited could call an unauthenticated Open Notebook through your browser and read the answers. The default now admits only `localhost` origins and pages on the same host name the browser used to reach the API, which is where the UI lives. The default UI keeps working from this machine, the LAN or a VPS. If the UI and the API are served from different host names (for example behind a reverse proxy), set a password or list the UI origin in `CORS_ORIGINS`. CORS only stops other pages from reading the answers; it is not authentication (#1556)
- The API logs a warning at startup when `OPEN_NOTEBOOK_PASSWORD` is not set, saying that authentication is disabled and how to fix it. (#1555)
- **`soupsieve` 4.1.** The CSS selector engine behind BeautifulSoup moves from 2.9 to 4.1, which fixes four denial-of-service bugs (exponential or polynomial time, and unbounded recursion, on crafted selectors or untrusted HTML). The floor is pinned in `constraint-dependencies`. soupsieve 3.0.2 and later need Python 3.11.5 or later, so `requires-python` is now `>=3.11.5,<3.13`; the Docker image runs Python 3.12 and is not affected (#1613)

### Fixed
- `make status` detects a running API on macOS whether it was started with `run_api.py` or directly with Uvicorn (#1630)
- Notebook card action menus now have a localized accessible name and remain visible when focused with the keyboard (#1403).
- **Slow requests no longer fail after 30 seconds behind the frontend.** The frontend's `/api/*` proxy cut requests off at 30 s while the browser client waits up to 10 minutes, so a text search taking around 30 s failed with an Internal Server Error and the Add Existing Source picker silently stopped filtering. The proxy now waits up to 10 minutes as well (#1637)
- **Chatting next to a long source no longer freezes the page.** The source page parsed and rendered the whole source text again on every chat update (the message being sent, the answer arriving, the session refreshing), so with a long source each message locked the page for seconds and the answer showed up late. The Markdown renderer now renders again only when its text changes; the Embed and Download actions in the source dialog no longer re-render a long source either (#1635)
- **Retrying a source that is still processing is now rejected.** A retry sent while an earlier one was already queued or running used to start a second, concurrent processing job for the same source; it now gets a 400 error. Two requests sent at the very same moment can still both get through (#1646)
- **The language picker no longer lists blank names.** A locale whose CLDR display name is missing now falls back to its BCP 47 code instead of an empty entry (for example `pt-PT`) (#1640)
- Content processing now reloads saved settings for each source, so changes to extraction engines, OCR, image descriptions and YouTube languages take effect without restarting the worker (#1616).
- **Counts and dates follow the interface language.** "1 insights", "1 messages", "1 sources selected", "1 items selected" and the chat's "1 Sources" badge now use singular and plural forms in every language. The timestamps on the source page, the Add Existing Source and duplicate-source dialogs and the embedding rebuild status are formatted in the interface language instead of the browser's. An empty source chat reads "Start a conversation about this source" (it said "this Sources"), the **Test** and **Models** buttons on a provider configuration are translated, and the language-switch overlay no longer falls back to Chinese text (#1402)
- **A source that fails processing says which one it is and why.** It no longer stays titled "Processing...": it takes its URL or file name (or shows as untitled for pasted text), and the real title still replaces that if a retry succeeds. The source card and the source page show the failure reason instead of a generic "Source processing failed" (#1397)
- **Interface polish and accessibility.** Wide tables and code blocks in a chat answer scroll inside the message instead of being clipped. The chat send button is disabled, with a hint, when no chat model is configured. Notifications appear at the top of the window, so they no longer cover the chat input. Notes and search results without a title show "Untitled" instead of a blank card, the relevance badge is hidden for text search (its raw score could be negative), and the notebook search hides Recently Viewed while filtering. The "Notebook not found" page links back to Notebooks, long notebook names are clamped in the header and truncated in Manage Notebooks, and the Embedded column header no longer overlaps Actions in All Sources. Notebook cards can be opened with the keyboard, and the chat send button, note and source menus, the Manage Notebooks checkboxes and the remaining icon-only buttons have names for screen readers (#1403)
- The notebook and source chat composers and session switchers stay disabled while the first message of a new chat is creating its session, so a reply can no longer land in a session you switched to and a failed send can no longer restore stale text (#1597)
- Ollama embedding models such as `embeddinggemma` and `qwen3-embedding` are now discovered as embedding models instead of language models (#1585)
- Podcast episode and speaker profile action menus now have localized names for screen readers (#1403).
- **A podcast with an incomplete profile no longer disappears.** Generating with an episode profile missing its outline or transcript model, or a speaker profile missing its voice model, now fails at once with a message naming the profile and the missing model, and nothing is queued. A failure later in generation shows up as a failed episode in the Podcasts list instead of no episode at all, and retrying a failed episode keeps it if the retry is rejected (#1400)
- The provider credential dialog (Manage → Models → Add configuration) fits on short screens. It is capped at 90% of the window height and the form scrolls inside it, so the title, the close button and the Save/Cancel buttons stay reachable (#1507)
- Transformation deletion confirmations no longer show a source-deletion title (#1402)
- **`NEXT_PUBLIC_API_URL=/api` no longer requests `/api/api/...`.** A trailing `/api` on the API URL is dropped once, when the URL is resolved, so every request that adds its own `/api` (config check, API client, sign-in) gets a single one (#1522)
- **Vector search returns sources again.** `fn::vector_search` grouped, ordered and limited in a single `SELECT`; SurrealDB returns grouped rows in group-key order, so the `ORDER BY similarity DESC` was inert and the `LIMIT` truncated a list ordered by record id. Because `note:` sorts before `source:` and `source_insight:`, any `match_count` below the number of embedded notes returned notes **only**, silently discarding sources that scored higher than every note in the result — an instance that accumulates notes gradually stopped being able to return any source at all through vector search, with no error and no indication that anything had been filtered. Migration 26 splits the final statement so the grouped set is ordered and limited after grouping, with `id` as a tie-break for determinism. The signature is unchanged, including the optional `notebook_ids` from migration 24 (#1431)
- **Text search ranks the best match first.** `fn::text_search` had the same single-`SELECT` group/order/limit as vector search, so results came back in record-id order (notes before sources) and the `LIMIT` could drop the best match. Nothing re-sorted them afterwards, so the wrong order reached the search page and Ask as-is. Migration 26 now fixes both functions the same way (#1505)
- Search result counts use the correct singular and plural forms in every supported language (#1402)
- Adding a source that is already in a notebook no longer links it a second time. The duplicate check looked the link up in the wrong direction, so each call added another link: the notebook's source count went up and the source was listed twice (#1533)
- **Notebook chat no longer refers to a search tool it doesn't have.** The chat system prompt told the model that document ids come from a search tool; it now says they are the ones in the provided context. The API reference and the `/api/chat/execute` schema now say that its `context` field takes the `context` object returned by `/api/chat/context`, not the `context_config` sent to it (#1553)
- **A NUL byte in a text source no longer stops the worker.** Text with a NUL byte (`\x00`, which some PDF text extraction produces) failed with `Failed to queue processing`, but still left a queued job that SurrealDB could not read back. The worker's queue query then failed on every poll, so all background processing stopped until the row was deleted by hand. A NUL byte in a new source's text, title or URL, or in an edited title or topics, is now rejected with a 422 that names the problem, and no job is submitted with one. To remove a job left by an older version, see [Processing Issues](docs/6-TROUBLESHOOTING/processing-issues.md#sources-stay-queued-waiting-to-be-processed) (#1558)
- Opening a notebook or a source no longer changes its *updated* time. Recording the view used to bump `updated`, so lists sorted by last update reordered just from being looked at. Migration 27 stops the field from refreshing on every write; real edits still set it (#1398)
- Podcast generation no longer fails with "Speaker profile '...' not found" for a profile that exists. Looking a speaker profile up by its record id could come back empty on some deployments; the lookup now filters the table by id (#1489)
- **Bold text in Chinese, Japanese and Korean renders.** Chat, Ask, insights, transformation output and the note preview showed literal `**` when the bold text ended in punctuation and a CJK letter followed, as in `**注意：**请先备份` or `**요일(일)**입니다`. CommonMark only closes emphasis there before a space or punctuation, which CJK text doesn't use between words. The Markdown renderers now use `remark-cjk-friendly` (#1403)
- **Audio sources honor a UI-configured speech-to-text credential.** Source processing resolved the default speech-to-text model's provider and name but never provisioned its linked credential into the environment, so content-core built its transcription client from process env vars only. An audio source would fail with `ConfigurationError: ... API key not found` even with a credential configured in Manage → Models and no matching env var set. Processing now provisions the speech-to-text model's own linked credential (or the provider's first credential when none is linked) before content-core runs. The same class of bug was fixed for embeddings in #567 (#1534)
- **Deleting a source no longer reports success when nothing was deleted.** A SurrealDB transaction conflict (e.g. while the worker writes embeddings) is retried up to 3 times; if it still fails, `DELETE /api/sources/{id}` returns 500 instead of 200. The uploaded file is removed only after the database records are gone, so a failed delete no longer leaves a source without its file. Deleting a notebook together with its exclusive sources likewise returns an error when one of those sources can't be deleted, instead of deleting the notebook and leaving the source behind in no notebook (#1510)
- Source deletion notifications no longer incorrectly tell users to enable a setting to remove uploaded files. The message is corrected in all 14 languages (#1471)
- **Speaker profiles only accept a text-to-speech model as voice model.** Creating, updating or duplicating a profile whose voice model, or a per-speaker voice override, has another model type now fails with a clear error instead of breaking the podcast late in generation (#1488)
- **A malformed notebook id is a 400 again, not a 500.** `GET /api/notebooks/abc123` handed the path segment straight to `ensure_record_id()`, which lets SurrealDB's parse error escape; the router's catch-all `except Exception` then answered 500 and leaked the driver's `invalid string provided for parse. the expected string format is "table_name:record_id"` into the response body. The id is now validated into an `InvalidInputError` that the global handler maps to 400 — the status its sibling single-record endpoints (`/api/sources`, `/api/notes`, `/api/transformations`) already return for a bare id. Well-formed ids, and the 404 for an id that parses but names no record, are unchanged (#1452)
- **Citations like `[source:source:abc]` open the source.** Models sometimes repeat the table prefix in a citation; the chat's citation parser now skips the repeat (it used to link to `source:source`), and `ensure_record_id()` collapses it (`source:source:abc` → `source:abc`) instead of producing an id that fails (#1521)
- Ask hides the submit shortcut hint and ignores Cmd/Ctrl+Enter until an embedding model is configured (#1402).
- **Auto-assign Defaults picks a current model.** The preference table now lists current OpenAI (`gpt-5-mini`, `gpt-5`, `gpt-4.1`, `gpt-4o`), Anthropic (`claude-sonnet`, `claude-haiku`) and Mistral (`mistral-medium`, `mistral-large`) families, so auto-assign no longer defaults to a 2024-era model such as `gpt-4o-mini` or an arbitrary Claude model (#1473)
- Default Transformation Prompt is now prepended to transformation prompts and remains available after running a transformation (#1465)
- **Source and podcast job status no longer shows "unknown" when `SURREAL_NAMESPACE` / `SURREAL_DATABASE` are unset.** The job queue (surreal-commands) fell back to `test`/`test` while Open Notebook used `open_notebook`, so the sources list and the podcast episodes list could not find the jobs' records. Both processes now set the Open Notebook defaults for the job queue at startup; explicitly set values are kept (#1466)
- **The Default Text-to-Speech Model is used by podcasts.** A speaker profile without a voice model now falls back to it instead of failing with "has no voice model configured", so the seeded `solo_expert`, `business_panel` and `tech_experts` profiles work as soon as a default is set in Manage → Models. Other speaker profiles without a voice model are kept instead of dropped when a default exists. Generating is only rejected, before anything is queued, when neither the profile nor the default has a model (#1467)
- **Ask uses the Tools Model by default.** The Ask page now runs strategy, answers and final answer on the Tools Model from Default Models, falling back to the Chat Model when none is set; models picked in Advanced still override it (#1468)
- Sources that are still processing or have failed are no longer automatically included in notebook chat. Their default context is applied after processing completes; manual and bulk selections are preserved. Status checks back off while a command remains unknown (#1397).
- **Insight cards no longer show raw markdown.** The preview under each insight on a source page cut the first 180 characters of the markdown, so `##`, `**` and `*` markers showed up in the card (the detail dialog was already rendered correctly). The preview is now plain text: headings, emphasis, list markers, links and table borders are stripped before truncating (#1494)
- Chat no longer loses a message that fails to send (network down, API error): the text goes back into the input so you can send it again. The first message of a new chat also stays on screen while the answer is generated, instead of disappearing until it arrives. Both apply to notebook and source chat (#1391)
- **A duplicate profile name is a 409 again, not a 500.** `POST /api/episode-profiles` and `POST /api/speaker-profiles` with a name that already exists are rejected by the unique indexes from migration 7 (`idx_episode_profile_name` / `idx_speaker_profile_name`), and each router's catch-all `except Exception` turned that into a generic 500 — so a client could not tell "that name is taken" from "the server is broken", and the form showed a generic error. Renaming a profile onto a taken name failed the same way. The rejection is now translated into a typed `ConflictError` that the global handler maps to 409 with a message naming the profile, matching what the client can act on. SurrealDB reports a rejected index in the message text rather than a typed driver exception, so the translation keys off the same "already contains" wording the repository layer already uses for bulk inserts; every other database failure still answers 500 (#1451)
- Failed write requests are no longer automatically sent a second time by the frontend. Retries must be requested explicitly by the caller (#1395).
- Notes saved from a source insight are now marked as AI-generated instead of Human (#1469)
- The Add Source file picker no longer offers `.zip`, `.tar` and `.gz` files. Archives aren't supported, so uploading one always failed with "Unsupported file type". The hint under the picker and the FAQ no longer list ZIP archives as supported either (#1472)
- Azure OpenAI credentials created in Manage → Models now work for models, not only for Test Connection. The form has an optional **API version** field, and a credential without a version uses `2024-10-21` unless `AZURE_OPENAI_API_VERSION` (or a per-modality variable) sets one, even after another Azure credential with its own version has been used. Before, model calls failed with "Azure OpenAI API version not found" (#1470)
- **Uploads over 100 MB through the frontend proxy explain the limit instead of failing with a bare 500.** When `API_URL` points at the frontend's own URL and `/api/*` reaches the frontend, uploads go through the Next.js rewrite, which cuts bodies over 100 MB. The Add Source dialog now checks file sizes first in that setup (a small `/api/frontend-proxy` route tells it apart from a reverse proxy that routes `/api/` straight to the API), names the files that are too large and says how to route `/api/` straight to port 5055; nothing is sent. Direct API calls are unchanged and still answer with the API's 413 (#1477)
- **Simplified Chinese reads consistently.** 118 zh-CN strings were corrected by a native speaker: each concept (profile, speaker profile, insight, transcript, briefing) now has one translation across the interface, and strings whose meaning had drifted from the English say what the English says (#1449)

## [1.15.1] - 2026-11-03

### Changed
- **Documentation rewritten against the code.** Every page under `docs/` was checked against v1.15.0 and rewritten where it described an older or imagined product (#1458, #1459, #1460, #1461):
  - **Install:** one canonical path built on the shipped `docker-compose.yml`, with small override files for the Ollama and LM Studio variants. The network-exposure warning (bind ports to `127.0.0.1` or set a password) comes before the first `docker compose up -d`. Example encryption keys are generated, never copied. First-run setup lives in one place, [Connect a provider](docs/4-AI-PROVIDERS/index.md#connect-a-provider), and ends in a working chat via **Auto-assign Defaults**. The provider table is built from the provider registry: 24 providers, with the model types each one offers
  - **User guide and concepts:** insights are a first-class concept and the context mode is *Insights only*. Ask is described as three stages. UI labels match the current app. Invented features are gone (tags, export/share, batch transformations, page-number citations and others). About 6,200 lines became about 1,450
  - **Configuration and troubleshooting:** `environment-reference.md` is the one complete list of variables, each marked with which process reads it. Troubleshooting entries start from the exact error message the app shows; a new page covers source processing and podcast failures. Security docs cover PBKDF2 credential encryption and the back-up-before-migrating warning
  - **Development:** `architecture.md`, `testing.md`, `api-reference.md` and `code-standards.md` are rewritten from the code. A new playbook covers adding an AI provider. Dev setup lives on one page. The AGENTS files agree with the docs. Contributor conventions (Conventional Commits, CHANGELOG sections, pre-PR checks that match CI) are documented

### Fixed
- **Docs no longer recommend settings that do nothing.** `API_CLIENT_TIMEOUT` was never read by Open Notebook; the timeout guidance now covers what actually applies: `ESPERANTO_LLM_TIMEOUT` per model call (keep it below 600) and the web UI's 10-minute request limit (`NEXT_PUBLIC_API_TIMEOUT_MS`, build time only). Remaining `SURREAL_COMMANDS_MAX_TASKS` advice now uses `OPEN_NOTEBOOK_WORKER_MAX_TASKS`. Docker instructions no longer say to edit `.env` and `docker compose restart`: the shipped compose file doesn't load `.env` into the container and `restart` doesn't reload environment changes, so they now point to the `open_notebook` service's `environment:` block and `docker compose up -d`
- **Timeouts no longer read as connection failures.** A model that doesn't answer within `ESPERANTO_LLM_TIMEOUT` used to report "Could not connect to the AI provider"; it now says the provider took too long and how to raise the limit. Connection failures (including connect timeouts) keep the old message
- Error hints point to screens that exist: an authentication failure sends you to Manage → Models (not "Settings → Credentials"), and an unsupported podcast voice to Podcasts → Profiles. The empty Podcasts page points to the Generate Podcast button instead of chat screens that can't start a podcast
- **Italian is selectable in the language menu**, and dates are formatted in Italian. The menu now lists every registered language, so a new translation can't be left out again
- `make start-all` starts SurrealDB again (it pointed to a compose file removed long ago)
- The legacy `SURREAL_ADDRESS` / `SURREAL_PORT` fallback builds a valid database URL (`ws://host:port/rpc`, was `ws://host/rpc:port`); an address that already includes the port is kept as is
- `.env.example` names the chunking variables Open Notebook actually reads (`OPEN_NOTEBOOK_CHUNK_SIZE` / `OPEN_NOTEBOOK_CHUNK_OVERLAP`)

### Removed
- `POST /api/commands/jobs`, the generic "submit any background command" endpoint. Nothing in Open Notebook used it; every operation has its own endpoint. Job status (`GET /api/commands/jobs/{job_id}`) is unchanged.

### Security
- Source processing now enforces the uploads-directory and URL checks in the background worker itself, so they apply on every path that processes a source, not only when a source is created.
- Requires `content-core` 2.2.1 or later, which refuses link-local and cloud-metadata addresses on every redirect hop when fetching URLs.

## [1.15.0] - 2026-10-04

### Added
- **OpenDocument uploads and YouTube unblocking options.** `.odt`, `.ods` and `.odp` files (and `.htm`) can be uploaded as sources (content-core 2.2). New content-core settings are documented: `CCORE_YOUTUBE_PROXY` and `CCORE_YOUTUBE_COOKIES_FILE` get YouTube transcripts through when YouTube blocks the server's IP, and `CCORE_AUDIO_SEGMENT_MINUTES` controls how long audio is split for transcription (#1439)
- **SiliconFlow and Z.ai providers.** Both are available in Manage → Models with credential setup, connection test and model discovery (language models). SiliconFlow serves hosted DeepSeek, Qwen, GLM and Kimi models; mainland China accounts set the credential's Base URL to `https://api.siliconflow.cn/v1`. Z.ai serves the GLM family. Model discovery honors their Base URL override (from the credential or `SILICONFLOW_BASE_URL` / `ZAI_BASE_URL`), as it already did for OpenAI (#1409, #1437)
- **MiniMax text-to-speech.** MiniMax credentials now offer text-to-speech, and Discover Models lists `speech-2.8-hd` and `speech-2.8-turbo`, so MiniMax voices can be used in podcast speaker profiles. The connection test and model suggestions move to `MiniMax-M3` (1M-token context) (#1438)
- **New "Quiet Green" design foundation** — the first of three PRs applying the visual identity co-designed with the community in Discussion #1202. The design token system lands in `globals.css` (core palette, neutral reading surfaces, ink ramp, hairline borders, content-type hues, evidence/citation classes, context-state colors, a squared 4–6px radius scale and a near-flat shadow scale where popovers own the only real shadow); fonts move from Inter to Bricolage Grotesque (display) + Instrument Sans (UI) + Spline Sans Mono (data) via `next/font`; the shadcn primitives are restyled to the foundation's rules (fern green primary actions, red reserved exclusively for destructive/error, clay for warnings, teal as the AI/system voice, underline tabs, quiet neutral badges, teal focus ring); and hard-coded palette colors across 38 components were swept into the semantic tokens, which re-resolve automatically per theme. A dev-only living styleguide at `/dev/design` (404 in production) renders every token and primitive in both themes and serves as the review reference for the follow-up screen-by-screen PRs. Purely visual — no behavior, navigation or i18n changes
- **Screen-by-screen reskin in the "Quiet Green" language** (the second redesign PR): the app shell gets the recomposed tri-hue pebble wordmark (fern/gold/teal — no red left), a fern spine on the active nav item and destination-hued nav icons; the notebook workspace gets display-type titles, panel headers with identity ticks (sources sage / notes gold / chat teal), one-line source-card metadata with the overflow menu at top-right, and de-washed chat bubbles (the AI speaks in teal accents, never washed backgrounds); the notebooks home separates compact recently-viewed rows from active-notebook cards; the sources table gets the library treatment (content-type pebbles, quiet embedded pills, hover that raises the surface); dialogs and the source viewer are flattened (no card-in-card boxes, uniform breathing room, no ⋮/close collision); and Models/Settings/Podcasts/Transformations/Ask-Search get the badge diet, quiet audio-player containers, mono for data and teal AI accents. Still purely visual — no behavior, columns, navigation or i18n changes

### Changed
- **Podcasts on podcast-creator 0.13.** Outlines and transcripts are requested as schema-validated JSON, with an automatic fallback to plain JSON for endpoints that don't support JSON schema (0.13.1). The default output budget is now 8192 tokens for the outline and the transcript (was 3000 / 5000); set an episode profile's Max output tokens lower for models with a smaller limit. Episodes now have a ~400 ms pause between speaker turns, and audio combining no longer cuts the end of a turn (#1435)
- Podcast generation failures now carry a hint that matches the failure: a placeholder/renamed speaker name, a `voice_id` its TTS model doesn't support, and a response that was truncated rather than swallowed by `<think>` tags each get their own explanation. The GPT-5 extended-thinking note used to be the only hint, so the two most common real failures got either nothing or advice about the wrong provider (#1238)
- Community contribution intake now separates exploration from execution: feature requests, product/design/architecture ideas and contribution proposals start in GitHub Discussions, while Issues are reserved for reproducible bugs and maintainer-approved work items. The Issue chooser routes contributors accordingly, a structured Ideas Discussion form starts from user goals and outcomes, and the contributor/maintainer docs plus PR template now describe the Discussion → Issue → PR graduation path (#1204).
- Release image gate gained a `probe` scenario (`make release-test` runs it as part of `all`): container-level checks that a Python test suite can't cover because they depend on the shipped image's process supervision — `OPEN_NOTEBOOK_WORKER_MAX_TASKS` reaching the in-image worker (the supervisord `sh -c` expansion), and the worker surviving startup with `HTTP_PROXY` set while a user's `NO_PROXY` value is preserved (the internal SurrealDB websocket not being tunneled). Both were manual probes during the v1.14.0 release; they now run automatically. Release-process docs gained the post-tag re-cut sequence and a note on never leaving the version bump uncommitted (v1.14.0 retro)
- Python code is now formatted with `ruff format` across the repository, and CI fails when it isn't (`ruff format --check .` in the Backend Lint job). Formatting-only change (59 files); run `uv run ruff format .` before pushing
- Search page explains what each mode covers: text search matches source titles and full text, insights, and note titles and content, while vector search matches embedded source chunks, insights and note content only. Documented in `docs/3-FEATURES/search.md` and shown as a mode-aware hint under the search box, translated across all 14 locales (#1295, #1267)
- README star-history chart points at a working renderer; the previous endpoint had been returning a "GitHub restricted access to star data" placeholder (#1262)
- **Credential encryption now uses PBKDF2-HMAC-SHA256 (600k iterations) with versioned `pbkdf2v1:` ciphertext.** New keys are written in the new format; legacy values keep decrypting, and a one-shot `POST /api/credentials/migrate-encryption` pass upgrades stored keys (idempotent, fail-closed per record). Downgrade warning: versions predating this change cannot read the new format — back up the database before migrating (#1317)

### Fixed
- **Podcasts generate on a fresh install again.** Generation hands every speaker profile to podcast-creator, which requires a voice model on each; the seeded profiles ship without one, so any unconfigured profile failed every podcast with `validation errors for SpeakerConfig`, even when generating with a complete profile. Speaker profiles without a voice model are now left out of the config (with a warning), like unresolvable episode profiles already were; the selected profile still fails early with a clear error if it has no voice model (#1450)
- **The worker no longer stalls when a source is deleted before it is processed.** `Source.get()` raises `NotFoundError` for a missing record, so the job was retried as a transient failure (up to 15 attempts with backoff) and every job behind it waited; a missing source or transformation now fails the job immediately. Relatedly, loading a record no longer reports a database failure (e.g. a SurrealDB transaction conflict) as "not found": it raises a database error, so it stays retryable in jobs and returns 500 instead of 404 in the API (#1363)
- **Model calls default to a 180-second timeout.** esperanto 2.28 now enforces `ESPERANTO_LLM_TIMEOUT` on every provider (60 s by default); before, most providers used their SDK default and Ollama waited indefinitely. Open Notebook now sets 180 s when the variable is unset, so long answers and slower models aren't cut off at 60 s. **Ollama and other slow local setups** that relied on unlimited waits should set `ESPERANTO_LLM_TIMEOUT` explicitly, below 600 s (the web UI's request timeout) (#1434)
- Batch large embedding inserts into groups of 50 records and reuse one database connection across batches to reduce oversized WebSocket payloads and repeated sign-ins.
- `GET /api/notebooks` now normalizes `order_by` through the shared `_validate_order_by()` guard, keeping its stricter `name`/`created`/`updated` allowlist on top, so the two ORDER BY validators can no longer drift (#1416)
- **Source chat no longer repeats earlier answers in the streamed reply.** The stream sent every AI message in the checkpointed history, so the second and later answers arrived concatenated with all previous ones; it now sends only the new answer. The context badge ("1 Sources") is also restored from the saved session after a page refresh (#1393)
- API password authentication now accepts UTF-8 non-ASCII passwords; clients sending non-ASCII passwords as Latin-1 bytes must switch to UTF-8 (#1290)
- **Failed sources fail once, with a clear reason.** content-core 2.2 raises typed errors instead of returning empty content (unreachable host, page not found, malformed URL, corrupted file, unsupported type, YouTube without a transcript or blocked, misconfigured engine or speech-to-text model). Source processing now turns each into a short, actionable message, kept with the original cause in the worker log, and fails the job on the first attempt instead of retrying it up to 15 times. A blocked YouTube request points to the new `CCORE_YOUTUBE_PROXY` / `CCORE_YOUTUBE_COOKIES_FILE` settings (#1433)
- **Podcast episode profiles honor their `language` again.** The app's `prompts/podcast/{outline,transcript}.jinja` shadow podcast-creator's bundled templates (the library resolves `Path.cwd()/prompts/podcast/` before its own resources) and had lost the `{{ language }}` block, so a profile set to `he-IL` produced an English outline and English segment titles — the field looked supported and did nothing. A regression test now fails when a variable the bundled template uses is missing from the app's copy (#1238)
- **A copied prompt placeholder no longer aborts a podcast mid-generation.** Both podcast templates showed the model a fill-in JSON skeleton (`"speaker": "[Actual Speaker Name]"`, a bare `...`) inside a ```json fence while also instructing it not to use fences; models returned the skeleton verbatim, which failed podcast-creator's speaker-name validation and discarded the outline and every segment already generated. The examples now carry the episode's real speaker names and written-out sample values, so a verbatim copy is valid output; placeholders and truncation are banned explicitly; and for a run with a `language` set no sample is shown at all, since the only sample that can be hard-coded is English (#1238)
- **Ask answers are no longer silently truncated.** The three Ask stages (search strategy, per-search answers, final synthesis) were capped at 2000 output tokens, well below the 8192 that chat and transformations use. Token-dense languages such as Japanese hit the cap mid-sentence, and reasoning models spent the whole budget thinking and returned blank search terms, so Ask answered "no documents found" from a corpus that had the answer. All three stages now share an 8192 budget; a strategy with no usable search terms fails with an explicit error instead of running empty searches, and thinking-only partial answers are dropped before synthesis (#1221)
- A source embedding job that fails part-way through the batched insert now removes the embeddings it already wrote, so the source is no longer shown as embedded while search only sees part of it (#1390)
- **Remote Crawl4AI servers that require a bearer token work again.** Crawl4AI Docker ≥ 0.9.0 rejects unauthenticated external connections by default, so pointing `CRAWL4AI_API_URL` at a current instance failed URL processing. content-core is bumped to 2.0.7, which sends `CRAWL4AI_API_TOKEN` as `Authorization: Bearer`; the variable is documented in the environment reference, `.env.example` and `docker-compose.yml`. No behavior change when the token is unset (#1269, lfnovo/content-core#80)
- **Source Chat streaming no longer drops or corrupts tokens.** The SSE reader decoded each network chunk in isolation, so a `data:` line split across two chunks was silently discarded and a multibyte character straddling a chunk boundary rendered as `�`. The reader now keeps a carry-over buffer and streaming decoder, matching the pattern Ask already used (#1289)
- **Transformations no longer run on sources with no text.** A source whose extraction produced nothing (e.g. a link that failed to fetch) used to send the model an empty input and save whatever it invented as an insight. Generating an insight on such a source now returns "Source has no text content" and nothing is queued; the transformation graph rejects empty content too (#1394)
- **Markdown editor follows the app theme.** The note editor's preview/edit surface was hardcoded to light mode, making it unreadable in dark mode; it now tracks the effective theme, gated on store hydration so there is no light flash before the persisted theme loads (#1294, #1268)
- **Bullet and numbered list markers are visible again in the note editor preview.** Tailwind v4's preflight reset removed list markers that the preview library relies on the browser default for; two low-specificity rules restore them without affecting nested-list numbering or task lists (#1300, #1299)
- Long voice-model names no longer overflow the speaker-profile card in Podcasts → Episode Profiles; the badge truncates with a tooltip (#1259, #1196)
- Clearing a notebook or transformation description now persists after a refresh: the UI dropped the empty value from the update, and the API now treats an explicit empty or null `description` as a clear while an absent field still leaves it untouched. (#1396)
- Theme, Language and Sign Out actions in the expanded sidebar footer are left-aligned again (the Theme button was missing the icon padding the others get) (#1288)
- **YouTube transcript language preference is honored again.** `ContentSettings.youtube_preferred_languages` (exposed via `GET`/`PUT /api/settings`) was silently ignored since the content-core 2.x migration — source processing always used a hardcoded list, so videos with transcripts only in an unlisted language failed to import. The setting now reaches content-core's `youtube_languages`, and both the built-in default and the setting default gained Simplified and Traditional Chinese (`zh-CN`, `zh-TW`). Supersedes #1287
- **Vector search results are always returned in descending similarity order.** `fn::vector_search` orders inside the function, but the outer `SELECT *` wrapper did not reliably preserve that order for multi-result queries, so `POST /api/search` could return a weaker match first. Results are now re-sorted by similarity in the domain layer (#1306, #1301)
- **An empty model reply is now an error, not an answer.** Notebook chat and source chat stored a blank AI message that was replayed as context on later turns, and streaming Ask finished with an empty final answer and no error. All three now surface "The model returned an empty response" (transformations already did). A failed chat turn also no longer leaves the question in the conversation history, so retrying does not duplicate it, and streamed errors keep their specific message instead of a generic "AI service error" (#1392)
- **Anthropic connection test no longer reports retired Haiku ids as HTTP 403.** The status-code check matched "403" inside the date suffix of `claude-3-haiku-20240307`, turning a plain "model not found" into a permissions error. Status codes are now matched as standalone numbers for 401/403/429, and the registry's test model moved to a current Haiku id (#1303, #1282)
- **Context-length errors are no longer retried in background jobs.** A source whose content exceeds the model's context window used to be retried up to 15 times (about 25 minutes) before failing, because the error was classified like a transient provider outage. A dedicated `ContextLengthExceededError` now stops the retry loop immediately (#1275)

### Security
- Bumped esperanto to 2.28.0, content-core to 2.2.0 and podcast-creator to 0.13.1. podcast-creator no longer depends on moviepy, so the `pillow>=12.2.0` override is gone (content-core now floors `pillow>=12.3.0` itself); content-core's extraction logs, which it disables for library consumers since 2.1, are re-enabled in the API and worker (#1408)
- Dependency security update: `next` 16.3.8 (critical RCE advisory in `next/og` `ImageResponse`; the app does not use `next/og`), `axios` 1.20.0, and the npm overrides for `postcss` (8.5.23) and `brace-expansion` (1.1.21); Python `anyio` 4.14.2, `pyjwt` 2.15.1, `tornado` 6.5.10, `urllib3` 2.8.0 and `virtualenv` 21.14.5. Remaining `npm audit` findings are moderate and limited to the test runner (`vitest`/`@vitest/mocker`, `fflate`). Dependabot now skips odd-numbered (non-LTS) Node majors for the image base

## [1.14.0] - 2026-07-20

### Added
- **Docling formula & vision enrichment toggles** in Settings → Content Processing. Two new opt-in checkboxes surface content-core 2.x's `docling_formulas` (extract mathematical formulas as structured markup) and `docling_vision` (describe images and extract chart data with a vision model) enrichment flags, mirroring the existing OCR toggle. Both default off; the vision help text warns it is significantly slower and may call a vision model. Like OCR, the toggles only take effect through the Docling engine, so they are gated on Docling availability. The settings persist via `GET`/`PUT /api/settings` and are threaded into content-core extraction alongside `docling_ocr` (migration 23 backfills the new fields); labels and help are translated across all 14 locales (#1131)
- **OpenRouter now supports text-to-speech and speech-to-text**, not just LLMs and embeddings (esperanto 2.25.0). The provider's modalities were extended so the Settings UI offers TTS/STT when registering OpenRouter models. Because OpenRouter's `/models` listing does not reliably tag audio models, discovery seeds the working defaults esperanto ships — `microsoft/mai-voice-2` (TTS) and `openai/whisper-1` + `openai/whisper-large-v3` (STT) — alongside the API-discovered language models; any other `vendor/model` id can be added manually. Note that `microsoft/mai-voice-2` uses Microsoft neural voice names (e.g. `en-US-AvaNeural`), not OpenAI's `alloy`/`nova` set (#987)
- Newer ElevenLabs models are now offered in model discovery: `eleven_v3`, `eleven_flash_v2_5` and `eleven_flash_v2` for text-to-speech, and `scribe_v2` for speech-to-text — alongside the existing models. Esperanto passes the `model_id` straight through to ElevenLabs, so no provider changes were needed (#1167)
- **`anthropic_compatible` credential provider**, mirroring the existing `openai_compatible` one, so endpoints that only speak the Anthropic Messages format (e.g. Kimi) can be connected with a base URL plus API key — from Settings → API Keys or via `ANTHROPIC_COMPATIBLE_BASE_URL` / `ANTHROPIC_COMPATIBLE_API_KEY`. The connection test carries one Anthropic-specific wrinkle: a 404/405 from `GET /models` is reported as "listing unsupported, register models manually" rather than a failed connection, since Messages-only endpoints are legitimately unable to list. Model discovery uses `GET /v1/models` with the Anthropic headers and shares the base-URL normalization and request-time re-validation used by provisioning. Provider card and credential form translated across all 14 locales (#675)
- **First-class oMLX provider** in Settings → API Keys: native Esperanto `omlx` profile identity (language + embedding), default base URL `http://localhost:11435/v1` (avoids SurrealDB on 8000), optional API key, connection test and `/v1/models` discovery. No remapping to `openai-compatible` and no `OPENAI_COMPATIBLE_*` env mirroring. Docs under `docs/5-CONFIGURATION/omlx.md` (#1048; upstream lfnovo/esperanto#228)
- **Four new AI providers** (surfaced by esperanto 2.25.1) are now in the provider matrix. **Cohere** (`COHERE_API_KEY`) adds language and embedding models via Cohere's native v2 API (`command-*` chat, `embed-*`); model discovery is bespoke (esperanto's `AIFactory.get_provider_models`) since Cohere is not OpenAI-compatible, and Cohere reranking is intentionally left out of scope (tracked at #1087). **PayPerQ / PPQ** (`PPQ_API_KEY`, `https://api.ppq.ai/v1`) is a multi-modality OpenAI-compatible gateway offering language, embedding, speech-to-text and text-to-speech. **Novita** (`NOVITA_API_KEY`, `https://api.novita.ai/openai`) is an OpenAI-compatible LLM gateway. PPQ and Novita auto-discover their models through the standard `/models` endpoint. In addition, the existing **Deepgram** provider now also supports **speech-to-text** (Nova/Whisper transcription models, e.g. `nova-3`) alongside its Aura text-to-speech voices. All four are configured from Settings → Models exactly like the existing providers (#1170)
- **Worker concurrency is now configurable** via `OPEN_NOTEBOOK_WORKER_MAX_TASKS`. The surreal-commands worker always ran with a hardcoded concurrency of 5, which overloads single-GPU and local-LLM setups and trips provider rate limits when several sources are processed at once. The variable is wired into every launch point — `make worker-start`/`make start-all`, `dev-init.sh`, and the Docker `supervisord.conf` (wrapped in `sh -c` so the shell actually expands it, since `command=` does not run through a shell) — and defaults to 5; set it to 1 for strictly sequential processing. It is read at worker launch time, so changing it requires restarting the worker. This also removes a phantom entry from the docs: `SURREAL_COMMANDS_MAX_TASKS` was documented but read nowhere (the worker's `--max-tasks` Typer option has no envvar binding) and has been replaced with the real variable in `.env.example` and the environment reference (#893)
- Episode profiles now expose an optional **"Max output tokens"** field in the UI. The `max_tokens` value already existed on the podcast episode profile model but could only be set through the API; the profile form now offers it as a number input (positive integer, clearable to unset), mirroring how `num_segments` is handled — zod validation, form defaults/reset and submit payload — and the episode card shows the configured value in its details. The field carries help text explaining that it caps output tokens per generation step (the outline and the full transcript — not a per-turn or conversation limit) and that leaving it blank uses the built-in defaults (3000 for the outline, 5000 for the transcript), plus a placeholder to the same effect; clearing it no longer trips a spurious "must be a positive integer" error (an empty or transient number-input state now reads as unset). Label, help and placeholder translated across all 14 locales (#991)
- Local commits are now gated by the same checks as CI: a new `.pre-commit-config.yaml` runs ruff lint (with `--fix`), ruff format, mypy (through `uv run` so it matches CI exactly) and basic hygiene hooks (large files, merge conflict markers, YAML/TOML syntax, trailing whitespace, EOF newlines), with install/run/skip instructions in the development-setup docs (#940)
- The i18n locale parity test now also compares **interpolation placeholders**, not just keys. It previously only checked that every locale defined the same key set, so a value carrying a stray single-brace `{count}` instead of i18next's `{{count}}` — or a placeholder that does not exist in the en-US reference — passed silently and rendered as literal text at runtime. Every leaf string is now checked against en-US for both missing/extra `{{...}}` placeholders and stray single-brace tokens; this caught and fixed `podcasts.generationStartedDesc` in zh-CN and zh-TW, which referenced a `{{name}}` placeholder the reference string does not have (#1159)
- The dev Docker build (`build-regular`) is gated on image-affecting paths, so docs- and config-only PRs no longer wait several minutes for a byte-identical image. A `paths-filter` job decides whether the build steps run; the job itself always executes so the required status check always reports — deliberately avoiding the workflow-level paths filter that would leave the required check permanently pending and deadlock merges. PRs touching the Dockerfile, dependencies, app or frontend build as before, and the release build is untouched (#1134)
- Release tooling: `rc-stack.sh up` now `docker pull`s `lfnovo/open_notebook:<tag>` before booting so a same-named local build cannot shadow the registry artifact during release verification (non-fatal for local-only tags), and a new `--with-runtimes` flag enables the opt-in Docling/Crawl4AI heavy engines on the RC stack so the published image's opt-in install path can be exercised with real data. Both gotchas are documented in `RELEASE_PROCESS.md`; the default release-test compose leaves the runtimes off to keep fresh/upgrade runs fast (#1133)
- README now links to [@lfnovo on X](https://x.com/lfnovo) for project updates (#1158)

### Changed
- Bumped the esperanto floor to `>=2.25.1`. This is the dependency change that unlocks the oMLX provider, the Cohere/Deepgram STT/PPQ/Novita providers, OpenRouter TTS/STT, Vertex service-account auth and the native Anthropic `to_langchain()` base URL forwarding listed elsewhere in this release. A clean drop-in — no application code changes were required (#1176)
- Removed the `ChatAnthropic` re-injection shim used by `anthropic_compatible` models. esperanto 2.25.1 forwards a custom `base_url` natively through `to_langchain()`, so the `_to_langchain()` helper in `provision.py` and the `_open_notebook_provider` marker it depended on (its only consumer) are gone; provisioning now calls `model.to_langchain()` directly. No behavior change — custom Anthropic-compatible endpoints keep working, now through the upstream path (#1055)
- Japanese (ja-JP) translations reviewed and improved throughout: "トランスフォーメーション" replaced with the natural 変換, duration formatting given proper spacing, and accessibility labels, error messages and assorted phrasings rewritten to read naturally rather than as literal translations (#998)

### Fixed
- **A content-processing engine whose runtime is not installed no longer breaks ingestion silently.** The engine choice is persisted in the database, but the opt-in runtimes that serve it (Docling, local Crawl4AI) are installed from environment flags evaluated at boot — so a redeploy that drops `OPEN_NOTEBOOK_ENABLE_CRAWL4AI`/`_DOCLING`, a data volume moved to a new deployment, or a failed on-demand install leaves a stored selection pointing at a runtime that is absent. That selection was passed straight to content-core, and every affected extraction failed with "Could not extract any text content from this source" — naming neither the engine, the runtime, nor the flag that would fix it; with the URL engine set to Crawl4AI it broke URL ingestion entirely. The source graph now checks runtime availability first and degrades to content-core's `auto` chain, logging a warning that names the engine and the variable that would enable it; engines needing no opt-in runtime (`auto`/`simple`/`firecrawl`/`jina`) are untouched. The availability probes moved to `open_notebook/utils/runtime_capabilities.py` so the graph can share them with `GET /api/capabilities`, whose behavior is unchanged (#1194)
- **HTTP proxy no longer breaks worker/API startup.** `websockets` 15.0 began auto-detecting `HTTP_PROXY`/`HTTPS_PROXY` and tunnels even `ws://` connections through the proxy, so with a proxy set the internal SurrealDB websocket (`ws://host.docker.internal:8018/rpc` or `ws://surrealdb:8000/rpc`) was routed through the external proxy, which rejected the internal host with HTTP 403 and killed the worker on startup. Open Notebook now injects `host.docker.internal,surrealdb,localhost,127.0.0.1` into `no_proxy`/`NO_PROXY` at startup (merged with any user value, never clobbering it), and the `.env.example` / docs `NO_PROXY` examples now include the internal DB hosts (#1160)
- Auto-assign no longer silently re-populates optional model defaults that were deliberately cleared. Previously `POST /models/auto-assign` treated every empty slot as "missing" and filled it, so an optional slot a user intentionally cleared (to fall back to the chat model) got re-assigned on the next run. Auto-assign now fills only the two required slots (chat, embedding); the optional slots (transformation, tools, large context, TTS, STT) are left untouched. `large_context` now also falls back to the chat model when unset (matching transformation/tools) instead of returning nothing, and the Settings UI shows an inline hint on each empty optional slot — "using chat model (…)" for the text slots, "not configured" for TTS/STT (#1098)
- PPQ model discovery now lists all modalities, not just chat. PPQ's `/v1/models` returns only chat/language models by default; the discovery URL now requests `?type=all` so the embedding, speech-to-text and text-to-speech models this multi-modality gateway advertises actually surface in the provider matrix (`PPQ_MODEL_TYPES` classifies them into the right slots) (#1180)
- Vertex credentials now configure text-to-speech (and other Vertex providers) correctly when used through a stored credential rather than environment variables. `Credential.to_esperanto_config()` emitted the generic `project`/`location` keys, but esperanto's Vertex providers expect `vertex_project`/`vertex_location` — so credential-linked Vertex TTS crashed with `__init__() got an unexpected keyword argument 'project'`. The config now maps to the Vertex-specific key names for the `vertex` provider only; the `Credential` schema/API fields stay `project`/`location`, and non-Vertex providers are unaffected (#1151)
- Deleting a notebook now also deletes its chat sessions instead of leaving orphaned `chat_session` records behind. The notebook `delete()` cascade enumerates the notebook's chat sessions (via the existing `refers_to` relation) and deletes each one alongside the notes and exclusive sources it already handled (#1124)
- **Outbound requests to user-supplied provider endpoints are now pinned to a DNS-vetted IP address.** Validating a URL and then handing it to httpx left a DNS-rebinding TOCTOU window: httpx re-resolves the hostname at connect time, so a hostname that passed validation could resolve to a link-local or cloud metadata address (e.g. `169.254.169.254`, `fd00:ec2::254`) on the actual connection. A new `prepare_pinned_http_target()` helper resolves once, rejects dangerous addresses, and rewrites the request URL to the vetted IP while preserving the original hostname in the `Host` header and TLS SNI (IDNA-encoded), so routing and certificate verification are unaffected. Applied consistently to the credential-save, connection-test and model-discovery paths for `openai_compatible`, `ollama`, `azure` and the OpenAI provider's custom `base_url` (#1063)
- Per-transformation model selection now actually takes effect. A transformation's assigned `model_id` was persisted but ignored at execution time: both call sites that run the transformation graph (the source-processing graph and the `run_transformation` background command) invoked it without a config, so the graph node always read a `None` model and fell back to the global default transformation model. Both now forward `transformation.model_id` through the LangGraph `configurable` config, so a transformation configured to use a specific model runs on that model (an unset `model_id` still falls back to the default) (#1137)
- Error text surfaced by the sources API is now capped at 200 characters. `GET` source status and synchronous processing failures returned the raw command/result `error_message` unbounded, which could push arbitrary internal exception text (including stack detail from third-party extraction libraries) to clients and did not match the truncation already applied elsewhere in the API. Both paths now go through a `None`-safe truncation helper that appends an ellipsis when it cuts (#1136)
- **Typing in the chat composer no longer lags in long conversations**, which was especially painful for IME users (Japanese, Chinese, Korean) whose per-keystroke composition events made the whole message history re-render. The composer input state moved into a dedicated `ChatComposer` child so keystrokes stay local to it, each message row is memoized with `React.memo`, and the reference-click handler is stabilized with `useCallback` — which in turn required memoizing `openModal`/`closeModal` in `useModalManager`, since their changing identities were re-rendering every memoized row on each composer keystroke. Send behavior and the Ctrl/Cmd+Enter shortcut are unchanged (#1147)
- The quick-start guide and the two Ollama compose examples set `OLLAMA_BASE_URL`, which no code path reads — the variable the provider registry actually looks for is `OLLAMA_API_BASE`. Following the examples verbatim left Ollama permanently unavailable with no error to explain why. All three shipped files now use the correct name (#1148)

## [1.13.0] - 2026-07-13

### Added
- **Opt-in heavy extraction runtimes.** Docling (layout parsing + OCR + image sources) and local Crawl4AI (JavaScript rendering) are now **opt-in**, installed automatically on first container startup when enabled — instead of being bundled into (or missing from) every image. Set `OPEN_NOTEBOOK_ENABLE_DOCLING=true` and/or `OPEN_NOTEBOOK_ENABLE_CRAWL4AI=true`; the downloads are cached on the `/app/data` volume so only the first boot is slow, and a failed install degrades gracefully (the app still starts, the engine is reported unavailable) with loud logs. A new `GET /api/capabilities` probe reports what's actually installed, and Settings → Content Processing disables the Docling engine, the Crawl4AI engine and the OCR toggle (with an env-var hint) until their runtime is available — so the UI never advertises an engine that isn't there. This keeps the default image lean (no Chromium, no multi-GB ML stack) while making both runtimes available on demand. A remote Crawl4AI server via `CRAWL4AI_API_URL` needs no local install. New hint strings added across all 14 locales; recorded as ADR-007 (#1122)
- **OCR toggle** in Settings → Content Processing: a new "Enable OCR" checkbox controls whether the Docling engine runs OCR on scanned PDFs and images. It's on by default (matching content-core's behavior); turn it off to speed up processing of text-native documents. The setting is passed to content-core's `docling_ocr` config, and the label/help are translated across all 14 locales. OCR only runs through Docling, so the toggle takes effect once Docling is enabled (see #1122) (#1104)
- **Crawl4AI** is now selectable as a URL processing engine in Settings → Content Processing, alongside Firecrawl, Jina and Simple. It renders JavaScript-heavy pages locally with no API key, or offloads to a Crawl4AI server when `CRAWL4AI_API_URL` is set. Local Crawl4AI (and its Chromium browser) is an opt-in runtime installed on first startup when `OPEN_NOTEBOOK_ENABLE_CRAWL4AI=true` (see #1122) — the default image stays lean. As part of this, the persisted document/URL engine choices now actually take effect: the source-processing graph reads the saved Content Settings and passes them to content-core (previously it always ran with hard-coded `auto` engines and silently ignored the selection). New engine label added across all 14 locales (#432)
- Source extraction now logs the **effective content-core engine** at INFO (`url_engine` / `document_engine` / `docling_ocr`) right before it runs. content-core only logs its own engine dispatch at DEBUG, so operators previously had no way to confirm which engine actually processed a source — e.g. whether a persisted Crawl4AI/Docling selection took effect or the request silently fell back to the `auto` chain (#1125)

### Changed
- Upgraded the content extraction dependency from content-core 1.14.x to 2.x (2.0.4). The source-processing graph was adapted to content-core's new keyword-only `extract_content()` API: engine/model overrides now travel through a `ContentCoreConfig` object instead of the input dict, and the extraction result (`ExtractionOutput`) no longer echoes the source `url`/`file_path` back, so those are carried from the request state into the saved source asset. Because content-core 2.x no longer deletes the uploaded file after extraction, the graph now honors the `delete_source` flag itself. Transitively this replaces the AGPL-licensed PyMuPDF with MIT-licensed pdfplumber for PDF extraction and drops moviepy in favor of direct ffmpeg calls (which fixes audio extraction from MP3 files carrying chapter metadata). No user-facing configuration changes in this step — document and URL engines stay on their `auto` defaults; new engine/OCR options are tracked separately under #939 (#1103)
- Podcast episode audio paths are now stored relative to the podcasts folder (`episodes/<uuid>/audio/<name>.mp3`) instead of as absolute filesystem paths, validated at write time so the database can never hold an absolute or root-escaping value, and resolved + containment-checked through a single shared helper instead of per-endpoint guards. Migration 21 converts existing rows written under the known roots (plain `file:///` URIs, `/app/data/podcasts/`, `/data/podcasts/`, `./data/podcasts/`, `data/podcasts/`); previously generated episodes now survive a `DATA_FOLDER` relocation. Rows under any other root (e.g. a source checkout at a custom absolute path) or in exotic legacy forms (percent-encoded or host-qualified `file://` URIs) are left untouched and treated as legacy-invalid — the same 403/audio-unavailable handling out-of-root rows already had; regenerate the episode to restore playback. Podcast jobs whose audio combination fails (podcast-creator reports an in-band `ERROR:` value) now fail with the real ffmpeg/clip error instead of reporting success for an episode with no playable audio (#1030)
- The source detail view (dialog and full page) now fetches through the shared `useSource` React Query hook instead of a hand-rolled fetch, matching the insight/note dialogs: caching and the never-retry-404 policy come from React Query, title edits and deletes go through the shared mutation hooks (so source lists refresh and a deleted source can't be served from the cache), and the `key={sourceId}` remount workaround on the parents was removed — the component resets its own per-source UI state (#1106)
- The settings frontend now fetches the provider list from `GET /api/providers` (cached for the session) instead of keeping its own hardcoded provider tables, so adding a provider to the backend registry needs zero frontend edits: unknown modalities render with a fallback icon, the backend registry owns the display order, and the regex-based frontend/backend sync test was removed along with the duplicated tables in `frontend/src/lib/providers.tsx` (#1082)

### Removed
- The legacy provider/model string fields on podcast profiles (`outline_provider`, `outline_model`, `transcript_provider`, `transcript_model` on episode profiles; `tts_provider`, `tts_model` on speaker profiles) are gone from the database, the API and the UI — the app has ignored them since the Model registry references landed in v1.11. Migration 22 first best-effort maps any profile whose `outline_llm`/`transcript_llm`/`voice_model` reference is still empty to an existing model record (matching provider + name + type; no auto-creation, since a migration must not touch credentials), then drops the six columns; the startup data migration that used to retry this mapping on every boot (`open_notebook/podcasts/migration.py`) was deleted. Accepted trade-off: profiles whose mapping never converged (e.g. the provider credential was never configured) lose the legacy strings and stay unresolved — they were already non-functional and the UI already flags them as needing model selection, so you just re-pick the models in the profile form once (#1107)

### Fixed
- Uploading a file content-core can't extract now fails immediately at ingestion with a clear `415 Unsupported Media Type` error that names the detected MIME type, instead of enqueueing a background job that retried up to 15 times over ~1 hour before surfacing a generic "Failed" with no actionable detail. The pre-flight uses content-core 2.x's header-only `check_file_support()` — the same routing real extraction uses, so the verdict can't disagree with what would happen downstream — and the source-retry endpoint is guarded the same way; unexpected check errors (e.g. a file removed before a retry) fall through to normal extraction rather than becoming a hard rejection (#975)
- Podcast episode cards no longer show "— / —" for the outline, transcript and speaker model rows on new episodes: the API now resolves the snapshot's model references (`outline_llm`/`transcript_llm`/`voice_model`) to provider/name display fields at serialization time — batched into a single query per request, so listing episodes never does a per-row model lookup — and the card falls back to the legacy snapshot strings for old episodes and degrades to "—" when a referenced model was deleted (#1114)
- Renaming a speaker profile no longer breaks the episode profiles that use it: `episode_profile.speaker_config` now stores a `record<speaker_profile>` reference instead of the profile name (migration 20 converts existing rows; references whose speaker profile no longer exists at migration time become null, and any reference that later stops resolving is treated as "needs setup" — the UI asks you to pick a speaker again). The `POST /api/podcasts/generate` contract is unchanged — it still accepts the speaker profile by name and resolves it at the API boundary (#630)
- Clicking a chat/Ask citation that points at a deleted source, insight, or note now shows a shared, friendly "this content no longer exists" state in all three dialogs (instead of a raw error, a blank dialog, or an empty editable note editor), 404 lookups are no longer retried, and non-404 failures show a distinct "unable to load" message (#455)
- Source insights now get `created`/`updated` timestamps stamped at creation (migration 19 mirrors the defaults used by the other tables), and the insights API returns `null` — instead of the literal string `"None"` — for legacy insights that predate the migration (#1045)
- `uv sync` alone now provides the full dev toolchain: the legacy `[project.optional-dependencies].dev` list was merged into `[dependency-groups].dev` (mypy included — the documented `uv run python -m mypy .` previously failed on a fresh clone), Jupyter-only packages moved to a separate `notebooks` group, and the CI typecheck job no longer needs `--extra dev` (#1101)
- Optional model defaults (transformation, tools, large context, TTS, STT) can now be cleared: `PUT /api/models/defaults` honors explicit `null` (field absent still means "keep"; chat and embedding defaults reject `null`), and the default-model selects offer a "None" / "Use fallback (chat default)" option for the optional defaults (#1091)
- `docker-compose.yml` now uses the YAML list (exec) form for the SurrealDB `command`, so `SURREAL_USER` / `SURREAL_PASSWORD` values containing spaces are passed as single arguments instead of being split; the mirrored snippets in the installation docs and README (which had drifted — no credential interpolation, SurrealDB port published on all interfaces) are back in sync with the shipped file (#1093)
- zh-CN and zh-TW podcast toast descriptions (speaker/episode profile created/updated/deleted/duplicated) now include the profile name via the `{{name}}` placeholder, matching the other 12 locales (#1084)
- Docker images now force the Next.js frontend to bind to `0.0.0.0` in the supervisord command itself, so container runtimes that inject `HOSTNAME` (e.g. Podman pods, where it resolves to `127.0.1.1`) can no longer make the UI unreachable. The `HOSTNAME` variable is no longer honored as a frontend bind override — set the new `FRONTEND_BIND_HOST` variable instead (#994)
- Podcast generation now honors an explicitly supplied `speaker_profile` all the way into `generate_podcast_command`. The v1.12 fix stopped at the API boundary — the command still re-derived the speaker from the episode profile's `speaker_config` and silently dropped the override, so a direct caller's valid profile was ignored and generation failed when the episode profile pointed at a renamed/deleted speaker. The command now resolves `speaker_profile or episode_profile.speaker_config`, and the persisted episode plus the retry path reflect the actually-resolved profile (#1058)
- Creating a transformation from the empty state works again: after deleting every transformation, the empty-state "New Transformation" button did nothing because the editor dialog was only mounted in the non-empty branch. The dialog is now rendered in both branches so the create flow works with zero existing transformations (#999)

## [1.12.0] - 2026-07-12

### Fixed
- Setup snippets no longer teach publishing SurrealDB on `0.0.0.0` — the compose and `docker run` examples across the README, quick starts, installation, configuration and development docs, and the `examples/docker-compose-*.yml` files now bind port 8000 to `127.0.0.1` (matching the shipped `docker-compose.yml`), with docs pointing to `docker-compose.override.yml.example` for opt-in remote access behind a firewall or SSH tunnel; the override example itself gained the `!override` tag it needs to actually replace the base port binding instead of colliding with it (#1034)

### Added
- Docs: cubic platform mechanics recorded as comments in `cubic.yaml` (agent limits, config precedence, memory/learning) and a "Merging PR Batches" playbook added to the maintainer guide (squash policy, CHANGELOG conflict resolution, fork rebases, competing-PR checks) (#1086)
- New `GET /api/providers` endpoint returning provider metadata from the registry (name, display name, modalities, docs URL, whether it is configured via environment variables), so clients can enumerate supported providers instead of hardcoding them (#1075)
- Release confidence process, documented and executable: `.github/RELEASE_PROCESS.md` now covers the risk-based test matrix (buckets A/B/C), the Docker image gate, the fix-loop re-test policy and the communication/credits/retro structure, backed by a new decision record (ADR-005) and versioned tooling under `scripts/release-test/` — `make release-test TAG= OLD_TAG=` runs fresh-install + upgrade scenarios against real images, and `make release-stack TAG= [DUMP=]` boots a browsable, isolated release-candidate stack (optionally with a copy of dev data) for manual verification (#1052)
- CI now gates every PR on `ruff check` (backend lint), `npm run lint` (frontend ESLint) and `npm run build` (frontend production build), in addition to the existing test suites (#1068)
- CI now also gates every PR on `mypy` (backend typecheck): the repo-wide baseline went from 197 errors to 0 (enabling the pydantic mypy plugin resolved most of them; the rest got real annotations), so new type errors are blocked from here on. The `ignore_errors` burn-down also started: `open_notebook.graphs.transformation`, `open_notebook.graphs.ask` and `api.routers.models` are now type-checked (plus two stale entries for deleted modules removed); only `open_notebook.domain.notebook` remains exempt pending the surreal-basics migration (#1076)

### Changed
- cubic AI review now skips `CHANGELOG.md`, `uv.lock` and `frontend/package-lock.json` (no reviewable logic; preserves the monthly reviewed-line quota) (#1080)
- Context building consolidated into a single implementation (`open_notebook/utils/context_builder.py`): the copy-pasted source/note assembly loops behind `POST /api/chat/context` and the removed notebook-context endpoint, plus the 495-line generalized `ContextBuilder` class (whose only caller was the source-chat graph), are now two focused functions — `build_notebook_context()` (backs `POST /api/chat/context`, unchanged request/response shapes and config semantics) and `build_source_context()` (backs the source-chat graph, same context shape and 50k-token budget). Pinned by new characterization tests — no behavior change for the surviving paths (#1079)
- **Removed** `POST /api/notebooks/{notebook_id}/context`: it duplicated `POST /api/chat/context` (same assembly logic, slightly different response envelope) and had zero callers — frontend, docs and tests only use `/api/chat/context`. If you called it programmatically, switch to `POST /api/chat/context` (body: `{notebook_id, context_config}`; response fields: `context.sources`/`context.notes`, `token_count`, `char_count`) (#1079)
- Backend provider metadata now lives in a single registry (`open_notebook/ai/provider_registry.py`): env var config, modalities, connection-test models, OpenAI-compatible discovery URLs and docs links are defined once per provider, and `PROVIDER_ENV_CONFIG`, `PROVIDER_MODALITIES`, `TEST_MODELS` and `OPENAI_COMPAT_PROVIDERS` are derived from it. Adding a provider drops from ~6 hand-synced dicts to the registry plus two manual copies (the `SupportedProvider` Literal and the frontend provider table), both enforced by tests (#1075)
- Frontend convention cleanup (no user-facing change): hook files unified to kebab-case (`useNotebookChat.ts`/`useSourceChat.ts` → `use-notebook-chat.ts`/`use-source-chat.ts`), `src/components/source/` merged into `src/components/sources/`, the localStorage auth-token parsing ritual extracted into a single `getAuthToken()` helper (`src/lib/auth-token.ts`), and non-streaming raw `fetch` calls routed through `apiClient` (podcast audio download, auth-status check). SSE/streaming paths and the login/checkAuth credential probes deliberately keep raw `fetch` (#1077)
- Pruned unused langchain packages: removed `langchain-community` and `langchain-deepseek` from the dependencies (nothing imports them — DeepSeek and xAI route through esperanto's OpenAI-compatible path, which uses `langchain-openai`). The remaining `langchain-*` provider packages are documented as runtime requirements of esperanto's dynamic `to_langchain()` and the whole langchain/langgraph family now carries explicit upper bounds; `langchain-core` and `langchain-text-splitters` (both directly imported but previously only transitive) are now declared explicitly (#1073)
- The two Docker images (regular and single-container) are now built from a single multi-stage `Dockerfile` with shared stages — regular is the default (`runtime`) target, single-container is `--target single` — so deploy fixes (tiktoken pre-cache, env defaults, npm retry logic) no longer have to be applied twice. `Dockerfile.single` and `supervisord.single.conf` were removed; the single image appends a small `supervisord.surrealdb.conf` to the shared `supervisord.conf` at build time. Published image names and tags are unchanged (#1066)
- Model discovery is now table-driven: the eight providers with OpenAI-compatible `/models` endpoints (OpenAI, Groq, Mistral, DeepSeek, xAI, OpenRouter, DashScope, MiniMax) share one generic discovery function configured by `OPENAI_COMPAT_PROVIDERS`, replacing eight near-identical copies (provider-specific quirks like Mistral's capability flags and OpenRouter's descriptions are preserved as hooks) (#1070)
- Internal refactor: extracted the session/source verification, record-ID normalization, LangGraph message extraction and shared response models duplicated across the chat and source-chat routers into `api/routers/_chat_shared.py`, pinned by new characterization tests — no behavior change (#1072)
- Internal refactor of the sources API router: extracted a shared `SourceResponse` builder (was hand-rolled 5×), a single upload-cleanup helper (was pasted 6×), split the 293-line create-source endpoint into validation + sync/async path functions, and unified the duplicated paginated list query. No behavior change; all security checks (atomic filename claim, path-traversal containment, SSRF/LFI guards) preserved verbatim (#1069)
- Re-enabled the ruff rules for unused imports (`F401`), unused local variables (`F841`) and bare `except:` (`E722`) that were ignored to silence legacy Streamlit-era noise, and cleaned up the remaining fallout (10 unused imports, 2 unused test variables; no bare excepts remained) (#1062)
- Internal refactor with no user-facing change: split the 1,441-line API Keys settings page into focused components under `frontend/src/components/settings/` and moved the provider config tables to `frontend/src/lib/providers.tsx`, deduplicating the default-model select in the process (#1065)
- Chat, source chat, Ask and transformation prompts now steer models to write math as `$$...$$` (display) / `$...$` (inline) so formulas render via KaTeX, reserving fenced `latex` code blocks for when the user explicitly asks for the LaTeX source (#1051)
- Frontend locale files are now type-checked at compile time: every non-en-US locale declares `satisfies TranslationShape` (derived from the en-US object), so a missing or extra i18n key fails `tsc` in the editor instead of only the runtime parity test. Also removed two unused frontend dependencies (`next-themes`, `@monaco-editor/react`) and fixed `frontend/AGENTS.md` drift (14 locales, not 7; dark mode is the hand-rolled zustand theme-store, not next-themes) (#1061)

### Fixed
- Eight podcast toast descriptions (speaker/episode profile created/updated/deleted/duplicated) showed the literal `{name}` placeholder instead of the profile name: the locale strings used single braces (which i18next ignores) and the `t()` call sites passed no values. Placeholders normalized to `{{name}}` across all locales and the actual name is now passed in from the mutation response/variables (#1077)
- Typed domain errors now return their documented HTTP status codes instead of a generic 500: the API routers used to wrap endpoint bodies in a broad `except Exception` that swallowed the `open_notebook.exceptions` hierarchy before the global handlers could map it (`NotFoundError`→404, `InvalidInputError`→400, `ConfigurationError`→422, `RateLimitError`→429, `NetworkError`/`ExternalServiceError`→502). All 18 affected routers now re-raise `HTTPException` and `OpenNotebookError` and only convert genuinely unexpected exceptions into sanitized 500s. Most visible changes: a missing/unconfigured model (`ConfigurationError`) now returns 422 with an actionable message instead of 500; getting or deleting a source-chat session whose session isn't related to the source returns 404 (was a 500 wrapping the inner 404); fetching a missing credential returns 404 (was 500) (#1078)
- Frontend translations now use i18next interpolation (`t('key', { count })`) instead of manual `.replace('{count}', ...)` string surgery across ~75 call sites — locale placeholders changed from `{name}` to `{{name}}` in all 14 locales. This restores proper pluralization (e.g. "used by N episodes" now goes through i18next plural forms) and lets translators reorder placeholders freely (#1074)
- Podcast generation dialog: the token/char counter no longer fires a request storm on rapid checkbox toggling (debounced, with a stale-response guard so a slow response can't overwrite a fresher count) and the dialog now closes as soon as the episode-list refetch completes instead of after a fixed 500ms timer; the 983-line component was also split (content selection panel and selection helpers extracted, duplicated context-config logic deduplicated) with no behavior changes (#1067)
- Anthropic models are now discovered live from `GET https://api.anthropic.com/v1/models` (paginated) instead of a hardcoded claude-3-era list — the code comment claiming "Anthropic doesn't have a model listing API" was wrong. A refreshed static list (current Claude 4.x/5 aliases) remains as a fallback when the API call fails, and the credential-based discovery path (`discover_with_config`) uses the same live-with-fallback logic (#1070)
- Deduplicated the embedding commands (`commands/embedding_commands.py`, ~100 lines less): `embed_note`/`embed_insight`/`embed_source` now share one load→embed→write core with a single error-handling epilogue, the rebuild command uses one submission-loop helper for all three kinds, and the thrice-copied `full_model_dump()` moved to `open_notebook/utils/model_utils.py`. Pure refactor — same outputs, logs and retry behavior (#1071)

### Removed
- Dead Streamlit-era service layer (~2,000 lines): `api/client.py` (a synchronous HTTP client that called the app's own API) and 13 `api/*_service.py` wrappers that consumed the app's own HTTP API — none were imported by any router, command or test. Also removed the toy `process_text`/`analyze_data` demo commands (`commands/example_commands.py`) from the background worker (#1054)
- Pre-1.6 embedding job compatibility shims (the `embed_single_item`, `embed_chunk` and `vectorize_source` command handlers) — they existed only so jobs queued by a pre-1.6 version could drain after an upgrade, and any worker restarted on 1.6+ has no such jobs. **Upgrade note:** if you are upgrading from a version older than 1.6 with embedding jobs still queued, drain the queue on a 1.x release before upgrading past this change. Also removed dead tooling config from `pyproject.toml`: the `[tool.mypy]` block (the real config is `mypy.ini`) and Streamlit-era ruff per-file-ignores for files that no longer exist (#1056)
- Committed QA screenshots (12 files) and a stray debug `history.txt` were removed from the repo root, with `.gitignore` rules added so they can't come back (#1053)

### Fixed
- Podcast generation now honors the `speaker_profile` parameter of `POST /api/podcasts/generate` — previously it was silently ignored and the speaker was always re-derived from the episode profile's `speaker_config`, which failed when that pointed at a renamed/deleted speaker profile even if the caller supplied a valid one (#1044)

## [1.11.0] - 2026-07-11

### Added
- `VISION.md` — the product's source of truth in two layers: durable identity (what Open Notebook is and is not, core principles) and current posture (the phase we're in, directional constraints, and the horizon clusters under consideration)
- Decision records at `docs/7-DEVELOPMENT/decisions/` — short, immutable ADRs/PDRs answering "why is it like this?", seeded with 4 retroactive ADRs (SurrealDB, delegation to external libraries, Streamlit→Next.js, background workers) and 2 PDRs (single-user first, provider-agnostic core)
- `AGENTS.md` files (root, `open_notebook/`, `frontend/`) with the normative rules for coding agents and humans — commands, hard rules, and gotchas not derivable from the code; `CLAUDE.md` files are now one-line pointers to them
- Five new engineering docs pages under `docs/7-DEVELOPMENT/`: credentials, content processing, podcasts, prompts, and frontend architecture
- Contribution guidelines for AI-assisted and agent-generated PRs in the contributing guide — the operator owns the PR, issue-first still applies, tests must have actually run
- CI check for broken relative links in markdown (`scripts/check_md_links.py` + `docs-links` workflow on PRs touching `*.md`)
- `cubic.yaml` — AI review settings as code: PR-contract instructions, three custom review agents (vision & principles alignment backed by `VISION.md`, known mechanical caveats, security & testability) and automatic ultrareviews for auth/credential/encryption/migration changes
- Documented the flow-driven release process in `.github/RELEASE_PROCESS.md`, including the `ready` to `main` to stable release path, dev/stable image labels, and maintainer verification checklist (#938)
- List view for the Notebooks page — a tile/list toggle in the header lets you switch between the visual card grid and a compact row layout (name, description, source/note counts, last updated) for easier scanning of large collections. The choice is remembered across reloads and translated across all 14 locales (#885)
- Documented the `ESPERANTO_TTS_TIMEOUT` environment variable (default `300`s) in the environment reference; raise it for slow or self-hosted TTS providers so long podcast segments don't fail with a timeout (#937)
- `SECURITY.md` with a coordinated-disclosure policy: how to privately report a vulnerability via GitHub's private vulnerability reporting, supported versions, and response expectations (#943)
- LaTeX math rendering (KaTeX) now also applies to source content, source insights, Ask answers, transformation output, and the note editor preview — previously only chat had it (#269)
- Syntax highlighting for fenced code blocks in chat responses, source content, insights and Ask/Search answers — light/dark aware, with 25 common languages bundled (others render as plain text) (#783)
- "Recently Viewed" section on the Notebooks page — a collapsible grid of the last 12 notebooks and sources you opened, newest first, hidden when there's no view history. Backed by a new `last_viewed_at` timestamp stamped on read and a `GET /api/recently-viewed` endpoint (translated across all 14 locales) (#850)
- Per-transformation model selection — each transformation can now be assigned its own language model from the transformation editor, overriding the global transformation default for that transformation only. Runs without an explicit model keep using the system default as before (#776)
- "Refresh content" action on web-link sources — re-fetches the URL and re-embeds the source so its content stays current, available from the source card menu once processing has completed (translated across all 14 locales) (#259)
- Sources table can now be sorted by every column — type, title, insights count, embedded status, created and updated (a new "Updated" column was added) — via clickable column headers backed by new `GET /api/sources` sort fields (translated across all locales) (#895)
- EasyPanel deployment template under `examples/easypanel/` — provisions the app plus a dedicated SurrealDB service with auto-generated database/encryption secrets — plus an EasyPanel section in the single-container install guide (#189)
- Test coverage measurement in CI: backend via `pytest-cov` (terminal + XML reports), frontend via `@vitest/coverage-v8` and a new `test:coverage` script (#942)

### Changed
- Developer documentation restructured: 17 knowledge-heavy `CLAUDE.md` files consolidated into the 3 `AGENTS.md` + docs pages above; `README.dev.md` became a pointer after its unique content moved into `development-setup.md` (make-workflow matrix), `.github/RELEASE_PROCESS.md` (Docker publishing) and the change playbooks (add-a-language); the maintainer guide now carries the curated label taxonomy (state funnel, `area:` labels, consolidation rules)
- Fixed stale developer docs while migrating: real migration path/format (`open_notebook/database/migrations/N.surrealql` + `AsyncMigrationManager` registration), provider count (17), locale list (7), and 9 README links that pointed at documentation pages that never existed
- The API's listen interface in the Docker images is now configurable via a new `API_HOST` environment variable instead of a hardcoded `--host 0.0.0.0`. The default is unchanged (`0.0.0.0`); set `API_HOST=::` to serve IPv6/dual-stack environments (#985)
- `docker-compose.yml` now sources the SurrealDB credentials from `SURREAL_USER` / `SURREAL_PASSWORD` (applied to both the database server and the app), defaulting to `root:root` so the zero-config quick start is unchanged. Set them in a `.env` file to use your own credentials before exposing the instance; `.env.example` and the compose file note this (#946)
- Docs no longer claim a hardcoded default API password (`open-notebook-change-me`) exists; the actual behavior is that auth is disabled entirely when `OPEN_NOTEBOOK_PASSWORD` is unset. Also removed the dead `check_api_password` helper that had been superseded by the auth middleware (#1026)

### Fixed
- Testing a valid Google/Vertex credential no longer fails after Google retires a Gemini model. The connection test used a hard-coded model id that Google shuts down on a schedule (`gemini-2.0-flash`), so a valid key surfaced as a broken connection (#970). The Google/Vertex test now uses Google's floating `gemini-flash-latest` alias, and the provider connection test was reframed so only a rejected key, missing permissions, or an unreachable endpoint count as failures — a missing/retired/rate-limited model still reports the credentials as valid. Deprecated `gemini-1.5`/`gemini-2.0` model references were also removed from the connection-test model lists and documentation
- API startup no longer crashes when SurrealDB isn't ready yet (e.g. docker-compose race on host reboot: `Temporary failure in name resolution`). The lifespan now polls a lightweight readiness probe with bounded exponential backoff (~50s budget, 5s per-probe timeout) before running migrations; migration errors themselves still fail fast (#708)
- Markdown typography styles (`prose` classes) are active again: the Tailwind v4 migration left the old `tailwind.config.ts` (which loaded `@tailwindcss/typography`) silently ignored, so rendered markdown lost its typographic styling. The plugin and class-based dark mode are now configured in `globals.css`, and markdown rendering is centralized in a shared `MarkdownRenderer` component (#783)
- Podcast generation no longer truncates on dense, long-form content (`LengthFinishReasonError` / `OUTPUT_PARSING_FAILURE`): episode profiles now support an optional `max_tokens` that is passed through to podcast_creator's outline/transcript generation, overriding its defaults — settable via the episode profile API (UI follow-up in #991) (#639)
- API no longer freezes for all requests while a chat waits on the LLM. Both the notebook chat (`execute_chat`) and source chat handlers ran LangGraph's synchronous `invoke()` directly on the event loop; they now run it via `asyncio.to_thread()` (matching the existing `get_state` calls), so other requests stay responsive — and the source-chat SSE can flush its early events instead of stalling until the model finishes (#704)
- Windows native install guide no longer points users at a `start-open-notebook.bat` that doesn't exist in the repo; the Quick Start now documents starting the four services manually with `uv run`, plus an optional sample launcher you can save yourself (#846)
- OpenRouter (and other providers') "Discover models" dialog no longer cuts off the submit button: the dialog now uses a fixed header/footer with a scrollable body (`grid-rows-[auto_1fr_auto]`) instead of scrolling the whole content, so the "Add" button stays visible regardless of how many models are listed (#816)
- Chat references using the short `[insight:<id>]` form (emitted by some models) are now rendered as clickable citations like `[source_insight:<id>]` and `[note:<id>]` already were; `insight` is treated as an alias for `source_insight`, so clicking it opens the insight (#490)
- CRUD endpoints now return `404` (not `500`) for a non-existent resource. `ObjectModel.get()` raises `NotFoundError` rather than returning a falsy value, so the broad `except Exception` in each handler was masking it as a server error. Added an explicit `NotFoundError → 404` arm to the notebook (update / delete / delete-preview / add-source / remove-source), note (get / update / delete / list / create), model (delete), credential (update / delete) and embed handlers (#862)
- Token counting no longer raises `ValueError: disallowed special token '<|endoftext|>'` when source/context content contains special-token sequences; `token_count()` now encodes with `disallowed_special=()` so such substrings are treated as ordinary text (#667)
- Single-container image no longer hangs at "API not ready yet" on a brand-new instance. `supervisord.single.conf` ran the API and worker with `uv run` (without `--no-sync`), so at startup `uv` tried to sync dev dependencies it couldn't resolve against the `--no-dev` build. Both processes now use `uv run --no-sync`, matching the multi-container `supervisord.conf` (#609)
- Note editor now expands to fill the dialog instead of being capped at `500px`; removed the `max-h-[500px]` constraint that overrode the `flex-1` parent and cramped editing on tall windows (#932)
- Ask and source-chat responses now stream progressively instead of hanging at "Processing..." until the full answer is ready. The API's streaming endpoints now declare `text/event-stream` (with no-buffering headers), and dedicated Next.js route handlers pass the SSE body through as a stream — Next.js `rewrites()` buffers SSE responses to completion (#770)
- Chat, notebook-context and podcast generation now build their context with a single batched insight query instead of one query per source (14 → 3 queries on a 12-source notebook), via the new `SourceInsight.get_for_sources()` (#1008)
- File uploads no longer block the event loop: `save_uploaded_file()` now writes via `asyncio.to_thread()`, keeping the API responsive during large uploads (#1009)
- URL validation no longer blocks the event loop on DNS resolution: `validate_url()` is now async and resolves hostnames via `asyncio.to_thread()`, so a slow DNS lookup on the model-provisioning path can't stall concurrent requests (#1011)
- Creating a credential with an unknown provider name now fails with a clear `422` at the API boundary instead of an opaque error deep in the domain layer; `provider` is validated against the 17 supported providers, and a test keeps the frontend/backend provider lists in sync (#1016)
- Podcast episode listing now batch-fetches job statuses in one query instead of one per episode, speeding up notebooks with many episodes; podcast audio-file paths are additionally verified to stay within the podcasts folder before streaming/deleting (#1018)
- Transformations no longer report success while silently losing their insight when the embedding job fails to queue: `Source.add_insight()` now raises on submission failure (handled by job-level retry), note auto-embedding degrades gracefully instead of turning a note save into a 500, and the explicit note-embed endpoint surfaces queue failures as errors (#1019)
- Clearing a credential field in the edit dialog (Ollama/OpenAI-compatible `base_url`, Vertex `project`/`location`/`credentials_path`) now actually clears it. Two mirror-image bugs made it impossible: the frontend dropped emptied fields from the PUT body (`undefined` keys are stripped by `JSON.stringify`), and the API ignored explicit `null`s (`is not None` guards) — so the old value survived while the UI reported success. The frontend now sends explicit `null` and the API keys partial updates on field presence (`model_fields_set`) (#1046)

### Security
- Resolved dependency audit findings: added npm `overrides` for vulnerable transitive frontend packages (`ws`, `brace-expansion`, `ajv`, `@eslint/plugin-kit`, `postcss`) — `npm audit` now reports 0 vulnerabilities — refreshed `uv.lock` (`langsmith`, `pydantic-settings`, `pip`), and hardened external `window.open(..., '_blank')` calls with `noopener,noreferrer` (#962)
- SurrealQL injection via record ids in `repo_relate()`/`repo_upsert()`/`repo_update()`: a crafted `notebook_id` on the save-insight-as-note flow could execute arbitrary SurrealQL. Record identifiers are now bound as query parameters, and the target notebook's existence is validated before relating (#1002)
- The API password is now compared with `secrets.compare_digest()` instead of `!=`, closing a timing side-channel on authentication (#1003)
- User-authored transformation prompts are no longer compiled as Jinja2 template source (a DoS vector via template loops); they are passed as plain variables into fixed developer-authored templates, so Jinja syntax inside a prompt renders as inert text. Output is unchanged for legitimate prompts (#1004)
- SSRF protection on source-URL ingestion: adding a web-link source now runs the same `validate_url()` guard already used for credential URLs, rejecting internal/private/cloud-metadata addresses (#1005)
- Provider-credential URLs are re-validated immediately before every outbound request (connection tests, model discovery and inference) instead of only at save time, closing a DNS-rebinding window; AWS's IPv6 metadata address was added to the blocklist (#1006)
- The note/transformation markdown preview now sanitizes raw HTML via `rehype-sanitize`: `<iframe>`/`<script>`/`<style>` tags and `javascript:` URLs are stripped while math, syntax highlighting and GFM still render — closing an HTML-injection path via AI-generated note content (#1007)
- Vertex credential-test errors no longer reveal whether a `credentials_path` file is missing, invalid JSON or wrong-shape JSON (a filesystem oracle); all three cases now return one generic message (#1012)
- CORS no longer combines the wildcard origin with `allow_credentials=True` (which made Starlette reflect any Origin verbatim for credentialed requests); credentials are now only allowed when `CORS_ORIGINS` is explicitly configured (#1013)
- Request bodies are now capped before auth and routing by a new `MaxBodySizeMiddleware` — default 100 MB, configurable via the new `OPEN_NOTEBOOK_MAX_UPLOAD_SIZE_MB` environment variable; chunked uploads are caught by a streaming byte-count (#1014)
- Source upload hardening: unique filenames are claimed atomically (closing a TOCTOU race between the exists-check and the write), path-containment checks require a trailing separator so sibling directories can't pass, and the `notebooks`/`transformations` arrays on source creation are capped at 50 items (#1015)
- API 500 responses from the sources and podcast endpoints no longer echo internal exception text (which could leak DB hostnames or connection details); responses use fixed generic messages and details remain in server logs (#1017)
- `Credential.get_all()` no longer builds its ORDER BY clause from a raw f-string; ordering fields now go through the base-class allowlist validation (not reachable from the current API surface — defense in depth) (#1021)
- The frontend runtime-config endpoint validates `Host` and `X-Forwarded-Proto` before using them to build the browser-facing API URL, preventing a spoofed Host header from redirecting browser API traffic (including the bearer token) to an attacker-controlled origin; malformed values fall back to localhost (#1024)
- `docker-compose.yml` now binds SurrealDB's published port to `127.0.0.1` instead of all interfaces, so the database (root:root by default) is no longer reachable from other machines out of the box; a new `docker-compose.override.yml.example` shows how to re-expose it deliberately (#1025)
- Forced **Pillow to 12.3.0**, resolving 6 open Dependabot advisories (3 high: PSD out-of-bounds writes, FITS GZIP decompression bomb; 3 moderate: PDF trailer DoS, font integer overflow, heap buffer overflow). The only blocker was moviepy's `pillow<12` cap (pulled in via podcast-creator) — moviepy only touches PIL in its video modules, which the audio-only podcast pipeline never imports, so a documented `[tool.uv] override-dependencies` entry forces the safe version until podcast-creator ships without moviepy (#1041)

## [1.10.0] - 2026-06-17

### Security
- Bumped **Starlette to 1.2.1** and **FastAPI to 0.136.3** to address **CVE-2026-48710** ("BadHost"), a denial-of-service in Starlette's host header handling (#859)

### Added
- LaTeX math rendering in chat — inline (`$...$`) and display (`$$...$$`) expressions are now rendered with KaTeX (#606)
- `NEXT_PUBLIC_API_TIMEOUT_MS` environment variable to configure the frontend API request timeout (default `600000` = 10 minutes; set `0` to disable). Lets slow/long-running chat models finish without editing source (#880)
- Bulk chat-context actions in a notebook, via a "Context" menu in the Sources and Notes column headers — translated across all 14 locales (#223):
  - Sources: "Include all (insights only)" (sources without insights are left out rather than forced to full), "Include all (full content)", and "Exclude all from context"
  - Notes: "Include all in context" / "Exclude all from context"
- **Turkish (tr-TR) localization** — the UI is now fully translated into Turkish (#871)

### Changed
- Failed source cards now show a prominent "Retry processing" button directly on the card instead of only inside the 3-dot dropdown; clicking it no longer also opens the source (the click was missing `stopPropagation`) (#726)
- Docker base image updated to **Debian trixie** and **Node.js 22.x** (#914)

### Fixed
- Podcast generation now uses the notebook's real content. `Notebook.get_context()` was missing, so generation ran against empty context; it now assembles source and note content as expected (#864)
- `PUT` profile handlers now use `model_dump(exclude_unset=True)`, so partial updates no longer overwrite unspecified fields with defaults (#860)
- OpenRouter embedding models are now correctly recognized via their embedding modality (#842)
- Search and Ask results now use page-level scrolling instead of being confined to a cramped, height-capped (`60vh`) bottom container, so the full result set is readable (#882)
- `POST /sources/{id}/retry` no longer returns `400 "Source is not associated with any notebooks"` for every source; it now queries the `reference` graph edge by its `in`/`out` columns instead of a non-existent `source` column (#861)
- `POST /sources/{id}/retry` no longer returns a `500` ("too many values to unpack") after successfully queuing the retry job; the command ID was being double-prefixed (`command:command:…`) before being saved to the source. Retrying a failed source now succeeds and updates the source's command reference
- `GET /sources/{id}` for a missing or deleted source now returns `404` instead of `500`; the handler caught `NotFoundError` in its generic `except` and mapped it to a server error
- Sources that fail to ingest (e.g. an unreachable or invalid URL) are now marked `failed` instead of silently saved as `completed` with the extraction error as their body. This means the "Retry processing" button (#726) actually appears for the most common failure mode; previously the job returned a failure payload but the command still completed, so the source never reached a retryable state (#726)
- Text search no longer returns a 500 when SurrealDB's `search::highlight` hits a "position overflow" on large or multi-byte document chunks; it now falls back to vector search and returns results (#648)
- `POST /api/search` now rejects a non-positive `limit` with a `422` instead of passing `LIMIT -1`/`LIMIT 0` to SurrealDB (which caused a 500 or a silently empty result set) (#863)
- Ollama `num_ctx` credential override is now persisted. The `credential` table gained a flexible `config` object (migration 15) and provider-specific tuning options are stored there instead of being dropped by the SCHEMAFULL table; future per-credential options can be added without a schema migration (#875)
- Worker no longer crashes on queued jobs from older versions; legacy embedding command aliases (`embed_single_item`, `embed_chunk`, `vectorize_source`) are registered and delegate to the current commands so stale queues drain cleanly (#695, #876)

### Performance
- Notebook source list no longer re-renders every `SourceCard` on unrelated state changes (layout toggles, context selection), and completed sources no longer each open a status-polling query. Both scaled with the number of sources and caused UI lag on large notebooks (#503)

## [1.9.0] - 2026-06-02

### Added
- **New audio providers**, surfacing the capabilities added in Esperanto 2.21–2.22:
  - **Mistral Voxtral** speech-to-text (`voxtral-*-latest`) and text-to-speech (`voxtral-mini-tts`), reusing the existing Mistral credential (#827)
  - **Deepgram** text-to-speech (Aura voice catalog) as a new provider (`DEEPGRAM_API_KEY`) (#827)
  - **xAI** text-to-speech (#827)
  - **Google** speech-to-text & text-to-speech, **Vertex** text-to-speech, and **ElevenLabs** speech-to-text (Scribe), completing the audio provider matrix (#828)
- Optional per-credential **`num_ctx`** (context window) override for Ollama models, configurable in Settings → API Keys and translated across all 13 locales (#825)
- `OPEN_NOTEBOOK_EMBEDDING_BATCH_SIZE` environment variable to override the embedding batch size; default remains `50`. Helps with CPU-only local embedding and stricter OpenAI-compatible endpoints (#735)
- `CORS_ORIGINS` environment variable to configure the API's allowed origins (comma-separated). Default remains `*` for backward compatibility; the API now logs a startup warning prompting users to set it for production deployments. Exception responses honor the configured origins when explicitly set (#585, #597, #730)
- `OPEN_NOTEBOOK_MIN_CHUNK_SIZE` environment variable (default: 5 tokens) to filter out degenerate tiny chunks before embedding. Set to `0` to disable.

### Changed
- Bumped **Esperanto 2.20.0 → 2.22.0**. Beyond the new audio providers above, this inherits several upstream fixes and behavior changes (see below).

### Inherited from Esperanto 2.21–2.22
- **Fixed:** OpenRouter LLM and embedding requests now send a proper JSON body (previously sent a malformed form-encoded payload).
- **Fixed:** OpenAI-compatible endpoints (e.g. llama.cpp) that return null embeddings now raise a clear, descriptive error instead of an opaque `TypeError`.
- **Fixed:** Streaming tool calls now return proper `ToolCall` objects across Anthropic, Google, Vertex, and Ollama.
- **Fixed:** `base_url` trailing slashes are normalized across providers, preventing double-slash URLs (and 301 redirects) for Ollama and other self-hosted endpoints.
- **Fixed:** Ollama "thinking" models (e.g. Qwen) now merge their reasoning content correctly.
- **Fixed:** Model discovery honors a custom `base_url` (LiteLLM/vLLM/OpenAI-compatible proxies).
- **Behavior change:** the Ollama default context window (`num_ctx`) is now **8192** (was 128000) to avoid out-of-memory errors on consumer GPUs. Raise it per-credential via the new `num_ctx` field if your hardware allows.
- **Behavior change:** the Google embedding default model is now `gemini-embedding-001` (the previous default, `text-embedding-004`, was removed from Google's API). If you used Google embeddings with the old default, re-create the model and re-embed your content (embedding dimensions changed).
- **Fixed:** Google TTS default model updated to a currently-working preview model.

### Fixed
- URL source embedding no longer crashes with `TypeError: float() argument must be a string or a real number, not 'NoneType'` when header-based splitters emit single-character fragments from complex HTML pages (e.g. Wikipedia, Project Gutenberg). Such chunks are now filtered before being sent to the embedding provider (#764)
- Language toggle now uses `t('common.german')` instead of a hardcoded "Deutsch" label, matching the pattern used by every other language entry (follow-up to #794)
- Speech-to-text model connection tests now transcribe a short bundled speech clip instead of silence, so a passing test returns real text instead of a blank transcription (#838)

## [1.8.5] - 2026-04-14

### Changed
- Embedding chunking is now token-based instead of character-based, improving chunk sizing consistency for CJK and mixed-language content (#542, #749)
- `OPEN_NOTEBOOK_CHUNK_SIZE` and `OPEN_NOTEBOOK_CHUNK_OVERLAP` semantics changed from characters to tokens; default reduced from 1200 characters to 400 tokens to stay safely below the 512-token ceiling of BERT-family embedders (e.g. mxbai-embed-large) after accounting for tokenizer mismatch and splitter overshoot. Existing stored embeddings are unaffected; only new ingestions use the new chunking.

### Fixed
- Credentials endpoint no longer crashes (500) when encryption key doesn't match stored credentials (#740)
- Broken credentials are now shown with a decryption warning and can still be deleted
- DELETE endpoint for broken credentials supports model migration (`migrate_to` parameter)

## [1.8.4] - 2026-04-09

### Security
- Fix Remote Code Execution (RCE) via Jinja2 Server-Side Template Injection in transformations (CVSS 9.2 Critical)
- Fix arbitrary file write via path traversal in file upload (CVSS 7.0 High)
- Fix arbitrary file read via Local File Inclusion in source creation (CVSS 8.2 High)

### Dependencies
- Bump ai-prompter to >=0.4.0 (uses Jinja2 SandboxedEnvironment to prevent SSTI)

## [1.8.3] - 2026-04-07

### Security
- Fix SurrealDB injection via unsanitized `order_by` query parameter in `GET /api/notebooks` (CVSS 8.7 High)
- Add allowlist validation for sorting parameters in notebooks endpoint
- Replace f-string query interpolation with parameterized `$variable` binding in source chat and migration queries
- Add defensive validation in `get_all()` base method to prevent injection via `order_by` parameter

## [1.8.2] - 2026-04-06

### Added
- DashScope (Qwen) and MiniMax provider support via Esperanto v2.20.0 (#725)
- Source list auto-refresh after adding a new source via URL, file upload, or text (#721)

### Fixed
- Source asset persistence — failed sources now persist their asset (URL/file path), making them identifiable and retryable (#722)
- Source title preservation — user-set custom titles are no longer overwritten after background processing (#722)
- Credential cascade delete — deleting a credential now removes linked models instead of returning a 409 error (#722)
- Podcast directory names — uses UUID for episode directories, fixing filesystem errors with special characters (#666)
- Tiktoken offline handling — API no longer crashes in air-gapped environments (#622)
- SurrealDB healthcheck — removed incompatible healthcheck from Docker Compose (#656)
- Esperanto embedding fixes — base_url/api_key config issues across multiple embedding providers (#664, #665)

### Docs
- Deprecated single-container Docker image in favor of Docker Compose (#723)

### Dependencies
- Bump esperanto to >=2.20.0

## [1.8.1] - 2026-03-10

### Added
- i18n support for Bengali (bn-IN) (#643)
- Podcast language support via podcast-creator 0.12.0 (#645)
- Upgrade default Azure API version for model testing and fetching (#638)

### Fixed
- Tiktoken network errors in offline/air-gapped Docker deployments — pre-downloads encoding at build time (#264, #622)
- SurrealDB getting stuck (#656)

### Dependencies
- Bump esperanto to 2.19.5 (#657)
- Bump langgraph from 1.0.6 to 1.0.10rc1 (#658)
- Bump authlib from 1.6.6 to 1.6.7 (#649)
- Bump lxml-html-clean from 0.4.3 to 0.4.4 (#646)
- Bump rollup from 4.55.1 to 4.59.0 (#635)
- Bump minimatch in frontend (#634)
- Bump tar from 7.5.9 to 7.5.11 (#650, #659)

## [1.7.4] - 2026-02-18

### Fixed
- Embedding large documents (3MB+) fails with 413 Payload Too Large (#594)
- `generate_embeddings()` now batches texts in groups of 50 with per-batch retry, preventing provider payload limits from being exceeded
- 413 errors now classified with user-friendly message in error classifier
- Misleading "Created 0 embedded chunks" log in `process_source_command` — embedding is fire-and-forget, so the count was always 0; now logs "embedding submitted" instead

## [1.7.3] - 2026-02-17

### Added
- Retry button for failed podcast episodes in the UI (#211, #218)
- Error details displayed on failed podcast episodes (#185, #355)
- `POST /podcasts/episodes/{id}/retry` API endpoint for re-submitting failed episodes
- `error_message` field in podcast episode API responses

### Fixed
- Podcast generation failures now correctly marked as "failed" instead of "completed" (#300, #335)
- Disabled automatic retries for podcast generation to prevent duplicate episode records (#302)

### Dependencies
- Bump podcast-creator to >= 0.11.2
- Bump esperanto to >= 2.19.4

## [1.7.2] - 2026-02-16

### Added
- Error classification utility that maps LLM provider errors to user-friendly messages (#506)
- Global exception handlers in FastAPI for all custom exception types with proper HTTP status codes
- `getApiErrorMessage()` frontend helper that falls back to backend messages when no i18n mapping exists

### Fixed
- LLM errors (invalid API key, wrong model, rate limits) now show descriptive messages instead of "An unexpected error occurred" (#590)
- SSE streaming error events in source chat and ask hooks were swallowed by inner JSON parse catch blocks
- Transformation execution errors were caught and re-wrapped as generic 500s instead of using proper status codes
- Fail fast when source content extraction returns empty instead of retrying (#589)
- Chat input and message overflow with long unbroken strings (#588)
- Word-wrap overflow in source cards, note editor, inline edit, note titles, and dialog content (#588)
- Translation proxy shadowing `name` keys (#588)
- OpenAI-compatible provider name handling via Esperanto update (#583)

### Changed
- `ValueError` replaced with `ConfigurationError` in model provisioning for proper error classification
- `ConfigurationError` added to command retry `stop_on` lists to avoid retrying permanent config failures

### Dependencies
- Bump esperanto to 2.19.3 (#583)
- Bump podcast-creator to 0.9.1

## [1.7.1] - 2026-02-14

### Added
- French (fr-FR) language support (#581)
- CI test workflow and improved i18n validation (#580)
- Expose embed `command_id` in note API responses (#545)

### Fixed
- ElevenLabs TTS credential passthrough via Esperanto update (#578)
- Handle empty/whitespace source content without retry loop (#576)
- Increase transformation `max_tokens` and update Esperanto dep (#568)
- Turn the embedding field into optional (#557)

### Docs
- Fix docker container names in local setup guides (#577)

### Dependencies
- Bump langchain-core from 1.2.7 to 1.2.11 (#564)
- Bump cryptography from 46.0.3 to 46.0.5 (#563)

## [1.7.0] - 2026-02-10

### Added
- **Credential-Based Provider Management** (#477)
  - New Settings → API Keys page for managing AI provider credentials via the UI
  - Support for 14 providers: OpenAI, Anthropic, Google, Groq, Mistral, DeepSeek, xAI, OpenRouter, Voyage AI, ElevenLabs, Ollama, Azure OpenAI, OpenAI-Compatible, and Vertex AI
  - Secure storage of API keys in SurrealDB with field-level encryption (Fernet AES-128-CBC + HMAC-SHA256)
  - One-click connection testing, model discovery, and model registration per credential
  - Migration tool to import existing environment variable keys into the credential system
  - Azure OpenAI support with service-specific endpoints (LLM, Embedding, STT, TTS)
  - OpenAI-Compatible support with per-service URL configurations
  - Vertex AI support with project, location, and credentials path
  - Environment variable API keys deprecated in favor of Settings UI

- **Security Enhancements**
  - Docker secrets support via `_FILE` suffix pattern (e.g., `OPEN_NOTEBOOK_PASSWORD_FILE`)
  - Default encryption key derived from "0p3n-N0t3b0ok" for easy setup (change in production!)
  - Default password "open-notebook-change-me" for out-of-box experience (change in production!)
  - URL validation for SSRF protection - blocks private IPs and localhost (except for Ollama which runs locally)
  - Security warnings logged when using default credentials

- HTML clipboard detection for text sources (#426)
  - When pasting content, automatically detects HTML format (e.g., from Word, web pages)
  - Shows info message when HTML is detected, informing user it will be converted to Markdown
  - Preserves formatting that would be lost with plain text paste
  - Bump content-core to 0.11.0 for HTML to Markdown conversion support

- **Improved Getting Started Experience**
  - Simplified docker-compose.yml in repository root (single official file)
  - Added examples/ folder with ready-made configurations:
    - `docker-compose-ollama.yml` - Local AI with Ollama
    - `docker-compose-speaches.yml` - Local TTS/STT with Speaches
    - `docker-compose-full-local.yml` - 100% local setup (Ollama + Speaches)
  - Inline quick start in README (no need to navigate to docs)
  - Cross-references between docker-compose examples and documentation
  - .env.example template with all configuration options

### Fixed
- Azure form race condition: all configuration now saved in single atomic request
- Migration API "error error" display: added proper MigrationResult model with message field
- Connection tester for Ollama providers: improved error handling and URL validation
- SqliteSaver async compatibility issues in chat system (#509, #525, #538)
- Re-embedding failures with empty content (#513, #515)
- Deletion cascade for notes and sources (#77)
- YouTube content availability issues (#494)
- Large document embedding errors (#489)

### Security
- API keys are encrypted at rest using Fernet symmetric encryption
- Keys are never returned to the frontend, only configuration status
- SSRF protection prevents internal network access via URL validation

### Docs
- Complete documentation update for credential-based system across 25 files
- All quick-start, installation, and configuration guides now use Settings UI workflow
- Environment variable API key instructions moved to deprecated/legacy sections
- Fixed broken links in installation docs
- Added comprehensive examples/ folder with documented docker-compose configurations
- Updated local-tts.md and local-stt.md with links to ready-made examples

### Internationalization
- Added Russian (ru-RU) language support (#524)
- Added Italian (it-IT) language support (#508)

## [1.6.2] - 2026-01-24

### Fixed
- Connection error with llama.cpp and OpenAI-compatible providers (#465)
  - Bump Esperanto to 2.17.2 which fixes LangChain connection errors caused by garbage collection

## [1.6.1] - 2026-01-22

### Fixed
- "Failed to send message" error with unhelpful logs when chat model is not configured (#358)
  - Added detailed error logging with model selection context and full traceback
  - Improved error messages to guide users to Settings → Models
  - Added warnings when default models are not configured

### Docs
- Ollama troubleshooting: Added "Model Name Configuration" section emphasizing exact model names from `ollama list`
- Added troubleshooting entry for "Failed to send message" error with step-by-step solutions
- Updated AI Chat Issues documentation with model configuration guidance


## [1.6.0] - 2026-01-21

### Added
- Content-type aware text chunking with automatic HTML, Markdown, and plain text detection (#350, #142)
- Unified embedding generation with mean pooling for large content that exceeds model context limits
- Dedicated embedding commands: `embed_note`, `embed_insight`, `embed_source`
- New utility modules: `chunking.py` and `embedding.py` in `open_notebook/utils/`
- Japanese (ja-JP) language support (#450)

### Changed
- Embedding is now fire-and-forget: domain models submit embedding commands asynchronously after save
- `rebuild_embeddings_command` now delegates to individual embed_* commands instead of inline processing
- Chunk size reduced to 1500 characters for better compatibility with Ollama embedding models
- Bump Esperanto to 2.16 for increased Ollama context window support

### Removed
- Legacy embedding commands: `embed_single_item_command`, `embed_chunk_command`, `vectorize_source_command`
- `needs_embedding()` and `get_embedding_content()` methods from domain models
- `split_text()` function from text_utils (replaced by `chunk_text()` in chunking module)

### Fixed
- Embedding failures when content exceeds model context limits (#350, #142)
- Empty note titles when saving from chat (clean thinking tags from prompt graph output)
- Orphaned embedding/insight records when deleting sources (cascade delete)
- Search results crash with null parent_id (defensive frontend check)
- Database migration 10 cleans up existing orphaned records

## [1.5.2] - 2026-01-15

### Performance
- Improved source listing speed by 20-30x (#436, closes #351)
  - Added database indexes on `source` field for `source_insight` and `source_embedding` tables
  - Use SurrealDB `FETCH` clause for command status instead of N async calls

## [1.5.1] - 2026-01-15

### Fixed
- Podcast dialog infinite loop error caused by excessive translation Proxy accesses in loops
- Podcast dialog UI freezing when typing episode name or additional instructions
- Removed incorrect translation keys for user-defined episode profiles (user content should not be translated)

## [1.5.0] - 2026-01-15

### Added
- Internationalization (i18n) support with Chinese (Simplified and Traditional) translations (#371, closes #344, #349, #360)
- Frontend test infrastructure with Vitest (#371)
- Language toggle component for switching UI language (#371)
- Date localization using date-fns locales (#371)
- Error message translation system (#371)

### Fixed
- Accessibility improvements: added missing `id`, `name`, and `autoComplete` attributes to form inputs (#371)
- Added `DialogDescription` to dialogs for Radix UI accessibility compliance (#371)
- Fixed "Collapsible is changing from uncontrolled to controlled" warning in SettingsForm (#371)
- Fixed lint command for Next.js 16 compatibility (`eslint` instead of `next lint`)

### Changed
- Dockerfile optimizations: better layer caching, `--no-install-recommends` for smaller images (#371)
- Dockerfile.single refactored into 3 separate build stages for better caching (#371)

## [1.4.0] - 2026-01-14

### Added
- CTA button to empty state notebook list for better onboarding (#408)
- Offline deployment support for Docker containers (#414)

### Fixed
- Large file uploads (>10MB) by upgrading to Next.js 16 (#423)
- Orphaned uploaded files when sources are removed (#421)
- Broken documentation links to ai-providers.md (#419)
- ZIP support indication removed from UI (#418)
- Duplicate Claude Code workflow runs on PRs (#417)
- Claude Code review workflow now runs on PRs from forks (#416)

### Changed
- Upgraded Next.js from 15.4.10 to 16.1.1 (#423)
- Upgraded React from 19.1.0 to 19.2.3 (#423)
- Renamed `middleware.ts` to `proxy.ts` for Next.js 16 compatibility (#423)

### Dependencies
- next: 15.4.10 → 16.1.1
- react: 19.1.0 → 19.2.3
- react-dom: 19.1.0 → 19.2.3

## [1.2.4] - 2025-12-14

### Added
- Infinite scroll for notebook sources - no more 50 source limit (#325)
- Markdown table rendering in chat responses, search results, and insights (#325)

### Fixed
- Timeout errors with Ollama and local LLMs - increased to 10 minutes (#325)
- "Unable to Connect to API Server" on Docker startup - frontend now waits for API health check (#325, #315)
- SSL issues with langchain (#274)
- Query key consistency for source mutations to properly refresh infinite scroll (#325)
- Docker compose start-all flow (#323)

### Changed
- Timeout configuration now uses granular httpx.Timeout (short connect, long read) (#325)

### Dependencies
- Updated next.js to 15.4.10
- Updated httpx to >=0.27.0 for SSL fix
