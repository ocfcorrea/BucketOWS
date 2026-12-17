# FULL-SYSTEM-AUDIT-01 — Auditoria Integral, Correções P0 e Evidências

> Referência inicial: `main` em `0e57588c34d21536ca2e3a5da0253ad1828ebc9f` (PRs #21 e #22 já integrados).
> Trabalho incremental na branch `feature/full-system-audit-01-p0-critical` (sem alterações em `OWS-SERVER-03`,
> sem deploy, sem reabilitar routers legados, sem regenerar segredos).

## 1. Metodologia por camadas

| Camada | O que foi feito | Estado |
|---|---|---|
| A — Estática | Auditoria de `api/v1/*`, `open_notebook/{vault,processing,rag,auth,security,admin_health}`, `frontend/src/app/(dashboard)/*`, `frontend/src/lib/**`, `scripts/setup/*`, `deploy/**` | Concluída para os módulos P0/P1 |
| B — Visual (navegador real) | Requer stack isolada (Docker Desktop) + Playwright; não executada neste ambiente sem Docker em execução contínua e sem credenciais/serviços reais | **Pendente** — limitação e procedimento registrados na seção 7 |
| C — Funcional | Testes reais de API (FastAPI `TestClient` + runtime real em memória/persistente) + Vitest de render/ação | Parcial: P0/P1 cobertos por testes automatizados |
| D — Operacional | Sondas reais de saúde/armazenamento/fila via endpoints `admin` e testes com `shutil.disk_usage`/`os.stat` simulando filesystems distintos | P0/P1 cobertos por testes |

## 2. Matriz de defeitos

| ID | Descrição | Causa raiz | Correção | Testes de regressão | Estado |
|---|---|---|---|---|---|
| DEF-001/002 | Indicador de armazenamento consultava o overlay de `/data/vault` (70G, 57%) em vez do disco documental (`/data/vault/originals` etc. em `/dev/sdc` 466G, 4%) | `shutil.disk_usage(self.root)` | `VaultStorage` mede cada subdiretório (`check_path_disk_status`, `check_area_disk_status`, `check_disk_status(area=...)`), deduplica por `os.stat().st_dev` (`filesystem_report`), expõe `storage_report` (físico + lógico + origem + horário) e `logical_usage`; `assert_writable`/`write_quarantine_*`/promoção usam a área real; novo `GET /api/v1/admin/storage`; `/admin/system/health` e `/admin/security-center` usam área `originals`/`quarantine`; upload verifica `remaining` (reserva) por chunk | `tests/security/test_full_system_audit_p0.py` (10 testes: overlay vs documental, crítico no documental, área indisponível, dedup de capacity, reserva em stream) | **Corrigido** |
| DEF-003 | `/api/v1/admin/system/health` retornava `"status": "healthy"` fixo | Hardcode | `open_notebook/admin_health.py`: sondas reais com timeout curto e paralelas (SurrealDB `health_check`, Ollama `/api/tags`, ClamAV `ping_and_version`, egress `/health`, storage report, backup manifest health, heartbeats de fila para worker/transcriber, frontend=unknown honesto). Agregação conservadora `unavailable > degraded > available`; `GET /admin/storage`; frontend exibe status por componente, origem, latência e horário | `test_admin_health_and_storage_endpoints_real`, `test_health_aggregate_never_green_when_dependency_down` | **Corrigido** |
| DEF-004/005 | Contador de fila `len(rt.queue.list_jobs())` incluía todos os estados e era limitado a 200 | `list_jobs` com `LIMIT 200` | `ProcessingQueue.count_jobs_by_status()` (SurrealQL `GROUP BY status`), `count_jobs()` (`GROUP ALL`), `list_jobs()` paginado (`limit/offset`, filtros `status/job_type/document_id/search/order`); `GET /admin/jobs` devolve `{items,total,counts,limit,offset}`; frontend com cartões por estado oficial, filtros, busca, paginação e detalhes | `test_queue_counts_beyond_200_and_pagination`, `test_queue_sql_aggregates_used_for_backend` | **Corrigido** |
| DEF-006 | `gpu_active_task` não comprova uso físico da GPU | Indicador enganoso | API retorna `gpu_coordinator_note` explícito; health inclui Ollama status real; frontend mostra separadamente o que é coordenador local vs sonda do Ollama; métrica física não acessível é apresentada como indisponível (não 0) | `test_admin_health_and_storage_endpoints_real` | **Corrigido (parcial: métricas detalhadas do Ollama/benchmark pendentes)** |
| DEF-007 | Frontend autorizava com `permissions.length === 0 || permissions.includes(...)` | Fallback permissivo | Todas as 29 ocorrências removidas; autorização fail-closed em `/dashboard`, `/settings`, `/admin/*`; `AdminOverviewPage` não exibe cartões sem permissão | `tests/security/test_validation_errors_and_frontend_v1.py` (RBAC 403), `registry.test.ts`, `pages.render.test.tsx` | **Corrigido** |
| DEF-008/009/010 | Catálogo de permissões hardcoded e incompleto; sem revogar atribuições/regras; simulador aceitava entradas inválidas e caía para `system` | Falta de endpoints e validação | `open_notebook/auth/permission_catalog.py` derivado de `PermissionCatalog.all_permissions()` (categoria + descrição pt-BR, 84 permissões); `GET /admin/permissions/catalog`; `GET/DELETE /admin/roles/assignments`; `GET/DELETE /admin/permissions/rules`; `PDP.revoke_assignment` (protege último superadmin e hierarquia) e `remove_rule`; `simulate_access` valida usuário (404), permissão (400), escopo existente/coerente (404/400), autorização do operador no recurso (403), sem fallback silencioso e com auditoria; frontend usa catálogo oficial, seletores de usuário/grupo/biblioteca/documento e revogação | `tests/security/test_full_system_audit_rbac.py` (4 testes) | **Corrigido** |
| DEF-011/012 | `window.prompt` para step-up; segredo exibido sem controles | UX insegura | `StepUpDialog` (`type=password`, validação, loading, erro, Escape, limpeza) e `SecretRevealDialog` (copiar, ocultar, fechar, aviso de uso único/validade); usuários passa a usar ambos; nenhum segredo em localStorage/sessionStorage | `StepUpDialog.test.tsx` (3 testes) | **Corrigido** |
| DEF-013/014 | Player baixava mídia inteira via `responseType: 'blob'` e sem controle de concorrência | Download integral | Backend `GET/HEAD /api/v1/documents/{id}/stream` com HTTP Range (206/416), MIME allowlist (audio/video/image/pdf), `Accept-Ranges`, `Content-Range`, `nosniff`, CSP `sandbox`, `Cache-Control: private, no-store`, permissão/política de download; Route Handler Next `/api/v1/documents/[documentId]/stream` repassa Range sem buffering; página de transcrições usa URL de streaming (`preload=metadata`), `AbortController` + sequência de requisições, limpa segmentos/mídia ao trocar, edição vinculada ao `documentId` selecionado; conteúdo extraído de fallback via `/content` | `tests/security/test_full_system_audit_stream_preview.py` (3 testes: 200/206/416/HEAD/415, 401/403/404, content 200/403) | **Corrigido** |
| DEF-015 | `/preview` retornava apenas metadados | Funcionalidade incompleta | `/preview` inclui `preview_kind`, `stream_url`, `content_url`; novo `GET /documents/{id}/content` com chunks ativos paginados (permissão `documents.preview` OU `documents.read`, auditoria, 409 se quarentena/lixeira); `IsolatedRAGEngine.document_chunks` | `test_preview_and_extracted_content_endpoints` | **Corrigido (parcial: painel dedicado de detalhes do documento e viewer PDF/imagem no frontend pendentes)** |
| DEF-017 | Auditoria limitada aos últimos 500 sem filtros | `query` simples | `AuditLogger.query/count` com filtros (ação, usuário, resultado, recurso, período, busca, ordem) e paginação; `GET /admin/audit` retorna `total/limit/offset/events/filters`; `GET /admin/audit/export` (permissão `audit.export`, limitado por `AUDIT_EXPORT_MAX_EVENTS`, auditado); frontend com filtros, paginação, exportar página vs exportar tudo autorizado | `tests/security/test_full_system_audit_audit_groups.py` (2 testes) | **Corrigido** |
| DEF-018 | Listagem de contas de serviço usava `ai.providers.read` | Permissão incoerente | Nova permissão oficial `api.tokens.read`; `GET /admin/tokens` exige `api.tokens.read`; nova página `/admin/service-accounts` (listar, criar com catálogo de escopos, token exibido uma vez via `SecretRevealDialog`, desativar, revogar); item no menu e no overview admin | `test_service_account_listing_uses_token_permission_not_ai_providers` | **Corrigido** |
| DEF-020 (parcial) | Grupos: sem edição/membros/exclusão | Endpoints ausentes | `PATCH /admin/groups/{id}`, `DELETE /admin/groups/{id}` (remove atribuições vinculadas, audita); UI de edição de nome/descrição/membros e exclusão; papéis com catálogo e atribuição por sujeito/escopo | `test_groups_update_and_delete_persist_and_audit` | **Corrigido (parcial: migração v1 de Cadernos/Fontes/Notas/Transformações/Podcasts permanece pendente)** |
| §34 `scripts/setup/secrets.py` | Possível colisão com o módulo stdlib `secrets` quando `scripts/setup` está no `sys.path` | `import secrets` no arquivo homônimo | Substituído por `os.urandom(32).hex()` (mesmo resultado de `secrets.token_hex(32)`) | Execução direta e via `sys.path` verificada; `test_docker_native_setup.py` 5 passed | **Corrigido** |

## 3. Indicadores operacionais (após correção)

- **Armazenamento**: `GET /api/v1/admin/storage` → `filesystems` (capacidade física deduplicada por `st_dev`, com áreas associadas), `areas` (path, device, total/used/free/percent/level/available/error/measured_at), `logical_usage` (bytes lógicos por área), `critical_areas`, `unavailable_areas`, `thresholds`.
- **Saúde**: `GET /api/v1/admin/system/health` → `status` agregado real, `checked_at`, `components` (api, database, ollama, clamav, worker, transcriber, storage, egress, backup, frontend) com `status`, `source`, `detail`, `latency_ms`; `jobs_by_status`; `disk_*` da área `originals`.
- **Fila**: `GET /api/v1/admin/jobs` → `{items,total,counts,limit,offset,order}`.
- **Não utilizados**: Docker socket, privilégios adicionais, montagem ampla do host — preservados os bind mounts por subdiretório e `:ro` onde já existiam.

## 4. Pendências que não foram concluídas nesta entrega

1. **Camada B (navegador real) e Jornadas E2E A–M** com stack Docker isolada + Playwright + capturas desktop/mobile: não executadas neste ambiente; exigem Docker Desktop ativo com SurrealDB/Ollama/ClamAV/worker/transcriber reais e dados sintéticos. Os procedimentos existentes (`docs/TESTING.md`, `compose.e2e.yml`, `test_large_file_upload_real.py`) permanecem válidos.
2. **FRONTEND-COMPLETE-01 restante**:
   - FASE 02/09/10/11: migração v1 de Cadernos, Fontes, Notas, Transformações, Podcasts (e/ou bloqueio arquitetural formal).
   - FASE 07: página de Chat dedicada (existe chat embutido em `/library`).
   - FASE 08: `/search` ainda usa hooks legados em parte (`useSearch`/`useAsk`).
   - Painel dedicado de detalhes do documento e pré-visualização rica (PDF/imagem via stream; texto/Markdown via `/content`; UI dedicada pendente).
   - Quarentena dedicada (`/admin/quarantine`) e gerenciamento avançado de IA/Ollama (modelos instalados, benchmark).
   - Notificações e config por categoria além de `/settings`.
3. **DEF-006**: métricas detalhadas de modelos carregados/GPU do Ollama (não expostas pelo motor via API sem endpoint adicional) — apresentadas como indisponíveis quando não verificáveis.
4. **Checklist de CI/CodeRabbit** e homologação do servidor-alvo (TLS, redes, backup em armazenamento independente).

## 5. Evidências de testes (re-executadas após as últimas alterações)

- Backend não-e2e: **943 passed** (inclui os novos `test_full_system_audit_p0.py`, `_rbac.py`, `_stream_preview.py`, `_audit_groups.py`).
- Frontend: `npx tsc --noEmit` OK; `npm run test` **708 passed**; `npm run lint` 0 erros; `npm run build` OK.
- Validadores: `scripts/validate_docs.py`, `scripts/validate_compose.py`, `scripts/setup/cli.py validate` OK (conferidos após as alterações).
- `ruff` e `mypy` sem erros nos arquivos Python alterados.

## 6. Procedimento seguro de atualização via Coolify (referência)

Mesmo procedimento documentado em `docs/DEPLOYMENT-COOLIFY.md`: atualizar a imagem/commit da aplicação preservando `.env`/segredos e `STORAGE_HOST_ROOT` existentes, **sem** modo `new`, **sem** recriar volumes nem regenerar segredos, mantendo `ENABLE_LEGACY_UNSCOPED_ROUTERS=false`, `CLAMAV_REQUIRED=true`, `MAX_UPLOAD_SIZE_MB=2000`, `CLAMAV_MAX_STREAM_BYTES=2097152000`; validar `GET /api/v1/admin/system/health` e `GET /api/v1/admin/storage` após o deploy.

## 7. Riscos residuais

- Sem execução Playwright/stack isolada nesta iteração, as alterações visuais/UX foram validadas por testes de render/ação e build, não por capturas reais.
- Sondas de saúde de egress/Ollama/ClamAV dependem de variáveis de ambiente presentes no Compose (`OLLAMA_URL`, `EGRESS_GATEWAY_URL`, `CLAMAV_HOST`/`PORT`); quando ausentes reportam `disabled`/`unavailable` honestamente.
- `storage_report` de `logical_usage` percorre os subdiretórios do vault (pode ser custoso em vaults enormes); recomenda-se monitorar tempo de resposta do endpoint `/admin/storage` em instalações com milhões de arquivos (candidato a cache em `tmp`/coalescing em iteração futura).
