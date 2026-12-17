# FRONTEND-COMPLETE-01 — Auditoria (FASE 00), Plano e Evidências

> Referência-base: `main` em `e6681d8` (inclui `HOTFIX-COOLIFY-03.2`).
> `UPLOAD-LARGE-FILES-01` está na branch `feature/large-file-upload-01` (commit `3ef4ec4`)
> e foi preservado sem duplicação de implementação. As entregas desta iniciativa não
> alteram a instalação de produção (OWS-SERVER-03), não recriam volumes e não reabilitam
> routers legados (`ENABLE_LEGACY_UNSCOPED_ROUTERS=false`).

## 1. Estado verificado do repositório

- `main` (`e6681d8`): base de produção com HOTFIX-COOLIFY-03.2.
- `feature/large-file-upload-01` (`3ef4ec4`, PR ainda não aberto): implementa limites de
  upload até 2000 MiB (backend streaming, ClamAV, UI de progresso, testes reais). A UI de
  upload em `frontend/src/app/(dashboard)/library/page.tsx` já consome esse contrato.
- Não há outra branch/PR aberto relacionado ao frontend.
- Dependência de fases: **FASE 01 e FASE 03** foram priorizadas e entregues nesta primeira
  branch (`feature/frontend-complete-01-phase01-03`); as fases seguintes dependem delas.

## 2. Inventário de telas (frontend)

### 2.1 Telas existentes antes de FRONTEND-COMPLETE-01

| Rota | Módulo | Layout anterior | Observação |
|---|---|---|---|
| `/` | Raiz | Redirect `/notebooks` | Divergente do pós-login (`/library`) |
| `/login` | Autenticação | Próprio | Login + bootstrap |
| `/library` | Biblioteca (v1) | **Sem AppShell** | Upload grande, quarentena, chat/search embutidos |
| `/transcripts` | Transcrições (v1) | **Sem AppShell** | Exigia digitar ID do documento |
| `/admin/security` | Segurança (v1) | **Sem AppShell** | Central de Segurança parcial |
| `/search` | Pesquisa | AppShell | Usava hooks legados (`useSearch`, modelos) |
| `/notebooks`, `/notebooks/[id]` | Cadernos (legado) | AppShell | Endpoints legados `/api/notebooks` |
| `/sources`, `/sources/[id]` | Fontes (legado) | AppShell | Endpoints legados `/api/sources` |
| `/podcasts` | Podcasts (legado) | AppShell | Endpoints legados |
| `/transformations` | Transformações (legado) | AppShell | Endpoints legados |
| `/settings`, `/settings/models` | Configurações/Modelos (legado) | AppShell | Endpoints legados |
| `/advanced` | Diagnóstico (legado) | AppShell | Endpoints legados |
| `/dev/design` | Design System | Próprio | Ferramenta de dev |

### 2.2 Telas ausentes identificadas na auditoria (existentes no backend v1 ou necessárias)

| Rota | Módulo | Endpoint(s) v1 | Status |
|---|---|---|---|
| `/dashboard` | Visão geral do usuário | `/api/v1/libraries`, `/api/v1/documents`, `/api/v1/chats` | **Entregue FASE 01/04** |
| `/admin` | Dashboard administrativo | `/api/v1/admin/security-center`, `/api/v1/admin/system/health` | **Entregue FASE 13** |
| `/admin/users` | Usuários | `GET/POST /api/v1/admin/users`, `PATCH .../status`, `.../revoke-sessions`, `.../recovery-token` | **Entregue FASE 13** |
| `/admin/groups` | Grupos | `GET/POST /api/v1/admin/groups` | **Entregue FASE 13** |
| `/admin/roles` | Papéis | `GET/POST /api/v1/admin/roles`, `POST .../roles/assign` | **Entregue FASE 13** |
| `/admin/security` | Central de Segurança + simulador | `/api/v1/admin/security-center`, `/access/simulate`, `/security-center/emergency` | **Refeita FASE 14** |
| `/admin/audit` | Auditoria | `/api/v1/admin/audit` | **Entregue FASE 14** |
| `/admin/egress` | Comunicação externa | `GET/PUT /api/v1/admin/egress` | **Entregue FASE 14** |
| `/admin/credentials` | Credenciais de provedores | `GET/POST /api/v1/admin/providers/credentials` | **Entregue FASE 15** |
| `/admin/jobs` | Fila de processamento | `GET /api/v1/admin/jobs` | **Entregue FASE 16** |
| `/admin/health` | Saúde dos serviços | `GET /api/v1/admin/system/health` | **Entregue FASE 16** |
| `/admin/backup` | Backup e restauração | `GET /api/v1/admin/backup/status` | **Entregue FASE 16** |
| `/account` | Minha Conta | `/api/v1/auth/me`, `/sessions`, `/change-password`, `/step-up`, `/sessions/revoke-all` | **Entregue FASE 12** |
| `/chat` | Chat RAG dedicado | `/api/v1/chats`, `/chats/execute/stream` | Pendente FASE 07 (existe chat embutido em `/library`) |
| `/admin/quarantine` | Quarentena dedicada | (dados em `/api/v1/documents` + security-center) | Pendente FASE 14 |
| `/admin/service-accounts` | Contas de serviço | `GET /api/v1/admin/tokens`, `POST .../tokens` | Pendente FASE 13 (endpoint de listagem criado) |
| `/admin/settings/...` | Configurações por categoria | `/api/config`, `/api/v1/auth/policy`, `/api/v1/admin/egress` | Parcial: `/settings` consolidado |

### 2.3 Rotas `/api` do Next.js existentes

- `POST /api/v1/documents/upload` (streaming upload — UPLOAD-LARGE-FILES-01)
- `POST /api/v1/chats/execute/stream` (SSE)
- `POST /api/chat/execute/stream`, `POST /api/search/ask` (compatibilidade)
- `POST /api/sources/[sourceId]/chat/sessions/[sessionId]/messages` (legado)
- `GET /api/frontend-proxy`, `GET/POST /api/v1/internal/[...path]`
- `GET /config`

## 3. Inventário de endpoints API v1 (`/api/v1`)

| Método | Endpoint | Permissão | Módulo |
|---|---|---|---|
| GET | `/auth/status` | pública | Autenticação |
| GET | `/auth/policy` | pública | Política de senha/sessão (**novo FASE 03**) |
| POST | `/auth/bootstrap` | pública+token | Bootstrap |
| POST | `/auth/login`, `/logout` | pública / sessão | Autenticação |
| GET | `/auth/me`, `/auth/sessions` | sessão | Conta |
| DELETE | `/auth/sessions/{id}`, POST `/sessions/revoke-all` | sessão | Conta |
| POST | `/auth/change-password`, `/step-up`, `/recovery/confirm` | sessão/pública | Conta |
| GET/PUT | `/auth/providers/settings` | `system.security.*` | Identidade (Google OIDC) |
| GET/POST | `/libraries`, `/folders`, `/documents` | `libraries.*`, `documents.*` | Biblioteca |
| POST | `/documents/upload`, `/documents/upload/stream` | `documents.upload` | Upload grande |
| GET | `/documents/{id}/download`, `/preview` | `documents.download`/`preview` | Biblioteca |
| POST | `/documents/{id}/move`, PATCH `/classification`, DELETE, `/restore`, `/purge` | granular | Biblioteca |
| GET/PUT | `/transcripts/{id}`, `/transcripts/{id}/export` | `documents.*`/`transcripts.*` | Transcrições |
| POST | `/search` | `ai.search` | Pesquisa |
| POST/GET | `/chats`, `/chats/{id}/messages`, `/chats/execute`, `/chats/execute/stream` | `chats.*`/`ai.chat.*` | Chat |
| GET | `/mcp/tools` | `ai.search` | MCP read-only |
| GET/POST | `/admin/users`, PATCH `/users/{id}/status`, POST `/revoke-sessions`, `/recovery-token` | `users.*` | Admin |
| GET/POST | `/admin/groups`, `/admin/tokens` (GET novo) | `users.*`, `ai.providers.read` | Admin |
| GET/POST | `/admin/roles`, POST `/roles/assign`, `/permissions/rules` | `roles.*`, `permissions.manage` | Admin |
| GET | `/admin/access/simulate` | `users.read` | Simulador |
| GET/PUT | `/admin/egress` | `system.security.read/update` | Egress |
| GET/POST | `/admin/providers/credentials` | `ai.providers.read`, `ai.credentials.manage` | IA |
| GET | `/admin/integrity/report` | `system.security.read` | Segurança |
| GET | `/admin/audit` | `audit.read` | Auditoria |
| GET/POST | `/admin/security-center`, `/security-center/emergency` | `system.security.read`, `system.maintenance.execute` | Segurança |
| PATCH | `/admin/tokens/{id}`, POST `/revoke` | `api_tokens.*` | Contas de serviço |
| GET | `/admin/system/health`, `/admin/jobs` | `system.health.read` | Operações |
| GET | `/admin/security/routes-inventory` | `system.security.read` | Auditoria |
| GET | `/admin/backup/status` | `backup.read` | Backup |
| POST | `/internal/backup/quiesce|renew|resume` | `X-Backup-Coord-Token` | Backup (serviço) |

## 4. Dependências de APIs legadas (`/api/*` sem `/v1`)

Routers legados permanecem **desabilitados** (`ENABLE_LEGACY_UNSCOPED_ROUTERS=false`,
proibidos em produção). Ainda dependem deles (ocultos no menu em produção):

| Página | Cliente/hook | Endpoint legado |
|---|---|---|
| `/notebooks`, `/notebooks/[id]` | `lib/api/notebooks.ts`, `use-notebooks` | `/api/notebooks`, `/api/notes` |
| `/sources`, `/sources/[id]` | `lib/api/sources.ts` | `/api/sources` |
| `/podcasts` | `lib/api/podcasts.ts` | `/api/podcasts`, perfis |
| `/transformations` | `lib/api/transformations.ts` | `/api/transformations` |
| `/settings`, `/settings/models` | `lib/api/settings.ts`, `models.ts` | `/api/settings`, `/api/models` |
| `/search` | `useSearch`/`useAsk` | `/api/search` (parcial) |
| `/advanced` | `components/advanced` | `/api/embedding*`, configurações |

A FASE 02 (migração integral API v1) endereçará esses módulos, sem reabilitar routers
legados e sem aliases inseguros.

## 5. Problemas de segurança identificados e tratados

| ID | Problema | Correção | Status |
|---|---|---|---|
| SEC-01 | HTTP 422 do FastAPI ecoava `input`/`ctx` (senhas, tokens) | `api/validation_errors.py`: handler global sanitiza `detail` como string pt-BR e lista `validation_errors` só com `field/message/type` | **Entregue FASE 03** |
| SEC-02 | Frontend renderizava `detail` objeto/array → React #31 | `frontend/src/lib/utils/error-handler.ts`: `normalizeApiDetail`/`formatApiError`/`getApiErrorMessage` cobrem 400–504 e `detail` string/array/objeto | **Entregue FASE 03** |
| SEC-03 | Política de senha divergente frontend/backend | `GET /api/v1/auth/policy` + `frontend/src/lib/utils/auth-policy.ts` | **Entregue FASE 03** |
| SEC-04 | Sem validação antecipada no bootstrap; envios duplicados | `LoginForm` valida limites, confirmação, token e bloqueia envio | **Entregue FASE 03** |
| SEC-05 | Open redirect via `redirectAfterLogin` | `isSafeInternalRedirect` antes de `router.push` | **Entregue FASE 01** |
| SEC-06 | `/admin/*` sem interface para endpoints v1 | páginas admin com bloqueio por permissão | **Entregue FASE 13/14** |
| SEC-07 | Navegação não condicionada a permissões | `canAccessNavItem` exige permissão explícita | **Entregue FASE 01** |

## 6. Problemas de navegação identificados e tratados

- Gargalo de layout: `library`, `transcripts` e `admin/security` não usavam AppShell →
  **centralizado** em `frontend/src/app/(dashboard)/layout.tsx` (AppShell único).
- `AppShell` instanciado repetidamente em 9 páginas → removido (exceto `/library`, que
  mantém apenas o conteúdo próprio).
- `AppSidebar` desatualizado (não era centralizado nem por permissão) → reescrito com
  registro central `frontend/src/lib/navigation/registry.ts`.
- `CommandPalette` com rotas legadas → reescrita usando o registro central.
- Raiz `/` e pós-login divergentes → unificado para `/dashboard`.
- Menu mobile, breadcrumbs, tema, idioma, logout e menu do usuário → no AppShell.

## 7. Matriz de funcionalidades (resumo)

| Módulo | Funcionalidade | Interface | API v1 | Status | Fase |
|---|---|---|---|---|---|
| Shell | AppShell global, sidebar, breadcrumbs, mobile | `layout.tsx`, `AppShell.tsx`, `AppSidebar.tsx` | — | Funcional e homologada (Vitest) | 01 |
| Navegação | Registro central + permissões | `lib/navigation/registry.ts` | `auth/me` | Funcional | 01 |
| Auth | Bootstrap/Login/Erro 422 seguro | `LoginForm.tsx` | `auth/policy`, `auth/login`, `auth/bootstrap` | Funcional (testes backend + tsc) | 03 |
| Dashboard | Visão geral autorizada | `/dashboard` | `libraries`, `documents`, `chats` | Funcional (dados reais) | 04 |
| Biblioteca | Upload grande, quarentena, lixeira, chat/search | `/library` (UPLOAD-LARGE-FILES-01) | `documents/*`, `libraries/*` | Funcional (ver UPLOAD-LARGE-FILES-01) | 05 |
| Transcrições | Listagem, player, busca, edição, export | `/transcripts` | `transcripts/*`, `documents/*/download` | Parcial (lista/player/edição/export; diarização pendente) | 06 |
| Chat | Chat dedicado | ausente (embutido em `/library`) | `chats/*` | Pendente | 07 |
| Pesquisa | Semântica/híbrida | `/search` (legado parcial) | `search` | Parcial (migração pendente) | 08 |
| Cadernos/Notas | Legado | `/notebooks` | ausente v1 | Dependente de API legada | 09 |
| Transformações | Legado | `/transformations` | ausente v1 | Dependente de API legada | 10 |
| Podcasts | Legado | `/podcasts` | ausente v1 | Dependente de API legada | 11 |
| Minha Conta | Perfil, senha, sessões, step-up, preferências | `/account` | `auth/*` | Funcional | 12 |
| Admin | Dashboard, users, groups, roles | `/admin`, `/admin/users`, `/admin/groups`, `/admin/roles` | `admin/*` | Funcional | 13 |
| Segurança | Central, auditoria, egress, auditoria | `/admin/security`, `/admin/audit`, `/admin/egress` | `admin/*` | Funcional (quarentena dedicada pendente) | 14 |
| IA | Credenciais de provedores | `/admin/credentials` | `admin/providers/credentials` | Funcional (gerência Ollama/benchmark pendente) | 15 |
| Operações | Jobs, saúde, backup | `/admin/jobs`, `/admin/health`, `/admin/backup` | `admin/jobs`, `admin/system/health`, `admin/backup/status` | Funcional | 16 |
| Configurações | Valores efetivos e classificação A/B/C | `/settings` | `/config`, `auth/policy`, `admin/egress` | Funcional | 17 |

## 8. Estratégia de migração

1. **Nunca reabilitar** `ENABLE_LEGACY_UNSCOPED_ROUTERS`.
2. Módulos legados visíveis apenas em desenvolvimento (opt-in dev), ocultos em produção.
3. Migrar por domínio, começando por Cadernos/Notas/Fontes (FASE 09) com endpoints v1
   granulares e reuso de serviços de domínio existentes.
4. Não migrar dados destrutivamente; mapear Caderno ≠ Biblioteca e Fonte ≠ Documento
   (ver `docs/DECISIONS.md`).
5. Tratar cada fase como branch/PR verificável com testes próprios.

## 9. Plano de branches e PRs

| Branch | Fases | Escopo | Status |
|---|---|---|---|
| `feature/frontend-complete-01-phase01-03` | 00, 01, 03 | Auditoria, AppShell/nav central, erros 422 seguros, política de auth | **Em andamento (esta entrega)** |
| `feature/frontend-complete-01-phase04-06` | 04, 05, 06 | Dashboard, biblioteca completa, transcrições | Parcialmente adiantado nesta entrega |
| `feature/frontend-complete-01-phase12-14` | 12, 13, 14 | Minha Conta, Admin, Segurança | Parcialmente adiantado nesta entrega |
| `feature/frontend-complete-01-phase02-09-11` | 02, 08, 09, 10, 11 | Migração de módulos legados | Pendente |
| `feature/frontend-complete-01-phase15-17` | 15, 16, 17 | IA, Operações, Configurações | Parcialmente adiantado nesta entrega |
| `feature/frontend-complete-01-phase18-19` | 18, 19 | Consistência visual, homologação E2E integrada | Pendente |

## 10. Dependências entre fases

- 01 e 03 bloqueiam todas as demais (shell e erros seguros).
- 13/14 dependem de 01 e dos endpoints v1 administrativos (já existentes, mais
  `GET /admin/groups` e `GET /admin/tokens` adicionados).
- 07/08 dependem de 01 e dos endpoints `chats/*`/`search` (existentes).
- 09–11 dependem de novos endpoints v1 e de decisões de domínio.

## 11. Critérios de aprovação

- `npx tsc --noEmit`, `npm run lint` (0 erros), `npm run test` (todos passam),
  `npm run build` verdes no frontend.
- Backend: `uv run pytest` (não-e2e) verde, `ruff` e `mypy` sem erros nos arquivos
  alterados, `scripts/validate_docs.py` e `scripts/validate_compose.py` OK.
- Nenhum router legado reabilitado; `ENABLE_LEGACY_UNSCOPED_ROUTERS=false`.
- Testes de autorização backend para os novos endpoints administrativos.
- Nenhuma tela operacional inacessível pela navegação autorizada.
- Limitações residuais documentadas (ver seção 7).

## 12. Evidências desta branch

- Backend: `922 passed` (suíte não-e2e) + `tests/security/test_validation_errors_and_frontend_v1.py`
  (`6 passed`): 422 sanitizado sem `input`/`ctx`, `auth/policy` público coerente com
  `PasswordService`, grupos v1, contas de serviço sem exposição de token, RBAC e bloqueio
  sem sessão.
- Frontend: `npx tsc --noEmit` OK; `npm run test` → `673 passed` (53 arquivos);
  `npm run build` OK com rotas `/dashboard`, `/account`, `/admin/*`, `/transcripts` e
  demais compiladas; `npm run lint` 0 erros (apenas warnings pré-existentes).
- Docs: `python scripts/validate_docs.py` → 50 documentos OK; `validate_compose.py` → 16
  arquivos Compose OK.
