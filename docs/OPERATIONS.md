# Manual Operacional e Resposta a Incidentes — BucketOWS

## Operação Rotineira

- **Saúde:** Verificar painel `Administração → Saúde do sistema` e endpoint `/health`.
- **Armazenamento:** Acompanhar alertas em 75% (aviso), 85% (alerta) e 90% (bloqueio preventivo).
- **Backups:** Conferir execução diária via `scripts/verify-backup` e executar teste de restauração mensal em ambiente isolado.
- **Atualizações:** Seguir checklist: analisar mudanças → testar → executar backup + validar → migrar schema → implantar → validar segurança.

## Controles de Emergência (Resposta a Incidentes)

Disponíveis na Central de Segurança e API administrativa:
1. Bloquear imediatamente todos os provedores externos (`ALLOW_EXTERNAL_AI` / emergency kill-switch).
2. Bloquear novos uploads e suspender fila de processamento.
3. Revogar todas as sessões ativas ou sessões de usuário comprometido.
4. Ativar modo de manutenção / somente leitura.
5. Preservar `audit_event` e `security_event` para investigação.

## Manutenção, Readiness e Reconciliador (P0.4)

- **Estados operacionais persistidos (`system_state:maintenance`/`migration` + `system_state:runtime`):** `normal`, `draining`, `maintenance`, `migrating`, `validating`, `recovery_required`, com autoridade global `operation_revision`/`restore_epoch` em `system_state:runtime`. Consulte `uv run python -m open_notebook.cli.maintenance status`; transite com `enter` (draining com deadline, finish-current e drenagem da outbox) e `leave` (nunca ignora `recovery_required`/`migrating`/`validating`). O procedimento completo está em `docs/RUNBOOK-UPDATE.md`.
- **Liveness × readiness (FINAL-02 / RELEASE-01-FIX):** `GET /health` e `GET /health/live` indicam apenas processo vivo e nunca dependem do banco. `GET /health/ready` retorna `200` quando schema compatível (`38..40`), estado permite mutações/leitura e outbox disponível, ou `503` com resposta pública mínima (`status`, `ready`, `liveness`, `reason_code` — sem schema, estado, contagens ou exceções internas). As sondas usam executor limitado, deadline real, singleflight e saturação fail-closed; o slot do executor é devolvido em timeout/cancelamento antes do início e o singleflight permanece ativo até o término real da verificação síncrona. Diagnóstico detalhado de schema/manutenção/migração/outbox fica restrito aos endpoints administrativos autenticados.
- **Fila/backup/restore (`FINAL-02` / `RELEASE-01-FIX`):** claims/admissões exigem estado `normal`, sem backup quiesce ativo e `restore_epoch` atual (gates compatíveis com schema 38, que não possui `system_state:runtime`); jobs em voo usam finish-current fenced com deadline (`pause_reason=drain_deadline_exceeded` após o limite) avaliado pela hora transacional do banco. A interrupção pós-deadline revalida estado/fence/revisão da drenagem na transação e não altera jobs reivindicados após um `leave` concorrente. O backup oficial só declara `consistent=true`/`quiesce_coordinated=true` após confirmar `backup_lock` (holder/fencing_token), zero jobs running e `system_state:runtime`; manifestos sem quiescência são distintos (`unquiesced_manifest_count`). Restore em destino isolado/parado incrementa `restore_epoch`/`operation_revision`, mantém manutenção obrigatória, revoga sessões e preserva jobs/outbox antigos sem reexecutá-los/publicá-los automaticamente; a reconciliação exige revisão/epoch inspecionados e preserva jobs running.
- **Quiesce de backup:** durante `backup_lock` ativa e válida, **todo** `/api/` é bloqueado com `503` + `Retry-After: 5` (inclusive GET, login, logout e `chain-verify`), exceto as três rotas internas de backup com `X-Backup-Coord-Token` válido; health/liveness/readiness permanecem fora de `/api/`. Em manutenção sem quiesce, login/logout e `POST /api/v1/admin/audit/chain-verify` autorizado (auth/CSRF/`audit.export`) permanecem permitidos sem reabrir mutações gerais. Novos claims/admissões são recusados e a drenagem automática da outbox é pausada sem descartar pendências; a retomada ocorre após a liberação pelo titular/fencing token correto.
- **Reconciliador de auditoria:** `start_audit_reconciliation()` apenas inicia a task em background (sem drenagem síncrona/drenagem dupla no startup); o primeiro ciclo publica pendências sem bloquear o `yield`; `stop(timeout)` sinaliza parada cooperativa entre linhas, não cancela a thread em curso e aguarda a conclusão (timeout gera erro explícito). Claim por lease revalida `next_attempt_at`/`locked_until`; dedup por `correlation_id` preserva `published_at` existente; falha de leitura da cauda é registrada na linha com backoff; sucesso sem publicação limpa o erro de reconciliação.
- **Storage por processo:** a API exige escrita apenas em `originals`, `quarantine`, `tmp` e `exports` (áreas `derivatives`/`extracted`/`transcripts`/`previews` podem ser montadas somente leitura); workers/transcriber declaram suas áreas graváveis e `BUCKETOWS_STORAGE_WRITABLE_AREAS` permite override operacional explícito.
