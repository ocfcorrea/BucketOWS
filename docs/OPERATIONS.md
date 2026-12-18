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

- **Estados operacionais persistidos (`system_state:maintenance`/`migration`):** `normal`, `draining`, `maintenance`, `migrating`, `recovery_required`. Consulte `uv run python -m open_notebook.cli.maintenance status`; transite com `enter` (drena a outbox) e `leave` (nunca ignora `recovery_required`). O procedimento completo de 20 itens está em `docs/RUNBOOK-UPDATE.md`.
- **Liveness × readiness:** `GET /health` e `GET /health/live` indicam apenas processo vivo; `GET /health/ready` retorna `200` somente quando schema é compatível (`38`), estado permite mutações e outbox está disponível; em manutenção/downgrade/recovery retorna `503` com `ready=false`, `read_available`, `mutations_allowed`, `schema_version`, `maintenance_state`, `migration_state` e `reason`.
- **Reconciliador de auditoria:** `start_audit_reconciliation()` apenas inicia a task em background (sem drenagem síncrona/drenagem dupla no startup); o primeiro ciclo publica pendências sem bloquear o `yield`; `stop(timeout)` sinaliza parada cooperativa entre linhas, não cancela a thread em curso e aguarda a conclusão (timeout gera erro explícito). Claim por lease revalida `next_attempt_at`/`locked_until`; dedup por `correlation_id` preserva `published_at` existente; falha de leitura da cauda é registrada na linha com backoff; sucesso sem publicação limpa o erro de reconciliação.
- **Storage por processo:** a API exige escrita apenas em `originals`, `quarantine`, `tmp` e `exports` (áreas `derivatives`/`extracted`/`transcripts`/`previews` podem ser montadas somente leitura); workers/transcriber declaram suas áreas graváveis e `BUCKETOWS_STORAGE_WRITABLE_AREAS` permite override operacional explícito.
