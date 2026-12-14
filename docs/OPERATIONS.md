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
