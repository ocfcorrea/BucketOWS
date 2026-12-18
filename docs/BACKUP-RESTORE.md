# Backup, Restauração e Recuperação de Desastres — BucketOWS

## Estratégia 3-2-1 com Restic

1. **Cópia 1:** Volumes de produção no diretório configurado em `STORAGE_HOST_ROOT` (ex.: `/srv/bucketows/storage`).
2. **Cópia 2:** Repositório Restic criptografado em disco secundário / NAS independente.
3. **Cópia 3:** Repositório Restic criptografado off-site (S3 compatível / Backblaze B2 / servidor remoto, preferencialmente com imutabilidade/Object Lock).

## Escopo e Consistência

- Exportação lógica consistente do SurrealDB (`surreal export`) coordenada com pausa cooperativa da API/workers (`POST /api/v1/internal/backup/quiesce`), trava distribuída dedicada em `backup_lock:singleton` com aquisição CAS em duas fases, `owner_token` exclusivo por execução e `fencing_token` monotônico crescente (bloqueando concorrência com HTTP `409`), renovação contínua em segundo plano (`/api/v1/internal/backup/renew` validando headers `X-Backup-Owner-Token` e `X-Backup-Fencing-Token`, nunca em query string) contra expiração em backups longos e liberação restrita ao proprietário/fencing token autorizado (`/api/v1/internal/backup/resume`, HTTP `403` para terceiros ou donos obsoletos), além de liberação antecipada antes das rotinas lentas `restic check` e `restic forget --prune`.
- Agendamento contínuo em `bucketows-backup` via `scripts/backup-loop` (`BACKUP_ENABLED`, `BACKUP_INTERVAL_HOURS`, `BACKUP_MAX_AGE_HOURS`) com saúde operacional exposta em `GET /api/v1/admin/backup/status` em modo estritamente *fail-closed* (`FIX-05`): somente manifestos com `consistent: true`, `restic_snapshot_confirmed: true` e `restic_snapshot_id` válido atualizam o indicador de último backup saudável (`latest_backup_at`). Manifestos legados (sem confirmação explícita do Restic) permanecem sinalizados como não verificados (`unverified_legacy_count`) até reconciliação pelo serviço de backup (`scripts/verify-backup`) contra o repositório Restic real, sem jamais expor `RESTIC_PASSWORD` à API.
- Separação explícita dos estágios de ciclo de vida do backup (`attempt_started` → `manifest_created_unconfirmed` → `snapshot_confirmed` → `integrity_verified` → `restore_tested`, ou `failed`), diferenciando falhas de captura, indisponibilidade do repositório Restic (`repository_unavailable`) e falha de integridade.
- Verificação estrita e fail-closed de tarefas ativas em `processing_job`: erros de consulta ou parsing ao SurrealDB abortam imediatamente o backup e workers pausam por segurança em caso de erro de consulta à trava; perda de renovação da trava durante a captura aborta e registra falha antes do fechamento.
- Cópia de `vault/originals/`, `vault/transcripts/`, `vault/extracted/`, reconciliação SHA-256 contra `file_object` ativos (`ref_count > 0` e fora de `quarantined`/`pending_delete`/`deleting`), manifestos SHA-256 e metadados de versão do schema (`v38`, mínima/máxima suportadas pelo runtime P0.4)/aplicação; na restauração (`scripts/restore`), o destino é validado de forma segura sem `rm -rf` destrutivo e a trava `backup_lock:singleton` é resetada para `released` preservando `fencing_token` monotônico.
- **Rollback de schema (`FIX-07` + `P0.4 DEC-061`):** A migration `36` possui reversão controlada para `v35` (bloqueada automaticamente se houver exclusão física ativa em `file_object.quarantine_status = 'deleting'`). A migration `35` é **não reversível automaticamente** (`IrreversibleMigrationError`). No P0.4, migrations `>= 37` são atômicas/recuperáveis (`recovery_required` + roll-forward via `python -m open_notebook.cli.maintenance roll-forward`), a migration `37` publicada mantém o marcador `ROLLBACK_37_BLOCKED_PENDING_AUDIT_OUTBOX` e o downgrade suportado é apenas `38 -> 37` pelo transicionador guardado (`python -m open_notebook.cli.maintenance downgrade --from 38 --to 37`, exige manutenção, outbox vazia e cadeia válida; bloqueia com `ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`). Para schemas abaixo de `37`, restaure um backup consistente anterior via `scripts/restore`, **ciente de que alterações realizadas após esse snapshot não serão preservadas**.
- **Restauração P0.4 (`DEC-067`):** o snapshot lógico inclui `system_state` (revisão de política, estado operacional/manutenção, evidência de verificação de auditoria) e `permission_epoch` de forma consistente com papéis/atribuições/regras/usuários/outbox; o restore é uma operação offline em stack isolada (`BUCKETOWS_RESTORE_ALLOW_IMPORT=true` e destino validado), nunca um import incremental online. Após restaurar, **reinicie API/workers/transcriber** para descartar caches em memória (RAG/PDP/auth), valide `/health/ready`, `/api/v1/admin/audit/chain-verify` e `outbox.pending_count`, e só então libere a manutenção. Sessões capturadas antes do snapshot não são revalidadas no processo restaurado.
- Chaves de criptografia (`RESTIC_PASSWORD`, `APP_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY`) armazenadas **separadamente** dos arquivos de backup.

## Retenção e Metas

- **Retenção inicial:** 14 diários, 8 semanais, 12 mensais.
- **Metas pretendidas:** RPO ≤ 24h, RTO ≤ 4h (a confirmar em testes mensais de restauração isolada).
- **Restauração segura:** Sempre validar integridade e restaurar primeiro em ambiente isolado (`compose.test.yml`), invalidando sessões ativas e reaplicando registros de `deletion_tombstone` e revogações de usuários/segredos.

## Fluxo de Backup Consistente e Restauração Segura

```mermaid
flowchart TD
    Start["Disparo do Backup"] --> Export["surreal export consistente + manifesto SHA-256"]
    Export --> Vault["Empacotar vault/originals, transcripts e extracted"]
    Vault --> Encrypt["Restic snapshot criptografado"]
    Encrypt --> Copy2["Cópia 2: NAS / disco secundário"]
    Encrypt --> Copy3["Cópia 3: destino remoto S3 / B2"]
    Copy3 --> TestRestore["Teste mensal em ambiente isolado"]
    TestRestore --> Invalidate["Invalidar sessões restauradas + reaplicar tombstones"]
```
