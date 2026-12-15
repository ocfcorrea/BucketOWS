# Backup, Restauração e Recuperação de Desastres — BucketOWS

## Estratégia 3-2-1 com Restic

1. **Cópia 1:** Volumes de produção em `/mnt/storage-dockers/SISTEMAS/bucketows`.
2. **Cópia 2:** Repositório Restic criptografado em disco secundário / NAS independente.
3. **Cópia 3:** Repositório Restic criptografado off-site (S3 compatível / Backblaze B2 / servidor remoto, preferencialmente com imutabilidade/Object Lock).

## Escopo e Consistência

- Exportação lógica consistente do SurrealDB (`surreal export`) coordenada com pausa cooperativa da API/workers (`POST /api/v1/internal/backup/quiesce`), trava distribuída dedicada em `backup_lock:singleton` com aquisição CAS em duas fases, `owner_token` exclusivo por execução e `fencing_token` monotônico crescente (bloqueando concorrência com HTTP `409`), renovação contínua em segundo plano (`/api/v1/internal/backup/renew` validando headers `X-Backup-Owner-Token` e `X-Backup-Fencing-Token`, nunca em query string) contra expiração em backups longos e liberação restrita ao proprietário/fencing token autorizado (`/api/v1/internal/backup/resume`, HTTP `403` para terceiros ou donos obsoletos), além de liberação antecipada antes das rotinas lentas `restic check` e `restic forget --prune`.
- Agendamento contínuo em `bucketows-backup` via `scripts/backup-loop` (`BACKUP_ENABLED`, `BACKUP_INTERVAL_HOURS`, `BACKUP_MAX_AGE_HOURS`) com saúde operacional exposta em `GET /api/v1/admin/backup/status`.
- Verificação estrita e fail-closed de tarefas ativas em `processing_job`: erros de consulta ou parsing ao SurrealDB abortam imediatamente o backup e workers pausam por segurança em caso de erro de consulta à trava; perda de renovação da trava durante a captura aborta e invalida o manifesto antes do fechamento.
- Cópia de `vault/originals/`, `vault/transcripts/`, `vault/extracted/`, reconciliação SHA-256 contra `file_object`, manifestos SHA-256 e metadados de versão do schema (`v35`)/aplicação; na restauração (`scripts/restore`), o destino é validado de forma segura sem `rm -rf` destrutivo e a trava `backup_lock:singleton` é resetada para `released` preservando `fencing_token` monotônico.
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
