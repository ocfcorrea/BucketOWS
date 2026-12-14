# Backup, Restauração e Recuperação de Desastres — BucketOWS

## Estratégia 3-2-1 com Restic

1. **Cópia 1:** Volumes de produção em `/mnt/storage-dockers/SISTEMAS/bucketows`.
2. **Cópia 2:** Repositório Restic criptografado em disco secundário / NAS independente.
3. **Cópia 3:** Repositório Restic criptografado off-site (S3 compatível / Backblaze B2 / servidor remoto, preferencialmente com imutabilidade/Object Lock).

## Escopo e Consistência

- Exportação lógica consistente do SurrealDB (`surreal export`) coordenada com pausa/checkpoint da fila de gravação.
- Cópia de `vault/originals/`, `vault/transcripts/`, `vault/extracted/`, manifestos SHA-256 e metadados de versão do schema/aplicação.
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
