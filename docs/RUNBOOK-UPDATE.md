# Runbook Seguro de Atualização e Manutenção — BucketOWS (schema 40)

> Procedimento operacional para atualização controlada de instalações existentes (Docker-Native ou Coolify),
> com schema alvo `40`, autoridades persistentes `system_state:runtime`/`maintenance`, migrations atômicas,
> roll-forward, drenagem com deadline, backup consistente e restauração em nova linha temporal.
> **Nunca** usar o modo `new` do Coolify, **nunca** regenerar segredos e **nunca** executar `git push`/deploy
> automático por agentes (ver `docs/DECISIONS.md` — `DEC-GIT-005`/`DEC-GIT-006`). Em caso de dúvida, pare na
> manutenção e execute roll-forward ou restauração controlada — não troque imagens às cegas.

1. **Pré-condições e janela:** confirmar commit/imagem homologada (CI local verde), janela de manutenção aprovada,
   backup recente verificado e acesso administrativo de emergência disponível. A homologação integral de
   upgrades/restart/E2E/Gates pertence à `FINAL-03`; este runbook descreve o contrato operacional implementado.
2. **Preservação de identidade e segredos:** manter intactos `.env`, arquivos `*_FILE`, variáveis secretas do
   Coolify/Compose e `OPEN_NOTEBOOK_ENCRYPTION_KEY*`; **não** executar modo `new`, **não** regenerar chaves,
   senhas, tokens de bootstrap, `SESSION_SECRET`, `BACKUP_COORD_TOKEN` ou credenciais do SurrealDB.
3. **Preservação de volumes e storage:** manter todos os volumes persistentes (banco SurrealDB/RocksDB, vault,
   modelos Ollama/Whisper, backups Restic, logs/config) e o storage host existente
   `/mnt/storage-dockers/SISTEMAS/bucketows` (referência do mantenedor; nunca apagar, mover ou recriar diretórios).
4. **Preservação de rede/porta/domínio:** não alterar a porta `3010`, o domínio `https://bucket.ows`, o proxy
   reverso/TLS, as redes internas nem `TRUSTED_PROXY_IPS`/`TRUSTED_PROXY_HOSTS` durante a atualização.
5. **Backup obrigatório e consistente:** parar/aguardar writers quando exigido pelo procedimento e executar
   `bucketows-backup` com `BACKUP_QUIESCE_URL` e `BACKUP_COORD_TOKEN` (ou procedimento offline equivalente).
   O manifesto oficial só pode ser aceito com `consistent=true`, `quiesce_coordinated=true`,
   `quiesce_verified=true`, `restore_epoch`/`operation_revision` registrados, `quiesce_fencing_token` coerente
   com a trava real `backup_lock:singleton`, `restic_snapshot_confirmed=true` e `integrity_verified=true`.
   Manifesto sem quiescência comprovada é classificado como não consistente/falho (`unquiesced_snapshot`),
   aparece em `unquiesced_manifest_count` e **não** atualiza a saúde de backup. Executar `scripts/verify-backup`
   (valida Restic/checksum e reconcilia manifestos legados sem promover `consistent=false`).
6. **Inspeção do estado atual:** consultar `status` da manutenção/migração antes de qualquer troca de imagem
   (`uv run python -m open_notebook.cli.maintenance status` no ambiente da API) e registrar versão do schema.
   O runtime atual aceita a faixa mínima/máxima declarada (`38..40`) e exige a linha persistente
   `system_state:runtime` (ou compatibilidade sintetizada apenas nos gates de fila em schema 38); o alvo
   desta atualização é o schema `40`.
7. **Entrar em manutenção (drenagem com deadline):** executar
   `uv run python -m open_notebook.cli.maintenance enter --reason "atualizacao"`.
   O estado transita `normal -> draining` na mesma transação que incrementa `operation_revision` em
   `system_state:runtime`, bloqueia novas mutações/admissões/claims e grava `drain_deadline_at` nos detalhes.
   `GET /health/live` permanece `200`; `GET /health/ready` retorna `503` com resposta pública mínima
   (`status/ready/liveness/reason_code`, sem schema/estado/erro interno). Jobs já admitidos podem concluir
   (*finish-current*) dentro do deadline com heartbeat/publicação fenced; após o deadline são interrompidos
   com segurança (`status=pending` se `attempts < max_attempts`, senão `error`; `pause_reason=drain_deadline_exceeded`,
   worker/claim/lease limpos, sem publicação). `enter_full_maintenance` aguarda os jobs em execução, drena a
   outbox em `draining` e só então promove para `maintenance`; se a drenagem não for comprovada, permanece em
   `draining`/falha explícita e não libera mutações.
8. **Drenar outbox e verificar cadeia:** confirmar `outbox pending_count == 0` em `/api/v1/admin/audit/outbox`
   (campo raiz `pending_count`) e executar `POST /api/v1/admin/audit/chain-verify`; não avançar com pendências,
   falhas de publicação ou cadeia comprometida. Exija na resposta da execução solicitada: `valid=true`,
   `persisted=true`, `run_id` não vazio (identificação da execução persistida; `generation` inteiro ≥ 1),
   `outbox.available=true` com `pending_count=0` e `chain_status=intact`; confirme também via
   `GET /api/v1/admin/audit/chain-verify` que `last_manual_verification.run_id`/`generation` correspondem ao
   `POST` atual. `persisted=false` é apenas diagnóstico e não libera o avanço; uma verificação anterior não
   substitui a evidência durável exigida para a operação atual. A verificação `POST` exige autenticação, CSRF e
   `audit.export`; ela é a única verificação autorizada permitida durante a manutenção (junto a login/logout),
   sem reabrir mutações gerais. Antes de trocar imagem ou iniciar migration, aguarde também requisições/jobs já
   em voo terminarem; o middleware bloqueia mutações `/api/` em `draining`/`maintenance`/`migrating`/
   `validating`/`recovery_required` e, durante `backup_lock` ativa, pausa **todo** `/api/` (inclusive
   GET/login/logout/`chain-verify`; health e rotas internas de backup preservados) para não atravessar a
   fronteira do snapshot; admissões, claims e publicação da outbox ficam pausados.
9. **Preparar a nova imagem (Coolify isolado):** atualizar somente a referência de imagem/commit da aplicação
   em stack/projeto isolado de homologação quando aplicável; **não** usar o botão/modo `new`, não recriar volumes
   e não alterar variáveis de ambiente/segredos existentes.
10. **Aplicar migration/roll-forward:** executar a migration versionada (`scripts/migrate-db` ou
    `uv run python -m open_notebook.cli.maintenance roll-forward`) com a imagem nova. A migration `39` executa
    DDL (`system_state:runtime`, `operation_revision`/`restore_epoch`/`pause_reason`, normalização de outbox,
    evidência de restore), backfills, índices, marcador `_sbl_migrations:39` e estado operacional na **mesma
    transação**; a migration `40` adiciona de forma aditiva os campos `consistent`, `quiesce_coordinated`,
    `quiesce_fencing_token` e `restore_epoch` em `backup_record` (`SCHEMAFULL`), com backfill dos campos
    obrigatórios em um único `UPDATE` preservando valores existentes (correção explícita de compatibilidade
    CR28-01; schema final idêntico em bancos novos, já migrados e recuperados de interrupção), sem alterar a
    migration 39 publicada, marcando `_sbl_migrations:40`. A pré-marca persistente `migrating` e a bump de
    `system_state:runtime.operation_revision` fazem parte da fronteira. A operação adquire lease/fencing em
    `system_state:migration.details` com owner estável entre retries da mesma migration: takeover com lease
    vigente é recusado; operação abandonada (lease expirado ou `recovery_required`) é recuperada por
    roll-forward com nova fence e owner antigo perde autoridade (`MIGRATION_FENCE_LOST`). Falha injetada/rede
    deixa `recovery_required` e exige roll-forward explícito; upgrades reais de v36/v37/v38 para schema 40
    aplicam backfill dos campos novos antes dos índices e da finalização.
11. **Confirmar schema e estado:** repetir `... maintenance status` e verificar `schema_version = 40`,
    `maintenance_state = maintenance` (ou `migrating`/`validating` apenas durante a transição),
    `migration_state = completed` (ou `validating` até finalizar), `restore_epoch` monotônico e ausência de
    `recovery_required`. O row `system_state:runtime` precisa existir; ausência/valor inválido é fail-closed.
12. **Subir/recriar serviços da aplicação** (API, worker, transcriber, web) preservando volumes, `.env`/segredos,
    storage, porta `3010` e domínio `https://bucket.ows`; o runtime novo valida schema/estado/linha runtime no
    startup e recusa incompatibilidade/estado desconhecido (fail-closed) antes de criar PDP/auditar.
13. **Validar liveness e readiness:** `GET /health/live` deve retornar `200` (`liveness=alive`) e
    `GET /health/ready` deve retornar `200` quando pronto ou `503` com resposta pública mínima quando não pronto.
    As sondas de readiness usam executor limitado, deadline real, singleflight e saturação fail-closed; um driver
    lento não bloqueia o event loop nem a rota de liveness. Diagnóstico detalhado (schema, manutenção, migração,
    outbox, motivos) fica restrito aos endpoints administrativos autenticados (`/api/v1/admin/system/health`,
    `/api/v1/admin/security-center`).
14. **Validar funcionalidades críticas:** login/step-up, RBAC (papéis/grupos/último superadmin), upload e
    quarentena/ClamAV, indexação/worker/transcriber, busca RAG/chat, `GET /api/config` (`dbStatus=online`).
15. **Validar auditoria e outbox:** confirmar `/api/v1/admin/audit` (pendências em `outbox.pending_count`) e
    `/api/v1/admin/audit/outbox` (pendências em `pending_count` na raiz, reconciler ativo), executar
    `POST /api/v1/admin/audit/chain-verify` e exigir na resposta da execução atual `valid=true`, `persisted=true`,
    `run_id`/`generation` persistidos, `outbox.available=true`/`pending_count=0` e `chain_status=intact`; confirmar
    que o `GET /api/v1/admin/audit/chain-verify` (e o registro persistido em `system_state:audit_verification`)
    identifica o mesmo `run_id`/`generation`. `persisted=false` é diagnóstico sem valor de passagem e uma
    verificação anterior não substitui a evidência exigida para a operação atual; nunca declarar `intact` sem
    evidência durável atual e sem pendências incompatíveis na outbox.
16. **Sair da manutenção:** executar `uv run python -m open_notebook.cli.maintenance leave` e confirmar
    `maintenance_state=normal`, incremento de `operation_revision`, `mutations_allowed=true` e nova checagem de
    readiness; somente então liberar usuários. Em `recovery_required`/`migrating`/`validating`, `leave` é
    recusado com conflito explícito.
17. **Falha durante migration/downgrade:** manter o sistema em manutenção, não apagar volumes nem a outbox,
    coletar logs/`status` e executar `... maintenance roll-forward` para reparar/reverificar o schema e limpar
    `recovery_required`; se necessário, restaurar backup verificado em stack isolada conforme o item 18.
18. **Restauração controlada (nova linha temporal):** com todos os writers antigos parados e destino
    isolado/novo, executar `bucketows-restore <snapshot> <dir> --apply-to-clean-stack` com
    `BUCKETOWS_RESTORE_ALLOW_IMPORT=true` e `BUCKETOWS_RESTORE_DESTINATION_STOPPED=true` (além de credenciais do
    destino; nomes `bucketows` de produção exigem confirmação administrativa explícita). O dump importado recebe
    `restore_epoch` estritamente maior que o snapshot e que o destino anterior, `operation_revision`
    estritamente maior que o do snapshot e que o do destino anterior, estado `maintenance` com
    `reason=restore_validation_required`, revogação de sessões restauradas, liberação de
    `backup_lock`/flag de quiesce, bump de `permission_epoch` e remoção de documentos presentes em
    `deletion_tombstone`. O script preserva em arquivo de alto-marca o maior `restore_epoch`/`operation_revision`
    já observado/confirmado antes da recriação destrutiva (retomada após interrupção não regride identidade),
    prepara schema/backfill operacional em snapshots históricos schema `>= 30` (inclusive schema 38 sem
    `restore_epoch`/`operation_revision`/`system_state:runtime`) e faz parsing estruturado fail-closed das
    respostas do CLI SurrealDB. Jobs/outbox de epoch antigo permanecem preservados, porém não são reivindicados
    nem publicados automaticamente (erro explícito `JOB_RESTORE_EPOCH_MISMATCH`/`OUTBOX_RESTORE_EPOCH_MISMATCH`);
    reinicie todos os processos e valide schema/cadeia/outbox/readiness em leitura (a verificação da cadeia
    deve ser um `POST /api/v1/admin/audit/chain-verify` com `valid=true`, `persisted=true`, `run_id`/`generation`
    persistidos, `outbox.pending_count=0` e `chain_status=intact` da execução atual). Em seguida execute `leave`
    mantendo o acesso dos usuários controlado, liste os candidatos com
    `python -m open_notebook.cli.maintenance reconcile-restored` (sem IDs, dry-run) e reconcilie explicitamente
    apenas os IDs aprovados com `--jobs ... --outbox ... --expected-epoch <epoch> --expected-operation-revision
    <revisão>` (valores exibidos pela listagem; a transação exige estado `normal`, rejeita quiesce ativo/epoch
    ou revisão divergentes e preserva claims em execução). Só libere os usuários após a reconciliação aprovada.
19. **Downgrade e imagens históricas:** o downgrade automático `40 -> 39` e `39 -> 38` não é suportado (use
    roll-forward ou restauração de backup compatível); `run_one_down()` encaminha schema `>= 38` ao controlador
    guardado, que rejeita versões acima de 38 com `DowngradeBlockedError` (`outcome=rejected`) sem executar o
    SQL de downgrade. A migration 40 persistiu evidência de quiescência/epoch em `backup_record` e também não
    possui reversão automática. O suporte histórico permanece apenas `38 -> 37` pelo transicionador guardado
    (`python -m open_notebook.cli.maintenance downgrade --from 38 --to 37`, com outbox vazia/cadeia válida e
    marcador `ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`), distinguindo em falhas se o resultado foi `committed`,
    `aborted` ou `indeterminate` (não repetir cegamente um downgrade já commitado). Uma imagem v37 já publicada
    não pode ser bloqueada retroativamente; o controle operacional é parar a imagem atual antes, nunca subir
    imagem antiga diretamente sobre schema mais novo.
20. **Pós-atualização e encerramento:** monitorar readiness, outbox/reconciler, workers, falhas de backup e
    alertas de storage por pelo menos um ciclo; registrar evidências (logs, status, `chain-verify`, backup,
    `verify-backup`, restore testado) e atualizar `.ai-local/status/STATUS.md`/`CHANGELOG.md` conforme política
    local, sem `git push`, sem deploy automático e sem alterar segredos ou volumes do proprietário. Backup
    off-site e execução no host de produção permanecem **NOT_EXECUTED** até ação manual do proprietário.
