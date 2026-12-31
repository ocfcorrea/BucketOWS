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
   Antes de trocar a imagem ou aplicar migrations, identifique o anel efetivo da origem, prepare a candidata
   em ambiente isolado e execute a [prova de equivalência criptográfica](installation/secrets.md#compatibilidade-criptográfica-antes-do-upgrade)
   do material ativo e de todas as chaves históricas. Confirme também a leitura dos dados históricos,
   login MFA existente e autenticação pela CLI na candidata isolada. Qualquer falha bloqueia a promoção;
   transfira ao KV apenas os valores efetivamente utilizados e ausentes do provedor, sem alterar a origem.
3. **Preservação de volumes e storage:** manter todos os volumes persistentes (banco SurrealDB/RocksDB, vault,
   modelos Ollama/Whisper, backups Restic, logs/config) e o storage host existente
   `/mnt/storage-dockers/SISTEMAS/bucketows` (referência do mantenedor; nunca apagar, mover ou recriar diretórios).
4. **Preservação de rede/porta/domínio:** não alterar a porta `3010`, o domínio `https://bucket.ows`, o proxy
   reverso/TLS, as redes internas nem `TRUSTED_PROXY_IPS`/`TRUSTED_PROXY_HOSTS` durante a atualização.
5. **Backup obrigatório e consistente (inclusive procedimento pré-upgrade compatível com `48ed2e6`):**
   - **Emparelhamento obrigatório de versão (`F15-06`):** o novo `scripts/backup` exige estritamente
     `inflight_vault_ops.total` na resposta de `/api/v1/internal/backup/renew` e **nunca** deve ser executado
     contra uma API anterior em modo live-quiesce (ele abortará fail-closed com `exit 1`). Execute o backup
     pré-upgrade com o conjunto **da própria imagem instalada** antes de trocar containers.
   - **Procedimento pré-upgrade obrigatório e validado para imagem de origem `48ed2e6` (ou anterior sem `inflight_vault_ops`, `F17-02`):**
     na revisão `48ed2e6`, `scripts/backup` aguarda apenas `processing_job.status = 'running'` chegar a zero e **não**
     verifica nem drena exclusões físicas do Vault (`file_object.quarantine_status = 'deleting'`, usadas por
     `cleanup_pending_unlinks`/`purge_document`), além de `maintenance enter` e o middleware de quiesce da `48ed2e6`
     bloquearem somente *novas* requisições mutantes sem drenar handlers HTTP já em andamento na API. Portanto,
     apenas `processing_job running == 0` **não** comprova consistência nessa revisão; execute integralmente os
     passos abaixo antes da troca de imagem:
     1. **Bloquear novos writers externos e workers:** fechar/isolar o ingresso externo no proxy reverso e parar
        `bucketows-web`, `bucketows-worker` e `bucketows-transcriber` (impedindo uploads, purgas e limpeza em background).
     2. **Ativar barreira de manutenção na origem (`48ed2e6`):** se ainda em `normal`, executar
        `uv run python -m open_notebook.cli.maintenance enter --reason "atualizacao"` na API `48ed2e6` (este comando já
        cumpre a transição do item 7, drenando `processing_job` e `audit_outbox` e gravando `maintenance_state=maintenance`
        com `mutations_allowed=false`; se já estiver em `maintenance`, confirme com `maintenance status` sem repetir `enter`).
     3. **Drenar handlers HTTP residuais da API de origem:** mantendo o ingresso externo fechado e workers/transcriber
        parados (com acesso à API restrito à rede interna de coordenação de backup), **reiniciar `bucketows-api` na
        própria imagem `48ed2e6`**, aguardar `GET /health/live` e confirmar em `maintenance status` que
        `maintenance_state=maintenance` e `mutations_allowed=false`. Como a `48ed2e6` não expõe contador de
        `inflight_vault_ops`, o restart controlado da API isolada em manutenção elimina corrotinas HTTP de
        `purge_document`/upload possivelmente iniciadas antes do bloqueio.
     4. **Comprovar drenagem física do Vault no SurrealDB (obrigatório):** antes de disparar o backup `48ed2e6`,
        executar consulta direta `surreal sql` (somente leitura) no banco de origem exigindo simultaneamente:
        - `SELECT count() AS total FROM processing_job WHERE status = 'running' GROUP ALL;` == `0`;
        - `SELECT count() AS total FROM file_object WHERE quarantine_status = 'deleting' AND delete_claim_token != NONE AND delete_claim_expires_at != NONE AND delete_claim_expires_at > time::now() GROUP ALL;` == `0`.
        Se houver erro de consulta ou qualquer valor `> 0`, **bloquear imediatamente** o backup e aguardar/investigar antes de prosseguir.
     5. **Executar o backup com o par `48ed2e6` + reconfirmação pós-captura:** rodar `bucketows-backup` da **própria
        versão `48ed2e6` instalada** contra a `bucketows-api` `48ed2e6` na rede interna (`BACKUP_QUIESCE_URL` +
        `BACKUP_COORD_TOKEN` — **nunca** execute `bucketows-backup` novo contra API antiga em modo live-quiesce),
        reconfirmar imediatamente após o snapshot as mesmas duas consultas SurrealDB (`running == 0`
        e `deleting` ativo `== 0`) e validar o resultado com `scripts/verify-backup`.
     6. **Critério de bloqueio (fail-closed):** é **proibido** prosseguir para a troca de imagem sem bloquear novos
        writers (`web`/`worker`/`transcriber`/proxy fechado + `maintenance`), sem reiniciar/drenar a API isolada `48ed2e6`
        ou aceitando apenas `processing_job running == 0` como prova de consistência. Se não for possível impedir novos
        writers ou comprovar `deleting` ativo `== 0` antes e depois do snapshot, **abortar o upgrade e bloquear o procedimento**.
   - **Critérios oficiais do manifesto:** só pode ser aceito com `consistent=true`, `quiesce_coordinated=true`,
     `quiesce_verified=true`, `restore_epoch`/`operation_revision` registrados, `quiesce_fencing_token` coerente
     com a trava real `backup_lock:singleton`, `restic_snapshot_confirmed=true` e `integrity_verified=true`.
     Manifesto sem quiescência comprovada é classificado como não consistente/falho (`unquiesced_snapshot`),
     aparece em `unquiesced_manifest_count` e **não** atualiza a saúde de backup. Executar `scripts/verify-backup`
     (valida Restic/checksum e reconcilia manifestos legados sem promover `consistent=false`).
6. **Inspeção do estado atual:** consultar `status` da manutenção/migração antes de qualquer troca de imagem
   (`uv run python -m open_notebook.cli.maintenance status` no ambiente da API) e registrar versão do schema.
   O runtime atual aceita a faixa mínima/máxima declarada (`38..40`) e exige a linha persistente
   `system_state:runtime` (ou compatibilidade sintetizada apenas nos gates de fila em schema 38); o alvo
   desta atualização é o schema `40`. Em **origem schema 38** (inclusive snapshot restaurado), ou em
   qualquer imagem de origem anterior, a validação anterior ao upgrade é compatível com os recursos
   disponíveis na imagem de origem e **não** exige campos introduzidos pela migration `39` ou pela imagem
   nova (`system_state:runtime`, `operation_revision`/`restore_epoch`, `verification_lock`/`audit_verification`,
   nem o campo `persisted_verification_record` em `GET /api/v1/admin/audit/chain-verify`); a garantia
   completa de evidência durável em schema 40 é obtida **após o upgrade e antes de liberar usuários**, e
   evidência anterior/não persistida (`persisted=false`) não equivale à nova verificação.
7. **Entrar em manutenção (drenagem com deadline):** caso ainda não tenha entrado em manutenção no item 5
   (origem `48ed2e6`), executar `uv run python -m open_notebook.cli.maintenance enter --reason "atualizacao"`
   (se o item 5 já concluiu `maintenance_state=maintenance`, apenas confirme com `maintenance status` sem reexecutar `enter`).
   O estado transita `normal -> draining` na mesma transação que incrementa `operation_revision` em
   `system_state:runtime`, bloqueia novas mutações/admissões/claims e grava `drain_deadline_at` nos detalhes.
   `GET /health/live` permanece `200`; `GET /health/ready` retorna `503` com resposta pública mínima
   (`status/ready/liveness/reason_code`, sem schema/estado/erro interno). Jobs já admitidos podem concluir
   (*finish-current*) dentro do deadline com heartbeat/publicação fenced; após o deadline são interrompidos
   com segurança (`status=pending` se `attempts < max_attempts`, senão `error`; `pause_reason=drain_deadline_exceeded`,
   worker/claim/lease limpos, sem publicação). `enter_full_maintenance` aguarda os jobs em execução, drena a
   outbox em `draining` e só então promove para `maintenance`; se a drenagem não for comprovada, permanece em
   `draining`/falha explícita e não libera mutações.
8. **Drenar outbox e verificar cadeia antes da troca de imagem (upgrade normal):** no caminho de
   atualização normal, confirmar `outbox pending_count == 0` em `/api/v1/admin/audit/outbox` (campo raiz
   `pending_count`) e executar `POST /api/v1/admin/audit/chain-verify`; não avançar com pendências
   publicáveis, falhas de publicação ou cadeia comprometida. Na **validação pré-upgrade (imagem de origem)**,
   exija exclusivamente as capacidades disponíveis na versão instalada: `valid=true`, `outbox.available=true`
   com `pending_count=0`, `chain_status=intact` e — onde suportado pela imagem/schema da origem (`>= 39`) —
   `persisted=true` confirmado via `GET /api/v1/admin/audit/chain-verify` (`last_manual_verification`, além de
   `run_id`/`generation`/`persisted_verification_record` apenas se já suportados pela imagem de origem; **não**
   exigir `persisted_verification_record` em imagens anteriores à PR #30 antes da troca de imagem).
   `persisted=false` (quando a imagem suportar persistência) é apenas diagnóstico e não substitui evidência
   durável; a prova completa em schema 40 (`persisted_verification_record` + leitura direta de
   `system_state:audit_verification`) é obrigatória **pós-upgrade** no item 15 antes de liberar usuários. No
   caminho de **restauração**, pendências históricas isoladas por `restore_epoch` não são publicáveis antes
   da reconciliação: siga as fases explícitas do item 18 (pré-`leave` aceita `intact_with_pending` com
   classificação; `pending_count=0` e `intact` são exigidos somente na validação final após reconciliação). A
   verificação `POST` exige autenticação, CSRF e `audit.export`; ela é a única verificação autorizada permitida
   durante a manutenção (junto a login/logout), sem reabrir mutações gerais. Antes de trocar imagem ou
   iniciar migration, aguarde também requisições/jobs já em voo terminarem; o middleware bloqueia mutações
   `/api/` em `draining`/`maintenance`/`migrating`/`validating`/`recovery_required` e, durante `backup_lock`
   ativa, pausa **todo** `/api/` (inclusive GET/login/logout/`chain-verify`; health e rotas internas de backup
   preservados) para não atravessar a fronteira do snapshot; admissões, claims e publicação da outbox ficam
   pausados.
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
11. **Confirmar schema e estado pós-upgrade:** repetir `... maintenance status` e verificar `schema_version = 40`,
    `migration_state = completed` (ou `validating` até finalizar), `restore_epoch` monotônico e ausência de
    `recovery_required`. Diferencie explicitamente o estado operacional resultante: o **upgrade** (`migrations
    39/40` / `roll-forward`) conclui em `maintenance_state = normal` (com incremento transacional de
    `operation_revision` na própria migration), enquanto uma **restauração** no mesmo schema permanece em
    `maintenance_state = maintenance` até o `leave` controlado; em qualquer caso após o upgrade, mantenha o
    isolamento externo dos usuários (proxy não exposto / sessões antigas revogadas / barreira de manutenção
    caso precise expor HTTP antes do item 15) até concluir o item 15/16. O row `system_state:runtime` precisa
    existir; ausência/valor inválido é fail-closed.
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
15. **Validar auditoria e outbox (pós-upgrade / prova completa schema 40):** no upgrade normal, confirmar
    `/api/v1/admin/audit` (pendências em `outbox.pending_count`) e `/api/v1/admin/audit/outbox` (pendências em
    `pending_count` na raiz, reconciler ativo), executar `POST /api/v1/admin/audit/chain-verify` na **nova
    imagem** (schema 40) e exigir na resposta da execução atual `valid=true`, `persisted=true`,
    `run_id`/`generation` persistidos, `outbox.available=true`/`pending_count=0` e `chain_status=intact`;
    confirme agora a prova completa pós-upgrade via `GET /api/v1/admin/audit/chain-verify`
    (`last_manual_verification` e `persisted_verification_record` com o mesmo `run_id`/`generation`) e leitura
    direta do registro persistido `system_state:audit_verification` (sem cache local). `persisted=false` é
    diagnóstico sem valor de passagem e uma verificação pré-upgrade não substitui a evidência pós-upgrade;
    nunca declarar `intact` sem evidência durável atual e sem pendências incompatíveis na outbox. No caminho
    de restauração com pendências históricas isoladas por epoch, a validação pré-`leave` é a da **Fase A**
    do item 18 (não exige outbox vazia); `pending_count=0` e `chain_status=intact` são exigidos na **Fase D**
    (validação final) antes de liberar usuários.
16. **Sair da manutenção (`leave` ativo × idempotente):** diferenciar claramente:
    - Se `maintenance_state` estiver em `draining`/`maintenance` (ex.: restauração sem upgrade ou manutenção
      reestabelecida para barreira HTTP), executar `uv run python -m open_notebook.cli.maintenance leave`
      realiza **transição real** para `maintenance_state=normal` com **incremento de `operation_revision`**
      e reabertura de `mutations_allowed=true`.
    - Se o **upgrade** (`migrations 39/40`) já concluiu em `maintenance_state=normal`, executar `leave`
      atua de forma **idempotente** (mantém `normal` **sem** incrementar `operation_revision`).
    Confirmar `maintenance_state=normal`, `mutations_allowed=true` e nova checagem de readiness; em
    atualização normal, somente após o item 15 e `maintenance_state=normal` liberar usuários. Em
    restauração, mesmo quando `normal`, após a Fase B ainda executam-se as Fases C/D do item 18
    (reconciliação explícita + validação final pós-upgrade) mantendo os usuários **isolados externamente**
    (sessões restauradas revogadas, workers/transcriber parados e stack de destino não exposta) até a
    **Fase E**. Em `recovery_required`/`migrating`/`validating`, `leave` é recusado com conflito explícito.
17. **Falha durante migration/downgrade:** manter o sistema em manutenção, não apagar volumes nem a outbox,
    coletar logs/`status` e executar `... maintenance roll-forward` para reparar/reverificar o schema e limpar
    `recovery_required`; se necessário, restaurar backup verificado em stack isolada conforme o item 18.
18. **Restauração controlada (nova linha temporal) — fases explícitas:** com todos os writers antigos
    parados e destino isolado/novo, executar `bucketows-restore <snapshot> <dir> --apply-to-clean-stack` com
    `BUCKETOWS_RESTORE_ALLOW_IMPORT=true` e `BUCKETOWS_RESTORE_DESTINATION_STOPPED=true` (além de credenciais
    do destino; nomes `bucketows` de produção exigem confirmação administrativa explícita). O dump importado
    recebe `restore_epoch` estritamente maior que o snapshot e que o destino anterior, `operation_revision`
    estritamente maior que o do snapshot e que o do destino anterior, estado `maintenance` com
    `reason=restore_validation_required`, revogação de sessões restauradas, liberação de
    `backup_lock`/flag de quiesce, bump de `permission_epoch` e remoção de documentos presentes em
    `deletion_tombstone`. O script preserva em arquivo de alto-marca o maior `restore_epoch`/`operation_revision`
    já observado/confirmado antes da recriação destrutiva (retomada após interrupção não regride identidade),
    prepara schema/backfill operacional em snapshots históricos schema `>= 30` (inclusive schema 38 sem
    `restore_epoch`/`operation_revision`/`system_state:runtime`) e faz parsing estruturado fail-closed das
    respostas do CLI SurrealDB. Jobs/outbox de epoch antigo permanecem preservados e isolados por epoch
    (`JOB_RESTORE_EPOCH_MISMATCH`/`OUTBOX_RESTORE_EPOCH_MISMATCH`); nunca são publicados automaticamente nem
    descartados silenciosamente. Reinicie a API/web para descartar caches em memória e mantenha
    workers/transcriber parados (ou sem consumo) até a Fase E, quando devem ser iniciados/reiniciados
    somente após a validação final (revalidando readiness `200` depois); mantenha os usuários isolados por
    mecanismo verificável (sessões restauradas revogadas com `revoked_reason=backup_restore`, barreira de
    manutenção com readiness `503`/mutações bloqueadas e stack de destino não exposta/parada) até a Fase E.
    - **Fase A — validação pré-`leave` (compatível com a imagem/schema de origem):** confirmar schema/estado
      persistido: a **restauração** mantém `maintenance_state=maintenance` (`reason=restore_validation_required`),
      `restore_epoch`/`operation_revision` novos e readiness `503`. Em **origem schema 38** (antes do upgrade),
      validar a cadeia criptograficamente usando apenas os recursos da origem compatíveis com schema 38
      **sem exigir** campos/tabelas introduzidos pela migration 39 (`system_state:runtime`,
      `verification_lock`, `audit_verification`) nem `persisted_verification_record`; não tentar declarar
      evidência durável nova nesse schema. Aplique então o upgrade para schema 40 mantendo a stack
      estritamente isolada externamente (rede/proxy fechados, `bucketows-worker` e `bucketows-transcriber`
      parados e sessões restauradas revogadas). A migration `39/40` finaliza o upgrade em
      `maintenance_state=normal`: **não** execute `maintenance enter` após o upgrade antes da Fase C quando
      existirem linhas históricas na `audit_outbox`, pois `enter_full_maintenance` drena a outbox e é
      bloqueado por `OUTBOX_RESTORE_EPOCH_MISMATCH` deixando `draining` pendente. Em vez disso, mantenha o
      isolamento externo verificável durante as Fases A, B, C e D e só considere a garantia completa de
      evidência durável após o upgrade para schema 40. Em schema `>= 39/40` já com imagem nova, executar
      `POST /api/v1/admin/audit/chain-verify` da execução atual e exigir `valid=true`, `persisted=true`,
      `run_id`/`generation` confirmados diretamente no registro persistido `system_state:audit_verification`
      (e via `GET` com `persisted_verification_record`, não por cache local). Pendências históricas isoladas
      por epoch **não** precisam estar publicadas nesta fase: o estado esperado é `intact_with_pending` (ou
      `intact` se não houver pendências); nunca publicar/reivindicar intenções antigas. Listar e classificar
      os candidatos históricos com `python -m open_notebook.cli.maintenance reconcile-restored` (sem IDs,
      dry-run) registrando IDs, epoch e revisão observados, sem exigir `outbox.pending_count=0`.
      **Identificar e aprovar uploads históricos esgotados (não listados por `reconcile-restored`):** antes da
      Fase C, consulte somente leitura o SurrealDB (console administrativo ou `surreal sql --endpoint ... --namespace
      ... --database ... --user ...`) para localizar jobs de upload históricos em `error` com tentativas
      esgotadas, que não aparecem na listagem dry-run:
      `SELECT id, document_id, document_version_id, payload.library_id AS library_id, restore_epoch, attempts,
      max_attempts, error_message FROM processing_job WHERE (restore_epoch ?? 1) < <epoch_vigente> AND status =
      'error' AND attempts >= max_attempts AND job_type IN ['ingest_document', 'transcribe_media'];`.
      Registre na evidência operacional a relação aprovada de `(document_id, library_id, document_version_id)`
      por operador autorizado antes da Fase C; esses IDs exigem exclusivamente `recover-restored-upload` e não
      são reconciliados por `reconcile-restored`. Mantenha o isolamento externo durante todo o restore (fases A–D).
    - **Fase B — `leave` controlado (transição real × idempotente):** após a Fase A, confirmar saída para
      `maintenance_state=normal`. Quando o banco restaurado permaneceu em `maintenance` (restore no mesmo
      schema), `python -m open_notebook.cli.maintenance leave` executa **transição real** `maintenance ->
      normal` e **incrementa `operation_revision`**. Quando o caminho passou por **upgrade `38 -> 40`**, a
      migration já encerrou em `normal` (com incremento prévio), de modo que `leave` é **idempotente**
      (mantém `normal` **sem** novo incremento de `operation_revision`). Em ambos os casos, `normal` **não**
      autoriza publicar intenções antigas nem liberar acesso externo: mantenha o isolamento externo
      verificável (sessões revogadas, workers/transcriber parados, stack de destino não exposta) até concluir
      C, D e E.
    - **Fase C — reconciliação explícita de intenções históricas:** com estado `normal` e usuários ainda
      isolados externamente, **reliste** os candidatos após a Fase B (pois tanto uma transição real de `leave`
      quanto o upgrade alteram `operation_revision`; os IDs autorizados são os aprovados na Fase A) para obter
      `expected-epoch`/`expected-operation-revision` vigentes e reconcilie **somente** os IDs aprovados por
      `python -m open_notebook.cli.maintenance reconcile-restored --jobs ... --outbox ... --expected-epoch
      <epoch> --expected-operation-revision <revisão>`. A transação exige estado `normal`, rejeita quiesce
      ativo/epoch ou revisão divergentes e preserva fencing, epoch, revisão e a identidade dos eventos
      (`occurred_at`/`correlation_id`); claims já invalidados permanecem sem autoridade. Jobs de upload da
      versão atual em `error` com tentativas esgotadas não são elegíveis para `reconcile-restored` e exigem o
      comando autorizado e autenticado `python -m open_notebook.cli.maintenance recover-restored-upload
      --document-id <doc> --library-id <lib> --version-id <versão-aprovada> --expected-epoch <epoch> --expected-operation-revision <revisão>
      --username <operador> --reason <motivo>` (use o prompt protegido de senha; `--password-stdin` requer uma fonte de entrada protegida e stdin por si só não desativa eco; quando houver MFA, informe `--totp-code`; alternativamente, omita as opções de senha, usuário e MFA e use `--session-token-stdin` ou `--api-token-stdin` por canal de entrada protegido — em terminal interativo o token é lido via prompt sem eco — ou injete somente `BUCKETOWS_OPERATOR_SESSION_TOKEN`/`BUCKETOWS_OPERATOR_API_TOKEN` por variável de ambiente protegida. As antigas opções `--api-token` e `--session-token` em argumentos foram removidas e são recusadas; nunca registre tokens ou senhas em argumentos ou histórico,
      validando conta ativa via RBAC sem aceitar `--actor-id` autodeclarado), que preserva o job histórico
      imutável. **Atualize `operation_revision` antes de cada recuperação:** tanto `reconcile-restored` quanto
      cada `recover-restored-upload` confirmado incrementam `operation_revision`; obtenha a revisão vigente com
      `python -m open_notebook.cli.maintenance status` antes de cada chamada ou reutilize a revisão retornada
      pela operação anterior (nunca uma revisão anterior a `reconcile-restored` ou a um upload já recuperado).
      Se o sucessor falhar/cancelar, aguarde/atualize a revisão e execute uma nova recuperação autorizada; nunca
      reative o job terminal automaticamente. Nunca publicar eventos antigos indiscriminadamente; nunca
      reutilizar uma revisão anterior à Fase B/upgrade e preserve o isolamento externo durante toda a
      recuperação até a Fase E.
    - **Fase D — validação final antes da liberação:** aguardar a publicação normal das intenções
      reconciliadas e confirmar `outbox.pending_count == 0` em `/api/v1/admin/audit/outbox`; executar uma
      **nova** verificação `POST /api/v1/admin/audit/chain-verify` (execução atual, distinta da evidência
      pré-`leave`) com `valid=true`, `persisted=true`, `run_id`/`generation` confirmados por leitura direta do
      registro persistido `system_state:audit_verification` e por `GET /api/v1/admin/audit/chain-verify`
      (`last_manual_verification`/`persisted_verification_record`), `outbox.available=true`, `pending_count=0`
      e `chain_status=intact`. Evidência anterior à restauração/upgrade, `persisted=false` ou verificação
      pré-`leave` não substituem esta nova evidência; em origem schema 38, só esta verificação pós-upgrade
      para schema 40 comprova a garantia completa.
    - **Fase E — liberação aos usuários:** somente após a Fase D, expor a stack/serviços (iniciar
      worker/transcriber quando aplicável), revalidar readiness `200` novamente após iniciar worker e
      transcriber, confirmar sessões antigas revogadas (`401`) e login/isolamento entre usuários; só então
      liberar o acesso. Se a reconciliação não for autorizada ou a validação final falhar, manter usuários
      isolados e escalar sem publicar pendências antigas.
19. **Downgrade e imagens históricas:** o downgrade automático `40 -> 39` e `39 -> 38` não é suportado (use
    roll-forward ou restauração de backup compatível); `run_one_down()` encaminha schema `>= 38` ao controlador
    guardado, que rejeita versões acima de 38 com `DowngradeBlockedError` (`outcome=rejected`) sem executar o
    SQL de downgrade. A migration 40 persistiu evidência de quiescência/epoch em `backup_record` e também não
    possui reversão automática. O suporte histórico permanece apenas `38 -> 37` pelo transicionador guardado
    (`python -m open_notebook.cli.maintenance downgrade --from 38 --to 37`, com outbox vazia/cadeia válida e
    marcador `ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX`), distinguindo em falhas se o resultado foi `committed`,
    `aborted` ou `indeterminate` (não repetir cegamente um downgrade já commitado). Uma imagem v37 já publicada
    não pode ser bloqueada retroativamente; o controle operacional é parar a imagem atual antes, nunca subir
    imagem antiga diretamente sobre schema mais novo. Em schema 38 histórico com metadados persistidos, a
    drenagem usa a revisão persistida quando presente e sintetiza zero somente quando ausente; em schema
    `39/40` a ausência de autoridade runtime é sempre fail-closed. Em upload, cuja admissão ficou
    indeterminada, use o caminho operacional autorizado
    `python -m open_notebook.cli.maintenance resume-upload --document-id <doc> [--version-id <versão>]`
    (sem reupload, reutilizando a chave de idempotência original e recusando job de outra versão).
20. **Pós-atualização e encerramento:** monitorar readiness, outbox/reconciler, workers, falhas de backup e
    alertas de storage por pelo menos um ciclo; registrar evidências (logs, status, `chain-verify`, backup,
    `verify-backup`, restore testado) e atualizar `.ai-local/status/STATUS.md`/`CHANGELOG.md` conforme política
    local, sem `git push`, sem deploy automático e sem alterar segredos ou volumes do proprietário. Backup
    off-site e execução no host de produção permanecem **NOT_EXECUTED** até ação manual do proprietário.
