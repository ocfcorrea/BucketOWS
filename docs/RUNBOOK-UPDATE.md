# Runbook Seguro de Atualização e Manutenção — BucketOWS (P0.4)

> Procedimento operacional para atualização controlada de instalações existentes (Docker-Native ou Coolify),
> com migrations atômicas, estado de manutenção persistente, roll-forward e downgrade guardado `38 -> 37`.
> **Nunca** usar o modo `new` do Coolify, **nunca** regenerar segredos e **nunca** executar `git push`/deploy
> automático por agentes (ver `docs/DECISIONS.md` — `DEC-GIT-005`/`DEC-GIT-006`). Em caso de dúvida, pare na
> manutenção e execute roll-forward — não troque imagens às cegas.

1. **Pré-condições e janela:** confirmar commit/imagem homologada (CI verde, `docs/FULL-SYSTEM-AUDIT-01.md`),
   janela de manutenção aprovada, backup recente verificado e acesso administrativo de emergência disponível.
2. **Preservação de identidade e segredos:** manter intactos `.env`, arquivos `*_FILE`, variáveis secretas do
   Coolify/Compose e `OPEN_NOTEBOOK_ENCRYPTION_KEY*`; **não** executar modo `new`, **não** regenerar chaves,
   senhas, tokens de bootstrap, `SESSION_SECRET` ou credenciais do SurrealDB.
3. **Preservação de volumes e storage:** manter todos os volumes persistentes (banco SurrealDB/RocksDB, vault,
   modelos Ollama/Whisper, backups Restic, logs/config) e o storage host existente
   `/mnt/storage-dockers/SISTEMAS/bucketows` (referência do mantenedor; nunca apagar, mover ou recriar diretórios).
4. **Preservação de rede/porta/domínio:** não alterar a porta `3010`, o domínio `https://bucket.ows`, o proxy
   reverso/TLS, as redes internas nem `TRUSTED_PROXY_IPS`/`TRUSTED_PROXY_HOSTS` durante a atualização.
5. **Backup obrigatório:** executar backup completo (SurrealDB + vault + configuração), `scripts/verify-backup`
   e confirmar manifesto/restauração previamente testada em stack isolada; sem backup válido, não prosseguir.
6. **Inspeção do estado atual:** consultar `status` da manutenção/migração antes de qualquer troca de imagem
   (`uv run python -m open_notebook.cli.maintenance status` dentro do ambiente da API) e registrar versão do schema.
7. **Entrar em manutenção (drenagem):** executar `uv run python -m open_notebook.cli.maintenance enter --reason "atualizacao"`.
   O estado transita `normal -> draining -> maintenance`, bloqueia mutações na API (`503` + `Retry-After: 5`) e nos
   workers; `GET /health/live` permanece `200` e `GET /health/ready` passa a `503` (`ready=false`).
8. **Drenar outbox e verificar cadeia:** confirmar `outbox pending_count == 0` em `/api/v1/admin/audit/outbox`
   (campo raiz `pending_count`) e executar `/api/v1/admin/audit/chain-verify`; não avançar com pendências,
   falhas de publicação ou cadeia comprometida. Antes de trocar imagem ou iniciar downgrade, aguarde também
   requisições/jobs já em voo terminarem (o estado `draining` bloqueia novas mutações e transações
   administrativas usam fencing por revisão, mas jobs HTTP/worker já iniciados podem concluir a escrita corrente).
9. **Preparar a nova imagem (Coolify isolado):** atualizar somente a referência de imagem/commit da aplicação
   em stack/projeto isolado de homologação quando aplicável; **não** usar o botão/modo `new`, não recriar volumes
   e não alterar variáveis de ambiente/segredos existentes.
10. **Aplicar migration/roll-forward:** executar a migration versionada (`scripts/migrate-db` ou
    `uv run python -m open_notebook.cli.maintenance roll-forward`). A migration 38 executa DDL + backfills +
    índices + funções + marcador de versão + estado operacional na **mesma transação**; falha injetada/rede
    deixa o schema íntegro e marca `recovery_required` para recuperação explícita.
11. **Confirmar schema e estado:** repetir `... maintenance status` e verificar `schema_version = 38`,
    `maintenance_state = maintenance` (ou `migrating` apenas durante a transição), `migration_state = completed`
    e ausência de `recovery_required`.
12. **Subir/recriar serviços da aplicação** (API, worker, transcriber, web) preservando volumes, `.env`/segredos,
    storage, porta `3010` e domínio `https://bucket.ows`; o runtime novo recusa schema `< 38` ou `> 38` (fail-closed)
    antes de criar PDP/auditar.
13. **Validar liveness e readiness:** `GET /health/live` deve retornar `200` (`liveness=alive`) e `GET /health/ready`
    deve retornar `200` com `ready=true`, `schema_compatible=true`, `mutations_allowed=true` e
    `maintenance_state=normal` (após sair da manutenção) ou motivo explícito quando ainda em manutenção.
14. **Validar funcionalidades críticas:** login/step-up, RBAC (papéis/grupos/último superadmin), upload e
    quarentena/ClamAV, indexação/worker/transcriber, busca RAG/chat, `GET /api/config` (`dbStatus=online`).
15. **Validar auditoria e outbox:** confirmar `/api/v1/admin/audit` (pendências em `outbox.pending_count`) e
    `/api/v1/admin/audit/outbox` (pendências em `pending_count` na raiz, reconciler ativo), executar
    verificação manual da cadeia (`/api/v1/admin/audit/chain-verify`) e confirmar estado `intact` com outbox vazia
    (ou `intact_with_pending` apenas enquanto houver pendência real, nunca declarando `intact` sem evidência atual).
16. **Sair da manutenção:** executar `uv run python -m open_notebook.cli.maintenance leave` e confirmar
    `maintenance_state=normal`, `mutations_allowed=true` e nova checagem de readiness; somente então liberar usuários.
17. **Falha durante a migração/downgrade:** manter o sistema em manutenção, não apagar volumes nem a outbox,
    coletar logs/`status` e executar `... maintenance roll-forward` para reparar/reverificar o schema e limpar
    `recovery_required`; se necessário, restaurar backup verificado em stack isolada.
18. **Downgrade guardado (somente 38 -> 37):** usar `uv run python -m open_notebook.cli.maintenance downgrade --from 38 --to 37`;
    exige outbox vazia (`ROLLBACK_38_BLOCKED_PENDING_AUDIT_OUTBOX` se houver pendência), cadeia válida e estado
    `draining`/`maintenance`/`migrating`. Versões abaixo de 37 são bloqueadas: use roll-forward ou restauração explícita.
19. **Limitação de imagens históricas v37:** uma imagem v37 já publicada não pode ser bloqueada retroativamente
    pelo código novo; o controle operacional é **parar a imagem v38 antes**, executar o downgrade guardado e
    **nunca** iniciar/subir imagem v37 diretamente sobre schema 38. O runtime novo (v38) recusa schema 37,
    mas o runtime antigo não conhece `system_state`; por isso a ordem operacional é obrigatória.
20. **Pós-atualização e encerramento:** monitorar readiness, outbox/reconciler, workers e alertas de storage por
    pelo menos um ciclo de backups; registrar evidências (logs, status, `chain-verify`, backup) e atualizar
    `.ai-local/status/STATUS.md`/`CHANGELOG.md` conforme política local, sem `git push`, sem deploy automático
    e sem alterar segredos ou volumes do proprietário.
