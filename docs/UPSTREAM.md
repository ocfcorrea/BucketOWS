# Controle do Upstream — Open Notebook

- **Repositório upstream:** `https://github.com/lfnovo/open-notebook`
- **Remote Git configurado:** `upstream`
- **Branch de referência congelada:** `upstream-sync`
- **Commit-base selecionado:** `214788ab66734d9e17d30a3a6c851472eaf0b382` (`v1.16.0` + 18 correções de busca, streaming e CVEs)
- **Licença confirmada no commit:** MIT (`LICENSE`)

## Política de Sincronização

1. **Nunca** realizar merge automático ou contínuo da branch `main` do upstream para produção.
2. Toda atualização futura do upstream deve ser inspecionada na branch `upstream-sync` quanto a impacto em:
   - Autenticação, sessões e cookies.
   - Autorização (RBAC, escopos, herança e PDP).
   - Isolamento do RAG, cache e citações.
   - Políticas de saída (`EgressPolicyGuard`), segredos e chamadas externas ocultas.
   - Migrations do SurrealDB e integridade do armazenamento.
3. Melhorias compatíveis são trazidas via `cherry-pick` controlado ou adaptação documentada em `CHANGELOG.md`.

## Divergências Estruturais Intencionais do BucketOWS

| Área | Upstream (Open Notebook) | BucketOWS |
|---|---|---|
| Autenticação | Senha global compartilhada (`OPEN_NOTEBOOK_PASSWORD`) e token em `localStorage` | Usuários individuais, Argon2id, sessões revogáveis em cookie `HttpOnly`, preparação OIDC Google + MFA |
| Autorização | Inexistente | RBAC + permissões granulares por biblioteca/diretório/documento + herança + negação por padrão |
| Containers | Monolito (`supervisord`: web + api + worker) rodando como `root` | Serviços isolados (`web`, `api`, `worker`, `transcriber`, `db`, `ollama`, `clamav`, `backup`, `egress`) |
| Credenciais de IA | `provision_provider_keys()` muta `os.environ` | Injeção isolada por requisição/tarefa (`SecretProvider` + envelope criptográfico) |
| Histórico de Chat | SQLite global (`checkpoints.sqlite`) + `context` enviado pelo cliente | Persistência no SurrealDB com ownership/ACL e montagem de contexto exclusivamente no backend |
| Busca / RAG | `$notebook_ids` opcional (vazio = busca global) | Lista obrigatória de `allowed_document_ids` resolvida antes da consulta + pós-validação |
| Armazenamento | `./data/uploads` plano com nomes de arquivo do usuário | Vault opaco por UUID/SHA-256, quarentena + ClamAV, versionamento e lixeira 30 dias |
| Chamadas externas | `/api/config` consulta GitHub automaticamente | Telemetria e chamadas não autorizadas bloqueadas (`ALLOW_EXTERNAL_TELEMETRY=false`) |
