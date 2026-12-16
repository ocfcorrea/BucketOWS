# Geração e Proteção dos 11 Segredos Obrigatórios

> **Política de Segurança (`DEC-033`, `DEC-041`):** Os `11` segredos de segurança do BucketOWS devem ser criptograficamente aleatórios (mínimo `16` caracteres; gerados `64` hex / `256` bits pelo assistente) e **estritamente distintos entre si**.

## Tabela dos 11 Segredos e Impacto de Perda

| Variável | Finalidade | Consequência em caso de perda ou troca acidental |
|---|---|---|
| `SURREAL_ROOT_PASSWORD` | Bootstrap administrativo inicial do SurrealDB | Impede login `root` administrativo no SurrealDB; dados no vault permanecem intactos |
| `SURREAL_MIGRATION_PASSWORD` | Execução de migrations (`DB:OWNER`) | Bloqueia migrations futuras até redefinir senha via `root` |
| `SURREAL_PASSWORD` | Conexão da API/worker/transcriber (`DB:EDITOR`) | Impede inicialização da API/workers até atualizar usuário no banco |
| `SURREAL_BACKUP_PASSWORD` | Exportação somente leitura (`ROOT:VIEWER`) | Bloqueia `surreal export` no `bucketows-backup` até realinhar senha |
| `APP_SECRET` | Segredo mestre interno da aplicação | Invalida assinaturas/tokens internos derivados pela aplicação |
| `SESSION_SECRET` | Assinatura de sessões e tokens CSRF | Encerra sessões ativas, exigindo novo login dos usuários |
| `OPEN_NOTEBOOK_ENCRYPTION_KEY` | Chave AES-256-GCM de credenciais/segredos em repouso | **CRÍTICA:** dados cifrados tornam-se ilegíveis se a chave for perdida sem rotação em `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` |
| `BOOTSTRAP_TOKEN` | Token de uso único para criar o 1º Superadmin | Impede concluir o bootstrap web inicial antes da criação do 1º admin |
| `EGRESS_SHARED_TOKEN` | Autenticação interna `bucketows-api` → `bucketows-egress` | Bloqueia chamadas de egresso autorizadas caso API e gateway divirjam |
| `BACKUP_COORD_TOKEN` | Coordenação da trava exclusiva `backup_lock` | Impede aquisição de quiesce consistente no backup |
| `RESTIC_PASSWORD` | Criptografia do repositório Restic | **CRÍTICA IRREVERSÍVEL:** snapshots Restic já gravados tornam-se irrecuperáveis sem esta senha |

## Opção A — Geração Automática pelo Assistente (Recomendada)

```bash
uv run python scripts/setup/cli.py generate --adapter compose --hardware cpu --mode new --output .env
```

O núcleo em `scripts/setup/secrets.py` usa `secrets.token_hex(32)`, garante valores únicos entre os 11 segredos e **nunca** regenera segredos existentes nos modos `recover` e `update`.

## Opção B — Geração Manual Sem Python (OpenSSL)

```bash
# Gera 11 linhas independentes (NUNCA copie o mesmo valor para múltiplas variáveis):
cp .env.example .env
for var in SURREAL_ROOT_PASSWORD SURREAL_MIGRATION_PASSWORD SURREAL_PASSWORD \
           SURREAL_BACKUP_PASSWORD APP_SECRET SESSION_SECRET \
           OPEN_NOTEBOOK_ENCRYPTION_KEY BOOTSTRAP_TOKEN EGRESS_SHARED_TOKEN \
           BACKUP_COORD_TOKEN RESTIC_PASSWORD; do
  printf '%s=%s\n' "$var" "$(openssl rand -hex 32)" >> .env
done
chmod 600 .env
```

*(Edite `.env` mantendo apenas uma definição final de cada chave, ou use `uv run python scripts/setup/cli.py manual-secrets`.)*

## Regras Invioláveis

- Nunca versione `.env`, `.coolify.local*` ou `*.coolify.env` no Git.
- Nunca inclua segredos em `build.args` (`ARG`) de Dockerfiles nem marque `Build Variable` (`is_buildtime=true`) em gerenciadores externos.
- Em instalações existentes, faça cópia segura de `OPEN_NOTEBOOK_ENCRYPTION_KEY` e `RESTIC_PASSWORD` em cofre separado do volume de backups.
