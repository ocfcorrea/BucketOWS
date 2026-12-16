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

O núcleo em [`scripts/setup/secrets.py`](../../scripts/setup/secrets.py) usa `secrets.token_hex(32)`, garante valores únicos entre os `11` segredos e **nunca** regenera segredos existentes nos modos `recover` e `update` (exigindo autorização explícita `--force` para sobrescrever arquivos existentes em `new` e `--print-manual` para exibição intencional em terminal).

### Proteção da Gravação em Disco (POSIX vs. Windows)

- **Linux / macOS (POSIX):** o arquivo temporário é criado no mesmo diretório **já com modo `0600`** (`O_CREAT | O_EXCL | O_NOFOLLOW` via `os.open(..., 0o600)`) **antes de gravar qualquer segredo**, validado antes e após `os.replace` e removido em caso de erro ou interrupção. Links simbólicos e falhas de permissão são sempre recusados.
- **Windows:** `os.chmod(0o600)` **não** isola ACLs NTFS no Windows; portanto, o assistente aplica explicitamente restrição DACL via `icacls` (`OWNER:(F)` com herança removida `/inheritance:r`) no arquivo temporário antes da substituição atômica. Mesmo assim, armazene arquivos de produção preferencialmente no servidor Linux de destino ou em diretório de usuário protegido.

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

## Regras Invioláveis e Build vs. Runtime (`INC-04`, `INC-21`)

- Nunca versione `.env`, `.coolify.local*` ou `*.coolify.env` no Git.
- Nunca inclua segredos em `build.args` (`ARG`) de Dockerfiles nem marque `Build Variable` (`is_buildtime=true`) no Coolify.
- **Interpolação durante `docker compose build`:** com `--env-file .env` no Docker Compose puro, as variáveis obrigatórias `${VAR:?}` presentes em `environment:` são resolvidas para validar o YAML **sem** serem passadas como `ARG` de build nas imagens (apenas `build.args` é enviado ao Docker BuildKit). No Coolify, utilize versões com suporte à interpolação de variáveis de runtime sem `is_buildtime=true` (nunca ative *Build Variable* como contorno).
- **OpenBao (`SECRET_PROVIDER=openbao`):** `OPENBAO_ADDR` exige **`https://` obrigatório** em `APP_ENV=production|prod|staging` tanto no provisionamento quanto no provedor de runtime (`OpenBaoSecretProvider`), com CA configurável via `OPENBAO_CA_BUNDLE` e bloqueio de redirecionamentos `3xx`.
- Em instalações existentes, faça cópia segura de `OPEN_NOTEBOOK_ENCRYPTION_KEY` e `RESTIC_PASSWORD` em cofre separado do volume de backups.
