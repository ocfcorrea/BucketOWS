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
uv run python scripts/setup/cli.py generate --adapter compose --hardware cpu --mode new --output deploy/private/.env
```

O núcleo em [`scripts/setup/secrets.py`](../../scripts/setup/secrets.py) usa `secrets.token_hex(32)`, garante valores únicos entre os `11` segredos e **nunca** regenera segredos existentes nos modos `recover` e `update` (exigindo autorização explícita `--force` para sobrescrever arquivos existentes em `new` e `--print-manual` para exibição intencional em terminal). O diretório oficial protegido para artefatos locais é `deploy/private/` (ignorado por `.gitignore` e `.dockerignore`).

### Proteção da Gravação em Disco (POSIX vs. Windows)

- **Linux / macOS (POSIX):** o arquivo temporário é criado no mesmo diretório **já com modo `0600`** (`O_CREAT | O_EXCL | O_NOFOLLOW` via `os.open(..., 0o600)`) **antes de gravar qualquer segredo**, ligado atomicamente sem sobrescrita (`os.link` quando `overwrite=False`) ou via `os.replace`, validado antes e após a troca e removido em caso de erro ou interrupção. Links simbólicos e falhas de permissão são sempre recusados.
- **Windows:** `os.chmod(0o600)` **não** isola ACLs NTFS no Windows; portanto, o assistente cria primeiro o arquivo temporário **vazio**, aplica e verifica a restrição DACL via `icacls` (`whoami` com `/inheritance:r /grant:r` e ausência de ACEs `Everyone`/`Users`) **antes** de gravar os segredos no arquivo, revalidando após a movimentação atômica. Em sistemas de arquivos sem suporte a ACL NTFS, a gravação é recusada. Armazene arquivos de produção preferencialmente no servidor Linux de destino ou sob `deploy/private/`.

## Opção B — Geração Manual Sem Python (OpenSSL)

```bash
# Procedimento atômico em deploy/private/.env (NÃO sobrescreve instalação existente,
# garante modo 0600 antes de gravar, substitui sem duplicar chaves e não imprime segredos):
set -euo pipefail
mkdir -p deploy/private
TARGET_ENV="deploy/private/.env"
test ! -e "$TARGET_ENV" || { echo "ERRO: $TARGET_ENV já existe." >&2; exit 1; }
TMP_ENV="$(mktemp deploy/private/.env.tmp.XXXXXX)"
trap 'rm -f "$TMP_ENV"' EXIT
chmod 600 "$TMP_ENV"
KEYS_RE="SURREAL_ROOT_PASSWORD|SURREAL_MIGRATION_PASSWORD|SURREAL_PASSWORD|SURREAL_BACKUP_PASSWORD|APP_SECRET|SESSION_SECRET|OPEN_NOTEBOOK_ENCRYPTION_KEY|BOOTSTRAP_TOKEN|EGRESS_SHARED_TOKEN|BACKUP_COORD_TOKEN|RESTIC_PASSWORD|APP_BASE_URL|STORAGE_HOST_ROOT|EXPECTED_STORAGE_ID"
grep -Ev "^(${KEYS_RE})=" .env.example > "$TMP_ENV"
{
  printf 'APP_BASE_URL=%s\n' "https://bucket.example.com"
  printf 'STORAGE_HOST_ROOT=%s\n' "/srv/bucketows/storage"
  printf 'EXPECTED_STORAGE_ID=%s\n' "${EXPECTED_STORAGE_ID:?Defina EXPECTED_STORAGE_ID antes de gerar}"
} >> "$TMP_ENV"
for var in SURREAL_ROOT_PASSWORD SURREAL_MIGRATION_PASSWORD SURREAL_PASSWORD \
           SURREAL_BACKUP_PASSWORD APP_SECRET SESSION_SECRET \
           OPEN_NOTEBOOK_ENCRYPTION_KEY BOOTSTRAP_TOKEN EGRESS_SHARED_TOKEN \
           BACKUP_COORD_TOKEN RESTIC_PASSWORD; do
  val="$(openssl rand -hex 32)"
  test -n "$val" || { echo "ERRO: falha ao gerar $var." >&2; exit 1; }
  printf '%s=%s\n' "$var" "$val" >> "$TMP_ENV"
done
mv -n "$TMP_ENV" "$TARGET_ENV"
trap - EXIT
echo "[OK] $TARGET_ENV criado com modo 0600 (11 segredos independentes sem duplicação)."
```

*(Alternativa Python 3 sem dependências completas: execute `uv run python scripts/setup/cli.py manual-secrets`.)*

## Regras Invioláveis e Build vs. Runtime (`INC-04`, `INC-21`)

- Nunca versione `.env`, `.coolify.local*` ou `*.coolify.env` no Git.
- Nunca inclua segredos em `build.args` (`ARG`) de Dockerfiles nem marque `Build Variable` (`is_buildtime=true`) no Coolify.
- **Interpolação durante `docker compose build`:** com `--env-file deploy/private/.env` no Docker Compose puro, as variáveis obrigatórias `${VAR:?}` presentes em `environment:` são resolvidas para validar o YAML **sem** serem passadas como `ARG` de build nas imagens (apenas `build.args` é enviado ao Docker BuildKit). Valores contendo `$` no `.env` do Compose são escapados automaticamente como `$$` por `format_env_value(..., target_format="compose")` para impedir expansão silenciosa.
- **Escopo real de `SECRET_PROVIDER` (`environment` vs. `docker_secrets` / `openbao`):**
  - `environment` (`.env` `0600` / Coolify Secrets): **suporte completo** e único método homologado em produção para todos os `14` containers.
  - `docker_secrets` (`<NAME>_FILE`): suporte parcial apenas nos serviços Python (`bucketows-api`, `bucketows-worker`, `bucketows-transcriber`); SurrealDB, Restic, `bucketows-egress` e a interpolação `${VAR:?}` de `deploy/compose.production.yml` ainda exigem variáveis de ambiente.
  - `openbao` (`OPENBAO_ADDR` com **`https://` obrigatório** em produção, `OPENBAO_CA_BUNDLE` e bloqueio `3xx`): **EXPERIMENTAL / PENDENTE DE HOMOLOGAÇÃO (`FINAL-05`)**. Embora [`OpenBaoSecretProvider`](../../open_notebook/security/secrets.py) valide HTTPS e AppRole em código, os serviços `bucketows-api`, `bucketows-worker` e `bucketows-transcriber` participam exclusivamente de redes Docker `internal: true` sem rota direta para OpenBao externo; **não** libere saída geral à internet na API nem ative *Connect to Predefined Network* no Coolify para contornar essa topologia.
- Em instalações existentes, faça cópia segura de `OPEN_NOTEBOOK_ENCRYPTION_KEY` e `RESTIC_PASSWORD` em cofre separado do volume de backups.

## Compatibilidade criptográfica antes do upgrade

Antes de atualizar uma instalação legada, confirme o identificador ativo efetivamente usado pela imagem de origem. A implementação anterior à PR #37 consultava `OPEN_NOTEBOOK_ENCRYPTION_KEY_ID` diretamente do ambiente (padrão `k1`), mesmo com OpenBao. Para as chaves anteriores, o valor fornecido pelo provedor prevalecia e, se ausente, o runtime consultava `OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS` no ambiente.

- Preserve a chave mestra exata, o identificador ativo anterior e todos os pares de identificador/segredo histórico efetivamente usados. Guarde-os de forma protegida e não registre valores em logs.
- Em OpenBao com `OPENBAO_ALLOW_ENV_FALLBACK=false`, transfira previamente para o KV os identificadores legados personalizados e as chaves anteriores presentes somente no ambiente. Use o canal de administração autorizado do cofre, preservando todos os demais campos do KV e os bytes exatos dos segredos. Não habilite o fallback para contornar a validação.
- O runtime e a CLI recusam a inicialização da autenticação diante de um ID de ambiente incompatível com o ID efetivo do provedor. Em OpenBao estrito, as chaves anteriores legadas devem estar presentes no KV com os mesmos valores. Alinhe a configuração com o anel efetivamente utilizado pela origem antes de continuar. Arquivos `*_FILE` conservam a precedência do provedor, desde que o ID ativo não conflite com o ID legado explícito.
- Se o ID estava ausente ou vazio na imagem anterior, a identidade efetiva era `k1`. Preserve esse ID durante a atualização. Uma configuração de KV ou arquivo com ID diferente exige avaliação explícita das chaves da origem antes de qualquer troca de imagem.

**Verificação obrigatória pré-upgrade:** execute na imagem candidata com a configuração de segredos que será utilizada, em ambiente isolado com acesso autorizado ao provedor. Substitua `k1` pelo ID efetivo da imagem de origem (identificador público, não chave mestra). O comando só imprime a confirmação, não os segredos. Qualquer erro impede o upgrade até a configuração ser corrigida.

```bash
python - k1 <<'PY'
import sys
from open_notebook.security.crypto import KeyRing
from open_notebook.security.secrets import get_secret_provider, SecretConfigurationError

provider = get_secret_provider()
secret = provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY")
if not secret:
    raise SecretConfigurationError("Chave mestra ativa ausente.")
ring = KeyRing.from_secret_provider(active_secret=secret, provider=provider)
if ring.active_key_id != sys.argv[1]:
    raise SecretConfigurationError("Identidade criptográfica divergente da origem.")
print("Configuração criptográfica compatível.")
PY
```

Com os mesmos valores e permissões, confirme em homologação isolada o acesso a dados históricos e o login de uma conta MFA já existente, inclusive pela CLI de manutenção. A verificação não efetua rotação, recifragem, redefinição de MFA ou alteração do KV. Preserve a configuração anterior até a prova de compatibilidade.
