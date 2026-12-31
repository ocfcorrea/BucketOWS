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
- Em OpenBao com `OPENBAO_ALLOW_ENV_FALLBACK=false`, transfira previamente para o KV o identificador ativo e as chaves históricas **efetivamente utilizadas** pela origem quando estiverem ausentes. Se a origem antiga já recebia um mapa de chaves anteriores do KV, esse mapa prevalecia sobre o ambiente, inclusive quando vazio. Retire da configuração **candidata** a variável de ambiente obsoleta somente depois de identificar essa precedência e gerar a prova a partir do anel efetivo da origem. Não copie valores ignorados para o KV nem sobrescreva chaves válidas. Use o canal de administração autorizado do cofre e preserve exatamente os bytes dos segredos. Não habilite o fallback para contornar a validação.
- O runtime e a CLI recusam a inicialização da autenticação diante de um ID de ambiente incompatível com o ID efetivo do provedor. Em OpenBao estrito, as chaves anteriores legadas devem estar presentes no KV com os mesmos valores. Alinhe a configuração com o anel efetivamente utilizado pela origem antes de continuar. Arquivos `*_FILE` conservam a precedência do provedor, desde que o ID ativo não conflite com o ID legado explícito.
- Se o ID estava ausente ou vazio na imagem anterior, a identidade efetiva era `k1`. Preserve esse ID durante a atualização. Uma configuração de KV ou arquivo com ID diferente exige avaliação explícita das chaves da origem antes de qualquer troca de imagem.

**Verificação obrigatória pré-upgrade:** use o script [`scripts/verify_crypto_upgrade.py`](../../scripts/verify_crypto_upgrade.py) da versão candidata montado somente para leitura nas duas imagens Linux, com a configuração de segredos efetiva de cada uma. A origem deve ser reproduzida em ambiente isolado. O script usa o `KeyRing` da própria imagem: se a origem não possui `from_secret_provider`, aplica o contrato anterior de `from_env` com o valor histórico do provedor, inclusive quando vazio. Ele cifra um desafio aleatório sob cada chave efetiva, sem exportar chaves ou fingerprints determinísticos. A candidata deve possuir o mesmo ID ativo, exatamente o mesmo conjunto de IDs de chaves e recuperar cada desafio com o material correspondente.

No host Linux isolado, sob o mesmo UID/GID efetivo dos dois runtimes, prepare os arquivos de configuração protegidos da origem e candidata e defina `ORIGIN_IMAGE`, `CANDIDATE_IMAGE`, `ORIGIN_ENV` e `CANDIDATE_ENV` com as imagens e arquivos correspondentes. Os comandos abaixo exemplificam o provedor de ambiente sem rede; para o OpenBao experimental, utilize somente a rede isolada autorizada para o cofre de teste, mantendo o fallback e a política de TLS. Se houver `*_FILE`, monte os respectivos arquivos protegidos com as mesmas permissões e caminhos efetivos. Nenhum container deve iniciar seu entrypoint de aplicação ou executar migrations.

```bash
set -euo pipefail
umask 077
PROOF_DIR="$(mktemp -d)"
trap 'rm -f "$PROOF_DIR/proof.json"; rmdir "$PROOF_DIR"' EXIT
SCRIPT="$(pwd)/scripts/verify_crypto_upgrade.py"

docker run --rm --network none --user "$(id -u):$(id -g)" \
  --env-file "$ORIGIN_ENV" -e PYTHONPATH=/app \
  --mount "type=bind,src=$SCRIPT,dst=/verify_crypto_upgrade.py,readonly" \
  --mount "type=bind,src=$PROOF_DIR,dst=/proof" --entrypoint python \
  "$ORIGIN_IMAGE" /verify_crypto_upgrade.py origin /proof/proof.json

docker run --rm --network none --user "$(id -u):$(id -g)" \
  --env-file "$CANDIDATE_ENV" -e PYTHONPATH=/app \
  --mount "type=bind,src=$SCRIPT,dst=/verify_crypto_upgrade.py,readonly" \
  --mount "type=bind,src=$PROOF_DIR,dst=/proof" --entrypoint python \
  "$CANDIDATE_IMAGE" /verify_crypto_upgrade.py verify /proof/proof.json
```

O diretório precisa ter modo `0700` e pertencer ao mesmo operador nos dois containers. A prova é criada com modo `0600`, sem sobrescrita; a leitura válida consome o arquivo antes de verificar a configuração candidata. O conteúdo não deve ser registrado, copiado para Git, anexado a relatórios nem reutilizado. Gere nova prova se houver falha, corrigindo apenas a configuração candidata. A saída da origem informa somente a procedência categórica do histórico efetivo, sem valores: `openbao_kv` (lido diretamente do KV do OpenBao), `openbao_fallback_arquivo` ou `openbao_fallback_ambiente` (fallback interno do OpenBao via `*_FILE` ou ambiente), `arquivo` ou `ambiente` (provedor de ambiente/arquivos), `ambiente legado` (fallback legado de `from_env` quando o provedor retornou ausência), `padrao` (valor padrão), `provedor` (provedor personalizado não classificável) ou `ausente` (sem chaves históricas). Use a indicação para decidir onde recuperar o material antes da candidata: `openbao_fallback_*` exige transferir o valor efetivo ao KV antes de restringir o fallback; `openbao_kv` não deve ser copiado do ambiente/arquivo obsoleto; `ambiente legado` exige transferência protegida para o KV estrito; `ausente` não possui histórico a transferir. O comando falha fechado diante de qualquer divergência ou erro de configuração e nunca imprime segredos, credenciais ou tokens.

Antes de promover a candidata, confirme obrigatoriamente em homologação isolada com os mesmos valores e permissões: (1) equivalência criptográfica aprovada; (2) leitura efetiva dos dados históricos de uma cópia protegida da origem; (3) login de conta MFA existente na aplicação e autenticação pela CLI de manutenção. **Qualquer falha impede a troca da imagem, a aplicação de migrations de produção e a liberação de usuários.** A prova não realiza rotação, recifragem, redefinição de MFA ou alteração do KV. Preserve a configuração original até a aprovação de todos os passos.
