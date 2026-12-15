# Provisionamento Declarativo BucketOWS para Coolify (`COOLIFY-OPS-02`)

Este diretório centraliza os artefatos declarativos utilizados pelo assistente oficial em `scripts/coolify/`:

- `variables.schema.json`: catálogo único das variáveis configuráveis e internas fixas do `deploy/compose.coolify.yml`, incluindo tipo, obrigatoriedade, classificação de segredo, políticas de preservação e flags do Coolify (`is_buildtime`, `is_runtime`, `is_literal`, `is_multiline`, `is_preview`, `is_shown_once`).
- `application.defaults.json`: política padrão de propriedades da aplicação Docker Compose no Coolify (`build_pack`, `base_directory`, `docker_compose_location`, `git_branch`, `ports_exposes`, `is_auto_deploy_enabled`, `is_preview_deployments_enabled`, `connect_to_docker_network`, `is_raw_compose_deployment_enabled`, `redact_all_env_values_in_logs`, `is_env_sorting_enabled`).
- `defaults.env`: valores padrão não sensíveis sincronizados com o schema.

## Uso rápido

```bash
# 1. Validar sincronização declarativa Compose x Schema x .env.example x Docs
uv run python scripts/coolify/validate.py

# 2. Assistente interativo (nova instalação, recuperação, atualização ou Developer View)
uv run python scripts/coolify/configure.py

# 3. Gerar bloco para Developer View (# coolify: literal buildtime=false runtime=true)
uv run python scripts/coolify/configure.py generate --mode new --base-url https://bucket.example.com --expected-storage-id bucketows-prod-id --output .coolify.local.env

# 4. Planejar, aplicar e verificar via API oficial do Coolify (tokens solicitados sem eco ou por arquivo protegido)
uv run python scripts/coolify/configure.py plan --coolify-url https://coolify.example.com --app-uuid <UUID>
uv run python scripts/coolify/configure.py apply --coolify-url https://coolify.example.com --app-uuid <UUID>
uv run python scripts/coolify/configure.py verify --coolify-url https://coolify.example.com --app-uuid <UUID>
```

> [!CAUTION]
> Os arquivos `.coolify*.env` gerados localmente contêm os 11 segredos independentes de produção. Nunca os adicione ao Git nem marque variáveis secretas com `Build Variable` (`is_buildtime=true`) no Coolify.
