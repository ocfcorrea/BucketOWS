# Integração Opcional BucketOWS para Coolify

O BucketOWS tem implantação principal via Docker Engine + Docker Compose ([`docs/installation/docker-compose.md`](../../docs/installation/docker-compose.md)), mas mantém suporte opcional de automação e compatibilidade para administradores que utilizam **Coolify**.

Este diretório reúne os artefatos específicos do adaptador Coolify, consumidos a partir da fonte única de verdade em [`deploy/variables.schema.json`](../variables.schema.json) e [`deploy/defaults.env`](../defaults.env):

- [`application.defaults.json`](application.defaults.json): política padrão de propriedades da aplicação Docker Compose no Coolify (`build_pack`, `base_directory`, `docker_compose_location`, `git_branch`, `ports_exposes`, `is_auto_deploy_enabled`, `is_preview_deployments_enabled`, `connect_to_docker_network`, `is_raw_compose_deployment_enabled`, `redact_all_env_values_in_logs`, `is_env_sorting_enabled`).
- [`deploy/compose.coolify.yml`](../compose.coolify.yml): Compose autocontido derivado e validado 1:1 contra `deploy/compose.production.yml` + perfil `nvidia`.

## Uso rápido

```bash
# 1. Validar sincronização Compose <-> Schema <-> .env.example <-> Docs
uv run python scripts/setup/cli.py validate
uv run python scripts/coolify/validate.py

# 2. Assistente universal com saída formatada para Coolify
uv run python scripts/setup/cli.py --adapter coolify

# 3. Ou gerar diretamente o bloco para Developer View (# coolify: literal buildtime=false runtime=true)
uv run python scripts/coolify/configure.py generate --mode new --base-url https://bucket.example.com --storage-host-root /srv/bucketows/storage --expected-storage-id bucketows-prod-id --output .coolify.local.env

# 4. Planejar, aplicar e verificar via API oficial do Coolify (tokens solicitados sem eco ou por arquivo protegido)
export APP_UUID="substitua-pelo-uuid-da-aplicacao"
uv run python scripts/coolify/configure.py plan --coolify-url https://coolify.example.com --app-uuid "$APP_UUID"
uv run python scripts/coolify/configure.py apply --coolify-url https://coolify.example.com --app-uuid "$APP_UUID" --yes
uv run python scripts/coolify/configure.py verify --coolify-url https://coolify.example.com --app-uuid "$APP_UUID"
```

> [!CAUTION]
> Os arquivos `.coolify*.env` gerados localmente contêm os 11 segredos independentes de produção. Nunca os adicione ao Git nem marque variáveis secretas com `Build Variable` (`is_buildtime=true`) no Coolify.
