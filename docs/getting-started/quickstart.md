# Guia Rápido (Quickstart)

> **Objetivo:** Subir o ambiente local isolado do BucketOWS no Docker Desktop para desenvolvimento e validação funcional.

## Pré-requisitos

- Docker Desktop atualizado (contexto local `desktop-linux`, Docker Engine e Docker Compose v2+).
- Git, Python 3.11+ com `uv`, e Node.js 22+ com `npm`.
- Arquivo `.env` criado a partir de [`.env.example`](../../.env.example) **apenas para uso local**.

## 1. Preparar variáveis locais

Copie `.env.example` para `.env` e gere segredos fortes (mínimo 32 bytes hex) para `APP_SECRET`, `SESSION_SECRET`, `OPEN_NOTEBOOK_ENCRYPTION_KEY` e `SURREAL_PASSWORD`:

```powershell
Copy-Item .env.example .env
# Exemplo para gerar chaves aleatórias em Python:
uv run python -c "import secrets; print(secrets.token_hex(32))"
```

> [!CAUTION]
> Nunca utilize valores de exemplo em produção nem versione o arquivo `.env` no Git.

## 2. Subir o ambiente de desenvolvimento (perfil CPU)

```powershell
# Verificar contexto local antes de operar containers
docker context show

# Subir banco, API, web, worker, transcriber e egress gateway
docker compose -p bucketows-dev -f deploy/compose.development.yml up -d
```

O script auxiliar [`scripts/bucketows.ps1`](../../scripts/bucketows.ps1) padroniza os comandos de inicialização, testes e limpeza exclusiva do projeto `bucketows-*`.

## 3. Executar bootstrap e migrations do banco

```powershell
uv run python -m open_notebook.cli.db bootstrap
uv run python -m open_notebook.cli.db migrate
```

## 4. Criar o primeiro Superadministrador

```powershell
uv run python -m open_notebook.cli.auth create-superadmin --username admin.inicial --full-name "Administrador Inicial"
```

## 5. Acessar a interface

Abra `http://localhost:3010` (ou a porta configurada em `WEB_PORT`). Somente a interface web precisa estar publicada.

## Referências Relacionadas

- [Ambiente Local no Docker Desktop](../installation/docker-desktop.md)
- [Primeiro Acesso e Criação do Superadministrador](first-access.md)
- [Implantação em Produção no Coolify](../DEPLOYMENT-COOLIFY.md)
