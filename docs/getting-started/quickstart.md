# Guia Rápido (Quickstart)

> **Objetivo:** Subir o BucketOWS em Docker Compose (produção independente ou avaliação local) sem depender de gerenciadores externos.

## Opção 1 — Produção Standalone (Docker Engine + Docker Compose)

1. Verifique os requisitos (`docker --version` e `docker compose version`).
2. Clone o repositório e prepare configuração e segredos independentes:
   ```bash
   git clone https://github.com/ocfcorrea/BucketOWS.git
   cd BucketOWS
   # Via assistente (gera 11 segredos independentes + arquivo .env protegido):
   uv run python scripts/setup/cli.py
   ```
   *(Alternativa sem `uv`/Python no servidor: consulte [Geração Manual de Segredos](../installation/secrets.md).)*
3. Prepare a identidade física do armazenamento em `STORAGE_HOST_ROOT` e valide com `preflight`:
   ```bash
   uv run python scripts/setup/cli.py preflight --env-file .env --hardware cpu --check-docker-config
   ```
4. Suba a stack de produção (perfil **CPU** ou **NVIDIA GPU**):
   ```bash
   # Perfil CPU (padrão sem GPU dedicada):
   docker compose --env-file .env -f deploy/compose.production.yml -f deploy/compose.production.cpu.yml up -d --build

   # Perfil NVIDIA GPU (requer NVIDIA Container Toolkit):
   docker compose --env-file .env -f deploy/compose.production.yml -f deploy/compose.production.nvidia.yml up -d --build
   ```
5. Acesse pela URL HTTPS do proxy reverso (`/login`) e finalize o bootstrap único com `BOOTSTRAP_TOKEN`.

---

## Opção 2 — Ambiente Local de Desenvolvimento (Docker Desktop · CPU)

```powershell
Copy-Item .env.example .env
docker context show
docker compose -p bucketows-dev -f deploy/compose.development.yml -f deploy/compose.cpu.yml up -d
uv run python -m open_notebook.cli.db bootstrap
uv run python -m open_notebook.cli.db migrate
uv run python -m open_notebook.cli.auth create-superadmin --username admin.inicial --full-name "Administrador Inicial"
```

Acesse `http://localhost:3010` (ou a porta configurada em `WEB_PORT`).

## Referências Relacionadas

- [Guia Completo de Produção (Docker Compose)](../installation/docker-compose.md)
- [Ambiente Local no Docker Desktop](../installation/docker-desktop.md)
- [Primeiro Acesso e Criação do Superadministrador](first-access.md)
- [Integração Opcional Coolify](../installation/coolify.md)
