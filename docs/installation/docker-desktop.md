# Ambiente Local no Docker Desktop

> **Objetivo:** Instruir desenvolvedores a rodar, testar e limpar a stack BucketOWS no Docker Desktop local sem afetar outros projetos no host.

## 1. Verificação Obrigatória do Contexto Docker

Antes de subir containers, valide que o contexto ativo aponta para a instância local:

```powershell
docker context show
docker context ls
docker compose version
```

Em Windows com Docker Desktop, o contexto esperado é `desktop-linux`. Nunca execute testes locais contra contextos SSH/remotos de servidores.

## 2. Isolamento de Projetos e Comandos Proibidos

Todos os arquivos em `deploy/` utilizam nomes de projeto dedicados (`bucketows-dev`, `bucketows-test`, `bucketows-integration`, `bucketows-e2e`) e volumes nomeados locais — nunca `/mnt/storage-dockers/SISTEMAS/bucketows`.

> [!WARNING]
> **Nunca** execute `docker system prune -a --volumes`, `docker volume prune`, `docker network prune` ou `docker image prune -a` na estação de desenvolvimento, pois isso removeria recursos de outros projetos locais. Use sempre `docker compose -p bucketows-<env> down -v`.

## 3. Stacks Disponíveis em `deploy/`

| Arquivo | Projeto Compose | Finalidade |
|---|---|---|
| [`deploy/compose.development.yml`](../../deploy/compose.development.yml) | `bucketows-dev` | Desenvolvimento local com API, Web, Worker, Transcriber, SurrealDB e ClamAV |
| [`deploy/compose.cpu.yml`](../../deploy/compose.cpu.yml) | override / CPU | Sobrepõe configurações para estação sem GPU NVIDIA (`WHISPER_DEVICE=cpu`, sem reservas GPU) |
| [`deploy/compose.test.yml`](../../deploy/compose.test.yml) | `bucketows-test` | Banco descartável para suíte automatizada de testes |
| [`deploy/compose.integration.yml`](../../deploy/compose.integration.yml) | `bucketows-integration` | Validação com serviços reais (SurrealDB v2.7.0, ClamAV, Ollama opcional) |
| [`deploy/compose.e2e.yml`](../../deploy/compose.e2e.yml) | `bucketows-e2e` | Stack ponta a ponta isolada para testes Playwright/HTTP e capturas sintéticas |
| [`deploy/compose.coolify.yml`](../../deploy/compose.coolify.yml) | produção | Definição destinada ao servidor Coolify com redes internas externas |

## 4. Comandos Padronizados

```powershell
# Subir ambiente de desenvolvimento em CPU
.\scripts\bucketows.ps1 dev-start

# Executar validação estática + testes de segurança + integração
.\scripts\bucketows.ps1 validate-all

# Remover apenas containers e volumes do ambiente de testes
docker compose -p bucketows-integration -f deploy/compose.integration.yml down -v
```

## Referências Relacionadas

- [Testes e Evidências](../TESTING.md)
- [Guia Rápido](../getting-started/quickstart.md)
