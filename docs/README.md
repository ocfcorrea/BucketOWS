# Central de Documentação — BucketOWS

Bem-vindo à documentação oficial do **BucketOWS** (`pt-BR`).

## Primeiros Passos
- [Introdução e Visão Geral](getting-started/introduction.md)
- [Guia Rápido (Quickstart)](getting-started/quickstart.md)
- [Requisitos de Hardware e Software](getting-started/requirements.md)
- [Primeiro Acesso e Criação do Superadministrador](getting-started/first-access.md)

## Instalação e Implantação
- [Implantação Oficial em Produção (Docker Engine + Docker Compose)](installation/docker-compose.md)
- [Perfil CPU (Sem GPU Dedicada)](installation/cpu.md) · [Perfil NVIDIA GPU](installation/nvidia.md)
- [Geração de Segredos](installation/secrets.md) · [Armazenamento Persistente](installation/storage.md) · [Proxy Reverso e HTTPS](installation/reverse-proxy.md)
- [Matriz de Compatibilidade](installation/compatibility-matrix.md) · [Troubleshooting](installation/troubleshooting.md)
- [Integração Opcional: Coolify](installation/coolify.md) ([Guia Detalhado](DEPLOYMENT-COOLIFY.md))
- [Ambiente Local no Docker Desktop (Windows/Linux)](installation/docker-desktop.md)
- [Backup e Restauração (3-2-1 com Restic)](BACKUP-RESTORE.md)
- [Manual Operacional e Incidentes](OPERATIONS.md)

## Arquitetura e Decisões (ADRs)
- [Visão Geral da Arquitetura](ARCHITECTURE.md)
- [Banco de Dados (SurrealDB v2)](DATABASE.md)
- [Armazenamento e Quarentena](STORAGE.md)
- [Redes Docker e Isolamento](NETWORK.md)
- [Mecanismo RAG Isolado](RAG.md)
- [Provedores de IA e GPU](AI-PROVIDERS.md)
- [Registro Consolidado de Decisões](DECISIONS.md)
- [ADRs Detalhados](architecture/decisions/ADR-0001-project-base.md)

## Segurança e Governança
- [Modelagem de Ameaças](THREAT-MODEL.md)
- [Controles de Segurança (OWASP ASVS 5.0 L2)](SECURITY.md)
- [Autenticação e Identidades](AUTHENTICATION.md)
- [Autorização e RBAC](AUTHORIZATION.md)
- [Riscos Conhecidos](RISKS.md)

## API e Referência
- [Visão Geral da API `/api/v1`](api/overview.md)
- [Catálogo de Variáveis de Ambiente](reference/environment-variables.md)
- [Formatos Suportados](reference/supported-formats.md)
- [Testes e Evidências](TESTING.md)
- [Controle do Upstream](UPSTREAM.md) · [Roadmap](ROADMAP.md) · [FAQ](FAQ.md)
