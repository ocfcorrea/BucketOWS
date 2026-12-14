# Introdução ao BucketOWS

> **Objetivo:** Apresentar o propósito, os princípios de privacidade e os diferenciais arquiteturais do **BucketOWS**.

O **BucketOWS** é uma plataforma privada e *self-hosted* de gestão, organização, pesquisa e análise de bases de conhecimento com Inteligência Artificial, derivada de forma controlada do projeto [Open Notebook](https://github.com/lfnovo/open-notebook) (licença MIT).

## Por que existe o BucketOWS?

Embora o Open Notebook ofereça recursos avançados para notebooks de pesquisa com IA, seu modelo original pressupõe uso individual ou senha única compartilhada, armazenamento de segredos em `localStorage`/`os.environ` e consultas globais em escopo único. O **BucketOWS** foi estruturado para uso organizacional e multiusuário com foco em privacidade:

- **IA local prioritária:** Execução via Ollama (`gemma4:e2b-it-qat`, `qwen3`, `embeddinggemma`) e transcrição local com FFmpeg + Faster Whisper, sem envio automático de dados para nuvens externas.
- **Negar por padrão (*Default-Deny*):** Nenhuma rota de API, busca RAG, download ou histórico funciona sem usuário autenticado e permissão explícita ou herdada resolvida no servidor.
- **Isolamento administrativo (`DEC-027`):** Administradores técnicos gerenciam usuários e serviços sem receber acesso automático ao conteúdo das bibliotecas privadas.
- **Segurança de arquivos:** Todos os uploads passam por área de quarentena, validação binária, proteção anti-ZIP bomb e varredura obrigatória pelo ClamAV antes de entrar no cofre definitivo com caminhos opacos (`UUID`/`SHA-256`).

## Próximos Passos

- [Guia Rápido (Quickstart)](quickstart.md)
- [Requisitos de Hardware e Software](requirements.md)
- [Primeiro Acesso e Criação do Superadministrador](first-access.md)
- [Arquitetura Geral](../ARCHITECTURE.md)
