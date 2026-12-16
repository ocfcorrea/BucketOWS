# Integração Opcional com Coolify

> **Posição Arquitetural (`DEC-058`):** O Coolify é uma **integração opcional de gerenciamento e painel**, e não um requisito obrigatório do BucketOWS.

- O contrato oficial principal de produção utiliza Docker Engine + Docker Compose puro ([Implantação com Docker Compose](docker-compose.md)).
- Para ambientes que utilizam Coolify, o repositório mantém [`deploy/compose.coolify.yml`](../../deploy/compose.coolify.yml), derivado da definição canônica [`deploy/compose.production.yml`](../../deploy/compose.production.yml) e verificado automaticamente por equivalência estrutural na CI (`scripts/validate_compose.py`).
- O adaptador opcional Coolify do assistente (`scripts/setup/cli.py --adapter coolify` / `scripts/setup/cli.py coolify ...`, preservando compatibilidade em `scripts/coolify/configure.py`) automatiza geração de bloco **Developer View** (`# coolify: literal buildtime=false runtime=true`), configuração via API oficial `/api/v1` e isolamento `Production` vs. `Preview`.

Consulte o guia específico da integração Coolify em [**docs/DEPLOYMENT-COOLIFY.md**](../DEPLOYMENT-COOLIFY.md) e [`deploy/coolify/README.md`](../../deploy/coolify/README.md).
