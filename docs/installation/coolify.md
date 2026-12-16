# Integração Opcional com Coolify

> **Posição Arquitetural (`DEC-058`):** O Coolify é uma **integração opcional de gerenciamento e painel**, e não um requisito obrigatório do BucketOWS.

- O contrato oficial principal de produção utiliza Docker Engine + Docker Compose puro ([Implantação com Docker Compose](docker-compose.md)).
- Para ambientes que utilizam Coolify, o repositório mantém [`deploy/compose.coolify.cpu.yml`](../../deploy/compose.coolify.cpu.yml) (perfil **CPU**, sem reserva GPU) e [`deploy/compose.coolify.yml`](../../deploy/compose.coolify.yml) (perfil **NVIDIA GPU**), ambos derivados da definição canônica [`deploy/compose.production.yml`](../../deploy/compose.production.yml) e verificados por equivalência estrita na CI (`scripts/validate_compose.py`).
- O adaptador opcional Coolify do assistente (`scripts/setup/cli.py --adapter coolify` / `scripts/setup/cli.py coolify <generate|plan|apply|verify> --hardware cpu|nvidia`, preservando compatibilidade em `scripts/coolify/configure.py`) automatiza geração de bloco **Developer View** (`# coolify: literal buildtime=false runtime=true`), configuração via API oficial `/api/v1` (exclusivamente sobre **HTTPS** com `--ca-bundle` opcional), reconciliação pós-falha separando confirmação de flags vs. valor mascarado por `is_shown_once`, isolamento `Production` vs. `Preview` e classificação objetiva de prontidão (`NOT READY` / `MANUAL ACTION REQUIRED` / `HOST VALIDATION REQUIRED` / `READY FOR CONTROLLED DEPLOYMENT`).
- **Instâncias Coolify somente HTTP:** por segurança (`INC-04`), o cliente API **não** transmite `Authorization: Bearer` nem segredos em HTTP plano; nesses casos, utilize a geração local offline para **Developer View** (`scripts/setup/cli.py generate --adapter coolify --hardware cpu --output deploy/private/.coolify.local.env`).

Consulte o guia específico da integração Coolify em [**docs/DEPLOYMENT-COOLIFY.md**](../DEPLOYMENT-COOLIFY.md) e [`deploy/coolify/README.md`](../../deploy/coolify/README.md).
