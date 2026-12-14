# Visão Geral da API — BucketOWS (`/api/v1`)

> **Objetivo:** Documentar o contrato HTTP autenticado da API FastAPI (`/api/v1/*`), mecanismos de sessão/CSRF e exemplos de uso.

## Autenticação e Segurança

- **Sessões Web (`HttpOnly`):** `POST /api/v1/auth/login` emite cookie de sessão seguro (`bucketows_session`) e token CSRF para métodos mutantes (`POST`, `PUT`, `PATCH`, `DELETE`).
- **Tokens de Integração (MCP / REST):** Contas de serviço e tokens com escopo restrito autenticam via `Authorization: Bearer <token>`, validados pelo `PolicyDecisionPoint` no escopo concedido.
- **Documentação OpenAPI Interativa:** `/docs`, `/redoc` e `/openapi.json` ficam **desabilitados em produção** (`APP_ENV=production`) e ativos apenas em desenvolvimento local.

## Principais Grupos de Endpoints (`/api/v1`)

| Prefixo | Finalidade | Permissão / Regra |
|---|---|---|
| `/api/v1/auth` | Login, logout, troca de senha, sessões ativas, TOTP, estado Google OIDC | Sessão autenticada (exceto `/login` e `/bootstrap`) |
| `/api/v1/libraries` | CRUD de bibliotecas privadas/compartilhadas e transferência de propriedade | `libraries.*` no escopo |
| `/api/v1/folders` | Árvore de diretórios, movimentação segura e simulação de impacto de acesso | `folders.*` + `simulate_move_impact` |
| `/api/v1/documents` | Upload em quarentena, versões, download autorizado, lixeira, restauração e expurgo | `documents.*` no escopo |
| `/api/v1/transcripts` | Consulta, edição versionada e exportação (`txt`, `md`, `srt`, `vtt`) | Permissão no documento vinculado |
| `/api/v1/search` | Pesquisa híbrida isolada (`pt-BR` + vetorial) com escopo obrigatório | `ai.search` + IDs autorizados |
| `/api/v1/chats` | Sessões de conversa persistidas, mensagens e citações verificáveis | `chats.*` + escopo de fontes no backend |
| `/api/v1/mcp` | Endpoint controlado para integrações REST/MCP | `mcp.access` + escopo explícito |
| `/api/v1/admin` | Usuários, papéis, provedores, política de saída, auditoria, saúde e backup | Papéis administrativos (sem acesso automático a conteúdo privado) |

## Códigos HTTP e Erros

- `401 Unauthorized`: Sessão ausente, expirada ou revogada.
- `403 Forbidden`: Permissão insuficiente no escopo, falha de token CSRF ou bloqueio por `EgressPolicyGuard`.
- `422 Unprocessable Entity`: Falha de validação, extensão inválida ou política de senha não atendida.
- `429 Too Many Requests`: Limite de tentativas de login atingido (*rate limit*).

## Exemplos (Credenciais Fictícias)

### Autenticação e consulta de bibliotecas (`cURL`)

```bash
# 1. Login (armazena cookie de sessão em cookies.txt)
curl -i -c cookies.txt -X POST http://localhost:5055/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"ana.silva","password":"frase-senha-exemplo-segura-123"}'

# 2. Listar bibliotecas autorizadas
curl -s -b cookies.txt http://localhost:5055/api/v1/libraries
```

### Pesquisa híbrida isolada (`Python`)

```python
import httpx

with httpx.Client(base_url="http://localhost:5055") as client:
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "ana.silva", "password": "frase-senha-exemplo-segura-123"},
    )
    login.raise_for_status()
    resp = client.post(
        "/api/v1/search",
        json={"query": "política de retenção de backups", "library_ids": ["lib-01"]},
        headers={"X-CSRF-Token": login.cookies.get("bucketows_csrf", "")},
    )
    print(resp.json())
```
