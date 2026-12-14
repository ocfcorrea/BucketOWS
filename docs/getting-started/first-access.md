# Primeiro Acesso e Criação do Superadministrador

> **Objetivo:** Explicar o procedimento seguro de inicialização sem credenciais padrão (`admin/admin`).

O BucketOWS **não** cria usuários padrão nem permite cadastro público (`ALLOW_PUBLIC_REGISTRATION=false`).

## Fluxo de Bootstrap Seguro

1. **Verificação de estado inicial:** O comando administrativo confirma que não existe nenhum usuário ativo com o papel `SuperAdmin` no banco.
2. **Criação por CLI ou segredo temporário de uso único:**
   - Via CLI administrativo (`scripts/create-superadmin` ou `uv run python -m open_notebook.cli.auth create-superadmin`), definindo usuário único, nome completo e senha/frase-senha com **no mínimo 15 caracteres**.
   - A senha é armazenada exclusivamente com **Argon2id** e salt individual gerado em tempo de execução.
3. **Bloqueio automático após uso:** Uma vez criado o primeiro superadministrador, qualquer tentativa de repetir o bootstrap inicial é rejeitada, evitando sequestro de instalação.
4. **Proteção contra bloqueio administrativo:** O sistema impede a remoção ou desativação do último superadministrador ativo.

## Política de Senhas

- Mínimo de **15 caracteres** para contas com senha local.
- Suporte a frases-senha longas (128+ caracteres).
- Colagem permitida para compatibilidade com gerenciadores de senhas.
- Verificação offline contra lista de senhas fracas/comprometidas comuns e proibição de incluir o próprio nome de usuário na senha.

## Referências Relacionadas

- [Autenticação e Identidades](../AUTHENTICATION.md)
- [Autorização e RBAC](../AUTHORIZATION.md)
