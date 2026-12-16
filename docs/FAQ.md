# Perguntas Frequentes (FAQ)

> **Objetivo:** Responder dúvidas recorrentes sobre arquitetura, IA local, segurança e operação do BucketOWS.

## 1. O BucketOWS precisa de acesso à internet para funcionar?

Não (`DEC-030`). Com Ollama, modelos locais de embeddings, FFmpeg e Faster Whisper configurados, todo o fluxo de ingestão, indexação, pesquisa híbrida, transcrição e chat ocorre localmente sem tráfego externo.

## 2. Provedores externos (OpenAI, Gemini, Anthropic) são ativados automaticamente?

Não. `ALLOW_EXTERNAL_AI=false` é o padrão bloqueado. Mesmo quando ativado pelo administrador, cada chamada exige aprovação simultânea pelo `EgressPolicyGuard` para usuário, permissão, provedor, modelo, biblioteca e classificação dos documentos do contexto, aplicando ainda varredura DLP antes da saída.

## 3. Um Administrador de Sistema consegue ler bibliotecas privadas dos usuários?

Não automaticamente (`DEC-027`). O papel `SystemAdmin` gerencia usuários, provedores, saúde do sistema e segurança técnica, mas **não** recebe acesso ao conteúdo das bibliotecas privadas ou conversas de terceiros sem concessão explícita no escopo.

## 4. Como o BucketOWS impede vazamentos na busca semântica (RAG)?

Antes de consultar índices textuais ou vetoriais no SurrealDB, o `PolicyDecisionPoint` resolve a lista exata de IDs de documentos autorizados no escopo pedido. Se a lista for vazia, o motor retorna `[]` imediatamente (`fn::bucketows_vector_search` e `fn::bucketows_text_search`), nunca tratando escopo vazio como busca global.

## 5. E se um arquivo suspeito for enviado ou o ClamAV estiver fora do ar?

O arquivo permanece bloqueado em quarentena (`vault/quarantine`). Com `CLAMAV_REQUIRED=true`, indisponibilidade ou erro de leitura mantém o upload retido em quarentena e impede indexação, preview ou download.

## 6. Posso implantar sem GPU NVIDIA ou sem Coolify?

Sim. O BucketOWS é **Docker-Native First**: em produção, utilize Docker Engine + Docker Compose (`deploy/compose.production.yml` + `deploy/compose.production.cpu.yml`) em qualquer host Linux sem GPU dedicada e sem Coolify. Para desenvolvimento local no Windows/Linux, utilize `deploy/compose.development.yml` + `deploy/compose.cpu.yml`. A transcrição executa em CPU por padrão (`int8`). O Coolify permanece suportado como integração opcional (`deploy/compose.coolify.yml`).

## 7. O login com Google já está ativo?

A modelagem de identidades (`UserIdentity`, vínculo por `sub`, OIDC PKCE, lista de domínios/usuários e bloqueio de vinculação automática por e-mail) e a tela administrativa já existem, mas o provedor inicia **desabilitado** (`GOOGLE_AUTH_ENABLED=false`) e não exige credenciais para rodar o BucketOWS.
