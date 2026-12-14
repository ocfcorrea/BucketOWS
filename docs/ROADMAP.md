# Roadmap e Classificação de Maturidade — BucketOWS

Status atual do projeto: **Alpha** (persistência, isolamento e fluxos críticos validados ponta a ponta no Docker Desktop em perfil CPU; validação em produção no Coolify com NVIDIA T1000 pendente).

| Domínio / Funcionalidade | Classificação Atual | Evidência Verificada | Pendências para Produção |
|---|---|---|---|
| **Autenticação, Argon2id, Sessões & `BOOTSTRAP_TOKEN`** | `Validada ponta a ponta` | Suíte `tests/security/` + `test_full_stack_persistence.py` (Docker Desktop) | Ativação OIDC Google e WebAuthn em servidor HTTPS |
| **RBAC, Herança, `DEC-027` & Bloqueio de Routers Legados** | `Validada ponta a ponta` | `ENABLE_LEGACY_UNSCOPED_ROUTERS=false` + inventário `/api/v1/admin/security/routes-inventory` | Nenhuma crítica |
| **Persistência Real em SurrealDB v2 (Auth, Vault, RAG, Chat, Auditoria, Fila)** | `Validada ponta a ponta` | `Migrations 1..31`, papéis separados (`OWNER`/`EDITOR`/`VIEWER`) e recriação de containers | Execução em servidor Coolify |
| **Quarentena + ClamAV Separado (Scanner/Updater) + EICAR** | `Validada ponta a ponta` | `clamav:1.5.5-debian13-slim`, rejeição real de EICAR e retenção em quarentena | Nenhuma |
| **Worker de Documentos & RAG Híbrido Escopado** | `Validada ponta a ponta` (lexical + pipeline `processing_job`) / `Testada em integração` (`fn::bucketows_vector_search`) | PDF real ingerido pelo worker -> indexado -> pesquisado pós-reinício | Teste conjunto com `ollama:0.40.22` GPU T1000 + `gemma4:e2b-it-qat` |
| **Transcrição Offline (FFmpeg + Faster Whisper)** | `Validada ponta a ponta` (perfil CPU) | WAV sintético transcrito sem acesso à internet pós-preload | Teste com faixa longa/fala contínua no servidor-alvo |
| **Gateway `bucketows-egress` + Provedores Externos (OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek, OpenCode Zen)** | `Testada em integração` (contratos simulados HTTP + SSRF/DNS rebinding/DLP) | `test_external_providers_and_legacy_audit.py` + `bucketows-egress` real | Teste controlado com chave/endpoint real se habilitado pelo operador |
| **Backup Restic + Exportação SurrealDB + Restauração Isolada** | `Validada ponta a ponta` (local Docker) | Snapshot Restic + manifesto SHA-256 + importação verificada em `bucketows_restore_verify` | Configurar repositório remoto 3-2-1 off-site no servidor |
| **Implantação Integrada Coolify (`deploy/compose.coolify.yml`)** | `Implementada` (Dockerfiles e Compose validados localmente) | `docker compose config` e containers equivalentes em `compose.e2e.yml` | Deploy no host Coolify + benchmark NVIDIA T1000 (`4 GB VRAM`) |
| **OpenBao SecretProvider & Google OIDC completo em produção** | `Implementada parcialmente` / `Planejada` | Modelo `UserIdentity` + validação `sub` + configuração em banco | Integração operacional com instância OpenBao e fluxo OAuth em HTTPS |
