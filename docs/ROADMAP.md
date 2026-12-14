# Roadmap de Execução — BucketOWS

- **Fases 01–02:** Fundação, containerização desacoplada, modelagem de ameaças, AuthN Argon2id + cookies `HttpOnly`, preparação Google OIDC/MFA, RBAC + PDP.
- **Fases 03–04:** Schema SurrealDB v2, vault opaco SHA-256, quarentena + ClamAV, lixeira/versionamento, bibliotecas e árvore de diretórios.
- **Fases 05–06:** Processamento multi-formato (PDF, EPUB, MOBI, DOCX, HTML, planilhas, OCR), fila persistente, transcrição FFmpeg + Faster Whisper com timestamps e player.
- **Fases 07–08:** IA local Ollama, RAG híbrido isolado, chat com citações verificadas, anti-prompt injection, `EgressPolicyGuard`, adaptadores externos isolados e DLP.
- **Fases 09–12:** Painéis administrativos e Central de Segurança, backup Restic 3-2-1 + teste de restore, hardening OWASP ASVS L2, SBOM e pacote final Coolify.
- **Evolução pós-v1 (Fase 18 Blueprint):** Ativação OIDC Google em produção, MFA TOTP/WebAuthn obrigatório para admins, servidor MCP read-only e conectores automatizados.
