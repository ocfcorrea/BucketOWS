# Provedores de IA e Controle de GPU — BucketOWS

## IA Local Prioritária (`bucketows-ollama`)

- Endpoint interno: `http://bucketows-ollama:11434`.
- Candidatos de chat/raciocínio: `gemma4:e2b-it-qat` (principal), `qwen3:1.7b`, `qwen3:4b`, `gemma3:4b`.
- Candidatos de embeddings: `embeddinggemma` (principal), `bge-m3`, `qwen3-embedding`.
- **Gestão da NVIDIA T1000 (4 GB VRAM):**
  - `GPU_CONCURRENCY=1` (semáforo exclusivo para tarefas pesadas na GPU).
  - Contexto inicial conservador (`num_ctx=4096`, ajustável para `2048` se houver pressão de VRAM).
  - Descarregamento rápido de modelos ociosos e proibição de carregar LLM + Whisper + Embedding simultaneamente na GPU.
  - Transcrição via `Faster Whisper Small` executa em CPU (`int8`) por padrão.

## Provedores Externos e Isolamento de Credenciais

- **Isolamento (`DEC-033`):** Nenhuma credencial é gravada em `os.environ`. Cada execução cria configuração isolada em memória a partir da `provider_credential` descriptografada somente após validação do `EgressPolicyGuard`.
- **Gate de Saída (`EgressPolicyGuard`):** Exige cumulativamente: `ALLOW_EXTERNAL_AI=true` + Provedor ativo + Modelo autorizado + Usuário autorizado + Biblioteca/Documento compatível (nunca `Restrita`) + DLP aprovado.
- **Sem fallback silencioso:** Falhas do Ollama ou GPU nunca redirecionam para provedores externos.
