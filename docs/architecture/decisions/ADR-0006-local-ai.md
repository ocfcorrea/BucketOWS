# ADR-0006 — IA Local, Isolamento de Credenciais e Controle de GPU

- **Identificador:** ADR-0006 (`DEC-008`, `DEC-009`, `DEC-010`, `DEC-017`, `DEC-025`, `DEC-033`, `DEC-035`, `DEC-048`)
- **Estado:** Aprovada
- **Contexto:** O Open Notebook original altera `os.environ` em runtime para chaves de provedores e assume disponibilidade irrestrita de APIs em nuvem; o servidor de destino dispõe de uma NVIDIA T1000 com 4 GB de VRAM compartilhada.
- **Decisão:** Priorizar Ollama local (`gemma4:e2b-it-qat`, alternativas `qwen3:1.7b`/`4b`, embeddings `embeddinggemma`) com `GPU_CONCURRENCY=1`; isolar credenciais por instância de cliente (`IsolatedAIClient`) sem mutar `os.environ`; manter provedores externos desabilitados por padrão (`ALLOW_EXTERNAL_AI=false`) e condicionar qualquer envio externo ao `EgressPolicyGuard` + `DLPScanner`.
- **Consequências e Riscos:** Execução concorrente de múltiplos modelos na T1000 é evitada; transcrição opera em CPU por padrão.
