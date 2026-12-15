# BucketOWS Model Init — Inicializador autocontido dos modelos locais Ollama
FROM ollama/ollama:0.40.22

COPY scripts/prepare-ollama-models /usr/local/bin/prepare-ollama-models
RUN test -f /usr/local/bin/prepare-ollama-models \
    && test -s /usr/local/bin/prepare-ollama-models \
    && chmod 0755 /usr/local/bin/prepare-ollama-models

ENTRYPOINT ["/bin/sh", "/usr/local/bin/prepare-ollama-models"]
