# BucketOWS Worker (Processamento de Documentos, OCR PT/EN, MOBI via Calibre)
FROM python:3.12-slim-trixie AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12.7 /uv /uvx /bin/
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock ./
COPY open_notebook/__init__.py ./open_notebook/__init__.py
RUN uv sync --frozen --no-dev

FROM python:3.12-slim-trixie AS runtime
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    calibre \
    libmagic1 \
    poppler-utils \
    tesseract-ocr \
    tesseract-ocr-por \
    tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bucketows \
    && useradd --uid 10001 --gid 10001 --shell /bin/false --create-home bucketows

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 open_notebook ./open_notebook
COPY --chown=10001:10001 commands ./commands
COPY --chown=10001:10001 prompts ./prompts
COPY --chown=10001:10001 pyproject.toml ./

RUN mkdir -p /data/vault/originals /data/vault/quarantine /data/vault/derivatives \
    /data/vault/extracted /data/vault/previews /data/vault/exports /data/vault/tmp \
    /models/embeddings /models/ocr \
    && chown -R 10001:10001 /data/vault /models

ENV PATH="/app/.venv/bin:$PATH" \
    VIRTUAL_ENV=/app/.venv \
    HF_HOME=/models/ocr \
    TMPDIR=/data/vault/tmp \
    TEMP=/data/vault/tmp \
    TMP=/data/vault/tmp \
    WORKER_CONCURRENCY=1

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os, time; p=os.environ.get('WORKER_HEARTBEAT_FILE','/tmp/bucketows-worker.heartbeat'); exit(0 if os.path.exists(p) and (time.time()-os.path.getmtime(p))<180 else 1)"

CMD ["python", "-m", "commands.bucketows_worker"]
