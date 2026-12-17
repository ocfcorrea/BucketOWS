# BucketOWS API (FastAPI) — Usuário não-root, porta interna 5055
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

ENV TIKTOKEN_CACHE_DIR=/app/tiktoken-cache
RUN mkdir -p /app/tiktoken-cache \
    && .venv/bin/python -c "import tiktoken; tiktoken.get_encoding('o200k_base')"

FROM python:3.12-slim-trixie AS runtime
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bucketows \
    && useradd --uid 10001 --gid 10001 --shell /bin/false --create-home bucketows

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --from=builder --chown=10001:10001 /app/tiktoken-cache /app/tiktoken-cache
COPY --chown=10001:10001 api ./api
COPY --chown=10001:10001 open_notebook ./open_notebook
COPY --chown=10001:10001 commands ./commands
COPY --chown=10001:10001 prompts ./prompts
COPY --chown=10001:10001 pyproject.toml run_api.py ./

RUN mkdir -p /data/vault/originals /data/vault/quarantine /data/vault/derivatives \
    /data/vault/extracted /data/vault/transcripts /data/vault/previews \
    /data/vault/exports /data/vault/tmp /app/logs \
    && chown -R 10001:10001 /data/vault /app/logs

ENV PATH="/app/.venv/bin:$PATH" \
    VIRTUAL_ENV=/app/.venv \
    TIKTOKEN_CACHE_DIR=/app/tiktoken-cache \
    TMPDIR=/data/vault/tmp \
    TEMP=/data/vault/tmp \
    TMP=/data/vault/tmp \
    API_HOST=0.0.0.0 \
    PORT=5055

USER 10001:10001
EXPOSE 5055

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5055/health || exit 1

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "5055"]
