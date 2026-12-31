# BucketOWS Egress Gateway — Proxy de saída estritamente controlado (sem proxy aberto)
FROM python:3.12-slim-trixie

WORKDIR /app

RUN groupadd --gid 10001 bucketows \
    && useradd --uid 10001 --gid 10001 --shell /bin/false --create-home bucketows

RUN python -m venv /app/.venv \
    && /app/.venv/bin/pip install --no-cache-dir --upgrade "pip>=26.2.2" \
    && /app/.venv/bin/pip install --no-cache-dir \
    fastapi==0.168.5 \
    starlette==1.11.2 \
    uvicorn==0.40.0 \
    httpx==0.28.1 \
    pydantic==2.14.4 \
    loguru==0.7.3

COPY --chown=10001:10001 open_notebook/security/egress.py ./open_notebook/security/egress.py
COPY --chown=10001:10001 open_notebook/security/egress_gateway.py ./open_notebook/security/egress_gateway.py

RUN touch ./open_notebook/__init__.py ./open_notebook/security/__init__.py \
    && chown -R 10001:10001 ./open_notebook

ENV PATH="/app/.venv/bin:$PATH" \
    VIRTUAL_ENV=/app/.venv \
    ALLOW_EXTERNAL_AI=false

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

CMD ["uvicorn", "open_notebook.security.egress_gateway:app", "--host", "0.0.0.0", "--port", "8080"]
