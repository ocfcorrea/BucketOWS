# BucketOWS Transcriber (FFmpeg + Faster Whisper CPU/Opcional GPU)
FROM python:3.12-slim-trixie

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bucketows \
    && useradd --uid 10001 --gid 10001 --shell /bin/false --create-home bucketows

RUN python -m venv /app/.venv \
    && /app/.venv/bin/pip install --no-cache-dir --upgrade "pip>=26.2.2" \
    && /app/.venv/bin/pip install --no-cache-dir \
    faster-whisper==1.2.1 \
    fastapi==0.168.5 \
    starlette==1.11.2 \
    pydantic==2.14.4 \
    httpx==0.28.1 \
    argon2-cffi==25.1.0 \
    cryptography==50.0.0 \
    pyotp==2.12.5 \
    beautifulsoup4==4.14.3 \
    defusedxml==0.7.1 \
    python-dotenv==1.2.2 \
    surrealdb==1.0.8 \
    loguru==0.7.3

COPY --chown=10001:10001 open_notebook ./open_notebook
COPY --chown=10001:10001 commands/transcriber_worker.py ./commands/transcriber_worker.py
COPY --chown=10001:10001 pyproject.toml ./
COPY --chown=10001:10001 scripts/prepare-whisper-model /usr/local/bin/prepare-whisper-model

RUN test -f /usr/local/bin/prepare-whisper-model \
    && test -s /usr/local/bin/prepare-whisper-model \
    && chmod 0755 /usr/local/bin/prepare-whisper-model \
    && mkdir -p /data/vault/originals /data/vault/transcripts /data/vault/tmp /models/whisper \
    && touch ./commands/__init__.py \
    && chown -R 10001:10001 /data/vault /models/whisper ./commands

ENV PATH="/app/.venv/bin:$PATH" \
    VIRTUAL_ENV=/app/.venv \
    TMPDIR=/data/vault/tmp \
    TEMP=/data/vault/tmp \
    TMP=/data/vault/tmp \
    WHISPER_MODEL=small \
    WHISPER_DEVICE=cpu \
    WHISPER_COMPUTE_TYPE=int8 \
    WHISPER_MODEL_PATH=/models/whisper

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os, time; p=os.environ.get('TRANSCRIBER_HEARTBEAT_FILE','/tmp/bucketows-transcriber.heartbeat'); exit(0 if os.path.exists(p) and (time.time()-os.path.getmtime(p))<180 else 1)"

CMD ["python", "-m", "commands.transcriber_worker"]
