# BucketOWS Backup (Restic + SurrealDB Export CLI + Manifestos SHA-256)
FROM surrealdb/surrealdb:v2.7.0 AS surreal-cli

FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    coreutils \
    curl \
    jq \
    restic \
    tar \
    tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 bucketows \
    && useradd --uid 10001 --gid 10001 --shell /bin/false --create-home bucketows

COPY --from=surreal-cli /surreal /usr/local/bin/surreal
COPY --chown=10001:10001 scripts/backup /usr/local/bin/bucketows-backup
COPY --chown=10001:10001 scripts/backup-loop /usr/local/bin/bucketows-backup-loop
COPY --chown=10001:10001 scripts/restore /usr/local/bin/bucketows-restore
COPY --chown=10001:10001 scripts/verify-backup /usr/local/bin/bucketows-verify-backup

RUN chmod +x /usr/local/bin/bucketows-backup /usr/local/bin/bucketows-backup-loop /usr/local/bin/bucketows-restore /usr/local/bin/bucketows-verify-backup \
    && mkdir -p /backup/staging /backup/manifests /data/vault \
    && chown -R 10001:10001 /backup

USER 10001:10001
WORKDIR /backup

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD test -n "$(find /tmp/bucketows-backup.heartbeat -mmin -10 2>/dev/null)" || exit 1

ENTRYPOINT ["/usr/local/bin/bucketows-backup-loop"]
