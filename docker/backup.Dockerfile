# BucketOWS Backup (Restic + SurrealDB Export CLI + Manifestos SHA-256)
FROM surrealdb/surrealdb:v2.7.0 AS surreal-cli

FROM alpine:3.21

RUN apk add --no-cache \
    bash \
    ca-certificates \
    coreutils \
    jq \
    restic \
    tar \
    tzdata \
    && addgroup -g 10001 bucketows \
    && adduser -u 10001 -G bucketows -D -H bucketows

COPY --from=surreal-cli /surreal /usr/local/bin/surreal
COPY --chown=10001:10001 scripts/backup /usr/local/bin/bucketows-backup
COPY --chown=10001:10001 scripts/restore /usr/local/bin/bucketows-restore
COPY --chown=10001:10001 scripts/verify-backup /usr/local/bin/bucketows-verify-backup

RUN chmod +x /usr/local/bin/bucketows-backup /usr/local/bin/bucketows-restore /usr/local/bin/bucketows-verify-backup \
    && mkdir -p /backup/staging /backup/manifests /data/vault \
    && chown -R 10001:10001 /backup

USER 10001:10001
WORKDIR /backup

ENTRYPOINT ["/bin/bash", "-c"]
CMD ["sleep infinity"]
