# BucketOWS Init — Inicializador autocontido de armazenamento persistente e permissões
FROM alpine:3.21

RUN addgroup -g 10001 -S bucketows \
    && adduser -D -H -u 10001 -G bucketows -s /bin/sh bucketows \
    && addgroup -g 1000 -S clamav \
    && adduser -D -H -u 1000 -G clamav -s /bin/sh clamav

COPY scripts/init-stack /usr/local/bin/init-stack
RUN test -f /usr/local/bin/init-stack \
    && test -s /usr/local/bin/init-stack \
    && chmod 0755 /usr/local/bin/init-stack

ENTRYPOINT ["/bin/sh", "/usr/local/bin/init-stack"]
CMD ["/storage-root"]
