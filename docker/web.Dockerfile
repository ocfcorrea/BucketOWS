# BucketOWS Web (Next.js 16 Standalone) — Usuário não-root, porta interna padrão 3010
FROM node:22-slim AS builder

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
ARG INTERNAL_API_URL=http://bucketows-api:5055
ARG MAX_UPLOAD_SIZE_MB=2000
ENV INTERNAL_API_URL=${INTERNAL_API_URL}
ENV MAX_UPLOAD_SIZE_MB=${MAX_UPLOAD_SIZE_MB}
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-slim AS runner
WORKDIR /app/frontend
ARG MAX_UPLOAD_SIZE_MB=2000

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV MAX_UPLOAD_SIZE_MB=${MAX_UPLOAD_SIZE_MB}
ENV WEB_PORT=3010
ENV HOSTNAME=0.0.0.0

RUN groupadd --gid 10001 bucketows \
    && useradd --uid 10001 --gid 10001 --shell /bin/false --create-home bucketows \
    && mkdir -p /tmp/bucketows-web \
    && chown 10001:10001 /tmp/bucketows-web

COPY --from=builder --chown=10001:10001 /app/frontend/.next/standalone ./
COPY --from=builder --chown=10001:10001 /app/frontend/.next/static ./.next/static
COPY --from=builder --chown=10001:10001 /app/frontend/public ./public
COPY --from=builder --chown=10001:10001 /app/frontend/start-server.js ./start-server.js

USER 10001:10001
EXPOSE 3010

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD node -e "const port = process.env.PORT || process.env.WEB_PORT || '3010'; fetch('http://127.0.0.1:' + port + '/').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "start-server.js"]
