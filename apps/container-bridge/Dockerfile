# Hardened scale-to-zero Cloudflare Container image for Phishing Support browser & origin-probe bridge.
FROM oven/bun:1.2-slim AS base

RUN groupadd --system bridge && useradd --system --gid bridge --create-home bridge

WORKDIR /app

COPY package.json bun.lock ./
COPY packages/shared/package.json packages/shared/
COPY packages/db/package.json packages/db/
COPY packages/core/package.json packages/core/
COPY apps/container-bridge/package.json apps/container-bridge/

RUN bun install --frozen-lockfile --ignore-scripts

COPY packages/shared packages/shared
COPY packages/db packages/db
COPY packages/core packages/core
COPY apps/container-bridge apps/container-bridge

ENV NODE_ENV=production \
    PORT=8080 \
    BRIDGE_AUTOSTART=1 \
    BROWSER_BACKEND=fabric \
    SLEEP_AFTER=10m

USER bridge

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bun -e 'const r = await fetch("http://127.0.0.1:8080/healthz"); if (!r.ok) process.exit(1);'

CMD ["bun", "run", "apps/container-bridge/src/server.ts"]
