# syntax=docker/dockerfile:1

# Arniko API server image. Builds from source, so a fresh clone works:
#   docker build -t arniko .
# No local dist/ and no .env file are needed.
#
# External scanner CLIs (semgrep, trivy, gitleaks, …) are deliberately not
# installed here. Arniko detects which ones exist at runtime, so add the ones
# you want by extending this image.

FROM node:22.20.0-alpine3.21 AS deps
WORKDIR /app
RUN npm install -g pnpm@12.11.2
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile --prod --ignore-scripts

FROM node:22.20.0-alpine3.21 AS build
WORKDIR /app
RUN npm install -g pnpm@12.11.2
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
COPY wasm ./wasm
# The build stage has no Rust toolchain, so the native VEX addon is skipped and the
# image ships the TypeScript engine only; /health says so. Rebuild with a Rust stage
# if a container needs the native signer.
COPY scripts/build-native.mjs ./scripts/build-native.mjs
RUN pnpm build

FROM node:22.20.0-alpine3.21 AS runtime
WORKDIR /app

# The reachability index is written outside any scanned tree, in a directory the
# runtime user owns. Left to its default it would be `<target>/.arniko`, which a
# read-only bind mount refuses — and a scan of a mounted repository is the normal
# shape for a container. A failed index is reported as a failed analysis, never
# as a reachable tree.
ENV NODE_ENV=production \
    ARNIKO_PORT=3010 \
    ARNIKO_GRAPH_INDEX=/var/lib/arniko/graph

RUN addgroup -S arniko \
    && adduser -S -G arniko arniko \
    && mkdir -p /var/lib/arniko/graph \
    && chown -R arniko:arniko /var/lib/arniko

COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY scripts/init-database.mjs ./scripts/init-database.mjs
COPY src/db/schema.sql ./src/db/schema.sql
COPY drizzle ./drizzle
COPY wasm ./wasm
# The contract schema is read at runtime by the validator: every scan format
# validates its document before emitting, so the image without it cannot scan.
COPY schema ./schema
# The first-party rule pack is the default rule source and resolves from disk, so
# an air-gapped image must carry it: without it every scan skips opengrep with
# "rules not found", which reads as a scanner that ran and found nothing.
COPY rules ./rules
# The bundled advisory snapshot is the default dependency database: without it
# the image has no advisory data and every dependency scan reports incomplete
# coverage. The licence and notice travel with it because the snapshot
# redistributes the OSV feeds.
COPY data/advisories ./data/advisories
COPY DATA-LICENCE.md ./DATA-LICENCE.md
COPY NOTICE ./NOTICE

USER arniko
EXPOSE 3010

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:'+(process.env.ARNIKO_PORT||3010)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# -e so a failed schema check aborts startup: the restart policy retries, and
# the container never reports healthy on a database it cannot use.
CMD ["sh", "-ec", "if [ -n \"$ARNIKO_DATABASE_URL\" ]; then node scripts/init-database.mjs; fi; exec node dist/server.js"]
