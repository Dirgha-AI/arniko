---
title: Deployment
sidebar_position: 1
---

# Deployment

There are two ways to run Arniko. The CLI is a single command in a pipeline. The
API is a container with Postgres behind it. Both use the same engine and the same
document.

<div className="limits">

**What is not included.** One API process serves scans. There is no leader
election, no shared queue and no replica coordination, so the deployment is
single-node. Nothing is published at a hosted address, and the licence gate that
would govern a hosted service has no service to govern yet.

</div>

## The CLI

```bash
arniko scan --target ./src --tools opengrep,trufflehog --format sarif -o out.sarif
```

The CLI needs Node 20 or newer and nothing else. It writes results to stdout or
to a file and never touches the database. Scanner binaries are optional, and each
missing one is reported rather than assumed absent-and-clean.

On Node 20, everything works except `arniko graph` and the reachability step of a
scan, because the graph store is `node:sqlite`.

## Docker

The image builds from a fresh clone with no local `dist/` and no `.env`.

```bash
docker build -t arniko .
docker run --rm -p 3010:3010 \
  -e ARNIKO_DATABASE_URL=postgres://user:pass@host:5432/arniko \
  -e ARNIKO_API_KEYS=replace-with-a-long-random-string \
  arniko
```

Three things about the image are deliberate.

- **It installs no scanner binaries.** Arniko detects what exists at runtime, so
  a scan inside the container reports every CLI adapter as `skipped`. Extend the
  image with the ones you intend to use.
- **It ships the TypeScript engine only.** The build stage has no Rust toolchain,
  so the native VEX addon is skipped and `/health` says so. Add a Rust stage if a
  container needs the native signer.
- **The contract schema is in the image.** Every format validates its document
  before emitting, so an image without `schema/` cannot scan.

The healthcheck calls `/health` and fails the container when it answers 503.

`docker-compose.yml` runs Arniko beside Postgres 15 with a named volume. The
compose file exists for a local trial, not for production: it sets a default
database password and does not terminate TLS.

## The database

Scans persist to Postgres when `ARNIKO_DATABASE_URL` is set. Without it the API
holds scans in memory and the identity tables are unavailable, which is a
development configuration.

`scripts/init-database.mjs` applies the migrations in `drizzle/` and records each
one, so running it on every container start is safe. After migrating, it checks
every column the code reads or writes and exits non-zero on a missing one. A
container that cannot use its database does not start, rather than answering
`/health` while every database route fails.

`src/db/schema.sql` is generated from the migrations by
`scripts/sync-schema-sql.mjs`, and `tests/db-migrations.test.ts` fails if the two
drift apart.

Startup order in the container is: migrate, verify, then serve. `NODE_ENV` is
`production` in the image, so a deployment with no credential refuses to start
instead of serving anonymously.

## What to check after deploying

| Check | Expectation |
|---|---|
| `GET /health` | 200, with `engine`, `scanners` and `queue` populated |
| `GET /ready` | 200 while accepting traffic, 503 while draining |
| `GET /metrics` | 200, or 401 when `ARNIKO_API_KEYS` is set and no token was sent |
| `arniko scan` in the container | Every CLI adapter reported `skipped`, none reported clean |

A `queue` with `scanners_running` above zero and `scans_active` at the
concurrency limit is a busy server. A `scanners_running` that stays put while
nothing completes is a stuck scan, and the per-scanner duration in the scan
result names which one.

## Shutdown

`SIGTERM` stops accepting new scans, drains the ones running within
`ARNIKO_SHUTDOWN_TIMEOUT_MS`, closes the connection pool and exits. For the whole
drain `/ready` answers 503, so a load balancer stops sending work before the
process stops taking it.
