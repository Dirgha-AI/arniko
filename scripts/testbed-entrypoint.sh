#!/bin/sh
# Container entrypoint for the testbed image: prepare the database when one is
# configured, then serve Arniko. The suite overrides this with
# `--profile e2e run --rm e2e` (see docker-compose.testbed.yml).
set -eu

if [ -n "${ARNIKO_DATABASE_URL:-}" ]; then
  node /app/scripts/init-database.mjs
fi

exec node /app/dist/cli.js dashboard --port "${ARNIKO_PORT:-3010}"
