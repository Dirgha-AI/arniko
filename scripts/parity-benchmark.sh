#!/usr/bin/env bash
# One command that reproduces the parity benchmark.
#
# It runs the pinned corpus through the configured scanners, writes the raw
# per-tool artifacts and the Markdown/JSON scorecard under benchmark/parity/out,
# and exits 1 when a planted issue was missed (a false clean). Arguments are
# passed through: --corpus, --out, --quiet, --write-manifest.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec pnpm exec tsx src/benchmark/parity/cli.ts "$@"
