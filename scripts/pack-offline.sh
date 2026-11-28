#!/usr/bin/env bash
#
# Build the artifact that actually installs with no network: the CLI with its whole
# production dependency tree resolved into the bundle. The npm tarball next to it is
# the package alone, which needs a registry or a warm cache, and saying otherwise is
# how a release acquires a claim nobody tested.
#
#   ./scripts/pack-offline.sh [outdir]      default: ./release-offline
#
# The bundle unpacks to a directory with dist/, rules/, schema/, wasm/, drizzle/ and
# node_modules/; `node dist/cli.js --version` runs from it with nothing installed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/release-offline}"
VERSION="$(node -p "require('$ROOT/package.json').version" 2>/dev/null || grep -m1 '"version"' "$ROOT/package.json" | cut -d'"' -f4)"

BUILD="$(mktemp -d "${TMPDIR:-/tmp}/arniko-offline.XXXXXX")"
trap 'rm -rf "$BUILD"' EXIT

cd "$ROOT"
echo "== install and build"
pnpm install --frozen-lockfile >/dev/null
pnpm build >/dev/null

echo "== resolve the production dependency tree"
pnpm --filter "@dirgha/arniko" deploy --prod "$BUILD/bundle" >/dev/null

echo "== pack"
mkdir -p "$OUT"
tar -czf "$OUT/arniko-$VERSION-offline.tar.gz" -C "$BUILD/bundle" .

echo "== prove it runs with no network, out of the archive alone"
mkdir -p "$BUILD/unpacked"
tar -xzf "$OUT/arniko-$VERSION-offline.tar.gz" -C "$BUILD/unpacked"
docker run --rm --network none -v "$BUILD/unpacked:/app" -w /app \
  node:22.20.0-alpine3.21 node dist/cli.js --version

echo "== $OUT/arniko-$VERSION-offline.tar.gz"
ls -l "$OUT/arniko-$VERSION-offline.tar.gz"
