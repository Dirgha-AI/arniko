#!/usr/bin/env bash
# Refresh the vulnerability databases the testbed scans against, in place.
#
# The image bakes trivy and grype databases at a recorded date. Data goes stale,
# so the same layout lives in a volume when you need fresh data:
#
#   docker volume create arniko-testbed-db
#   docker run --rm -v arniko-testbed-db:/var/lib/arniko/db arniko-testbed:local \
#     scripts/testbed-refresh-dbs.sh
#
# `scripts/e2e.sh --refresh-dbs` does exactly that, then runs the suite against
# the refreshed volume. Every run rewrites the manifest beside the databases in
# the volume, so the dates the suite reads always describe the data present.
#
# OWASP Dependency Check's NVD data needs an NVD API key (the NVD throttles
# unkeyed clients to the point of being unusable). Set NVD_API_KEY to refresh
# it; without the key this script reports that it skipped that dataset.

set -euo pipefail

TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-/var/lib/arniko/db/trivy}"
GRYPE_DB_CACHE_DIR="${GRYPE_DB_CACHE_DIR:-/var/lib/arniko/db/grype}"
DC_DATA_DIRECTORY="${DC_DATA_DIRECTORY:-/var/lib/arniko/db/dependency-check}"
# The manifest sits beside the databases, inside the volume, so the dates it
# writes survive the container that refreshed them and the suite reads them. A
# separate variable on purpose: the image sets ARNIKO_TESTBED_MANIFEST to its own
# baked copy, and a refresh must not write there.
REFRESH_MANIFEST="${ARNIKO_TESTBED_REFRESH_MANIFEST:-/var/lib/arniko/db/testbed.json}"
export TRIVY_CACHE_DIR GRYPE_DB_CACHE_DIR

mkdir -p "$TRIVY_CACHE_DIR" "$GRYPE_DB_CACHE_DIR" "$DC_DATA_DIRECTORY"

echo "refreshing the trivy vulnerability database into $TRIVY_CACHE_DIR"
# The image sets TRIVY_SKIP_DB_UPDATE=true so scans stay offline; trivy refuses
# --download-db-only alongside it, and this is the one command that should
# reach the network, so the skip is turned off for it alone.
TRIVY_SKIP_DB_UPDATE=false TRIVY_SKIP_JAVA_DB_UPDATE=false \
  trivy filesystem --download-db-only --cache-dir "$TRIVY_CACHE_DIR"

echo "refreshing the grype vulnerability database into $GRYPE_DB_CACHE_DIR"
GRYPE_DB_AUTO_UPDATE=false grype db update

if [ -n "${NVD_API_KEY:-}" ]; then
  echo "refreshing OWASP Dependency Check NVD data into $DC_DATA_DIRECTORY"
  dependency-check --update-only --data "$DC_DATA_DIRECTORY" --nvdApiKey "$NVD_API_KEY"
else
  echo "NVD_API_KEY is not set: keeping the OWASP Dependency Check NVD data as it is" >&2
fi

echo "rewriting $REFRESH_MANIFEST"
node scripts/testbed-manifest.mjs --out "$REFRESH_MANIFEST"
