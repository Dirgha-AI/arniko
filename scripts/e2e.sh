#!/usr/bin/env bash
#
# One entry point for the end-to-end suite: build the testbed image, start the
# stack, run tests/e2e inside the image, prove a finding with `arniko verify`,
# tear down, and exit non-zero on any failure.
#
# CI calls this. A laptop calls this. There is no second path.
#
#   ./scripts/e2e.sh                       build, run the whole suite
#   ./scripts/e2e.sh --no-build            reuse the image already on the machine
#   ./scripts/e2e.sh --refresh-dbs         refresh the vulnerability databases first
#   ./scripts/e2e.sh --keep                leave the stack running (debugging)
#   ./scripts/e2e.sh --no-verify           skip the docker-sandbox proof
#   ./scripts/e2e.sh --benchmark           score the corpus after the suite, and
#                                          write benchmark/results.json and
#                                          docs/benchmark-report.md
#   ./scripts/e2e.sh --benchmark-baseline  also fail when a case the baseline
#                                          caught is not caught now
#   ./scripts/e2e.sh --slim                build without the model-backed scanners
#                                          and without the baked databases (smaller,
#                                          some cases report themselves skipped)
#   ./scripts/e2e.sh -- tools-e2e          extra args go to vitest
#
# CI does not build here: it builds with docker/build-push-action so the Actions
# cache backend gets the builder and the runtime token it needs, then runs this
# script with --no-build.
#
# Requires docker with the compose plugin. The image is arniko-testbed:local; set
# ARNIKO_TESTBED_IMAGE to build under another tag.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSIONS_FILE="$ROOT/docker/testbed/versions.env"
COMPOSE_FILE="$ROOT/docker-compose.testbed.yml"
IMAGE="${ARNIKO_TESTBED_IMAGE:-arniko-testbed:local}"
DB_VOLUME="arniko-testbed-db"

BUILD=1
BENCHMARK=0
BENCHMARK_BASELINE=0
REFRESH=0
KEEP=0
VERIFY=1
SLIM=0
VITEST_ARGS=()

usage() {
  sed -n '2,31p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) BUILD=0 ;;
    --refresh-dbs) REFRESH=1 ;;
    --keep) KEEP=1 ;;
    --no-verify) VERIFY=0 ;;
    --slim) SLIM=1 ;;
    --benchmark) BENCHMARK=1 ;;
    --benchmark-baseline) BENCHMARK=1; BENCHMARK_BASELINE=1 ;;
    --image) IMAGE="${2:?--image needs a tag}"; shift ;;
    -h | --help) usage; exit 0 ;;
    --) shift; VITEST_ARGS=("$@"); break ;;
    *) VITEST_ARGS+=("$1") ;;
  esac
  shift
done

compose() { docker compose -f "$COMPOSE_FILE" "$@"; }

# The compose file reads the tag from the environment, so a custom --image is the
# image compose runs and not just the one that was built.
export ARNIKO_TESTBED_IMAGE="$IMAGE"

cleanup() {
  local status=$?
  if [ "$KEEP" -eq 0 ]; then
    compose down --remove-orphans >/dev/null 2>&1 || true
  else
    echo "stack left running: docker compose -f $COMPOSE_FILE ps"
  fi
  exit "$status"
}
trap cleanup EXIT

if ! command -v docker >/dev/null 2>&1; then
  echo "e2e: docker is not installed, and the suite runs inside the testbed image" >&2
  exit 127
fi

echo "== pinned toolchain ($VERSIONS_FILE)"
grep -E '^[A-Z0-9_]+_VERSION=' "$VERSIONS_FILE" | sed 's/^/   /'

if [ "$BUILD" -eq 1 ]; then
  echo "== building $IMAGE"
  started=$(date +%s)
  if [ "$SLIM" -eq 1 ]; then
    docker build -f "$ROOT/Dockerfile.testbed" -t "$IMAGE" \
      --build-arg WITH_LLM_SCANNERS=0 --build-arg WITH_DATABASES=0 "$ROOT"
  else
    docker build -f "$ROOT/Dockerfile.testbed" -t "$IMAGE" "$ROOT"
  fi
  finished=$(date +%s)
  BUILD_SECONDS=$((finished - started))
else
  BUILD_SECONDS=""
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "e2e: --no-build was given and $IMAGE is not on this machine" >&2
    exit 1
  fi
fi

IMAGE_BYTES=$(docker image inspect "$IMAGE" --format '{{.Size}}')
IMAGE_SIZE=$(awk -v bytes="$IMAGE_BYTES" 'BEGIN { printf "%.2f GB", bytes / 1000000000 }')
echo "== image $IMAGE is $IMAGE_SIZE"
if [ -n "$BUILD_SECONDS" ]; then echo "== build took ${BUILD_SECONDS}s"; fi

docker volume create "$DB_VOLUME" >/dev/null

if [ "$REFRESH" -eq 1 ]; then
  echo "== refreshing the baked vulnerability databases in $DB_VOLUME"
  docker run --rm --user root -e HOME=/tmp -v "$DB_VOLUME:/var/lib/arniko/db" \
    --entrypoint /app/scripts/testbed-refresh-dbs.sh "$IMAGE"
fi

echo "== starting the stack"
compose up -d --wait arniko postgres

echo "== manifest inside the image"
docker run --rm --entrypoint sh "$IMAGE" -c \
  'node -e "const m=require(process.env.ARNIKO_TESTBED_MANIFEST); console.log(JSON.stringify({built_at:m.built_at,databases:Object.fromEntries(Object.entries(m.databases).map(([k,v])=>[k,v.updated_at]))},null,2))"'

status=0
echo "== e2e suite in the testbed image"
if ! compose --profile e2e run --rm -T e2e "${VITEST_ARGS[@]}" </dev/null; then
  status=1
fi

if [ "$VERIFY" -eq 1 ] && [ "$status" -eq 0 ]; then
  # `arniko verify` runs its generated check in a container, which needs the
  # docker daemon and paths the daemon can see. That is the host checkout, not
  # the image, so this step runs the same image with the checkout mounted at the
  # same absolute path the daemon resolves.
  if [ ! -d "$ROOT/node_modules" ]; then
    echo "== installing the host dependencies verify needs"
    (cd "$ROOT" && pnpm install --frozen-lockfile)
  fi
  if [ ! -d "$ROOT/dist" ]; then
    (cd "$ROOT" && ARNIKO_SKIP_NATIVE_BUILD=1 pnpm build)
  fi
  echo "== proving the planted command injection with arniko verify"
  if ! compose --profile verify run --rm -T verify </dev/null; then
    status=1
  fi
fi

if [ "$status" -eq 0 ] && [ "$BENCHMARK" -eq 1 ]; then
  echo "== scoring the benchmark corpus"
  # The service writes into a directory this process owns, and the results are
  # copied into the checkout here: the profile runs as root for the database
  # volume, and a root-owned report in the checkout would block the next host
  # run from writing it.
  benchmark_out="$(mktemp -d)"
  export ARNIKO_BENCHMARK_OUT="$benchmark_out"
  benchmark=(--jobs 3 --output "$benchmark_out/results.json" --report "$benchmark_out/benchmark-report.md")
  if [ "$BENCHMARK_BASELINE" -eq 1 ]; then
    benchmark+=(--baseline benchmark/baseline.json)
  fi
  # Copied out before the exit status is read: a run that fails the baseline gate
  # is exactly the run whose per-case detail someone needs, and the temp directory
  # does not survive.
  if ! compose --profile benchmark run --rm -T benchmark "${benchmark[@]}" </dev/null; then
    status=1
  fi
  if [ -f "$benchmark_out/results.json" ]; then
    cp "$benchmark_out/results.json" benchmark/results.json
    cp "$benchmark_out/benchmark-report.md" docs/benchmark-report.md
    echo "== benchmark written to benchmark/results.json and docs/benchmark-report.md"
  fi
  rm -rf "$benchmark_out"
fi

if [ "$status" -ne 0 ]; then
  echo "== e2e failed" >&2
  exit "$status"
fi

echo "== e2e passed"
