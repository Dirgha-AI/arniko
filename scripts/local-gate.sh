#!/usr/bin/env bash
#
# The merge gate: every check .github/workflows/ci-heavy.yml runs, on this machine, and
# the verdict posted to the local forge as a commit status. A pull request that
# does not carry a success from this context cannot be merged — see
# docs/local-forge.md.
#
#   ./scripts/local-gate.sh                 the merge gate: everything below
#   ./scripts/local-gate.sh --fast          install, lint, typechecks, build, test
#   ./scripts/local-gate.sh --no-docker     everything except the image and its health check
#   ./scripts/local-gate.sh --testbed       also build the testbed and run ./scripts/e2e.sh
#   ./scripts/local-gate.sh --matrix         also run the node 22 and 24 legs through nvm
#   ./scripts/local-gate.sh --calibration   also fetch the two binaries the cost-model
#                                          calibration test measures
#
#   --sha <sha>      post the status on this commit (default: HEAD)
#   --context <c>    the status context (default: local-gate)
#   --report <file>  also write the summary table to a file
#   --json <file>    also write the verdict as a document the gate queue reads:
#                    one entry per check with its status, time and, on a failure,
#                    the last lines that check wrote. A check that did not run is
#                    `not_run` with the reason, never a pass.
#   --no-post        run the checks and print the table without touching the forge
#   --allow-dirty    post a verdict for a tree with uncommitted changes anyway
#
# Env: ARNIKO_FORGEJO_URL (default http://127.0.0.1:3030),
#      ARNIKO_FORGEJO_REPO (default arniko/arniko-v5),
#      ARNIKO_FORGEJO_TOKEN, or the token file written by the forge setup.
#
# Every check that does not run is a SKIP row with the reason in it. There is no
# silent pass: a failed post is a failed gate, because a merge the forge cannot
# see a verdict for is a merge nobody checked.
#
# Exit codes: 0 every check that ran passed and the status posted,
#             1 a check failed or the status did not post, 130 interrupted.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAST=0
DOCKER=1
TESTBED=0
MATRIX=0
CALIBRATION=0
POST=1
ALLOW_DIRTY=0
SHA=""
CONTEXT="local-gate"
REPORT=""
JSON_OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --fast) FAST=1; DOCKER=0 ;;
    --no-docker) DOCKER=0 ;;
    --docker) DOCKER=1 ;;
    --testbed) TESTBED=1 ;;
    --matrix) MATRIX=1 ;;
    --calibration) CALIBRATION=1 ;;
    --sha) SHA="${2:?--sha needs a commit}"; shift ;;
    --context) CONTEXT="${2:?--context needs a value}"; shift ;;
    --report) REPORT="${2:?--report needs a path}"; shift ;;
    --json) JSON_OUT="${2:?--json needs a path}"; shift ;;
    --no-post) POST=0 ;;
    --allow-dirty) ALLOW_DIRTY=1 ;;
    -h | --help) sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "local-gate: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

FORGE_URL="${ARNIKO_FORGEJO_URL:-http://127.0.0.1:3030}"
FORGE_REPO="${ARNIKO_FORGEJO_REPO:-arniko/arniko-v5}"
TOKEN="${ARNIKO_FORGEJO_TOKEN:-}"
if [ -z "$TOKEN" ] && [ -r "$HOME/.capy/work/forgejo/token" ]; then
  TOKEN="$(tr -d '\n' <"$HOME/.capy/work/forgejo/token")"
fi
[ -n "$SHA" ] || SHA="$(git rev-parse HEAD 2>/dev/null)"

# nvm, for the optional node matrix. Absent on a machine that never had it, which
# the matrix reports as a named skip rather than pretending the legs ran.
NVM_SH="${NVM_DIR:-/usr/local/share/nvm}/nvm.sh"
[ -s "$NVM_SH" ] || NVM_SH="$HOME/.nvm/nvm.sh"
[ -s "$NVM_SH" ] || NVM_SH=""
WORK="$(mktemp -d "${TMPDIR:-/tmp}/arniko-gate.XXXXXX")"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [ -t 1 ]; then BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; OFF=$'\033[0m'
else BOLD=''; DIM=''; RED=''; GREEN=''; YELLOW=''; OFF=''; fi

NAMES=(); STATUSES=(); TAKEN=(); NOTES=(); LOGS=()
FAILED=0; SKIPPED=0
STEP_NO=0
FINISHED=0
VERDICT_POSTED=0
DIAG_DIR=""

record() { NAMES+=("$1"); STATUSES+=("$2"); TAKEN+=("$3"); NOTES+=("$4"); LOGS+=("${5:-}"); }

# A run that is interrupted before its verdict must not leave `pending` standing:
# protection would block the merge either way, but a reader cannot tell "still
# running" from "died halfway", so an interruption posts failure and says so.
on_exit() {
  local rc=$?
  if [ "$POST" -eq 1 ] && [ "$FINISHED" -eq 0 ]; then
    post_status failure "the gate was interrupted before it reached a verdict" || true
    printf '\n%sthe gate did not finish; a failure was posted for %s so an interruption cannot read as a pass%s\n' \
      "$RED" "$(git rev-parse --short "$SHA" 2>/dev/null || echo "$SHA")" "$OFF"
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

duration() {
  local s="$1"
  if [ "$s" -ge 60 ]; then printf '%dm%02ds' $((s / 60)) $((s % 60)); else printf '%ds' "$s"; fi
}

info() { printf '   %s\n' "$*"; }
fail_line() { printf '%s-- FAIL%s %s\n' "$RED" "$OFF" "$*"; }

post_status() {
  local state="$1" description="$2" target="${3:-}"
  if [ -z "$SHA" ]; then info "no commit to post to"; return 1; fi
  if ! command -v curl >/dev/null 2>&1; then info "curl is not on PATH"; return 1; fi
  local body
  body=$(node -e 'process.stdout.write(JSON.stringify({context:process.argv[1],state:process.argv[2],description:process.argv[3],target_url:process.argv[4]}))' \
    "$CONTEXT" "$state" "${description:0:140}" "${target:-$FORGE_URL/$FORGE_REPO/commit/$SHA}")
  curl -fsS -o /dev/null -w '%{http_code}' --max-time 30 \
    -H "Authorization: token $TOKEN" -H 'Content-Type: application/json' -X POST \
    "$FORGE_URL/api/v1/repos/$FORGE_REPO/statuses/$SHA" -d "$body" 2>"$WORK/post.err" | grep -q '^2' || {
    info "posting the status failed: $(tr -d '\n' <"$WORK/post.err")"
    return 1
  }
}

# run_step <name> <note> <command...>
#
# Output goes to a per-step log so a FAIL row can carry the reason rather than the
# step's own description, and so the log survives for a reader after the table.
run_step() {
  local name="$1" note="$2"
  shift 2
  printf '\n%s== %s%s\n' "$BOLD" "$name" "$OFF"
  [ -n "$note" ] && info "$note"
  STEP_NO=$((STEP_NO + 1))
  local log="$WORK/step-$(printf '%02d' "$STEP_NO").log"
  local start end took status rc
  start=$(date +%s)
  if "$@" >"$log" 2>&1; then status=PASS; rc=0; else rc=$?; status=FAIL; FAILED=$((FAILED + 1)); fi
  cat "$log"
  end=$(date +%s); took=$((end - start))
  if [ "$status" = FAIL ]; then
    # The reason, not the description: the last lines the command wrote are what a
    # reader needs, and they are printed here as well as recorded in the table.
    note="$(grep -v '^[[:space:]]*$' "$log" | tail -n 3 | tr '\n' ' ' | cut -c1-180)"
    [ -n "$note" ] || note="exit $rc with no output"
  fi
  record "$name" "$status" "$took" "$note" "$log"
  case "$status" in
    PASS) printf '%s-- PASS%s %s (%s)\n' "$GREEN" "$OFF" "$name" "$(duration "$took")" ;;
    FAIL) fail_line "$name failed ($(duration "$took")): $note" ;;
  esac
  return 0
}

# run_step_skip_126 <name> <note> <skip reason> <command...>
#
# The one case where a command cannot run at all on this machine: a node version
# nvm does not have and cannot install. Anything else that exits 126 is a FAIL,
# because 126 is also what a check returns when its own binary cannot execute.
run_step_skip_126() {
  local name="$1" note="$2" reason="$3"
  shift 3
  printf '\n%s== %s%s\n' "$BOLD" "$name" "$OFF"
  [ -n "$note" ] && info "$note"
  STEP_NO=$((STEP_NO + 1))
  local log="$WORK/step-$(printf '%02d' "$STEP_NO").log"
  local start end took rc
  start=$(date +%s)
  # The status is captured from the command itself, not from the `if` above it: a
  # failed condition with no else leaves `$?` at 0 and would turn every 126 into a
  # path that never runs.
  "$@" >"$log" 2>&1
  rc=$?
  cat "$log"
  end=$(date +%s); took=$((end - start))

  if [ "$rc" -eq 0 ]; then
    record "$name" PASS "$took" "$note" "$log"
    printf '%s-- PASS%s %s (%s)\n' "$GREEN" "$OFF" "$name" "$(duration "$took")"
    return 0
  fi
  if [ "$rc" -eq 126 ]; then
    printf '%s-- SKIP%s %s: %s\n' "$YELLOW" "$OFF" "$name" "$reason"
    record "$name" SKIP 0 "$reason"
    SKIPPED=$((SKIPPED + 1))
    return 0
  fi
  FAILED=$((FAILED + 1))
  local failure
  failure="$(grep -v '^[[:space:]]*$' "$log" | tail -n 3 | tr '\n' ' ' | cut -c1-180)"
  [ -n "$failure" ] || failure="exit $rc with no output"
  record "$name" FAIL "$took" "$failure" "$log"
  fail_line "$name failed ($(duration "$took")): $failure"
  return 0
}

skip_step() {
  local name="$1" reason="$2"
  printf '\n%s== %s%s\n%s-- SKIP%s %s\n' "$BOLD" "$name" "$OFF" "$YELLOW" "$OFF" "$reason"
  record "$name" SKIP 0 "$reason"
  SKIPPED=$((SKIPPED + 1))
}

# The gate is shell, so a definition lost in an edit is silent: a call to a
# function that is not there prints to stderr and the run carries on with one
# fewer row, which is the exact failure this script exists to prevent. So it says
# so itself before the first check.
for required in record skip_step run_step run_step_skip_126 post_status; do
  if ! declare -F "$required" >/dev/null 2>&1; then
    printf 'local-gate: %s is not defined; the table would be short a row. Fix the script.\n' "$required" >&2
    exit 2
  fi
done

# ---------------------------------------------------------------- the checks

# ci-heavy.yml's node job sets ARNIKO_SKIP_NATIVE_BUILD=1 so the product half of the
# contract is exercised with the engine absent. The flag is set on these steps and
# nowhere else: the native step below must build the addon, and a flag exported for
# the whole script would make it certify an artefact it never produced.
ri() { ARNIKO_SKIP_NATIVE_BUILD=1 pnpm install --frozen-lockfile --prefer-offline; }

step_lint() { ARNIKO_SKIP_NATIVE_BUILD=1 pnpm lint; }
step_typecheck() { ARNIKO_SKIP_NATIVE_BUILD=1 pnpm typecheck; }
step_typecheck_tests() { ARNIKO_SKIP_NATIVE_BUILD=1 pnpm typecheck:tests; }
# A build that leaves yesterday's output in place lets the suite assert against a
# dist/ the tree no longer produces: tsc does not delete a compiled file whose
# source is gone, and tests/cli.test.ts spawns dist/cli.js. So the tree is built
# from an empty dist every run.
# The build starts from nothing, and removes any addon an earlier tree left behind:
# tsc does not delete a compiled file whose source is gone, and a stale
# native/*.node would let the native step certify somebody else's build.
step_build() { rm -rf dist && rm -f native/*.node && ARNIKO_SKIP_NATIVE_BUILD=1 pnpm build; }
step_test() { ARNIKO_SKIP_NATIVE_BUILD=1 pnpm test; }

rust_tests() {
  command -v cargo >/dev/null 2>&1 || { info "cargo is not on PATH"; return 1; }
  cargo test --workspace --locked
}

# The CI native job, in two parts: the addon must land where the loader looks,
# and the suite must run with it loaded, requiring it so a skipped VEX test is a
# failure rather than a quiet pass.
native_addon() {
  command -v cargo >/dev/null 2>&1 || { info "cargo is not on PATH, so the addon cannot be built"; return 1; }
  rm -f native/*.node
  pnpm build || return 1
  local addon="native/arniko-vex.linux-x64-gnu.node"
  if [ ! -f "$addon" ]; then
    info "the addon is not at $addon; the loader would report the engine unavailable"
    ls -l native/ 2>/dev/null
    return 1
  fi
  ls -l "$addon"
}

native_vex_suite() {
  local report="$WORK/vitest-report.json"
  ARNIKO_REQUIRE_VEX_NATIVE=1 pnpm exec vitest run --reporter=json --outputFile="$report" || return 1
  cat >"$WORK/vex-check.cjs" <<'VEX_CHECK'
const report = require(process.argv[2]);
if (report.numFailedTests !== 0) throw new Error("a test failed with the native engine loaded");
const vexFiles = report.testResults.filter((file) => /\/tests\/vex-(native|absence|health)\.test\.ts$/.test(file.name));
if (vexFiles.length !== 3) throw new Error(`expected the 3 VEX test files, found ${vexFiles.length}`);
const vexTests = vexFiles.flatMap((file) => file.assertionResults);
const notPassed = vexTests.filter((test) => test.status !== "passed");
if (notPassed.length > 0) throw new Error(`VEX tests did not pass: ${notPassed.map((t) => `${t.title} (${t.status})`).join("; ")}`);
if (vexTests.length < 16) throw new Error(`only ${vexTests.length} VEX tests ran, expected 16`);
console.log(`VEX tests: ${vexTests.length} passed, 0 skipped`);
VEX_CHECK
  node "$WORK/vex-check.cjs" "$report"
}

native_binding() {
  native_addon || return 1
  native_vex_suite
}

# 126 is reserved for "nvm has no such node and could not install one", which is
# the only reason a leg cannot run here at all. Every other failure is a FAIL.
node_leg() {
  local version="$1" bin
  if [ -z "${NVM_SH:-}" ] || [ ! -s "$NVM_SH" ]; then
    info "nvm is not available on this machine (looked for $NVM_SH), so node $version cannot be run"
    return 126
  fi
  # shellcheck disable=SC1090
  . "$NVM_SH" >/dev/null 2>&1
  if ! bin="$(nvm which "$version" 2>/dev/null)"; then
    info "node $version is not installed; nvm install $version"
    nvm install "$version" >/dev/null 2>&1 || true
    bin="$(nvm which "$version" 2>/dev/null)" || {
      info "nvm has no node $version and could not install one"
      return 126
    }
  fi
  PATH="$(dirname "$bin"):$PATH" bash -c 'set -e; pnpm install --frozen-lockfile --prefer-offline && pnpm lint && pnpm typecheck && pnpm typecheck:tests && ARNIKO_SKIP_NATIVE_BUILD=1 pnpm build && pnpm test'
}

docker_ready() {
  command -v docker >/dev/null 2>&1 || { info "docker is not on PATH"; return 1; }
  docker info >/dev/null 2>&1 || { info "the docker daemon is not reachable"; return 1; }
}

docker_build() {
  docker_ready || return 1
  docker build -t arniko:gate .
}

# ci-heavy.yml's health check: /health, a 401 without a credential, a 200 with one.
docker_health() {
  docker_ready || return 1
  docker rm -f arniko-gate >/dev/null 2>&1 || true
  if ! docker run -d --name arniko-gate -e ARNIKO_API_KEYS=ci-smoke-test-key -p 127.0.0.1:3010:3010 arniko:gate >/dev/null; then
    info "the container did not start"
    docker rm -f arniko-gate >/dev/null 2>&1 || true
    return 1
  fi
  local up=0
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 3 http://127.0.0.1:3010/health >/dev/null 2>&1; then up=1; break; fi
    sleep 2
  done
  if [ "$up" -eq 0 ]; then
    docker logs arniko-gate 2>&1 | tail -20
    docker rm -f arniko-gate >/dev/null 2>&1 || true
    info "/health never answered within 60s"
    return 1
  fi
  local code status=0
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:3010/api/arniko/scans/coverage)
  if [ "$code" = "401" ]; then
    info "unauthenticated request refused (401)"
  else
    info "expected 401 without a credential, got $code"
    status=1
  fi
  if curl -fsS --max-time 10 -H "Authorization: Bearer ci-smoke-test-key" \
    http://127.0.0.1:3010/api/arniko/scans/coverage >/dev/null; then
    info "authenticated request answered"
  else
    info "an authenticated request was refused"
    status=1
  fi
  docker rm -f arniko-gate >/dev/null 2>&1 || true
  return "$status"
}

# The two binaries the cost-model calibration test measures with. Downloaded best
# effort, and the row reports how many arrived: it never says "present" without
# them, because the test then reports itself skipped and the number it would have
# checked goes unmeasured.
GATE_CACHE="${ARNIKO_GATE_CACHE:-$HOME/.cache/arniko-gate}"
SCAN_BIN="$GATE_CACHE/scan-bin"

calibration_scanners() {
  mkdir -p "$SCAN_BIN" || return 1
  if [ ! -x "$SCAN_BIN/opengrep" ]; then
    if curl -fsSL --retry 2 --max-time 180 -o "$SCAN_BIN/opengrep" \
      "https://github.com/opengrep/opengrep/releases/download/v2.0.0/opengrep_linux_x86"; then chmod +x "$SCAN_BIN/opengrep"; fi
  fi
  if [ ! -x "$SCAN_BIN/betterleaks" ]; then
    if curl -fsSL --retry 2 --max-time 180 -o "$WORK/betterleaks.tgz" \
      "https://github.com/betterleaks/betterleaks/releases/download/v1.10.1/betterleaks_1.10.1_linux_x64.tar.gz"; then
      tar -xzf "$WORK/betterleaks.tgz" -C "$SCAN_BIN" betterleaks 2>/dev/null || true
    fi
  fi
  local ok=0
  [ -x "$SCAN_BIN/opengrep" ] && ok=$((ok + 1))
  [ -x "$SCAN_BIN/betterleaks" ] && ok=$((ok + 1))
  info "$ok of 2 calibration binaries in $SCAN_BIN"
  [ "$ok" -eq 2 ]
}

# ----------------------------------------------------------------- main run

printf '%sLocal merge gate%s  %s\n' "$BOLD" "$OFF" "$([ "$FAST" -eq 1 ] && echo '(fast: rust, native and docker skipped)' || echo '(every check)')"
printf '%stree%s  %s\n' "$DIM" "$OFF" "$ROOT"
printf '%shead%s  %s %s\n' "$DIM" "$OFF" "$(git rev-parse --short "$SHA" 2>/dev/null || echo '?')" "$(git log -1 --format=%s "$SHA" 2>/dev/null | cut -c1-72)"
printf '%sforge%s %s/%s context=%s post=%s\n' "$DIM" "$OFF" "$FORGE_URL" "$FORGE_REPO" "$CONTEXT" "$([ "$POST" -eq 1 ] && echo yes || echo no)"
printf '%stoolchain%s node %s | pnpm %s | cargo %s | docker %s\n' "$DIM" "$OFF" \
  "$(node -v 2>/dev/null || echo absent)" \
  "$(pnpm -v 2>/dev/null || echo absent)" \
  "$(cargo --version 2>/dev/null | cut -d' ' -f2 || echo absent)" \
  "$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo absent)"

# The verdict is about a commit, so the tree has to be that commit. A build
# artifact is ignored by git and not counted; an uncommitted edit is, because a
# success posted on $SHA from a tree that is not $SHA is a green tick nobody
# earned — the exact thing this gate exists to stop.
DIRTY="$(git status --porcelain 2>/dev/null)"
if [ -n "$DIRTY" ] && [ "$ALLOW_DIRTY" -eq 0 ]; then
  printf '\n%s== tree clean%s\n' "$BOLD" "$OFF"
  dirty_note="the tree has uncommitted changes, so a verdict on $SHA would describe something else: $(printf '%s' "$DIRTY" | head -3 | tr '\n' ' ')"
  fail_line "tree clean"
  info "$dirty_note"
  record "tree clean (nothing uncommitted)" FAIL 0 "$dirty_note"
  FAILED=$((FAILED + 1))
elif [ -n "$DIRTY" ]; then
  printf '\n%s== tree clean%s\n   --allow-dirty: the tree differs from %s, and the verdict will be posted anywhere\n' "$BOLD" "$OFF" "$(git rev-parse --short "$SHA" 2>/dev/null || echo "$SHA")"
fi

if [ "$POST" -eq 1 ]; then
  if post_status pending "the local gate is running"; then
    printf '\n%sstatus%s pending posted on %s\n' "$DIM" "$OFF" "$(git rev-parse --short "$SHA" 2>/dev/null || echo "$SHA")"
  else
    printf '\n%scould not post a pending status; the merge stays blocked until a verdict posts%s\n' "$YELLOW" "$OFF"
  fi
fi

run_step "install (pnpm install --frozen-lockfile)" "the lockfile must match package.json" ri
if [ "${STATUSES[-1]}" = FAIL ]; then
  for name in "lint (pnpm lint)" "typecheck (pnpm typecheck)" "typecheck:tests (pnpm typecheck:tests)" "build (pnpm build)" "test suite (pnpm test)"; do
    skip_step "$name" "not run: the install failed, so nothing else could"
  done
else
  run_step "lint (pnpm lint)" "biome" step_lint
  run_step "typecheck (pnpm typecheck)" "tsc --noEmit over src" step_typecheck
  run_step "typecheck:tests (pnpm typecheck:tests)" "tsc -p tsconfig.tests.json" step_typecheck_tests
  run_step "build (pnpm build)" "the workspace, without the addon: that is the native step" step_build
  run_step "test suite (pnpm test)" "the whole tests/ tree" step_test
fi

if [ "$FAST" -eq 1 ]; then
  skip_step "rust tests (cargo test --workspace --locked)" "--fast"
  skip_step "native binding (addon built, VEX suite required)" "--fast"
else
  run_step "rust tests (cargo test --workspace --locked)" "the workspace tests" rust_tests
  run_step "native binding (addon built, VEX suite required)" "pnpm build must leave native/*.node, then the suite runs with ARNIKO_REQUIRE_VEX_NATIVE=1 and no VEX test may skip" native_binding
fi

if [ "$DOCKER" -eq 0 ]; then
  skip_step "docker build (arniko:gate)" "--no-docker or --fast"
  skip_step "docker health check (/health, 401, 200)" "--no-docker or --fast"
else
  run_step "docker build (arniko:gate)" "the shipped Dockerfile, from the tree" docker_build
  run_step "docker health check (/health, 401, 200)" "the container served a request, refused one without a credential and answered one with it" docker_health
fi

if [ "$TESTBED" -eq 0 ]; then
  skip_step "testbed e2e (./scripts/e2e.sh)" "not requested: --testbed builds a 5-15 GB image and drives the real scanners (the testbed job in ci-heavy.yml)"
else
  run_step "testbed e2e (./scripts/e2e.sh)" "the full image and the suite in tests/e2e" ./scripts/e2e.sh
fi

if [ "$MATRIX" -eq 0 ]; then
  skip_step "node 22 and 24 matrix legs" "not requested: --matrix installs node 22 and 24 and runs the node job on each; this gate runs the machine's node $(node -v 2>/dev/null)"
else
  for version in 22 24; do
    run_step_skip_126 "node $version leg" "install, lint, both typechecks, build and test on node $version" \
      "nvm has no node $version on this machine and could not install one, so this leg did not run" node_leg "$version"
  done
fi

if [ "$CALIBRATION" -eq 0 ]; then
  skip_step "calibration scanners (opengrep 2.0.0, betterleaks 1.10.1)" "not requested: --calibration fetches them; without them the cost-model calibration test reports itself skipped"
else
  run_step "calibration scanners (opengrep 2.0.0, betterleaks 1.10.1)" "both must be present, or the calibration test measures nothing" calibration_scanners
fi

# ------------------------------------------------------------------- summary

name_width=6
for name in "${NAMES[@]}"; do [ "${#name}" -gt "$name_width" ] && name_width=${#name}; done
{
  printf '\n%s== Summary%s\n\n' "$BOLD" "$OFF"
  printf '%-*s  %-6s  %7s  %s\n' "$name_width" "CHECK" "STATUS" "TIME" "NOTE / WHY IT WAS SKIPPED"
  printf '%-*s  %-6s  %7s  %s\n' "$name_width" "$(printf '%*s' "$name_width" '' | tr ' ' '-')" "------" "-------" "--------------------------"
  for i in "${!NAMES[@]}"; do
    case "${STATUSES[$i]}" in
      PASS) colour="$GREEN" ;; FAIL) colour="$RED" ;; SKIP) colour="$YELLOW" ;; *) colour="" ;;
    esac
    printf '%-*s  %s%-6s%s  %7s  %s\n' "$name_width" "${NAMES[$i]}" "$colour" "${STATUSES[$i]}" "$OFF" \
      "$([ "${STATUSES[$i]}" = SKIP ] && echo '-' || duration "${TAKEN[$i]}")" "${NOTES[$i]}"
  done
} | tee "$WORK/summary.txt"
[ -n "$REPORT" ] && cp "$WORK/summary.txt" "$REPORT"

total=0
for took in "${TAKEN[@]}"; do total=$((total + took)); done
passed=$((${#NAMES[@]} - FAILED - SKIPPED))
printf '\n%s%d checks: %d passed, %d failed, %d skipped, %s total%s\n' "$BOLD" "${#NAMES[@]}" "$passed" "$FAILED" "$SKIPPED" "$(duration "$total")" "$OFF"

# ---------------------------------------------------------------- the verdict

if [ "$FAILED" -gt 0 ]; then
  verdict=failure
  line="FAILED: $FAILED check(s) failed"
  printf '%sGATE: FAILED%s — %d check(s) failed. This tree does not merge.\n' "$RED" "$OFF" "$FAILED"
elif [ "$SKIPPED" -gt 0 ]; then
  verdict=success
  line="passed with $SKIPPED skipped: $(for i in "${!NAMES[@]}"; do [ "${STATUSES[$i]}" = SKIP ] && printf '%s; ' "${NAMES[$i]}"; done)"
  printf '%sGATE: PASSED WITH SKIPS%s — %d check(s) did not run; the table says which and why.\n' "$YELLOW" "$OFF" "$SKIPPED"
else
  verdict=success
  line="every check passed"
  printf '%sGATE: PASSED%s — every check ran and passed.\n' "$GREEN" "$OFF"
fi

rc=0
[ "$verdict" = failure ] && rc=1
FINISHED=1

if [ "$POST" -eq 1 ]; then
  if post_status "$verdict" "$line"; then
    VERDICT_POSTED=1
    printf '%sstatus%s %s posted on %s as "%s"\n' "$DIM" "$OFF" "$verdict" "$(git rev-parse --short "$SHA" 2>/dev/null || echo "$SHA")" "$CONTEXT"
  else
    printf '%sstatus%s the verdict did not post; the forge still sees this commit as unverified, which blocks the merge\n' "$RED" "$OFF"
    rc=1
  fi
else
  printf '%sstatus%s not posted (--no-post)\n' "$DIM" "$OFF"
fi

# The same facts the table printed, for a machine to read. The queue waits on this
# document instead of re-deriving a verdict from the table's text: a check that did
# not run is `not_run` with its reason here, and a reader that only knows "success"
# cannot promote it to a pass. Every field the table showed is in it, the failing
# check's own output included, so a verdict travels without the machine that made it.
#
# Fields travel as NUL-terminated strings, because a failure note is a check's own
# output and no shell quoting survives that intact.
if [ -n "$JSON_OUT" ]; then
  : >"$WORK/checks.nul"
  for i in "${!NAMES[@]}"; do
    printf '%s\0%s\0%s\0%s\0%s\0' \
      "${STATUSES[$i]}" "${TAKEN[$i]}" "${NAMES[$i]}" "${NOTES[$i]}" "${LOGS[$i]}" >>"$WORK/checks.nul"
  done
  cat >"$WORK/verdict.cjs" <<'VERDICT_DOC'
const fs = require("node:fs");
const { randomUUID } = require("node:crypto");

const [out, src, sha, verdict, line, startedAt, toolchain, postState, posted] = process.argv.slice(2);

// Groups of five NUL-terminated fields: status, seconds, name, note, log path.
const fields = fs.readFileSync(src, "utf8").split("\0");
const checks = [];
for (let i = 0; i + 4 < fields.length; i += 5) {
  const [status, seconds, name, note, logPath] = fields.slice(i, i + 5);
  if (!name) continue;
  const record = {
    name,
    status: status === "PASS" ? "pass" : status === "FAIL" ? "fail" : "not_run",
    seconds: Number(seconds) || 0,
    note,
  };
  // A failure carries the check's own last lines, so whoever acts on the verdict
  // has the reason without the machine that produced it.
  if (record.status === "fail" && logPath) {
    try {
      record.output = fs
        .readFileSync(logPath, "utf8")
        .split("\n")
        .filter((l) => l.trim() !== "")
        .slice(-40)
        .join("\n");
    } catch {
      record.output = "";
    }
  }
  checks.push(record);
}

const failed = checks.filter((c) => c.status === "fail").map((c) => c.name);
const notRun = checks.filter((c) => c.status === "not_run");
const doc = {
  schema: "arniko-gate-verdict/1",
  // A consumer keys on this and refuses a document without it: the writer reaches
  // this line only after the summary printed, so a run that died halfway has no
  // file at all rather than a file that looks finished.
  complete: true,
  sha,
  verdict: failed.length > 0 ? "fail" : notRun.length > 0 ? "pass_with_skips" : "pass",
  line,
  started_at: startedAt,
  finished_at: new Date().toISOString(),
  check_count: checks.length,
  failed,
  not_run: notRun.map((c) => ({ name: c.name, reason: c.note })),
  checks,
  forge: {
    // Three outcomes, because two collapse "asked and failed" into "never asked",
    // and a reader cannot tell a verdict the forge holds from one it does not.
    state: posted === "1" ? "posted" : postState === "1" ? "failed" : "not_requested",
  },
  toolchain,
  host: { cpus: require("node:os").cpus().length, node: process.version },
};
doc.id = randomUUID();
fs.writeFileSync(out, JSON.stringify(doc, null, 2) + "\n");
VERDICT_DOC
  TOOLCHAIN="node $(node -v 2>/dev/null || echo absent) | pnpm $(pnpm -v 2>/dev/null || echo absent) | cargo $(cargo --version 2>/dev/null | cut -d' ' -f2 || echo absent) | docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo absent)"
  node "$WORK/verdict.cjs" "$WORK/verdict.json" "$WORK/checks.nul" "$SHA" "$verdict" "$line" \
    "$STARTED_AT" "$TOOLCHAIN" "$([ "$POST" -eq 1 ] && echo 1 || echo 0)" "$VERDICT_POSTED" || true
  if [ -s "$WORK/verdict.json" ] && cp "$WORK/verdict.json" "$JSON_OUT"; then
    printf '%sverdict%s written to %s\n' "$DIM" "$OFF" "$JSON_OUT"
  else
    printf '%sverdict%s the document did not write; a queue reading %s will find nothing rather than a pass\n' \
      "$RED" "$OFF" "$JSON_OUT"
    rc=1
  fi
fi

# A failed run keeps everything the steps wrote, including the VEX JSON report, so
# the diagnostics survive the table. A clean run leaves nothing behind.
if [ "$FAILED" -gt 0 ] || [ "$rc" -ne 0 ]; then
  DIAG_DIR="$HOME/.capy/work/gate-diagnostics/$(git rev-parse --short "$SHA" 2>/dev/null || echo unknown)-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$(dirname "$DIAG_DIR")" && cp -r "$WORK" "$DIAG_DIR"
  printf '%sdiagnostics%s kept at %s (including the VEX JSON report, %s/vex-check.cjs and every step log)\n' \
    "$DIM" "$OFF" "$DIAG_DIR" "$DIAG_DIR"
else
  rm -rf "$WORK"
fi
exit "$rc"
