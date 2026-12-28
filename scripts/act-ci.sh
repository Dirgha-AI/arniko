#!/usr/bin/env bash
#
# Run the real workflow YAML in Docker with nektos/act.
#
# scripts/local-gate.sh reimplements the steps; this runs the steps themselves,
# from .github/workflows/ci-heavy.yml, inside the container the `runs-on` label maps to.
# When the two disagree, act is right.
#
#   ./scripts/act-ci.sh                     every job act can run here
#   ./scripts/act-ci.sh node                the node job, all three matrix legs
#   ./scripts/act-ci.sh node --matrix node:22
#   ./scripts/act-ci.sh rust | native | testbed-scope
#   ./scripts/act-ci.sh docker | testbed    prints why it cannot run here
#
# The image mapping is .actrc, which act reads on its own. This script prints it
# so the run's log says which image each label resolved to.
#
# Exit codes: 0 every job act can run passed, 1 a job failed, 2 act or docker is
# missing, 3 the job cannot run under act (the reason is printed).

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORKFLOW=".github/workflows/ci-heavy.yml"
EVENT="${ACT_EVENT:-pull_request}"

# The jobs ci.yml defines, and whether act can run each here.
CAN_RUN="node rust native testbed-scope"
CANNOT_RUN="docker testbed"

why_not() {
  case "$1" in
    docker) cat <<'EOF'
docker: cannot run under act here.
  The job's step is `docker build`, then `docker run -p 3010:3010` and
  `curl localhost:3010/health`. act gives its job container no docker daemon and
  no host network, so the build has nothing to talk to and the port publish
  lands somewhere the step cannot reach. On a hosted runner the step talks to
  the runner's own daemon.
  Covered instead by: scripts/local-gate.sh "docker build" and "docker /health
  check", which run both steps against this machine's daemon unmodified.
EOF
    ;;
    testbed) cat <<'EOF'
testbed: cannot run under act here.
  It builds through docker/build-push-action with `cache-from: type=gha`, which
  needs the Actions cache service and an ACTIONS_RUNTIME_TOKEN that act does not
  mint; the cache is the only reason the layer rebuild fits in the job's budget,
  and the image is 14.5 GB. The step also needs a docker daemon and the compose
  plugin inside the job container, as the docker job does.
  Covered instead by: ./scripts/e2e.sh --slim (or the full image when the change
  touches scanners) on a machine with docker.
EOF
    ;;
    *) echo "$1: not a job in $WORKFLOW" ;;
  esac
}

if ! command -v act >/dev/null 2>&1; then
  echo "act-ci: nektos/act is not on PATH." >&2
  echo "  install: curl -fsSL https://github.com/nektos/act/releases/latest/download/act_Linux_x86_64.tar.gz | tar -xz act && sudo install -m0755 act /usr/local/bin/act" >&2
  exit 2
fi
if ! docker info >/dev/null 2>&1; then
  echo "act-ci: the docker daemon is not reachable; act runs each job in a container." >&2
  exit 2
fi

# act's own action fetcher goes straight to github.com with go-git, and this
# machine's git proxy answers it with an auth challenge it cannot satisfy. The
# host git can, so the actions are fetched here, into the cache act reads, and
# act then runs in offline mode: same action contents, one fetcher that works.
ACTION_CACHE="${ACT_ACTION_CACHE:-$HOME/.cache/act}"
prefetch_actions() {
  local spec repo ref dst ok=0 failed=0
  mkdir -p "$ACTION_CACHE"
  for spec in $(grep -oE 'uses: *[^ #]+' "$WORKFLOW" | awk '{print $2}' | sort -u); do
    case "$spec" in
      ./*|docker/*) continue ;;
    esac
    repo="${spec%@*}"
    ref="${spec#*@}"
    case "$ref" in *"$spec"*) continue ;; esac
    dst="$ACTION_CACHE/$(echo "${repo%%/*}-${repo##*/}" | tr '[:upper:]' '[:lower:]')@$ref"
    if [ -d "$dst" ]; then
      echo "   cached  $spec"
      continue
    fi
    if git clone --quiet --depth 1 --branch "$ref" "https://github.com/$repo" "$dst" 2>/dev/null; then
      echo "   fetched $spec -> $dst"
      ok=$((ok + 1))
    else
      echo "   FAILED to fetch $spec; act will try github.com itself and may fail"
      failed=$((failed + 1))
    fi
  done
  [ "$failed" -eq 0 ]
}

echo "== workflow $WORKFLOW, event $EVENT"
echo "== actions, into $ACTION_CACHE"
prefetch_actions || true
echo "== image mapping (.actrc, which act reads itself):"
grep -E '^-P ' .actrc | sed 's/^/   /'

NAMES=()
STATUSES=()
NOTES=()
FAILED=0
SKIPPED=0

run_job() { # <label> <act args...>
  local label="$1"
  shift
  printf '\n== %s\n' "$label"
  local start end
  start=$(date +%s)
  # -v /tmp:/tmp: the verify tests hand a directory to the host docker daemon by
  # absolute path. Without the shared /tmp the container writes /tmp/x and the
  # daemon looks for /tmp/x on the host, finds nothing, and sixteen verify cases
  # fail on a mount error that has nothing to do with the code under test.
  if act "$EVENT" -W "$WORKFLOW" --action-offline-mode --container-options "-v /tmp:/tmp" "$@"; then
    end=$(date +%s)
    NAMES+=("$label")
    STATUSES+=(PASS)
    NOTES+=("$((end - start))s")
    printf -- '-- PASS %s (%ss)\n' "$label" "$((end - start))"
  else
    end=$(date +%s)
    NAMES+=("$label")
    STATUSES+=(FAIL)
    NOTES+=("$((end - start))s")
    FAILED=$((FAILED + 1))
    printf -- '-- FAIL %s (%ss)\n' "$label" "$((end - start))"
  fi
}

skip_job() { # <job> <reason>
  printf -- '\n== %s\n%s\n-- SKIP %s\n' "$1" "$(why_not "$1")" "$1"
  NAMES+=("$1")
  STATUSES+=(SKIP)
  NOTES+=("does not run under act")
  SKIPPED=$((SKIPPED + 1))
}

run_node_matrix() {
  local leg
  for leg in 20 22 24; do
    run_job "node (matrix node:$leg)" -j node --matrix "node:$leg"
  done
}

if [ "$#" -eq 0 ]; then
  run_node_matrix
  run_job "rust" -j rust
  run_job "native" -j native
  run_job "testbed-scope" -j testbed-scope
  skip_job docker
  skip_job testbed
else
  job="$1"
  shift
  case " $CAN_RUN " in
    *" $job "*) ;;
    *)
      case " $CANNOT_RUN " in
        *" $job "*)
          why_not "$job" >&2
          NAMES+=("$job")
          STATUSES+=(SKIP)
          NOTES+=("does not run under act")
          SKIPPED=$((SKIPPED + 1))
          ;;
        *)
          why_not "$job" >&2
          exit 3
          ;;
      esac
      ;;
  esac
  case " $CAN_RUN " in
    *" $job "*)
      if [ "$job" = node ] && [ "$#" -eq 0 ]; then
        run_node_matrix
      else
        run_job "$job" -j "$job" "$@"
      fi
      ;;
  esac
fi

printf '\n== Summary\n\n'
width=6
for name in "${NAMES[@]}"; do [ "${#name}" -gt "$width" ] && width=${#name}; done
for i in "${!NAMES[@]}"; do
  printf '%-*s  %-6s  %s\n' "$width" "${NAMES[$i]}" "${STATUSES[$i]}" "${NOTES[$i]}"
done
printf '\n%d jobs, %d failed, %d skipped (the skip block above says why)\n' "${#NAMES[@]}" "$FAILED" "$SKIPPED"

[ "$FAILED" -gt 0 ] && exit 1
exit 0
