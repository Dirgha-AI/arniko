#!/usr/bin/env bash
# Proof that the sandbox enforces scope, from inside the tool container:
#
#   1. an in-scope HTTPS request through the proxy succeeds;
#   2. a direct request from the tool, bypassing the proxy variables, fails
#      (the tool's network is internal-only: no route out);
#   3. an out-of-scope HTTPS request is refused by the proxy with a 403, and
#      the proxy's log carries the structured egress-deny line naming the
#      ScopeReason, the host, and the detail.
#
# Exit status is non-zero unless all three hold — in particular, if the
# out-of-scope request is not denied, this script fails. Nothing here is
# mocked: the request runs with `docker compose exec` in the tool service,
# against docker-compose.sandbox.yml.
#
#   bash sandbox/verify-scope.sh            # or ./sandbox/verify-scope.sh
#   EGRESS_ALLOW_HOSTS=example.com \
#   VERIFY_IN_HOST=example.com VERIFY_OUT_HOST=example.org \
#     bash sandbox/verify-scope.sh
#   KEEP=1 bash sandbox/verify-scope.sh     # leave the stack up afterwards
#
# The proxy's allowlist comes from EGRESS_ALLOW_HOSTS (default: the in-scope
# host below), which the Compose file interpolates into the proxy container.
# The in-scope request needs real egress from the Docker host (the proxy's
# bridge network NATs out); without it step 1 fails and says so.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.sandbox.yml"

IN_HOST="${VERIFY_IN_HOST:-example.com}"
OUT_HOST="${VERIFY_OUT_HOST:-example.org}"
export EGRESS_ALLOW_HOSTS="${EGRESS_ALLOW_HOSTS:-$IN_HOST}"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker is not on PATH; the sandbox proof was NOT run and nothing is proven"
docker info >/dev/null 2>&1 || fail "docker daemon is not reachable; the sandbox proof was NOT run and nothing is proven"
[ -f "$COMPOSE_FILE" ] || fail "compose file not found: $COMPOSE_FILE"

cleanup() {
  if [ "${KEEP:-0}" != "1" ]; then
    docker compose -f "$COMPOSE_FILE" down --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "== sandbox scope proof: in=$IN_HOST out=$OUT_HOST =="

docker compose -f "$COMPOSE_FILE" down --remove-orphans >/dev/null 2>&1 || true
docker compose -f "$COMPOSE_FILE" up -d --build --wait --wait-timeout 120 \
  || fail "stack did not come up healthy (proxy healthcheck)"
echo "PASS: stack up, proxy healthy, tool gated on it"

# 1. In-scope, through the proxy variables baked into the tool image.
IN_BODY="$(docker compose -f "$COMPOSE_FILE" exec -T tool \
  curl -fsS --max-time 20 "https://$IN_HOST/" 2>&1)" \
  || fail "in-scope request https://$IN_HOST/ through the proxy failed: $IN_BODY"
echo "PASS: in-scope https://$IN_HOST/ succeeded through the proxy"

# 2. Direct egress from the tool must not exist. --noproxy '*' disables the
# proxy variables for this one request; on an internal-only network there is
# no route out, so this has to fail. If it succeeds, the isolation is fiction.
if docker compose -f "$COMPOSE_FILE" exec -T tool \
    curl -fsS --noproxy '*' --max-time 10 "https://$IN_HOST/" >/dev/null 2>&1; then
  fail "tool reached $IN_HOST directly, bypassing the proxy (network isolation broken)"
fi
echo "PASS: direct egress from the tool is blocked (no route out)"

# 3. Out-of-scope, through the proxy: must be denied, by the proxy, visibly.
OUT_OUTPUT="$(docker compose -f "$COMPOSE_FILE" exec -T tool \
  curl -v --max-time 20 "https://$OUT_HOST/" 2>&1)" \
  && fail "out-of-scope request https://$OUT_HOST/ unexpectedly succeeded: $OUT_OUTPUT"
case "$OUT_OUTPUT" in
  *403*) ;;
  *) fail "out-of-scope request to $OUT_HOST was not refused with 403 by the proxy: $OUT_OUTPUT" ;;
esac

LOGS="$(docker compose -f "$COMPOSE_FILE" logs proxy 2>&1)"
DENY_LINE="$(printf '%s\n' "$LOGS" | grep '"event":"egress-deny"' | grep "\"host\":\"$OUT_HOST\"" | tail -n 1 || true)"
[ -n "$DENY_LINE" ] || fail "no egress-deny log line for $OUT_HOST in the proxy logs"
printf '%s\n' "$DENY_LINE" | grep -q '"reason":"host-not-listed"' \
  || fail "deny line for $OUT_HOST does not name reason host-not-listed: $DENY_LINE"
echo "PASS: out-of-scope https://$OUT_HOST/ denied by the proxy"
echo "deny line: $DENY_LINE"

echo "PASS: scope enforced from inside the tool container"
