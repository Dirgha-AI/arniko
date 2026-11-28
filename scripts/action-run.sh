#!/usr/bin/env bash
#
# The gate step of the Arniko GitHub Action.
#
# Kept in a file rather than inline in action.yml so `scripts/verify-install.sh`
# can run it in a container against a fixture repository. The action and the
# verification therefore exercise the same lines; there is no second copy to
# drift.
#
# Inputs arrive as INPUT_* environment variables, which is how a composite action
# passes them. The outputs are written to $GITHUB_OUTPUT when the action runs it.
#
# The rule this file exists for: a run that produced no summary did not judge
# anything, and it must not report a pass. `arniko ci` exits 0 for `not_gated`
# (policy `none`), which is a report and not a verdict; the summary says which
# one it was, so the file is read rather than trusted.

set -uo pipefail

base="${INPUT_BASE:-}"
head="${INPUT_HEAD:-HEAD}"
policy="${INPUT_FAIL_ON:-reachable:critical}"
tools="${INPUT_TOOLS:-}"
all="${INPUT_ALL:-false}"
target="${INPUT_TARGET:-.}"
sarif="${INPUT_SARIF:-arniko.sarif}"
summary="${INPUT_SUMMARY:-arniko-ci.json}"
comment="${INPUT_COMMENT:-arniko-comment.md}"

set_output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
  fi
}

annotate() {
  local level="$1"
  shift
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    printf '::%s::%s\n' "$level" "$*"
  fi
  printf '%s\n' "$*"
}

# The base commit. A pull request names it; a push does not, so the parent commit
# is the change. Neither is guessed: with no base and no parent, the job stops.
if [ -z "$base" ]; then
  if [ -n "${GITHUB_BASE_REF:-}" ]; then
    base="origin/${GITHUB_BASE_REF}"
    if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
      git fetch --no-tags --depth=1 origin "${GITHUB_BASE_REF}" >/dev/null 2>&1 || true
    fi
  else
    base="HEAD^"
    # actions/checkout fetches one commit by default, so the parent does not exist
    # until it is asked for. Deepening here is cheaper than failing a job over a
    # history the action did not need until now.
    if [ "$(git rev-parse --is-shallow-repository 2>/dev/null || echo false)" = "true" ]; then
      git fetch --no-tags --deepen=1 origin >/dev/null 2>&1 || true
    fi
  fi
fi

if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
  annotate error "Arniko: the base commit '${base}' does not exist, so there is nothing to compare against. Set the base input, or check out with fetch-depth: 0."
  set_output exit-code 2
  exit 2
fi

args=(ci --base "$base" --head "$head" --target "$target" --fail-on "$policy"
      --sarif "$sarif" --summary "$summary" --output "$comment")
if [ -n "$tools" ]; then args+=(--tools "$tools"); fi
if [ "$all" = "true" ]; then args+=(--all); fi

rm -f "$summary" "$sarif" "$comment"
arniko "${args[@]}"
status=$?

set_output exit-code "$status"
set_output sarif-file "$sarif"
set_output summary-file "$summary"

# A pass is only a pass when something was written to show what was judged.
if [ "$status" -eq 0 ] && [ ! -s "$summary" ]; then
  annotate error "Arniko: exit 0 but no summary was written to ${summary}; the run judged nothing."
  set_output exit-code 2
  exit 2
fi

case "$status" in
  0)
    annotate notice "Arniko passed: no finding in scope matched the policy ${policy}."
    ;;
  1)
    annotate error "Arniko failed: a finding in scope matched the policy ${policy}. See ${comment}."
    ;;
  2)
    annotate error "Arniko could not run. The arguments, the repository or a scanner stopped it. See the log above."
    ;;
  3)
    annotate error "Arniko ran but the answer is not trustworthy: the head scan did not finish, nothing the change touched was read, or a finding left the scan unverified. See ${comment}."
    ;;
  *)
    annotate error "Arniko exited ${status}, which is not one of its documented exit codes."
    ;;
esac

exit "$status"
