#!/bin/sh
# What "the install works" means, run inside the container that installed it.
#
# One script, so every install path is judged by the same evidence: a scan that
# reaches a planted credential and a commit gate that refuses it. An install that
# produces a CLI which starts and reports nothing passes none of these.
#
#   probe.sh <path to the arniko command> [fixture directory]
#
# Exits 0 when every check passed, and prints one line per check either way.

set -u

ARNIKO="${1:-arniko}"
FIXTURE="${2:-/fixture}"
FAILURES=0

pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILURES=$((FAILURES + 1)); }

work="$(mktemp -d)"
cleanup() { rm -rf "$work"; }
trap cleanup EXIT INT TERM

# 1. The binary runs and reports a version.
version="$("$ARNIKO" --version 2>&1)"
case "$version" in
  [0-9]*.[0-9]*.[0-9]*) pass "arniko --version reports $version" ;;
  *) fail "arniko --version printed '$version'" ;;
esac

# 2. A scan of a tree with a planted credential reaches it, and exits non-zero
#    because a critical finding is in the result.
mkdir -p "$work/tree"
cp "$FIXTURE/leak.js" "$work/tree/leak.js"
set +e
scan_out="$("$ARNIKO" scan --target "$work/tree" --tools arniko-secrets 2>&1)"
scan_status=$?
set -e
printf '%s' "$scan_out" > "$work/scan.txt"
if printf '%s' "$scan_out" | grep -q 'leak.js:1'; then
  pass "scan names the planted credential at leak.js:1"
else
  fail "scan did not name leak.js:1; output was: $(printf '%s' "$scan_out" | tail -5 | tr '\n' '|')"
fi
if printf '%s' "$scan_out" | grep -qi 'critical'; then
  pass "scan reports the finding as critical"
else
  fail "scan did not report a critical severity"
fi
if [ "$scan_status" -eq 1 ]; then
  pass "scan exits 1 on a critical finding"
else
  fail "scan exited $scan_status, expected 1"
fi

# 3. A scan of a clean tree finds nothing and says so, which is the other half:
#    an install that reports every tree as empty would pass check 2 only if the
#    planted file were read, and check 3 catches a CLI that fails everything.
mkdir -p "$work/clean"
cp "$FIXTURE/app.js" "$work/clean/app.js"
set +e
clean_out="$("$ARNIKO" scan --target "$work/clean" --tools arniko-secrets 2>&1)"
clean_status=$?
set -e
if [ "$clean_status" -eq 0 ] && printf '%s' "$clean_out" | grep -q '1 of 1 scanners completed'; then
  pass "a clean tree scans clean and exits 0"
else
  fail "clean tree exited $clean_status; output: $(printf '%s' "$clean_out" | tail -3 | tr '\n' '|')"
fi

# 4. The commit gate refuses a staged credential.
if command -v git >/dev/null 2>&1; then
  mkdir -p "$work/repo"
  ( cd "$work/repo" && git init -q . && git config user.email probe@example.com \
      && git config user.name probe && cp "$FIXTURE/app.js" app.js \
      && git add app.js && git commit -qm base ) >/dev/null 2>&1
  ( cd "$work/repo" && cp "$FIXTURE/leak.js" leak.js && git add leak.js ) >/dev/null 2>&1
  set +e
  hook_out="$( cd "$work/repo" && "$ARNIKO" pre-commit --tools arniko-secrets 2>&1 )"
  hook_status=$?
  set -e
  if [ "$hook_status" -eq 1 ] && printf '%s' "$hook_out" | grep -q 'leak.js'; then
    pass "pre-commit refuses a staged credential and exits 1"
  else
    fail "pre-commit exited $hook_status on a staged credential"
  fi

  set +e
  clean_hook="$( cd "$work/repo" && git reset -q && "$ARNIKO" pre-commit --tools arniko-secrets 2>&1 )"
  clean_hook_status=$?
  set -e
  if [ "$clean_hook_status" -eq 0 ]; then
    pass "pre-commit passes when nothing is staged"
  else
    fail "pre-commit exited $clean_hook_status with a clean index"
  fi
else
  fail "git is not installed, so the commit gate could not be checked"
fi

# 5. Completion scripts render. A case that installed none of the shells has not
#    checked this at all, and says so as a failure rather than passing quietly.
checked_shells=0
for shell in bash zsh fish; do
  if command -v "$shell" >/dev/null 2>&1; then
    checked_shells=$((checked_shells + 1))
    case "$shell" in
      bash) "$ARNIKO" completion bash > "$work/c.bash" && bash -n "$work/c.bash" ;;
      zsh) "$ARNIKO" completion zsh > "$work/c.zsh" && zsh -n "$work/c.zsh" ;;
      fish) "$ARNIKO" completion fish > "$work/c.fish" && fish -n "$work/c.fish" ;;
    esac
    if [ $? -eq 0 ]; then
      pass "the $shell completion parses"
    else
      fail "the $shell completion does not parse"
    fi
  fi
done

if [ "$checked_shells" -eq 0 ]; then
  fail "no shell interpreter is installed, so no completion was checked"
fi

if [ "$FAILURES" -gt 0 ]; then
  printf '  %s check(s) failed\n' "$FAILURES"
  exit 1
fi
printf '  every check passed\n'
