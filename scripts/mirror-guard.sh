#!/usr/bin/env bash
#
# Repair a bare repository on the captain drive.
#
# The drive sync does not carry empty directories, and a bare repository needs three
# of them: refs/, refs/heads/ and refs/tags/. Without them git says "does not appear
# to be a git repository" and every clone and fetch from the mirror of record fails.
# The objects and packed-refs are files and they survive; the directories do not.
#
# A branch pushed since the last pack lives in refs/heads as its own file, so a sync
# that drops the directory loses that branch. Packing the refs into packed-refs is
# what makes them survive, and this script packs them after repairing.
#
#   scripts/mirror-guard.sh <path to the bare repository>
#
# Exit codes: 0 the repository answers git, whether it needed repair or not,
#             1 the path is not a repository this script can repair.

set -uo pipefail

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  printf 'usage: mirror-guard.sh <path to the bare repository>\n' >&2
  exit 1
fi

if [ ! -d "$TARGET" ]; then
  printf 'mirror-guard: %s is not there. Nothing was repaired.\n' "$TARGET" >&2
  exit 1
fi

if [ ! -d "$TARGET/objects" ]; then
  printf 'mirror-guard: %s has no objects directory, so it is not a bare repository.\n' "$TARGET" >&2
  exit 1
fi

REPAIRED=0
for dir in refs refs/heads refs/tags refs/remotes info; do
  if [ ! -d "$TARGET/$dir" ]; then
    mkdir -p "$TARGET/$dir" || { printf 'mirror-guard: could not create %s/%s\n' "$TARGET" "$dir" >&2; exit 1; }
    REPAIRED=$((REPAIRED + 1))
  fi
done

# A repository with no config is not a repository, whatever its directories look like.
if [ ! -f "$TARGET/config" ]; then
  git init --bare --quiet "$TARGET" >/dev/null 2>&1 || true
  REPAIRED=$((REPAIRED + 1))
fi

if [ "$(git --git-dir="$TARGET" rev-parse --is-bare-repository 2>/dev/null)" != "true" ]; then
  git init --bare --quiet "$TARGET" >/dev/null 2>&1 || true
  REPAIRED=$((REPAIRED + 1))
fi

# Refs in packed-refs are one file and they survive the sync; refs in refs/ do not.
# Packing after a repair is what stops this coming back on the next push.
PACKED=none
if git --git-dir="$TARGET" pack-refs --all >/dev/null 2>&1; then PACKED=yes; fi

# The repair is only worth anything if git can read refs from it, so ask git.
if ! git ls-remote "$TARGET" >/dev/null 2>&1; then
  printf 'mirror-guard: %s still does not answer git ls-remote after repair.\n' "$TARGET" >&2
  printf 'mirror-guard: check that objects/ and packed-refs are present and readable.\n' >&2
  exit 1
fi

REFS=$(git ls-remote "$TARGET" 2>/dev/null | wc -l)
if [ "$REFS" -eq 0 ]; then
  printf 'mirror-guard: %s answers git but holds no refs.\n' "$TARGET" >&2
  printf 'mirror-guard: a branch pushed since the last pack lived in refs/heads and is gone.\n' >&2
  printf 'mirror-guard: push it again from the thread that holds it, then run this script to pack it.\n' >&2
  exit 1
fi

if [ "$REPAIRED" -gt 0 ]; then
  printf 'mirror-guard: repaired %s (%d missing part(s): the drive sync dropped empty directories), %d ref(s), packed %s\n' \
    "$TARGET" "$REPAIRED" "$REFS" "$PACKED"
else
  printf 'mirror-guard: %s answers git, %d ref(s), packed %s\n' "$TARGET" "$REFS" "$PACKED"
fi
