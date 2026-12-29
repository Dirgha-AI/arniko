# 0049. CI baseline resolution is explicit and automatic mode verifies the fork point

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/ci`, `src/cli/ciBaseline.ts`, `src/cli.ts`, `tests/ci`, `tests/cli/ci-baseline.test.ts`, `docs/ci.md`
- **Decision owner:** Department 6 — Evidence & trust

## Context

A branch tip is not necessarily the revision from which a pull request diverged.
Without a baseline trigger, a pull-request pipeline has no reliable way to choose
between that changing tip and an exact commit. Conversely, treating a commit ref
as the existing accepted-findings document would confuse a tree comparison with
an exclusion. Absent Git history and an unresolved comparison are not permission
to describe a head-only result as a comparison.

## Decision

1. `arniko ci --baseline-ref <ref>` and `ARNIKO_BASELINE_REF` resolve that PR
   source ref, its exact base-tip commit and the current head. `--baseline-commit
   <ref>` and `ARNIKO_BASELINE_COMMIT` select an exact commit instead.
   `--baseline-commit auto` selects the merge-base algorithm. Native command-line
   values take precedence over their environment counterparts. The opt-out is
   `--no-baseline-commit`.
2. A configured PR event with a named base branch defaults to automatic
   selection. It first uses the local remote-tracking branch when available,
   then the named local branch. Automatic mode resolves every operand with Git,
   calls `git merge-base --all` and accepts one best common ancestor only after
   `--is-ancestor` proves it is an ancestor of both actual tips. A base tip is not
   a fallback for an ambiguous, unrelated, shallow or unavailable history.
3. The derivation records its source channel, original source ref, resolved base
   tip, current head and resolved fork-point SHA. An exact commit stays
   distinguishable from the automatic derivation. An existing `--base <ref|dir>
   --head <ref|dir>` invocation remains an explicit full-tree comparison; it
   neither adopts the PR baseline nor implies complete coverage.
4. No selected baseline outside a PR Git context produces head-only discovery.
   It does not identify introduced findings and has no introduced-finding gate.
   An explicit opt-out makes the same limitation but does not look up a ref.
5. An unresolved automatic comparison fails inconclusively and names the missing
   ref or history. Only the existing explicit error-suppression switch opts into
   a head-only fallback; its diagnostic names the lost comparison. No new
   strictness switch and no configuration-file baseline parser are introduced.
6. A Git ref is never a findings-baseline file. Accepted-findings handling keeps
   its existing command and schema. This comparison calculates finding changes
   only after running both trees with the applicable field and scope rules. The
   report consumer connects the selection derivation explicitly rather than
   inferring it from a bare base SHA.

## Consequences

- Automatic mode needs the named base ref and enough history for the fork point.
  Shallow jobs must fetch them or request an exact commit deliberately.
- Automatic ambiguity is an observable error. Invention of a nearest parent or
  an untested branch tip is forbidden.
- Baseline selection lives in `src/ci/baseline.ts`; native command routing lives
  in `src/cli/ciBaseline.ts`. Report rendering and summary projection connect
  the request/result derivation separately, outside this row's bounded change.
- Compatibility environment identifiers stay in code and tests only. The new
  public documentation uses the native option and environment names.
