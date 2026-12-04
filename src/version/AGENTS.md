# Version module contract

## Purpose

Read package, git, documentation, and built-artifact version claims and report drift without changing any of them.

## Invariants

- The doctor is read-only.
- Historical changelog entries are not current version claims.
- Missing claims are reported, never inferred.
- `--check` exits non-zero on drift.
- Git state includes commit, tag, nearest tag, and dirty tree.

## Tests

- `tests/version/doctor.test.ts`

## Owner

Department 7 — Release and distribution.

## Never

- Never rewrite a version to make the report pass.
- Never treat a historical release note as the current version.
- Never hide a dirty tree or missing tag.
