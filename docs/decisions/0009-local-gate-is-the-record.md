# 0009. The local gate and the local forge are the record

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `scripts/`, `docs/testing.md`, `src/ci/`, `.github/`
- **Decision owner:** Department 7 — Release and distribution

## Context

CI on GitHub is billing-blocked for this repository. A workflow file that does not
run is not a gate. A green badge that a stranger reads as proof is worse than no
badge.

The work still has to be checked before it merges. The record of that check has to
be readable by the next agent, not a memory of a terminal session.

## Decision

The gate is a command that runs locally on the exact tree being shipped. It is
`pnpm gate` (lint, typecheck, typecheck of tests, `pnpm build`, full vitest suite)
and `pnpm gate:rust` when a crate changed. Its output is pasted into the pull
request body, above the claim it supports.

Merges happen in the local forge. A merged commit on `main` is the record that the
gate passed on that tree. GitHub workflows remain in the tree for the day billing
is restored. They are not evidence until then.

## Consequences

- A pull request body that says "verified" without the command above it is a
  claim, not evidence. A reviewer sends it back (`skills/adversarial-review`).
- A gate sometimes cannot run: no Docker for the verify e2e, no scanner binary
  for the calibration test. When that happens, the pull request says which part
  could not run rather than implying it passed.
- `pnpm test` alone is not the gate. A green suite on code that does not typecheck
  is a green suite on code that cannot ship.
- The release record for v0.3.0 is the gate run on the tagged tree, not a CI run.

## What would reverse this

CI billing restored and a first run green on `main`. The local gate would stay as
the fast check; the runner would become the additional record, not the only one.
