# 0010. No restructuring before the v0.3.0 pilot lands

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** all of `src/`, `tests/`, `docs/`
- **Decision owner:** Arniko (delivery)

## Context

`src/` grew fast and unevenly. It holds twenty-six directories, several of them
unwired scaffolding (`src/performance/`, `src/ci/`, `src/monitors/`,
`src/services/`), and a few files that would fail at import if anything loaded
them. A reorganisation is the obvious response. It is also the change most likely
to break the release train.

Moving files invalidates import paths across tests,
decisions records, open branches and the drive's handoffs, at exactly the moment
the pilot has a deadline. The repository now also carries module contracts keyed
by path (`src/<module>/AGENTS.md`) and a test that requires one per module. A move
is therefore no longer a private refactor. It is a change to the memory.

## Decision

No directory moves, module renames or re-layering of `src/` before the v0.3.0
pilot release lands. Rules, memory and tests come first. The layout change is its
own pull request afterward, with its own decision record. It is executed in one
pass so that paths in contracts, decisions and tests move once rather than
repeatedly.

## Consequences

- Unwired modules stay where they are and are documented as unwired in their
  `AGENTS.md` and in `docs/testing.md`, rather than being quietly deleted or
  quietly relied on.
- The dead files (`src/db/persistence.ts`, `src/api/dashboard-real.ts`) are
  recorded in `docs/defects.md` with the reason they cannot compile as callers.
  Deleting them is part of the restructuring, not of this rule.
- Any change that would otherwise need a move is solved by a new file in the right
  directory and an old file left documented, until the restructure.

## What would reverse this

The v0.3.0 tag existing in the local forge, an installable artifact built from it,
and no open branch that would conflict with a move.
