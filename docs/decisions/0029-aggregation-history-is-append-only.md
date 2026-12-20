# 0029. The aggregation history is an append-only JSONL file, and a suppressed finding stays in it

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/aggregate/`, `tests/aggregate/`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Imported SARIF runs need a store that survives a restart without a database.
The repository already reads `node:sqlite` lazily for the code graph
(`src/graph/store.ts:21`), so SQLite was possible. JSONL won for two reasons.

A run is written once and read whole, and a diff reads two whole runs. A line
that fails to parse can also be named by its line number, where a query would
just return fewer rows.

The VEX path already exists (`src/vex/consume.ts`, `src/contract/suppress.ts`).
The contract says a refuted finding stays in the document with its suppression
(`src/contract/types.ts:277`). A history that dropped it would disagree with
the document beside it.

## Decision

Use `runs.jsonl` under a store directory, one run per line. Appends go through
`appendFileSync`. A duplicate run id is refused. So is a run whose summary does
not match its findings.

An unreadable line is returned as an issue with its line number.

VEX application (`src/aggregate/vex.ts`) marks a finding and recomputes the
summary. So `total = actionable + suppressed` holds by construction.

A diff (`diffRuns`) compares finding identity. It is marked `comparable: false`
when the newer run lacks a producer the older one had, or did not complete.

## Consequences

- Allowed: a history read, appended and shipped as one file. A run can be
  diffed or trended with no database. A refuted finding stays auditable.
- Forbidden: rewriting the file, dropping a run to improve a diff, or counting
  a suppressed finding as absent.
- The cost: one run's read parses the whole file. That is fine at dashboard
  scale and would need an index at warehouse scale.

## What would reverse this

A history large enough that parsing it per request is the bottleneck, or a
second writer that needs concurrent appends across processes. Either would move
the store to `node:sqlite` behind the same `RunStore` surface.
