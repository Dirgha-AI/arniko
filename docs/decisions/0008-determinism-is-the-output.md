# 0008. Determinism is a property of the output

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/contract/`, `src/graph/`, `src/orchestrator.ts`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Scanners finish in whatever order the host schedules them, and the graph indexes
files in directory order. Two runs over one tree therefore produced two documents
that differed in array order and in key order. That makes a diff of two scans
useless and a stored document impossible to compare.

For an evidence product, "the same input answers the same way" is not a nicety.
It is what lets a customer re-derive yesterday's verdict.

## Decision

The contract document is canonicalised before it is emitted. Keys are sorted and
arrays follow a defined order. Findings sort by file, line, rule and id, and
scanners sort by id. Timestamps are kept only where they describe the run.

The normaliser orders findings and scanners itself rather than trusting
completion order. `canonicalJson`/`digest` in `src/contract/canonical.ts` is the
one serialiser. The graph's resolver is deterministic for the same reason. A
binding is either resolved by the source or supplied as data, never chosen by
iteration order.

## Consequences

- `tests/contract/determinism.test.ts` can assert byte equality across two runs
  that finish in different orders. `tests/contract/model-swap.test.ts` asserts
  that swapping judges changes only the provenance block.
- Any surface that prints inside the document must sort; a map iteration is a bug.
- A run timestamp is allowed only in a field that describes the run itself.
- The digest of a document is stable, which is what makes it usable as a cache key
  and as evidence.

## What would reverse this

A scan that streams findings to a consumer as they arrive, where ordering is the
consumer's job. That would be a second surface with its own contract, not a
relaxation of this one.
