# 0026. An inconclusive record keeps the answer it already asked for

- **Status:** Accepted
- **Date:** 2026-11-26
- **Governs:** `src/verify/`
- **Decision owner:** Department 3 — Verification and proof

## Context

`src/verify/verifier.ts` asks the code graph for reachability once, before
anything else. It carried the answer into two records: the veto record for a
finding the graph found unreachable, and the final record. Every other
`inconclusive` return dropped it.

So a record whose graph answer was `analysed, reachable: true` reached the caller
without it, and a reviewer could not tell that answer from a graph nobody asked.
The case that surfaced it was "no sandbox available": the graph had answered, the
sandbox had not, and the record kept only the second.

`tests/verify/verifier.e2e.test.ts` asserts the opposite at lines 217 and 228.
Both failed on 2026-11-26.

## Decision

The `inconclusive` helper attaches the reachability result to every record it
produces, because the graph has already answered by then. A graph that answered
`unavailable` adds nothing, exactly as the proof path already behaves.

## Consequences

- **Allowed:** an early refusal keeps the evidence the caller paid for.
- **Forbidden:** dropping an obtained answer because a later step failed.
- **Cost:** one field on records that previously carried none, read by
  `src/verify/verifier.ts` alone.

## What would reverse this

A reachability answer that costs as much as the step that failed, which would make
asking it before the sandbox the expensive order.
