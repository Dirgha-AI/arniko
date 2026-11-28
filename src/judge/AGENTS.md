# `src/judge/` — the judgement protocol

## Purpose

One scan, every judge, one verdict. J0 is the deterministic judge and holds a
veto; model judges are optional and the default is zero of them. `resolver.ts`
turns votes into a verdict under four rules.

## Invariants

- **The four rules, in the order they fire:**
  1. J0 vetoes — a completed analysis that found no path makes the finding
     `unreachable`, whatever a model says.
  2. `exploitable` requires executable proof; a model consensus never grants it,
     and a judge claiming it without proof is discarded.
  3. Disagreement lowers, never raises.
  4. A tie is `unknown`, with the disagreement recorded.
- **A vote never moves `state`.** A model vote adjusts `judgement.model` only.
  If a vote could move the state, the answer would depend on which model ran,
  which is the one thing this contract exists to prevent.
- **A judge that cites nothing is dropped, not down-weighted.** A verdict without
  evidence is not a weaker opinion.
- **A model judge that throws is recorded as failed**, not omitted — an
  unrecorded judge is a lie by omission, the same way an unrecorded scanner is.
- **Zero model judges is a complete configuration**, not a degraded mode:
  `judgement.model` reports `none` and `engine.judges` lists J0 alone.
- **A binder proposes edges as data; it never becomes a judge.** Its proposals
  are recorded with proposer id, version, prompt hash, response digest and
  candidate count, and the graph must still walk a route.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/judge tests/contract/model-swap.test.ts
```

`resolver.test.ts` (each of the four rules and the capping behaviour),
`binder.test.ts` (a proposal is data; provenance is recorded), `model-swap.test.ts`
(two disagreeing judge sets produce byte-identical consumer output).
Coverage floor: **92% lines** for `src/judge/**`.

## Owner

Department 2 — Code graph and analysis, because the protocol's determinate half
is reachability. A change to the resolution rules themselves is reviewed by
department 4 as well, since it changes what the contract says a verdict means.

## Never

- Never let a vote raise a state above what the evidence supports.
- Never treat an empty judge list as an error.
- Never let J0 claim `unreachable` from a provider that did not complete.
- Never record a judge as absent when it failed.
- `protocol.ts` still carries a stale comment saying the graph spike has not
  landed; the wire is `provider.ts` and `openScanGraph`. Do not design against
  the comment.
