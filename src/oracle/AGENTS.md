# `src/oracle/` - the only thing allowed to promote a finding

## Purpose

An oracle answers whether an attack worked, from a signal that lives outside any
model - a differential response, a timing threshold, an out-of-band callback, a
planted canary, a state change seen through a second identity. It builds the
`DynamicEvidence` that `exploitable` requires in `arniko.findings/3`.

## Invariants

- **An LLM may propose. Only an oracle may promote.** There is no model arm and
  no model verdict in this module.
- **`inconclusive` is not a negative.** When no oracle can discriminate, the
  answer is inconclusive with a `OracleReason`; `not-proved` is emitted only
  when an oracle actually judged.
- **Evidence is constructed, not asserted.** `DynamicEvidence` carries at least
  one transcript, a recomputable `transcriptDigest`, a replay command with
  credentials redacted, and the scope verdicts that allowed each request.
- **Every kind is closed and declared** in `types.ts`: `differential`, `timing`,
  `out-of-band`, `canary`, `state-diff`.
- **No I/O in a judge.** The oracles judge observations handed to them; the
  collector that produces observations is a separate module.
- **`src/oracle/types.ts` is frozen.**

## Tests

`tests/oracle/canary.test.ts`, `tests/oracle/evidence.test.ts`,
`tests/oracle/differential.test.ts`, `tests/oracle/timing.test.ts`.

## Owner

Department 3 — Verification and proof.

## Never

- Never accept a finding verdict from prose, a confidence score or a judge.
- Never emit `proved` without evidence that `verifyEvidence` recomputes.
- Never leave a credential in a replay command.
