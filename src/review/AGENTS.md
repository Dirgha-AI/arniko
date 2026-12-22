# Review module contract

## Purpose

Run deterministic pre-push review: snapshot the target, scan it, build a bounded brief, invoke an optional reviewer, verify quotes and findings, and seal a receipt. Model output is advisory evidence, never a security verdict by itself.

## Invariants

- A model finding is `present` at most.
- `reachable` requires a non-empty recorded graph path.
- `exploitable` requires the existing executed-proof state transition.
- Quotes must match the immutable snapshot exactly.
- Reviewer answers must validate against the strict schema.
- The provider transport is injected; the reviewer itself opens no socket and reads no API key.
- A transport error names a status and a bounded reason, never the API key or the full response body.
- Receipts verify without network access.
- The CLI writes machine output to stdout and diagnostics to stderr.

## Tests

- `tests/review/evidence.test.ts`
- `tests/review/reviewer.test.ts`
- `tests/review/transport.test.ts`
- `tests/review/outcome.test.ts`
- `tests/review/run.test.ts`
- `tests/review/cli.test.ts`

## Owner

Department 3 — Verification and proof.

## Never

- Never let a model promote its own finding to reachable or exploitable.
- Never verify a quote against the working tree after the snapshot.
- Never execute reviewer-supplied code.
- Never hide reviewer failure as a clean review.
