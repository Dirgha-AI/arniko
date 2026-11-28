# `src/pool/` — the public tier of the threat-intelligence pool

## Purpose

Publish and read `arniko.pool/1`: one vulnerability, in one scope, in one of the
contract's six states, with a re-runnable proof and a seal that reaches a signed
bundle root.

It is the half of `plans/THREAT-POOL.md` that carries redistributable content only,
so it is small enough to sign in full and can be forked without asking anyone.

## Invariants

- **Nothing is published that cannot be re-run.** No proof, a proof that never ran,
  a run whose verdict was not `proven`, a licence that does not permit
  redistribution, or a silence without a vendor behind it: each is refused with the
  field path, never repaired (`src/pool/validate.ts`, `src/pool/publish.ts`,
  `tests/pool/publish.test.ts`).
- **Five invariants, each with a test that fails without it.**
  A non-`present` state cannot be about the universe; `verified` requires a seal
  that reaches the root; `unattested` may say only `present` about a repository;
  silence requires `vendor_vex` evidence from the affected vendor; a withdrawal
  carries its retraction. See `tests/pool/schema.test.ts`.
- **A signature is not authorship.** `src/pool/seal.ts` proves the bytes match a key;
  only a key the reader pinned proves who wrote them. `verify` fails without one and
  `query --verify` projects silence down without one
  (`src/pool/verify.ts`, `src/pool/query.ts`, `tests/pool/publish.test.ts`).
- **One signature per bundle, not per record.** The leaf is the item without its own
  `provenance.seal`, leaf and node hashes are domain-separated, and the header's
  one ed25519 signature covers the root and the measured cost
  (`src/pool/seal.ts`, `src/pool/publish.ts`, `tests/pool/publish.test.ts`).
- **Silence never leaks downward.** A reader that has not verified seals is told
  `present` with the stored state in `withheld`. An item whose path does not reach
  the root is projected the same way, never dropped (`src/pool/query.ts`,
  `tests/pool/query.test.ts`).
- **There is no write path on the read surface.** Three routes, `GET` only, closed
  and typed selectors, and no field that becomes a tool argument
  (`src/pool/serve.ts`, `tests/pool/query.test.ts`). An item may never cause an
  action.
- **Cost is measured or labelled assumed, never blended.** Compute comes from the
  CPU the run spent; €9.23 of review is an assumption and travels in its own field
  (`src/pool/cost.ts`, `tests/pool/cost.test.ts`).

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; there is no coverage floor for this directory.

```bash
pnpm vitest run tests/pool
```

`schema.test.ts` (the five invariants and the arithmetic a schema cannot do),
`publish.test.ts` (publishing, every refusal, and every way a published bundle can
be altered), `query.test.ts` (the projection and the HTTP face), `cost.test.ts` (the
measured figure against the assumed one), `cli.test.ts` (`arniko pool` end to end).

## Owner

Department 4 — Contract and reporting, which owns what a customer can hand to an
auditor and therefore what a published record has to carry. The proof format is
department 3's (`src/verify/`); the design is `plans/THREAT-POOL.md`.

## Never

- Never publish a record whose proof did not run and prove.
- Never let a state that asserts an absence reach a reader that did not verify it.
- Never take a tool argument from an item's text.
- Never describe a record set as reviewed when it was not.
