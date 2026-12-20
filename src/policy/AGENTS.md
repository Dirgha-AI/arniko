# `src/policy/` — the declarative gate, ignores and baselines

## Purpose

Judge one findings document against a policy, a baseline, an ignore file and a
snapshot freshness requirement. `arniko policy check` is the command and
`arniko policy baseline` writes the accepted set. The engine takes parsed
values and returns a structured decision, so a pipeline can use it without the
CLI.

## Invariants

- **An error is never a pass.** A policy, baseline, ignore file or required
  snapshot that cannot be read is exit 2, whatever the findings say. Enforced in
  `src/policy/engine.ts`, tested in `tests/policy/engine.test.ts`.
- **A stale snapshot is surfaced, and only fails when required.** Its state,
  age and window are in every decision; a policy that requires it turns that
  into exit 2. `src/policy/snapshots.ts`.
- **An excluded finding stays counted.** Document suppressions, ignore rules
  and path exceptions each add to a count and keep the finding's id in the
  report. Nothing is silently dropped. `src/policy/ignore.ts`,
  `src/policy/engine.ts`.
- **An expired ignore excludes nothing.** The finding is actionable again and
  the expiry is reported. `tests/policy/ignore.test.ts`.
- **A new-only gate needs a baseline.** Without one it is exit 2, because it
  can neither pass nor fail honestly. `src/policy/engine.ts`.
- **One identity per role.** Baseline matching keeps the location-class key and
  the stable id apart and says which one matched. `src/policy/baseline.ts`.
- **The order is total.** Priority is score then the contract's finding order.
  Two runs over one set are byte-identical. `src/policy/prioritize.ts`.
- **The score is the risk model, not a second one.** `src/scoring/risk.ts`
  supplies the factors; this module only joins a contract finding to the feeds.
- **The licence section is the licence gate's own vocabulary.** `licenses` is
  read by `readLicensePolicySection` and decided by `evaluateLicensePolicy`;
  `src/policy/licenses.ts` joins them and never re-derives an action.
  `arniko licenses` calls it, so the command and the engine cannot disagree.
- **A policy without a section still validates.** The section is additive; an
  old `arniko.policy/1` file gates findings exactly as it did.

## Tests

The five conditions a module meets to count as tested are in
`docs/testing.md`; there is no coverage floor for this directory yet.

```bash
pnpm vitest run tests/policy
```

`ignore.test.ts` (glob matching, expiry, refusals), `snapshots.test.ts`
(freshness windows both ways, fail-closed), `baseline.test.ts` (key vs id,
expiry, saving), and `prioritize.test.ts` (feed join, explained factors,
determinism). `engine.test.ts` holds the gate matrix and exit codes, and
`cli.test.ts` runs the command's exit codes end to end. `license-section.test.ts`
covers the licence section's five decisions, policy-versus-CLI agreement and
both policy shapes.

## Owner

Department 1 — Scanners and adapters, which owns the finding model the gate
reads.

## Never

- Never let an unreadable policy, baseline or snapshot read as a pass.
- Never let the CLI and the policy engine disagree on a decision: the engine
  is the one answer, and the CLI renders it.
- Never apply a baseline entry past its expiry, or match one by id when the
  contract says key.
