# `src/engage/` - the engagement lifecycle

## Purpose

The noun a pentest has and a scan does not. An engagement has a signed mandate,
a step log, budgets and a resumable checkpoint. It is stored as one JSON file
per engagement, written atomically, and ends `partial` when any step did not
finish. `targets.ts` is the sibling store for the things an engagement may test:
one file per target, each pairing a name with the mandate that authorises it.
`arniko engage report --store <dir> --id <id>` renders a stored engagement with
its receipt chain.

## Invariants

- **No mandate, no engagement.** Creation refuses without a verified mandate.
- **A step is written after it completes, never before.** `checkpointAfter` is
  set on write; a resume continues from the last completed step and never
  re-runs a completed one.
- **`partial` is not clean.** `finish()` returns `complete` only when every step
  has an outcome; otherwise it returns `partial` and `unfinished` names each
  step with its reason.
- **Budgets stop, they do not warn.** `maxSteps`, `maxRequests`,
  `maxDurationMs`, `maxSpendMinor` each stop the engagement with a named reason.
- **Exit codes are the CLI contract:** 0 complete, 1 failed/partial, 2 fail-on
  hit, 130 cancelled — `exitCodeFor` returns nothing else.
- **Storage is crash-safe.** A write is temp-file plus rename; a kill mid-write
  leaves the previous engagement intact.
- **A target is parsed before it is written, and verified when a resolver is
  supplied.** An unverified mandate is refused, never stored. Publishing is a
  hard link, so a duplicate written concurrently is refused rather than
  replaced. Absent and damaged are different answers: a corrupt target file
  throws `TargetFileError`.
- **A report never invents evidence.** The store keeps outcomes, not evidence
  bytes, so a stored `proved` renders as `inconclusive` with the stored outcome
  named, and an unknown stored oracle reason is reported as `step-errored`.

## Tests

`tests/engage/lifecycle.test.ts`, `tests/engage/store.test.ts`,
`tests/engage/targets.test.ts`, `tests/engage/cli-report.test.ts`.

## Owner

Department 3 — Verification and proof.

## Never

- Never resume past an unfinished step without recording it.
- Never report a partial engagement as complete.
- Never write an engagement in place (no truncate-then-write).
