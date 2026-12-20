# `src/verify/` — the execution harness

## Purpose

The only part of Arniko allowed to move a finding to `exploitable`. It generates
a check for a finding, runs it in a container against the project's own code, and
reads what happened. `exploitable` means "a check ran and the assertion arrived";
nothing else produces it.

## Invariants

- **Three verdicts and no more:** `proven`, `not-reproducible`, `inconclusive`.
  `inconclusive` is not a soft `proven`: a check that never ran, timed out, or
  failed for its own reasons proves nothing, and the record says which of those
  happened.
- **`src/verify/state.ts` is the chokepoint.** One file, one transition.
  `stateForRecord` throws `ExploitabilityRequiresProof` when a `proven` record
  has no executed run or no failing assertion. If you find another path that sets
  `exploitable`, it is a defect.
- **Docker is required and there is no weaker fallback.** The sandbox runs with no
  network, a read-only mount of the original tree, a writable scratch copy, and
  memory, pid and wall-clock caps. A result produced without that isolation is
  `inconclusive`.
- **Availability means the caps can be applied, not that the daemon answers.**
  `sandboxAvailable()` starts one container with the sandbox's own limits and
  reports a refusal once, as `no sandbox available: ...` (decision 0025). A host
  that answers `docker version` and cannot apply limits otherwise turns its own
  failure into a finding's `reason`.
- **Six CWEs have templates**: `CWE-89`, `CWE-78`, `CWE-22`, `CWE-95`,
  `CWE-79`, `CWE-918`. Anything else is refused with a reason, never guessed
  at. CWE-79 proves only a raw tag in the response (escaping keeps a marker
  intact, so a marker is not a proof), and CWE-918 proves only a callback to the
  harness's own loopback listener: no callback is `inconclusive`, never
  `not-reproducible`.
- **Framework detection reads manifests and nothing else.** No framework is
  inferred from a filename; an unreadable manifest is reported.
- **The proof record carries the evidence a reviewer needs**: the assertion, the
  execution, the image id and the arrival evidence. A record missing any of them
  cannot legitimately reach `proven`; `tests/verify/reports-and-state.test.ts`
  covers the refusal.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/verify tests/e2e/verify.test.ts
```

`templates.test.ts` (one per CWE), `xss-ssrf-templates.test.ts` (the two new
templates and their refusals), `manifest.test.ts` (detection and its
refusals), `probe.test.ts` (symbol discovery), `reports-and-state.test.ts` (the
state chokepoint), `verifier.e2e.test.ts` and `tests/e2e/verify.test.ts` (a real
container, skipped where Docker is absent), `cli.test.ts` (`arniko verify`).
There is no coverage floor for this directory.

## Owner

Department 3 — Verification and proof. It owns the only number no competitor
produces.

## Never

- Never set `exploitable` from a model's opinion, a static analysis, or a check
  that did not run.
- Never let a template guess a parameter, a route or a payload the code does not
  support; a generated check that cannot be made specific must return
  `inconclusive` with the reason.
- Never weaken the sandbox to make a check pass — no network, no writable mount
  of the original tree.
- Never treat "no effect observed" as `not-reproducible`. That requires a check
  that ran and did not trigger.
