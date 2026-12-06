# `src/scanners/` — adapters, execution, licensing

## Purpose

One file per external tool, one class extending `BaseScanner`, one entry in
`src/scanners/index.ts`. The directory's whole job is to turn another tool's
output, or its failure, into an `ScanResult` that says which of the three things
happened: it found something, it ran and found nothing, or it broke.

## Invariants

- **`src/scanners/execution.ts` is the only place that decides "nothing found".**
  An adapter calls `runTool` and reads its outcome; it never inspects an exit
  code or an empty string itself. Six adapters once made that decision in their
  own words and three of them read a fatal error as a clean scan.
- **Every CLI entry declares `signals` in `src/scanners/signals.ts`**: the exit
  codes that carry a report (`ran`), where the report arrives
  (`stdout` | `file` | `none`), the tool's own empty-document predicate
  (`empty`), and `emptyStream: 'clean'` only for a JSON-lines emitter that writes
  nothing when it finds nothing. A CLI entry without `signals` does not
  typecheck.
- **A scanner that cannot run is `skipped`, with a reason naming the binary and
  the version probe.** It is never `completed` with zero findings. A service
  scanner with no credential or endpoint is `skipped` with a reason naming what
  it needs.
- **One result is one finding, however many rule sources claimed it.** An
  adapter that runs its engine once per rule source — opengrep does — reports the
  same match twice when two packs ship one rule id. A result's identity is its
  tool, rule id, file, line and CWE; the source is not part of it, and every
  claimant goes in `ruleSources`. Nothing is merged across a file, a line or a
  CWE (ADR-0015, `tests/scanners/rule-claim-identity.test.ts`).
- **A parse failure is `failed`/`parse_error`, including valid JSON of the wrong
  shape.** Returning an empty list from a parser that threw is the defect this
  directory exists to prevent.
- **Severity is normalised once**, by `normaliseSeverity` in `contract.ts`, which
  maps numeric CVSS and the dozen label spellings tools use onto five levels.
- **Run evidence travels in result metadata, under the enlisted keys.** An adapter that
  knows its own version, a VEX digest, or the signed/verified state of its report records
  them in the `ScanResult` metadata (`scannerVersion`/`toolVersion`/`version`, a `vex`
  record, `signed`, `signatureVerified`); the orchestrator lifts them onto the scanner
  report and the findings (`evidenceOf` in `src/orchestrator.ts`). Nothing recorded stays
  absent — a version is never read off a package, and a signature is never its own
  verification.
- **A licence is a field on the registry entry.** A hosted deployment
  (`ARNIKO_DEPLOYMENT=hosted`) does not run a tool whose licence forbids it, and
  reports `skipped` with the licence named. A missing licence record is not
  permission. An unrecognised deployment value throws at startup.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/scanners tests/scanners.test.ts
```

- `false-clean-contract.test.ts` drives **every** CLI adapter through a stub
  binary against each adversarial shape (empty report, lost report, unparseable
  report, nonzero-because-it-found-something, diagnostics-only stderr).
- `captured-run.test.ts` and `tests/fixtures/output/` prove each parser against
  real captured output; regenerate with `node scripts/capture-scanner-fixtures.mjs`.
- `licensing.test.ts`, `coverage-vocabulary.test.ts`, `unavailable-tool-policy.test.ts`,
  `parsers.test.ts`, `failure-handling.test.ts`, `api-adapters.test.ts`,
  `heuristic-adapters.test.ts`, `documentation-shapes.test.ts` cover the rest.

Coverage floor: **78% lines** for `src/scanners/**` in `vitest.config.ts`, pinned
from the CI-measured figure.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a tool that breaks
quietly and reads as a clean result.

## Never

- Never add a CLI adapter without all four: a `signals` entry, a captured-output
  fixture, a parser test, and a row in the false-clean table.
- Never let an adapter invent a finding for input the tool did not report.
- Never treat a nonzero exit as failure without checking `signals.ran`: TruffleHog
  exits 183 *because* it found secrets.
- Never add a licence value you have not read in the upstream project's own
  files, and never mark a tool `hostable: true` without a stated position in
  `NOTICE`.
- Never normalise severity at the call site; the single mapping is the contract.
