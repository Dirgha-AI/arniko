# `src/performance/` — batch scanning

## Purpose

`batch-scanner.ts`: clone a list of repositories and scan each one, with a
progress callback. It contains a cloned-command path and an empty findings loop
(`const findings: Finding[] = []; // run scanners here`).

**Nothing is wired, and the scan body is a stub.** No test covers it. A batch
runner that returns an empty finding list for every repository is exactly the
false-clean shape the product forbids, so it must not be adopted as-is.

## Invariants

- **A stub that returns no findings is not a scanner.** It is a placeholder and is
  named as one.
- **If it is ever wired**, each repository's result carries the same
  three-outcome status the scan path uses (`completed` | `skipped` | `failed`)
  and an error field that the caller reads.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

None.

## Owner

Department 7 — Release and distribution.

## Never

- Never run it against a customer's repository list while the scan body is empty.
- Never report a batch whose every repository produced zero findings as a clean
  batch.
- Never keep a second copy of the clone/scan logic; when this is needed, it calls
  `ArnikoOrchestrator`.
