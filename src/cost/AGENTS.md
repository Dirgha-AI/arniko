# `src/cost/` — the cost preview

## Purpose

Answer "what will this scan cost" before it runs: files and lines measured from
the target, CPU-second and wall-clock ranges per scanner, model tokens for the
adapters that call a model, and provider spend when a price is supplied.

## Invariants

- **Every rate is a planning constant with a provenance comment.** The rates were
  calibrated by timing real tools on real trees; the comment on `TOOL_RATES` names
  the measurement and the tool version each figure came from.
- **A figure is a range, and the range is wide on purpose.** This is a budget, not
  a promise; a caller that needs the real number times the scan.
- **`--diff <rev>` measures only the changed files**, and says which revision it
  compared against.
- **`--format json` carries the per-scanner basis and the assumptions**, so the
  number can be audited rather than trusted.
- **A rate with no measurement behind it is labelled as derived** and names the
  measured rate it came from.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/cost
```

`estimate.test.ts` (the arithmetic and the assumptions), `cli-cost.test.ts`
(`arniko cost` end to end, including `--diff`), `calibration.test.ts` (times real
binaries on two real trees and compares against the predicted range; runs only
where the binaries exist, and fails loudly when a timing falls outside the range).

## Owner

Department 6 — Corpus and benchmark, which owns the published numbers.

## Never

- Never replace a measured rate with an intuition, and never delete the comment
  that records the measurement.
- Never present a point estimate where the model gives a range.
- Never count model tokens for an adapter that does not call a model.
- Never let the calibration test pass by skipping silently where the binaries are
  installed.
