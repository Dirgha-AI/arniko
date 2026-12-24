# `src/benchmark/` — the labelled corpus and the published numbers

## Purpose

Answer "how good is it, and how would you know" with a number somebody else can
reproduce: a fixed corpus of vulnerable, safe and negative cases, external suites
(OWASP Benchmark for Python and Java), the scoring that turns two scan reports
into recall and precision, and the report that publishes the false negatives
alongside them.

## Invariants

- **A case is scored by its label, and the label is data.** `case.json` names the
  class, the CWE, the scanners that should see it and the justification; scoring
  never infers a label from a finding. A case with no label is not scored, and the
  run says so rather than counting it as a miss or as a true negative.
- **The false negatives are printed.** Every report carries the cases the engine
  did not detect, beside the score. A recall figure without its misses is the
  number this module exists to stop being quotable.
- **CWE match and file-only match are reported separately.** They differ by up to
  a factor of two on the same run, and a single figure hides which convention it
  used.
- **Findings in code the suite does not label are counted in neither column.** The
  OWASP suites ship their own framework code; charging a scanner for a finding
  there measures the suite's gap, not the scanner's precision.
- **The suite digest identifies the run.** A report names the digest of the suite
  it scored and the engine and ruleset version, so two reports are comparable or
  visibly not.
- **A published number belongs to a named configuration, and the shipped one
  comes first.** A suite's descriptor lists every rule configuration it publishes
  a number for; exactly one is marked `shipped`, and it must be the first row. The
  configuration a default install runs is Arniko's recall; a row from a pack an
  operator has to opt into is that pack's, and the page says so in the row. A
  registry pack has no commit, so its row says "not pinned" instead of printing a
  digest it does not have.
- **The tables are rendered, never maintained.** Every row on a suite's page is
  produced from `benchmark/results/<suite>/<configuration>.json`, which the run
  writes and commits; `tests/benchmark/provenance.test.ts` fails if a page's row,
  the README's quoted numbers, or rules.md's quoted numbers disagree with those
  documents, or if a result document was produced by a different pack than its
  configuration names.
- **A scored run that could not finish is not a score.** A suite that failed to
  scan, or a scanner that did not run, is reported as such; the score is withheld
  rather than computed over a partial run.
- **Coverage honesty is measured, not assumed.** `src/benchmark/coveragebench/`
  runs the built CLI against a corpus of scenarios where scanner binaries are
  missing, broken or partial (`benchmark/coveragebench/`). Every requested
  scanner must appear with a status, a run where nothing completed must exit
  non-zero with a named reason, and a clean repository must look different from
  a missing scanner. The pass/fail matrix is rendered from
  `benchmark/coveragebench/results.json` by `pnpm coveragebench`.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/benchmark
```

`benchmark.test.ts` (the corpus loads, every case has a label, and a fixed
scanner output scores to the expected recall and precision), `suite.test.ts` (the
OWASP suite definitions, the digest and the two conventions), `rules.test.ts` (the
first-party rule pack against the corpus), `proof-report.test.ts` (the report
that carries the misses) and `coveragebench.test.ts` (the coverage-honesty
checks on synthetic captures, and the fast scenarios against the built CLI).

## Owner

Department 6 — Corpus and benchmark. This module answers for every published
number: a figure in `docs/benchmark-*.md` is this department's claim.

## Never

- Never change a label to make a score better, and never delete a case that is
  missed. A corpus edit is a published-numbers change and needs its own note.
- Never publish a score from a run whose suite digest or engine version differs
  from the one the report names.
- Never count an excluded or unscored case inside a rate. The denominators are
  printed for the same reason the misses are.
- Never let a scanner that did not run contribute a zero: an unrun scanner is a
  gap in the run, not a detector that found nothing.
