# `src/scoring/` — risk factors and SLA classes

## Purpose

Turn a finding into a decomposable risk, and a scan into one score that orders
scans against each other. Every factor carries its value, its provenance and its
evidence, so a reader can see why a finding is P1 rather than P0.

```
risk = base × reachability × exposure × exploitability × asset value
```

## Invariants

- **No bare number.** A finding risk is never reported without its five factors.
- **Provenance is one of `measured`, `configured`, `assumed`.** An assumed factor
  is **0.5**, the midpoint: uncertainty must not read as safety, and an
  assumption must not read as a measurement.
- **A measured factor is never 0.** An unreachable route, and a service that is
  deployed with no network path described in the tree, are priced at 0.1, because
  a zero product cannot be decomposed back into the factor that zeroed it. A file
  no manifest claims at all is a different case and is `unknown` — 0.5 — not 0.1:
  absence of evidence is not evidence of absence.
- **The scan score is a union, not a sum:**
  `score = 100 × (1 − Π(1 − rᵢ / 10))`. It rises with severity and count and
  never exceeds 100. It is not a CVSS equivalence and must not be described as
  one.
- **A refusal or an indecision stays `unknown`.** `reachabilityCapture.ts` maps
  the graph's answer onto the factor; `not_analysed` must not become
  unreachable. The captured snapshot is stored on the scan so a read reproduces
  the score without a graph open.
- **An SLA class answers "how soon", not "how bad".** Triage is a commitment
  Arniko can keep; the remediation window is advisory. Both the class and the
  severity are reported.
- **A ranking is deterministic and decomposed.** `rank.ts` orders canonical
  findings by severity, state and configured integer deltas. Each position
  records the components that sum to it, and no rule can drop a finding
  (ADR-0032).

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/scoring tests/scanners/coverage-vocabulary.test.ts
```

`risk.test.ts` (the formula against known cases, provenance, the assumed
default), `exposure.test.ts` (the factor bands), `provider.test.ts` (the
reachability seam), `reachabilityWire.test.ts` (capture and replay),
`rank.test.ts` (order, rule matching, the component sum and config refusal).

## Owner

Department 6 — Corpus and benchmark, which owns the scoring and the published
numbers. The exposure inputs come from department 4's deployment analysis
(`src/context`), and the reachability inputs from department 2.

## Never

- Never set an unknown factor to 0 or 1 to make a score look better or worse.
- Never add a factor without a provenance path and an entry in
  `docs/risk-model.md`.
- Never change the formula without an ADR that says so — published benchmark
  numbers become incomparable with the previous release, and that has to be a
  written decision rather than a diff.
- Never publish a score without the deployment descriptor it assumed.
