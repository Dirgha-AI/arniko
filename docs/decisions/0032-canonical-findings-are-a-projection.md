# 0032. Canonical findings are a projection, and a merge is a claim record

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/contract/`, `src/scoring/`, `src/exporters/`, `schema/`, `docs/parity/`
- **Decision owner:** Department 4 - Contract and reporting

## Context

The parity work needs a canonical finding list, de-duplication, a configurable
severity ranker and an export bundle. Arniko already has one output contract,
`arniko.findings/2` (`src/contract/types.ts`), and ADR-0001 forbids a second
surface that invents its own shape.

open-kritt applies plain-Markdown rankers with a model. That order is not
reproducible from the document, so it cannot be tested here. It also reports
findings from several agents, which raises the merge question: two agents can
report the same line with different wording and different confidence.

The rejected alternatives were a second top-level findings document, which
drifts from `findings/2`, and a model-applied ranker, which cannot explain a
position.

## Decision

The canonical finding is a projection of `arniko.findings/2`, published as
`arniko.canonical-findings/1`. A canonical finding merges claims with the same
kind, location, normalised rule and excerpt digest; the excerpt is part of the
identity, so different evidence stays two findings. The group is represented by
one claim chosen by state urgency and then severity, so a merged finding never
combines one claim's state with another claim's severity. Every claim stays in
`sources`. The ranker is a JSON config of integer deltas over canonical fields;
it is deterministic, keeps every finding, and records the components of each
priority. A bundle is complete only when the scan and all its scanners
completed and the code analysis did not fail; otherwise the manifest is partial
and names finite reasons.

## Consequences

- A consumer reads one output contract and one projection. `findings/2` gains no
  second producer.
- A merge is auditable: `summary.claims` minus `summary.findings` equals the
  absorbed claims, and each claim carries its own scanner and verdict.
- A ranker position can be re-derived from the recorded delta and the finding's
  own severity and state.
- A bundle cannot claim completeness that the evidence does not support.
- Cost: two schema files to keep in step, and a merge key that is deliberately
  conservative. Similar findings from different rules stay separate until a
  later decision maps rule families.

## What would reverse this

A second consumer that needs raw scanner order, or a merge key that cannot be
derived from the contract without a scanner-specific table, would justify a new
record rather than an edit to this one.
