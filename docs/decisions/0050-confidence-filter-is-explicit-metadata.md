# 0050. Confidence filtering uses explicit rule-author metadata

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/confidenceFilter.ts`, `tests/triage/confidenceFilter.test.ts`, `docs/finding-confidence.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

A findings view needs to select findings by rule-author confidence. Each stable
finding carries `id` (`src/contract/types.ts:366-369`). Its
`judgement.confidence` describes the recorded analysis judgement
(`src/contract/types.ts:268-277`). Inferred graph edges can lower that value.

The two meanings differ. The contract has no author-confidence field. A filter
therefore cannot infer that value from a finding or an absent value.

## Decision

`src/triage/confidenceFilter.ts` accepts existing findings and explicit author
metadata, keyed by stable finding id. Each entry declares
`kind: "rule_author"` and exactly `low`, `medium` or `high`; exact selected
labels use OR semantics. Unselected, missing, or malformed entries receive
explained exclusions; invalid query labels are rejected. The helper preserves
original findings, state, evidence and failures; it never substitutes native
judgement confidence, invents values or edits findings.

## Consequences

- Allowed: callers may compose this confidence row with other filters by
  applying those filters to its matched findings.
- Forbidden: defaulting absent confidence, converting it to a percentage or
  likelihood, reusing analysis confidence, changing native findings, or naming
  a finding excluded without a reason.
- Cost: every caller must supply honest author-confidence metadata and retain
  the returned exclusion records when it presents a filtered subset.

## What would reverse this

A contract revision could define author confidence directly on every finding.
That field must remain distinct from judgement confidence and carry provenance.
The separate dictionary would then be unnecessary.
