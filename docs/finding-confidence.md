# Finding confidence

Rule-author confidence is separate from confidence in an analysis judgement.
The filter consumes explicit metadata supplied by the caller. It does not
estimate either form of confidence.

## Filter rows

| Row | Supplemental context | Selection semantics | Missing or unsupported context |
|---|---|---|---|
| Confidence | A dictionary keyed by stable finding id, whose entries declare `kind: "rule_author"` and `confidence: "low"`, `"medium"` or `"high"` | Exact labels; multiple selected labels use OR | The original finding is retained in an explained exclusion |

`filterFindingsByAuthorConfidence` in `src/triage/confidenceFilter.ts` applies
this row to existing contract findings. It returns matched findings and
explained exclusions. Both parts contain the original objects by reference.
The caller can apply other filter rows to the matched findings, which gives AND
semantics between rows.

A finding with no explicit entry never matches. Malformed metadata and labels
outside the three supported values also remain unmatched. The native
`judgement.confidence` value is not a fallback because it describes analysis
confidence rather than the rule author's assessment.

An unsupported selection label makes the query invalid and throws `TypeError`.
An empty selection matches no findings and gives every finding a
`author_confidence_not_selected` exclusion. Missing metadata instead produces
`missing_author_confidence`. Malformed or unsupported metadata produces
`unsupported_author_confidence`.

Filtering never edits a finding's id, state, judgement, evidence, suppression
or failure information. It is not a percentage conversion, a probability
estimate or a measurement of likelihood. ADR 0050 records the contract.
