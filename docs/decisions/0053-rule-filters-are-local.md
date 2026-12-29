# 0053. Rule and ruleset filters are local and evidence-preserving

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/ruleFilter.ts`, `src/triage/index.ts`, `src/index.ts`, `tests/triage/ruleFilter.test.ts`, `tests/triage/ruleFilter.public.test.ts`, `docs/finding-rule-filters.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

A native finding carries a nullable rule identifier in `rule` and may carry
ruleset provenance in `ruleSource.id` and every entry of `ruleSources`
(`src/contract/types.ts:366-391`). There is no local operation that selects an
existing result set by those values.

A rule-id prefix or substring does not establish ruleset membership. The policy
record kept separate by ADR 0012 does not establish membership either. Treating
either as such would invent membership. Filtering during detection would also
narrow the analysis rather than only the reader's view.

## Decision

`filterFindingRules` is a deterministic, read-only projection over existing
findings. Selected rule ids use exact comparison and are ORed; selected ruleset
names are ORed against the union of `ruleSource.id`, `ruleSources[].id` and
explicitly supplied supplemental names. When both facets are selected their
results are ANDed. No name is inferred from a rule id, policy presence or a
service, and no scan or detection change occurs.

Omitted facets are inactive; empty, null, non-array, non-string and empty-string
selected options are rejected with a `TypeError`, never treated as select-all or
select-none. Indexed `for...of` validation visits sparse-array holes too and
finishes both facets before any finding is read.

A selected rule with no recorded id and a selected ruleset with no recorded
names remain as explained exclusions, distinct from mismatches. An empty or
whitespace-only id is missing. Trimming is used only for the presence check;
matching uses the original id, so whitespace is not normalized into a match.
Malformed native or supplemental values contribute no name. Qualified and
excluded entries retain their original finding and evidence identities. Any
caller combining facets applies its time selection before this local
rule/ruleset stage.

Both the triage barrel and the `.` package root expose `filterFindingRules` as
runtime and the entry, filter, exclusion-reason, exclusion and result contracts
as types. The package root uses separate runtime and `export type` declarations.

## Consequences

- Allowed: independent rule or ruleset selection, multi-select within either
  facet, and exact conjunction across both without changing the native finding.
- Forbidden: prefix or substring matching, normalising identifiers into apparent
  matches, inventing ruleset names from rule-id text or policy records, and
  silently turning an empty selection into an unfiltered result.
- Cost: callers must retain excluded rows and their reasons and must explicitly
  supply supplemental local ruleset context. They receive no hosted-management,
  scan-deduction or whole-repository claim from a narrowed view.

## What would reverse this

A finding schema that records a different authoritative rule/ruleset relationship
would justify a new decision. A use case for prefix or substring search would
need a separately named search operation, not a change to exact facet matching.
