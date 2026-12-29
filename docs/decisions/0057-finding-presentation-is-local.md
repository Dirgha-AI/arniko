# 0057. Finding presentation is local grouping and ordering

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/findingPresentation.ts`, `src/index.ts`, `tests/triage/findingPresentation.test.ts`, `docs/finding-presentation.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

A report may need rows collected by rule without changing what the scan found.
The contract finding keeps an exact `rule` that may be null, a required id, one
of five severities, and a state with its evidence (`src/contract/types.ts:366-455`).
Triage separately defines the canonical severity order, including an `unknown`
level that the contract finding does not carry (`src/triage/severity.ts:153-169`).
A prefix match, a null coerced to a string, or a missing severity treated as the
lowest rank would present relationships or measurements the record does not have.

## Decision

`src/triage/findingPresentation.ts` presents existing contract findings without
changing the findings, their evidence, or the input array. By default it groups
by exact rule equality, with null as its own valid group. Groups order by their
most severe member using `canonicalSeverityRank`, then deterministically by rule;
an optional count ordering uses descending member count with the same
tie-breaking. Every group orders findings by descending canonical severity and
then ascending stable finding id.

An ungrouped presentation returns one flat, similarly ordered list. Requesting
group-count ordering for that flat list throws `TypeError`.

Runtime validation covers array shape, supported option values, non-null finding
objects, and only the four finding fields ordering reads: id, rule, severity and
state. Id must be a non-empty string, rule a string or null, and severity and
state enumerated contract values. Other missing, null or unsupported values throw
`TypeError` instead of being coerced.

This is not whole-schema or evidence validation. The valid unknown state, its
evidence, other unchecked fields and repeated ids remain untouched. Presentation
adds no priority, history, confidence, or finding state.

## Consequences

- Allowed: a consumer can render rule rows or a flat list while retaining every
  original finding object and all of its evidence.
- Forbidden: prefix or fuzzy grouping, merging findings, mutating severity or
  state, treating null and an absent rule as equivalent, or claiming a measured
  prioritization from display order.
- Cost: `src/triage/` validates the fields ordering depends on and returns new
  container arrays. Callers must handle the grouped and ungrouped result shapes.

## What would reverse this

A separately evidenced grouping identity or prioritization model would need its
own contract and decision record. This local presentation rule would change only
if that contract made the current exact-rule and stable-id ordering obsolete.
