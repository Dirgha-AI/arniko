# 0051. Finding category filtering reads explicit metadata

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/categoryFilter.ts`, `src/index.ts`, `tests/triage/categoryFilter.test.ts`, `tests/triage/categoryFilter.exports.test.ts`, `docs/finding-categories.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

A finding category filter needs a closed vocabulary: `security`,
`correctness` and `maintainability`. The existing contract finding has a
free-form `category: string | null` field (`src/contract/types.ts:381`), but
neither that field nor severity, state, CWE, rule identifiers, source, analysis,
judgement, confidence, evidence, failures or result counts defines this
vocabulary. Treating any of them as a category would invent metadata and could
turn "not categorized" into a factual claim about a finding. Runtime callers can
also supply values outside the TypeScript metadata type. Filtering must explain
those entries without losing unrelated valid matches or stable finding identity.

## Decision

`src/triage/categoryFilter.ts` filters existing `ContractFinding` objects using
a separate map keyed by finding object identity. A supported metadata value is
exactly one of `security`, `correctness` or `maintainability`; the filter never
derives one from another finding field. Selection is case-sensitive, is
validated before metadata access, rejects unsupported values with `TypeError`,
and combines multiple selections with OR. Cross-facet AND occurs only when a
caller explicitly composes independent filters; this filter does not infer it.
An empty selection matches no entries.

Each input entry either matches or has one explained exclusion. No map entry is
`missing_metadata`. A supported category outside the selection is
`not_selected`. Any present unsupported value, including mixed case, surrounding
whitespace, `null`, `undefined` or a non-string, is `unsupported_metadata`.
Exclusions preserve the original finding reference and never turn unsupported
metadata into a category or finding state. Returned matches retain input order
and object identity and never mutate an input array, finding, evidence or
failure. The package root exports the function, category constant and public
types. The filter is a view over findings, not taxonomy assignment or a claim
that excluded findings are absent.

## Consequences

- Allowed: callers may supply explicit metadata separately and display only
  matching findings while retaining an explanation for every excluded entry.
  Runtime metadata outside the static type produces `unsupported_metadata`
  rather than aborting the remaining result.
- Forbidden: guessing a category from `ContractFinding.category`, severity,
  CWE, `rule`, `ruleSource` or `ruleSources`; from analysis findings,
  `judgement` or confidence; or from state, evidence, failures or result counts.
  Normalizing invalid values, silently mapping them, treating a missing label as
  a category, filtering through a lossy id join, or mutating the finding document
  is also forbidden.
- Cost: triage callers must preserve explicit metadata beside the finding
  objects and supply it to every filtered view. This module does not invent an
  assignment or provenance mechanism for one.

## What would reverse this

A versioned contract that carries these exact categories and their provenance
could replace the separate map. A new decision record would then define how
legacy uncategorized findings are handled without inference.
