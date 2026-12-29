# 0060. Taint suppression requires source-path evidence for each finding

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/taintSuppressionLimit.ts`, `src/triage/index.ts`, `src/index.ts`, `src/triage/AGENTS.md`, `src/AGENTS.md`, `tests/triage/taintSuppressionLimit.test.ts`, `docs/taint-suppression-limitation.md`, `GLOSSARY.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Inline exclusions attach to individual findings (`src/contract/inline.ts:107-143`).
A contract path is an ordered entry-to-sink witness (`src/contract/types.ts:162-169`).
The graph's taint tracer reconstructs one predecessor chain for a sink
(`src/graph/trace.ts:616-688`). That chain does not enumerate every possible source.
Excluding one returned route cannot exclude a different route, every finding from a
rule, or sources the trace never returned. A path start is not necessarily the
exact source expression. The graph records the entry location. An integration
needing expression-level suppression must supply that provenance rather than
infer it.

## Decision

`src/triage/taintSuppressionLimit.ts` is a pure admission guard. It reads supplied
finding and path witnesses plus structured source directives. A supported path has
at least two hops. Every hop has a non-empty file and a positive integer line.
Every graph hop uses a declared `PathHop.via` shape, with entry first and sink last.
The guard admits one witness only when a directive with explicit rule scope covers
that path's exact start coordinates. Every other valid path witness is retained
individually. Missing, incomplete, non-taint or conflicting path provenance yields
an admission-assessment `unknown`. A malformed directive is separately `refused`.

`admit` is never exclusion authority and never assigns a finding state. An
integration must validate three things before applying an exclusion. First, sink
identity. Second, the exact source range or span rather than an entry file line
alone. Third, source-revision identity, by matching the annotation's revision or
digest to the revision being assessed. A stale annotation at an unchanged file and
line can match this coordinate guard. It supplies no revision attestation. The
guard does not parse source text, discover annotations, run or widen taint tracing,
or infer coverage from labels. An empty directive input is not a claim that no
inline directives exist.

## Consequences

- Allowed: independent admission of graph-shaped paths with entry and sink hops.
  Contract-shaped finding paths with a confirmed sink also qualify. Every hop's
  coordinates and graph `via` must be validated. Unscoped directives still match
  each path start.
- Forbidden: rule-wide removal, all-source coverage from one trace, and pathless
  admission from a sink location or taint-labeled string. Unknown or refused input
  is never permission to suppress. One admitted witness must not hide a retained
  witness that shares its finding id or rule.
- Cost: an integration must preserve one record per returned path and supply parsed
  directive provenance. It must also complete sink, range/span and revision checks
  before exclusion. One trace cannot establish all-source coverage or
  expression-level suppression.

## What would reverse this

A taint analysis and inline reader could return all relevant path findings with
exact source-expression provenance and auditable coverage. That would support a
broader admission routine. Per-finding evidence and explicit unknown and refused
outcomes would still be required.
