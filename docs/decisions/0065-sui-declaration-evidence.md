# 0065 — Sui visibility and abilities remain literal, local evidence

- **Status:** Accepted
- **Date:** 2026-12-29
- **Decision owner:** Department 2 — Code graph and analysis
- **Governs:** `src/graph/`, `src/graph/parse/`

## Context

ADR-0064 established one dialect-neutral Move reader. Its declaration loop at
`src/graph/parse/move.ts:177` recognises a `struct` only when that keyword opens
the declaration, so Sui's `public struct` is skipped. Its function reader at
`:297` recognises `public(package)` for exportedness but discards the scoped
spelling. Struct declarations at `:263` retain no literal `has` ability list.
Those omissions lose source evidence; filling them with inferred object owners,
authorized callers or cross-file targets would instead invent evidence.

## Decision

Extend the one existing `move` reader, not the language registry. Find a
`struct` behind its visibility prefix and retain canonical scoped function
visibility such as `public(package)` in `FuncRec.decorators`. Keep package/friend
visibility non-global. Add optional `ClassRec.abilities` with the validated
`key`, `store`, `copy` and `drop` names following `has`, in source order.
 Malformed ability lists are parse failures. Visibility and ability
syntax is declaration evidence only: it creates no source, sink, ownership,
authorization, execution, object-resolution, cross-file or nonlocal-dataflow
claim. Reparse unchanged files by bumping both `PARSER_VERSION` and
`RECORD_VERSION`; leave `RESOLVER_VERSION` unchanged because binding is not
changed.

## Consequences

The Sui conformance corpus can assert visible struct declarations, scoped
visibility and literal abilities while retaining the shared reader's local-call
and untainted-entry boundaries. Cached rows from older record shapes cannot
silently omit the new field. No second language, maturity tier or dialect
inference is added. Department 2 pays the cost of syntax validation and cache
invalidation; consumers that need semantic object or authorization analysis
still need separate evidence and a later decision.

## What would reverse this

A verified Move grammar with complete visibility/ability semantics, or an
explicit requirement for semantic object/authorization analysis backed by
execution or resolved cross-module evidence, would justify replacing this literal
syntax boundary rather than extending these fields into verdicts.
