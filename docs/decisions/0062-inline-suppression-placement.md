# 0062. Source-line annotations place exclusions by exact comment evidence

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/contract/inlinePlacement.ts`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Source review needs same-line and previous-line annotations with optional exact
rule lists. Missing annotations must not alter a finding. A skipped read, an
inexact rule name or a missing reason must never create an exclusion.

`src/contract/inline.ts` already handles native `arniko:ignore` directives.
`SEM-PLAT-066` separately owns rule-contract suppression. This decision adds no
shared-parser edit, derived index or dependency on that unmerged work.

## Decision

`src/contract/inlinePlacement.ts` exposes `inlinePlacementSuppressions`. It takes
one source snapshot, runs native matching first, and then adds bare or `:`-list
`nosemgrep` matches for findings the native pass did not match or refuse.
Comma-delimited IDs match `finding.rule` exactly and case-sensitively.

A comment beside code targets its own line. A comment-only line targets the
immediately following line, never skipping blanks. A block annotation belongs
to the line containing its token, not a later closing delimiter. Valid forms
are `//`, `#`, `--`, `;`, `/* ... */` and `<!-- ... -->`; quoted strings and
prose before a token are not annotations. A semicolon form is comment-only.

Both forms require ` -- reason`. Duplicate annotations, duplicate or malformed
IDs, wrong IDs, unexpected suffixes and stray block closers are colocated
refusals, with `findingId`, source and reason. Unrelated directives produce no
outcome. Read failures propagate; missing files produce no match.

A match returns `kind: inline`, annotation `file:line`, exact reason,
`acceptedBy: null`, no expiry and deterministic recorded provenance. It never
mutates a finding or derives reachability, exploitability or applicability.
`enabled: false` performs no reads and yields no matches or refusals; scan calls
supply the existing `--no-inline` choice through `applySuppressions`.

## Consequences

Native syntax, reason enforcement and evidence stay unchanged. The shared
suppression policy calls the helper, and the scan CLI disables it with
`--no-inline`. The source-text lexer covers only its explicit comment forms; it does not
claim language or processor parity. No `pattern-sources:`, `pattern-sinks:` or
taint `patterns:` suppression proof is added. Tests cover every successful form,
wrong line and rule, malformed and duplicate values, missing reasons, prose and
strings, two colocated annotations, block delimiters, reads and disabled input.
