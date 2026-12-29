# 0049. Language identity is one mapping, and maturity is a declared capability set

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/graph/language-identity.ts`, `src/graph/language-maturity.ts`, `src/graph/cli.ts`, `docs/languages.md`, `tests/graph/language-identity.test.ts`, `tests/graph/language-maturity.test.ts`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

Language names, aliases and extensions lived in three maps:
`RULE_LANGUAGES` in `src/extensions/rules.ts`, `LANG_ALIASES` in
`src/cli/targets.ts` and `LANG_EXTENSIONS` in `src/graph/languages.ts`. Nothing
in the tree declared what a language's extractor proved, or what it did not
claim. A label such as "supported" would have implied capabilities that no
corpus checked.

## Decision

One identity record per language maps its id, canonical name, aliases and
extensions to the reader that reads it. A separate maturity record declares a
language's lifecycle, capability flags, limits and conformance corpus. A
language without a maturity record is `undeclared` with a reason. No label
implies analysis scope, rule inventory or nonlocal analysis.

## Consequences

- `arniko graph languages` is the public surface for both records.
- A capability flag is true only when a conformance corpus in the same change
  proves it.
- A new native language adds one identity and one maturity record.
- The existing name and extension maps are held to the registry by
  `tests/graph/language-identity.test.ts`.
- A declaration costs one conformance test per language.

## What would reverse this

A language whose reader is chosen per file rather than per identity would need
a mapping richer than an extension and a name.
