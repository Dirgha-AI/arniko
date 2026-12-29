# 0042. A rule collection is a native document, not an imported rule format

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/extensions/`, `tests/extensions/`, `docs/extensions.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

A customer who writes several related checks wants one file, not one file per
check. The wider rule ecosystem stores rules under a top-level `rules` key, with
each rule's fields immediately below it and a `languages` list. Arniko's
declarative document (`arniko.check/1`) holds one check and selects files with
globs.

Copying that shape as if it were compatible would be a false claim. The native
engine matches text conditions, not structural patterns, and has native parsers
for a fixed set of languages. A rule that silently became a text match, or a
language name that selected nothing, would read as a policy applied when it was
not.

## Decision

A rule collection is a separate native document version, `arniko.rules/1`. Its
rules sit under a top-level `rules` key, with each rule's fields immediately
below it. A rule carries the public interface this build reads: `id`, `message`,
`severity`, `languages` and the native text conditions under `match`, plus the
optional metadata and `examples` of a check document.

Structural pattern syntax, metavariable constraints, rule modes, fixes and
per-rule paths are refused with the key named, not converted into a text match
that would look like the same rule. `languages` binds to the native language
identity in `src/graph/languages.ts`: a rule reads the files whose native
language is one of the declared ones. A language this build has no native parser
for is an error naming the supported set. A collection is read from the local
bundle only; no registry or URL is fetched.

## Consequences

- A rule collection cannot claim structural matching, a registry, or a language
  the native parsers do not read.
- A collection that does not validate fails the whole bundle, as a check
  document does.
- Adding a pattern operator or a language is a separate change with its own
  tests. The collection schema does not grow by accepting a key it ignores.

## What would reverse this

A native structural pattern engine whose semantics are tested per language.
