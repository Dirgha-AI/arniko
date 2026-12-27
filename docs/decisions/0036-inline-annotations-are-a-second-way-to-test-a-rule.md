# 0036. Inline annotations are a second way to test a rule

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/rules/`, `docs/rule-packs.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

`arniko rules test` asks every rule for three fixture directories: `vulnerable`, `safe` and `negative` (`src/rules/fixtures.ts`).
A rule set imported from a Semgrep or Opengrep repository carries its tests as comments in the source file instead.
Those comments are `ruleid:`, `ok:`, `todoruleid:` and `todook:`, plus a `<name>.fixed.<ext>` file for a rule's own `fix:`.
Rewriting those tests into fixture directories would lose the line each assertion applies to and the fix expectation.

## Decision

`arniko rules test` reads inline annotations as a second kind of test beside the fixture directories.
An annotation applies to the next code line, or to its own line when written after code.
A comment counts only when the annotation starts it.
A `<name>.fixed.<ext>` file beside the test file is compared with the text the engine's fixes produce.
Annotations are additive: a pack with fixtures runs both, and a pack with annotations and no fixture directory is tested by its annotations alone.
`--annotations <path>` reads annotated files from another file or directory.

## Consequences

- A rule set written for Semgrep or Opengrep can be tested without rewriting its tests.
- A pack with annotations and no fixture directory no longer reports the missing directory as a fault.
- A rule that no annotation names is `untested`, not `pass`.
- A fix test compares the whole file, so a rule whose fix touches another line reports `mismatch` with the first differing line.
- The harness starts the engine once per pack for its annotated files.

## What would reverse this

A rule format that carries its tests in a structured field, or a fixture layout that records the line each assertion applies to.
