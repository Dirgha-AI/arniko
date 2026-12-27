# 0034. Autofix applies only what it can re-parse

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/autofix/`, `src/scanners/opengrep.ts`, `src/cli.ts`, `docs/autofix.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

The autofix engine existed in `src/autofix/` and was exported from the package.
No command called it. `src/cli.ts` had no `--autofix` flag and no `fix`
subcommand. A user could not apply a patch the engine could already build.

The Opengrep adapter read a rule fix from `extra.metadata.fix`. Semgrep and
Opengrep report it on `extra.fix`. The matched range is on `start` and `end`.
Measured with Opengrep 2.0.0 on 2026-12-27, `extra.fix` was `sys.exit(1)` and
`extra.metadata` was empty. Every rule-defined fix was dropped before the
engine saw it.

The engine writes a patch only after the patched source parses again. A
rule-defined fix can name any language the rule supports. The engine has
parsers for Python, JavaScript and TypeScript only.

## Decision

`arniko scan --autofix` runs the engine over the reported findings. It writes
each patch that parses again. `--dryrun` prints the diffs and writes nothing.
`arniko fix --findings <document>` applies recipe fixes from a contract
document. It exits 1 when any finding went unread. The Opengrep adapter keeps
`extra.fix` and the reported range. The engine applies a rule-defined fix to
that range before any recipe. A rule-defined fix on a language the engine
cannot re-parse is reported `unsupported-language`. A fix with no range, or a
range that addresses no text, is `rejected`. Both make the report incomplete.

## Consequences

- A rule fix is applied where the engine can verify the result.
- A rule-defined fix on another language is refused with a named reason.
- `arniko fix` reads a contract document, which carries no rule-defined fix
  text. That path applies recipes only.
- A suppressed finding is not patched.
- The scan exit code stays the gate decision. Autofix gaps are printed and do
  not change it.

## What would reverse this

A parser for another language in `src/autofix/source.ts`. A contract field that
carries rule-defined fix text, so `arniko fix` can apply it from a saved report.
