# 0021. A rule verdict is not the engine's own verdict

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/rules/`, `docs/rule-packs.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

`arniko rules test` answers one question per rule: did it fire on the file it must
report, and stay silent on the file it must not. Opengrep ships a `test`
subcommand for exactly this, inherited from Semgrep, and delegating to it would
have meant less code to own.

The measurement ruled it out. Opengrep 2.0.0 over a pack with one taint rule and
a `vulnerable/`, a `safe/` and a `negative/` fixture, with the pack's directory as
the config:

```
$ opengrep test --config cfg fixtures
No unit tests found. See https://semgrep.dev/docs/writing-rules/testing-rules
No tests for fixes found.
EXIT=0
```

Handed a config *file* it stops earlier, with an error and exit 2, so it does
report the case it cannot handle. The case it does not report is the one that
matters: a fixture tree it could read, found no annotations in, and scored as
nothing to report. That is the false clean this command exists to remove, and
record 0002 forbids it one level up.

The engine's test mode also only understands `# ruleid:` annotations inside
fixtures. The layout this repository uses, and the one a pack arrives in, is a
directory per rule with `vulnerable/`, `safe/` and `negative/`.

## Decision

The engine is adopted and the verdict is authored. `src/rules/engine.ts` runs `opengrep scan --json` once per pack over a copy of the
fixture tree. `src/rules/verdict.ts` decides each rule's state from the report's
`results` and
`paths.scanned`. The engine's annotations, its `test` subcommand and its notion of
pass are not used.

## Consequences

- Exit 0 from `arniko rules test` means every rule was measured. A pipeline may
  read it as a fact about the pack.
- Five modules to own, 1,378 lines across them, and one more thing to keep in
  step when Opengrep's report format changes.
- Opengrep stays a separate process. It is LGPL-2.1, nothing of it is linked into
  Arniko, and the licence line in `NOTICE` records that.

## What would reverse this

Opengrep's test mode reporting, with a non-zero exit, that it found no cases to
run, and understanding a directory per rule. Then the verdict could be delegated
and the harness deleted.
