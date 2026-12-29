# 0047. Per-check paths and target size, extension and language controls

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/extensions/spec.ts`, `src/extensions/engine.ts`, `src/cli/targets.ts`, `src/cli.ts`, `src/scanners/opengrep.ts`, `tests/cli-target-scope.test.ts`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

A check document could name its files with `targets.include` and
`targets.exclude`, but there was no per-check path scope beside it. A scan read
every file whatever its size, read an explicit file with an unknown extension
without asking, and had no way to name the language of such a file.

## Decision

A check document accepts an optional `paths` block: `paths.include` narrows
`targets.include` for that check, `paths.exclude` removes files from its set,
at least one is required, an unknown key is refused and a bad glob fails at
load.

`--max-target-bytes` skips files larger than the cap (default 1,000,000; KB, MB
and GB are decimal; zero or negative disables). An explicit file with an
unknown extension is skipped as `unknown-extension` unless
`--scan-unknown-extensions` or `--lang` is given; directory walks are not
filtered by extension. `--lang` names the language and is passed to the engine
adapter.

## Consequences

- A check can scope itself without a second check document.
- A large file or an unknown extension is a named skip, counted in `Targets:`.
- `--lang` says nothing about AST support: the native graph still parses only
  the languages it models.
- `src/cli/targets.ts` owns the size, extension and language rules.

## What would reverse this

A per-rule path scope in the engine's own rule format would move `paths` out of
the check document schema.
