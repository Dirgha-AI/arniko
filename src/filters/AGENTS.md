# `src/filters/` — the finding filter

## Purpose

Decide whether a finding survives `--severity`, `--exclude-rule`, `--include`,
`--exclude` and `.arnikoignore`. One module answers for every surface: the
table, the contract document, the SARIF, the exit gate and autofix.

## Invariants

- **One filter, every surface.** The CLI applies the filter to the findings
  before the contract document is built, so no format can report a finding the
  gate did not see.
- **The last matching ignore rule wins.** `.arnikoignore` is ordered; `!`
  re-includes a path an earlier pattern excluded.
- **A pattern that cannot compile fails at load.** An unclosed `{` or `[` is a
  usage error naming the pattern, never a pattern that matches nothing.
- **A finding with no file survives `--exclude` and is dropped by `--include`.**
  A dependency finding has no path to match.
- **The engine gets the plain excludes only.** A negated ignore rule is left to
  the post-filter, because an engine exclude cannot express it.
- **`--severity` filters findings, not rules.** The engine still runs every rule.

## Tests

```bash
pnpm vitest run tests/filters tests/cli-filters.test.ts
```

`tests/filters/filters.test.ts` covers the unit rules; `tests/cli-filters.test.ts`
spawns the built CLI against a stand-in engine and checks each flag and the
per-command help.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a tool that breaks
quietly and reads as a clean result; a filter that silently dropped the wrong
findings is that failure.

## Never

- Never filter after the document is built.
- Never let a bad glob or severity pass as a filter that matched nothing.
- Never drop a finding with no file on `--exclude`.
- Never pass a negated ignore rule to the engine as an exclude.
