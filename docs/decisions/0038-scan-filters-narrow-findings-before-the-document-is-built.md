# 0038. Scan filters narrow findings before the document is built

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/filters/`, `src/cli.ts`, `docs/rules.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

A scan had no way to choose a rule file, exclude a path, drop a rule or set a
severity floor from the command line. The engine adapter already accepted rule
sources, exclude patterns and a file-size limit (`src/types/index.ts`), but no
flag reached them.

Filtering after the report is rendered would let the table, the JSON, the SARIF
and the exit gate disagree about what the run found.

## Decision

`src/filters/` owns the filter: `--severity`, `--exclude-rule`, `--include`,
`--exclude` and `.arnikoignore`. The CLI applies it to the findings before the
contract document is built, so every format, the gate and autofix see the same
set. The plain exclude patterns and the rule selection are also passed to the
SAST engine. `.arnikoignore` is read from the target root; `!` re-includes and
the last matching rule wins. `--config` and `--rules` are mutually exclusive.

## Consequences

- A pipeline can name its own rules and narrow a run without editing the tree.
- A finding removed by a filter is absent from the document, not marked
  suppressed; a baseline or a VEX statement is the way to record an acceptance.
- A run that removed findings prints one line naming the filters.
- A finding with no file survives `--exclude` and is dropped by `--include`.
- `--severity` filters findings, not rules; the engine still runs every rule.

## What would reverse this

A contract field for filtered findings, or an engine that reports per-rule
severity so the filter can run before the scan.
