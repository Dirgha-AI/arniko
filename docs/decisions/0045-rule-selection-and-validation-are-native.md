# 0045. Rule selection and validation are native CLI behavior

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/rules/validate.ts`, `src/cli.ts`, `src/scanners/opengrep.ts`, `src/iac/scan.ts`, `src/secrets/index.ts`, `src/orchestrator.ts`, `tests/cli-rules.test.ts`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

A scan could not leave a rule out. It could not turn a scanner warning into a
failed run, and it could not check a rule file without searching. An operator
who wanted to skip one noisy check had to edit the pack or filter the output.
A rule file with a duplicate id or pattern surfaced only when the engine loaded
it mid-scan.

## Decision

`arniko scan --exclude-rule <id>` (repeatable) skips a rule id in every native
scanner. The engine adapter passes each id as `--exclude-rule`. The IaC check
pack drops the named checks, and the credential pack drops the named rules.
`--strict` promotes a scanner warning to exit 1 with a named sentence. The
warning comes from the scanner's accounting, such as the engine's
warning-level errors. `--no-strict` is the default.

`arniko scan --validate [path]` checks rule configuration YAML in
`src/rules/validate.ts` and starts no scanner. It parses each file and requires
a top-level `rules` list. It checks `id`, `message`, `severity`, `languages`
and a pattern key on every rule. It lints duplicate ids across files and
duplicate patterns inside a rule. It prints the count or each issue, and exits
0 or 1. With no path it validates the rule sources a scan would load.
`--include-rule` is refused as an unknown option, not ignored.

## Consequences

- A rule can be skipped without editing a pack. The skip is visible in the
  command line that produced the report.
- A warning is no longer invisible to a pipeline that asks for strictness.
- `--validate` is a configuration check, not a recall measurement. It says the
  rule file is well formed, not that the rule matches anything.
- `src/rules/validate.ts` owns the checks. `cli.ts` only prints the result.

## What would reverse this

A rule-selection model that needs per-rule configuration (severity overrides,
path scoping) would replace the flat id list with a selection document.
