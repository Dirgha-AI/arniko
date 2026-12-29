# 0046. CLI invocation, error suppression and log lists are native behavior

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/cli.ts`, `src/cli/logList.ts`, `src/versionCheck.ts`, `src/rules/cli.ts`, `src/ci/summary.ts`, `tests/cli-contract.test.ts`
- **Decision owner:** Department 7 — Release and distribution

## Context

A bare `arniko` printed the help screen and exited 1, so a first run read as a
failure. `arniko ci` had no way to say that an inconclusive run should exit 0,
and no way to keep it fail-closed while a pipeline asked otherwise. Log lists
had no cap. The CLI made no version check, so there was nothing to turn off.

## Decision

A bare `arniko` prints a welcome screen and exits 0. `--help` lists the commands
and exits 0.

`--max-log-list-entries <n>` (default 100) caps the entries a log list prints
and names how many it left out. Zero or a negative value disables the filter.
Findings, target selection and coverage are never cut.

`arniko ci --suppress-errors` (or `SEMGREP_SUPPRESS_ERRORS=true`) makes an
inconclusive gate exit 0. The default is `--no-suppress-errors`, unlike the
peer default, because a scanner that stopped running must not make a build
green unless the operator asks. The comment and summary still report
inconclusive.

The automatic version check asks the package registry once a day, caches the
answer under `~/.arniko/version-check.json`, prints one line to stderr when a
newer release exists, never changes an exit code, and is skipped entirely when
`SEMGREP_ENABLE_VERSION_CHECK=0`.

## Consequences

- A first run is a welcome, not an error.
- A pipeline can opt into error suppression and the summary records it.
- The version check is one bounded request a day; an air-gapped machine caches
  the failed attempt and never waits more than the timeout.
- `src/cli/logList.ts` owns the cap; `src/versionCheck.ts` owns the check.

## What would reverse this

A policy that lets a pipeline configure error suppression in the repository
would replace the flag and the environment variable with a policy field.
