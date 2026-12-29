# `src/` root files

## Purpose

Six files sit at the root of `src/` and every command passes through them. They
are the command surface, the scan fan-out, the process lifecycle and the library
exports. Nothing else belongs here; a new module gets a directory.

| File | What it owns |
|---|---|
| `cli.ts` | Argument parsing, command dispatch (`scan`, `cost`, `sbom`, `shield`, `context`, `mcp`, `verify`, `dashboard`, `graph`), exit codes, and which format goes to stdout |
| `cliOutcome.ts` | The rule that decides whether a run may speak about findings at all (`checkedNothing`) |
| `orchestrator.ts` | Fan-out across the registry, licence gate, graph reachability, policy rules, scoring, persistence, and the one `ScanResult` |
| `app.ts` | The Hono application, built entirely from injected dependencies |
| `server.ts` | Process lifecycle: configuration, auth mode, listening, graceful shutdown |
| `index.ts` | The public library surface (`arnikoMiddleware`, contract, scoring, verify, explicit triage filters, presentation and taint admission) |
| `versionCheck.ts` | The automatic version check: one registry request a day, cached, off with `SEMGREP_ENABLE_VERSION_CHECK=0` |

## Invariants

- **A run that checked nothing exits non-zero and prints no findings.** That is
  `checkedNothing` in `cliOutcome.ts`, and it is what keeps the CLI from
  reporting a broken scan as an empty one.
- **stdout carries one document and nothing else.** Logs, progress and warnings
  go to stderr, because `--format sarif` and `--format json` are parsed by
  machines. `tests/contract/cli-streams.test.ts` pins this.
- **The orchestrator constructs the app's dependencies, not the reverse.**
  `app.ts` takes everything as an argument so the same application runs on
  Postgres in a deployment and PGlite in a test.
- **Exit codes:** `0` when the scan ran and its findings were delivered, `1` when
  nothing ran or delivery failed, and `2` only from `arniko verify` — an
  `inconclusive` record, or an argument it cannot use. `tests/cli.test.ts` runs
  the built binary as a child process and asserts the first two.
- **The version check never changes an exit code.** `versionCheck.ts` prints at
  most one line to stderr when a newer release is cached or fetched, never runs
  under a test runner, and is skipped entirely when `SEMGREP_ENABLE_VERSION_CHECK=0`.
- **A log list is capped, a finding is not.** `--max-log-list-entries` (default
  100, zero or negative disables) truncates lists in the log through
  `src/cli/logList.ts`; findings, target selection and coverage are never cut.
- **Rule flags are decided before a scanner starts.** `--validate` checks rule
  configuration YAML and runs no search (exit 0 clean, 1 with each issue named);
  `--exclude-rule` reaches every native scanner (engine `--exclude-rule`, IaC
  checks, credential rules); `--strict` turns a scanner warning into exit 1.
  `tests/cli-rules.test.ts` pins all three through the built binary.
- **The package root exposes local rule filtering.** `index.ts` exports the
  `filterFindingRules` runtime separately from its five public types, through
  `triage/index.ts`. The `.` package export provides both to root consumers;
  `tests/triage/ruleFilter.public.test.ts` exercises that root import.
- **Inline suppression is explicit exclusion evidence.** `--no-inline` disables
  the shared placement reader through `applySuppressions`, including both
  native and other source-line annotations. A malformed or misplaced directive
  is a named refusal, never an instruction to hide a finding.
- **No `console.*` in the request path.** The logger in `src/observability` is
  the only writer.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/cli.test.ts tests/cli-outcome.test.ts \
  tests/orchestrator.test.ts tests/orchestrator-policy.test.ts \
  tests/orchestrator-postscan.test.ts tests/orchestrator-postscan-db.test.ts \
  tests/e2e-scan.test.ts tests/contract/cli-streams.test.ts \
  tests/cli-contract.test.ts \
  tests/cli-rules.test.ts \
  tests/triage/ruleFilter.public.test.ts
```

`tests/triage/findingPresentation.test.ts` exercises the package-root
`presentFindings` consumer and all five exported presentation types.

`src/orchestrator.ts` carries a coverage floor of 89% lines in
`vitest.config.ts`. `tests/cli.test.ts` needs `pnpm build` first, because it
executes `dist/cli.js`. `tests/triage/taintSuppressionLimit.test.ts` also consumes
the taint guard's runtime and every public type through `src/index.ts`.

## Owner

| File | Department |
|---|---|
| `orchestrator.ts` | 1 — Scanners and adapters |
| `cli.ts`, `cliOutcome.ts` | 7 — Release and distribution |
| `app.ts`, `server.ts` | 5 — Platform and API |
| `index.ts` | 4 — Contract and reporting |

## Never

- Never let a command print a findings table after a run where no scanner
  completed.
- Never add a global singleton for a dependency `app.ts` could take as an
  argument; the tests depend on being able to substitute Postgres.
- Never grow `cli.ts` into business logic. If a flag needs a decision, the
  decision lives in the module it belongs to and `cli.ts` passes a value.
- Never write to stdout from a module the CLI has loaded — see `src/mcp` for why.
