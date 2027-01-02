# `src/cli/` — the command line's own code

## Purpose

`logList.ts` holds `--max-log-list-entries`: the cap on entries a log list
prints (default 100, zero or negative disables), shared by `cli.ts` and
`src/rules/cli.ts`. `completion.ts` holds the command and flag table the three shell completions are
rendered from. `arniko completion bash|zsh|fish` prints the result, and
`packaging/completions/` holds the rendered copies the packages install.

`targets.ts` selects the files an `arniko scan` local path target reads: the
default `.semgrepignore` template or the project's own file (with `:include`),
`.gitignore` from the project root down to the target unless `--no-git-ignore`
(tracked files and their directories are exempt), repeatable `--exclude` and
`--include` patterns, and `--project-root` (matched on the resolved path). `.git`
is always excluded, an explicitly named target is scanned even when a pattern
above it matches, and a run that selects nothing exits 2 before any scanner
starts. The selected list is authoritative for `arniko-secrets` and
`arniko-iac`; scanners that walk the target themselves (`dependencies`, the
external binaries) and `arniko ci`/MCP do not use it yet. The full local ignore
and default-exclusion contract is `docs/target-selection.md` (ADR 0055).
It also applies `--max-target-bytes` (default 1,000,000; zero or negative disables;
KB/MB/GB decimal units), skips an explicit file with an unknown extension as
`unknown-extension` unless `--scan-unknown-extensions` or `--lang` is given
(directory walks are never filtered by extension), and normalizes `--lang` to
the language name the engine adapter takes.

`cli.ts` also parses `--max-memory`, `--timeout` and `--timeout-threshold` for
`arniko scan` and hands them to the engine adapter as `maxMemoryMb`,
`timeoutSeconds` and `timeoutThreshold`. Each is a non-negative safe integer;
zero keeps the engine's disabled value; a bad value is a usage error (exit 3)
before any engine probe. The per-rule timeout is not the whole-process deadline.

`flags.ts` holds the flag-arity table for delegated parsers: booleans never consume the next token, a missing value is a usage error, unknown flags are refused.

`workflow.ts` holds the reusable scan-work scheduler. `parseJobs` accepts only
positive safe integer text, and `runBounded` caps active work at the smaller of
that value and the input count. Results retain input order rather than
completion order. A rejection stops new admission without cancelling started
work; every started task settles before the error escapes.

The table is the only place those names are written for completion. One source, three shells, so they cannot disagree.

## Invariants

- **Work is bounded and ordered.** `--jobs` is a positive safe integer, worker
  creation is capped by the input count, and scheduler results keep input order.
- **A rejected task cannot strand overlapping work.** No new task starts after
  the first rejection. Started tasks are observed until they settle; one reason
  is rethrown unchanged, and multiple reasons are aggregated in input order.
  The caller accounts for inputs that were never admitted.
- **Every flag in the table is a flag the parser accepts.** A completion that
  suggests a flag the parser refuses sends the user into an exit 2. The test runs
  each one through the real binary.
- **Central value options and per-command formats fail closed.** A missing or
  invalid value for `--target`, `--tools`, `--framework`, `--token-price`,
  `--prove-limit`, `--prove-timeout`, or `--graph-index` exits 3 before any
  scanner runs; `sbom`, `cost`, and `iac` reject formats they do not write;
  delegated commands with their own help pages (`energy`, `banking`, `rules`,
  etc.) receive `--help`/`-h` directly; unknown top-level commands write
  diagnostics to stderr only without dumping help to stdout.
- **A broken ignore rule is a named usage error, not a raw regex error.** A
  pattern that does not compile in `.semgrepignore`, an included file, a
  `.gitignore` file, `--exclude` or `--include` throws `TargetSelectionError`
  naming the file and line (or the flag) and the pattern; the run exits 3 before
  any scanner starts. An unreadable ignore file is named the same way.
- **`:include` stays inside the project root.** A path that resolves outside the
  root, directly or through a symlink, is refused. Only the project-root
  `.semgrepignore` is read; a nested one is not consulted unless included.
- **Every command in the table appears in `arniko --help`, and every command in
  `--help` appears in the table.** Both directions, so a renamed command cannot
  leave a stale completion behind.
- **A command whose parser accepts an unknown flag gets no flags in the table.**
  `feeds`, `pool` and `energy` run with a mistyped flag today, so a completion
  could not vouch for any of theirs. They complete by name only.
- **An unknown shell is an error, not an empty file.** `arniko completion
  cmd.exe` exits 2 and prints why.
- **The rendered files in `packaging/completions/` match the binary byte for
  byte.** A drift here is a suggestion the CLI no longer makes.
- **A positional scan path stays a target beside the optional metrics selector.**
  Bare `--metrics` selects automatic mode and consumes only a following
  `auto`, `on` or `off`. The positional path is not its value; explicit
  `--target` takes precedence and `scan --validate` reads that path as a rule
  source, not a scan. The top-level command position selects the scan meaning;
  prompt text such as `shield --check scan --metrics` is not a command.
- **Metrics are a separate, opt-in aggregate, not a findings upload.** They default to off and require an explicit endpoint; no path, finding id, source, git id, private rule id or environment value crosses that boundary. Per-language parsed counts are null unless an exact census supports them. Delivery failure changes the telemetry diagnostic only, never the findings or exit code. `--metrics off` controls this transport only; identifier-bearing findings exports remain separate explicitly requested operations. See `docs/metrics.md`.

## Tests

`ciBaseline.ts` selects a native Git trigger or reports head-only discovery:
`--baseline-ref` resolves the verified PR fork point, `--baseline-commit` an exact
commit, and `--no-baseline-commit` the explicit opt-out. Native environment values
follow flags. PR auto mode chooses neither a branch tip nor an unverified parent.
An unresolved comparison fails inconclusively. A missing baseline selection is a
usage error, not discovery. Only `--no-baseline-commit` or explicit error
suppression turns it into a labeled discovery run. Contradictory flags and
selection failures stay errors under suppression. Explicit `--base`/`--head`
full-tree scans remain separate with the same fields and rules (ADR-0057).

`tests/packaging/completion.test.ts` covers the table, both directions of the
command list, the flag-acceptance check against the real parser, a case that
proves that check would notice a refused flag, and the syntax of each shell
script. `tests/cli-contract.test.ts` covers the bare-invocation welcome screen
and `--max-log-list-entries` through the built CLI. `tests/packaging/artifacts.test.ts` compares the committed rendered files
with what the binary prints. `tests/cli-targets.test.ts` covers target
selection through the built CLI. `tests/cli/resource-limits.test.ts` covers the
engine resource limit flags and their validation through the built CLI.
`tests/cli-metrics.test.ts` covers the opt-in metrics transport, aggregate-only
payload, positional targeting beside the bare `--metrics` selector, and
validation precedence. `tests/cli-shield.test.ts` covers the legacy shield metrics flag when the check content is `scan`.
`tests/cli-workflow.test.ts` and `tests/cli-jobs.test.ts` cover jobs
validation, the concurrency bound and clamp, deterministic result order,
rejection draining, multiple-failure observation, unstarted-work accounting,
the CLI's native forwarding and real orchestrator dispatch.

## Owner

Department 7 — Release and distribution.

## Never

- Never hand-write a completion file. Render it, and commit the output.
- Never add a flag to the table without a command that accepts it.
- Never let a missing shell interpreter turn into a silent pass: the unit test
  skips a shell it cannot find, and `scripts/verify-install.sh` checks all three
  inside a container that has them.
