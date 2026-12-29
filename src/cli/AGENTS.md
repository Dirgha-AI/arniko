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
external binaries) and `arniko ci`/MCP do not use it yet.
It also applies `--max-target-bytes` (default 1,000,000; zero or negative disables;
KB/MB/GB decimal units), skips an explicit file with an unknown extension as
`unknown-extension` unless `--scan-unknown-extensions` or `--lang` is given
(directory walks are never filtered by extension), and normalizes `--lang` to
the language name the engine adapter takes.

`workflow.ts` holds the reusable scan-work scheduler. `parseJobs` accepts only
positive safe integer text, and `runBounded` caps active work at the smaller of
that value and the input count. Results retain input order rather than
completion order. A rejection stops new admission without cancelling started
work; every started task settles before the error escapes.

The table is the only place those names are written for completion. One source,
three shells, so they cannot disagree.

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

## Tests

`tests/packaging/completion.test.ts` covers the table, both directions of the
command list, the flag-acceptance check against the real parser, a case that
proves that check would notice a refused flag, and the syntax of each shell
script. `tests/cli-contract.test.ts` covers the bare-invocation welcome screen
and `--max-log-list-entries` through the built CLI. `tests/packaging/artifacts.test.ts` compares the committed rendered files
with what the binary prints. `tests/cli-targets.test.ts` covers target
selection through the built CLI. `tests/cli-workflow.test.ts` and `tests/cli-jobs.test.ts` cover jobs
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
