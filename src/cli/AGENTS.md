# `src/cli/` — the command line's own code

## Purpose

`completion.ts` holds the command and flag table the three shell completions are
rendered from. `arniko completion bash|zsh|fish` prints the result, and
`packaging/completions/` holds the rendered copies the packages install.

`doctor.ts` holds `arniko doctor`, the machine preflight: Node version,
default-set scanner binaries with versions, the rule source `planRuleSources`
would use, and the advisory database path. It reuses `spawnTool` and the rule
planner a scan uses. It writes nothing and installs nothing (ADR/evidence:
`docs/ux-output.md`).

The table is the only place those names are written for completion. One source,
three shells, so they cannot disagree.

## Invariants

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
- **Colour only on a terminal.** `src/cli.ts` gates every ANSI code on
  `process.stdout.isTTY`, `NO_COLOR` absent and `TERM != dumb`. Piped output
  is plain. The doctor summary is plain text by construction and is
  snapshot-tested, so the human format cannot drift silently.

## Tests

`tests/packaging/completion.test.ts` covers the table, both directions of the
command list, the flag-acceptance check against the real parser, a case that
proves that check would notice a refused flag, and the syntax of each shell
script. `tests/packaging/artifacts.test.ts` compares the committed rendered files
with what the binary prints. `tests/cli-doctor.test.ts` snapshots the doctor
summary, drives it with injected probes, and spawns the built binary piped to
prove no escape bytes reach a non-terminal.

## Owner

Department 7 — Release and distribution.

## Never

- Never hand-write a completion file. Render it, and commit the output.
- Never add a flag to the table without a command that accepts it.
- Never let a missing shell interpreter turn into a silent pass: the unit test
  skips a shell it cannot find, and `scripts/verify-install.sh` checks all three
  inside a container that has them.
