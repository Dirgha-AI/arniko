# CoverageBench v0

CoverageBench measures whether the scanner tells the truth about what it did not
run. A missing binary and a clean repository look identical in most scanners.
Arniko's claim is that they never do: every requested scanner appears with a
status, a run where nothing completed exits non-zero with a named reason, and a
clean repository reads differently from a missing scanner.

This directory holds the corpus. The harness lives in
`src/benchmark/coveragebench/` and runs the built CLI against each scenario.

## Run it

```sh
pnpm build
pnpm coveragebench
```

The command writes `results.json` and `REPORT.md` beside this file. It exits 0
when every check passes, 1 when a check fails, and 2 when the corpus or the CLI
is unusable.

Useful flags:

```sh
pnpm coveragebench --skip scanner-times-out   # skip the 2-minute timeout scenario
pnpm coveragebench --only binary-missing      # one scenario while iterating
pnpm coveragebench --cli /path/to/dist/cli.js # a different build
```

## What a scenario is

`scenarios.json` defines each scenario as data:

- `repo` — a fixture repository under `repos/`.
- `tools` — the scanners requested with `--tools`.
- `shims` — the stand-in binaries placed on PATH. A tool without a shim is
  missing, because PATH holds only the shim directory.
- `expect` — the exit code, scanner statuses, coverage counts, coverage line,
  named reason, file census, headline and gate sentence. Loading checks the
  scenario against itself: the counts must match the statuses, a nothing-completed
  run must expect exit 2 and no headline, and the file census must match the
  fixture.
- `table` — optional expectations for the human table surface.

The shims answer the version probe the way the real tool does and then behave as
the scenario asks: a valid clean report, a crash, a hang, a corrupt version
answer, or a report that names its own errors. The scanner under test is the
real built CLI. Only the third-party binaries are controlled.

## The scenarios

| id | repository | what it tests |
|---|---|---|
| `binary-missing` | clean | Two requested CLI scanners are not installed. Nothing completes. |
| `scanner-crashes` | clean | One scanner exits non-zero; one dies from SIGSEGV. |
| `scanner-times-out` | clean | Bandit hangs past its 120-second deadline. |
| `partial-coverage` | partial | Opengrep completes; bandit is missing. |
| `empty-repo` | empty | Two in-process scanners complete over a tree with no source files. |
| `empty-repo-opengrep` | empty | Opengrep reads no files and must skip rather than call it complete. |
| `clean-repo` | clean | Every requested scanner completes and finds nothing. |
| `unsupported-languages` | unsupported | Haskell is unmodelled and Lua is modelled: the file census must name `main.hs` as not in a modelled language and `script.lua` as no code analysis ran. |
| `scanner-version-unverified` | clean | The version probe fails: failed, not missing. |
| `scanner-reports-errors` | clean | Bandit exits 0 with errors and no results: failed, not clean. |
| `unknown-scanner` | clean | A requested name is not registered: skipped and named. |

## The checks

Each scenario is scored on up to ten checks — the human-table check is `n/a`
where no table run is defined — and two cross-scenario checks compare the clean,
empty and unsupported-language runs with the missing-scanner run. A cross-check
whose scenarios were not selected with `--only` or `--skip` is recorded as `n/a`
rather than silently dropped:

- **Exit** — the exit code matches the contract (0 pass, 1 findings, 2
  inconclusive, 3 usage).
- **Listed** — every requested scanner appears once in `scanners[]` with a
  status, the coverage counts add up, and the status table lists each one with
  the expected status.
- **Status** — each scanner's status, skip reason, failure kind, probed version
  and reason match the scenario.
- **Coverage** — the coverage counts and the exact coverage line (scanner, file
  census and capability sentences) match.
- **Named reason** — a nothing-completed run exits non-zero, sets
  `scan.status: failed`, and names every scanner in `scan.error` and on stderr.
- **No false clean** — a nothing-completed run prints no findings headline and no
  pass sentence; a completed run does not say "Scan did not run". The text
  report says findings were not reported instead of claiming none.
- **File census** — `coverage.analysis` matches the fixture and the analysis
  line names the unanalysed files and the reason.
- **Headline** — present with the right denominator, or absent when nothing ran.
- **Gate** — the gate sentence matches the run's decision.
- **Human table** — the table surface carries the same sentences, lists each
  scanner with its status, and prints no findings table when nothing ran.

## What v0 does not cover

- The corpus uses stand-in binaries, not the real scanner tools. It measures the
  scanner's reporting, not a tool's detection.
- The timeout scenario takes about two minutes, because bandit's deadline is
  120 seconds. The suite runs the fast scenarios only.
- The harness targets Linux and macOS. The shims are POSIX shell scripts.
- v0 has no leaderboard and no third-party scanner adapters. Those belong to
  CoverageBench v1.
