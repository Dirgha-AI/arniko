# Terminal output design

The terminal output is the user interface. There is no other surface for a
scan run from a shell. This page records what that output promises. It also
records each gap the 2026-12-05 dry run proved. The companion evidence is in
[`competitive-dryrun-2026-12.md`](competitive-dryrun-2026-12.md).

## The contract in one paragraph

One run writes one document. The table, JSON and SARIF are projections of
that document. They cannot disagree about a finding. A machine format writes
the document to stdout and nothing else. Progress and summaries go to stderr.
Colour appears only on a terminal. `NO_COLOR` and a non-terminal both turn it
off. Exit code 0 means the run completed and the gate passed. Exit code 1
means the gate failed, or no scanner completed. Exit code 2 is a usage error.

## Scan header

The first line names the target and the tool count.

```text
Starting scan of /path/to/target with 2 tool(s)...
```

For an image target the line names the image reference. It does not resolve
the reference to a local path. A remote git target is printed with any
credential in its URL removed. The scanner still receives the real URL.

## Progress

Progress lines go to the same stream as the summary. For the table format
that stream is stdout. For a machine format it is stderr. A progress line is
a carriage-return update, not a new line per percent. This milestone did not
change progress rendering. The dry run did not expose a defect there.

## Per-scanner status

After the run, one line per scanner reports name, status, duration and
findings. A skipped scanner carries its reason on the next line. The reason
names the check that failed. It also names the install command or URL. A
failed scanner is counted separately from a skipped one. Both counts appear
when they are non-zero.

```text
SCANNER     | STATUS    | DURATION | FINDINGS
------------+-----------+----------+---------
opengrep    | completed | 842ms    | 2
betterleaks | skipped   | -        | 0
  betterleaks CLI not found (checked `betterleaks version`); install from https://github.com/betterleaks/betterleaks#installation
1 scanner(s) skipped and did not check anything: betterleaks
```

A run where no scanner completed prints no findings table. It prints the
failure sentence instead. That behaviour is pinned by
`tests/contract/cli-streams.test.ts`.

## Summary block

The summary names the analysed subset and its denominator. It never uses
the word "clean". Zero findings reads as follows.

```text
No findings in the analysed subset: 2 of 2 scanners completed.
```

With findings, the headline counts findings by state. State words are the
six from `GLOSSARY.md`. A suppressed finding keeps its exclusion reason in
the coverage line. The gate sentence follows the document. It goes to stderr
on every format, so a piped document stays parseable.

## Finding rendering

Each finding renders as three sentences in the table format. The first
sentence carries state, severity and confidence. The second sentence, when
present, is the recorded path. The third sentence is the fix, or the reason
no fix is determined. A location renders as `file:line`. A location the
scanner did not record says so in words.

```text
Reachable, high severity, medium confidence: Command injection at src/app.ts:5.
Path: handler (src/app.ts:3).
Fix: not recorded.
```

Colour does not encode state in the table body. Colour marks scanner
status and the gate verdict only. State is always a word, never colour
alone. That keeps a piped or `NO_COLOR` transcript readable.

## Colour rules

Colour is on only when the output stream is a terminal. `NO_COLOR` set to
any value turns colour off. `TERM=dumb` also turns colour off. A piped table
contains no escape bytes. That rule is snapshot-tested in
`tests/cli-doctor.test.ts` for the doctor summary. The scan table follows
the same predicate through one shared constant.

## Machine formats

JSON, SARIF, JUnit, GitLab, GitHub, checkstyle and CSV are machine formats.
Stdout carries the document and nothing else. The scanner status table, the
headline and the gate sentence carry ANSI codes today when piped. Those
codes sit on stderr, so the document stays parseable. They still pollute a
captured log. The colour predicate above removes them when stderr is not a
terminal. SARIF and JSON bytes are unchanged by this milestone.

## Preflight: `arniko doctor`

`arniko version-doctor` reports version drift between package, git and
docs. It does not report whether this machine can run a scan. The dry run
showed a first-time user has no single command that answers that question.
`arniko doctor` is that command. It reports four things.

1. The Node version, against the `>=22.13.0` engine requirement.
2. Each default-set CLI scanner on `PATH`, with its `--version` or
   `version` output, or the exact install command when absent.
3. The rule source the next scan would use, from the same planner a scan
   uses. A missing operator rule path is named, never assumed.
4. The advisory database path for `arniko deps`, and whether it exists.

Exit code 0 means every check passed. Exit code 1 means at least one check
failed. Each failure prints the command that fixes it. `--json` prints the
same report as one JSON document on stdout. `--help` prints usage with
examples that the dry run executed verbatim.

## Gaps this milestone closed

Each item below was proved by the dry run in
[`competitive-dryrun-2026-12.md`](competitive-dryrun-2026-12.md). Items are
recorded there with the transcript line that proved each one.

- Colour was unconditional. Piped output contained escape bytes, and
  `NO_COLOR` was ignored. Fixed by one shared predicate in `src/cli.ts`.
- No environment preflight existed. Fixed by `arniko doctor` in
  `src/cli/doctor.ts`, reusing `spawnTool` and `planRuleSources` from
  `src/scanners/toolProcess.ts` and `src/scanners/ruleSources.ts`.
- The README install block assumed `pnpm link --global` puts `arniko` on
  `PATH`. On pnpm 12 the flag exits 2. The README now uses `npm link`.
- A linked `dist/cli.js` was mode 0644 and exited 126. `pnpm build` now
  runs `scripts/chmod-cli.mjs`. The Docker build stage copies it too.
- The container install case could not complete on the dry-run host.
  The disk was full and the runtime layer ran out of space. The README
  states that where a Windows reader will see it.

## Non-goals

No web dashboard, TUI framework or editor extension ships in this
milestone. `src/api` and `src/operator` surfaces were smoked and documented
in the dry-run doc. They were not expanded.
