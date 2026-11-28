---
title: Coverage
sidebar_position: 2
---

# Coverage

A scanner that did not run and a scanner that ran and found nothing produce the
same empty list. Every tool that does not separate them reports one case as the
other, and the case it gets wrong is the one where the code was never examined.

Arniko separates them, in one place, for every adapter. This page is that
vocabulary.

## Three statuses per scanner

| Status | Means | Also carries |
|---|---|---|
| `completed` | The tool ran and produced a report | The finding count |
| `skipped` | The tool never ran | A skip reason and the tool's own sentence |
| `failed` | The tool started and did not produce a usable report | A failure kind and the reason |

Every requested scanner appears in `scanners[]`, whatever its status. The
document's `coverage` block counts them:

The block from that scan:

```json
{
  "completed": 1,
  "failed": 0,
  "failedScanners": [],
  "requested": 2,
  "skipped": 1,
  "skippedScanners": ["bearer"]
}
```

## Four skip reasons

Finite, so a consumer can branch on them.

| Reason | When |
|---|---|
| `binary_missing` | The CLI is not on `PATH`, or the binary is absent |
| `service_unavailable` | An HTTP-backed adapter's endpoint refused or did not answer |
| `policy_excluded` | A licence or a policy decided the tool may not run |
| `unsupported_target` | The tool cannot read this kind of target, or nothing recognised the reason |

The reason is derived from the adapter's own sentence by a keyword match in
`skipReasonFor`. That is a deliberate compromise: the enum is finite and stable,
and the sentence beside it is the scanner's own words. A user reads the sentence.

## Failure kinds

| Kind | When |
|---|---|
| `timeout` | The tool exceeded its wall-clock limit and was killed |
| `exit_nonzero` | The process exited with a code that does not carry a report |
| `parse_error` | A report arrived and did not parse |
| `crash` | The process died on a signal |
| `service_unavailable` | An HTTP-backed adapter was configured and its endpoint never answered, so the check did not run |
| `internal` | It could not be started, wrote no report, or its report could not be read |

## The five rules

`src/scanners/execution.ts` decides what "nothing found" means, and no adapter is
allowed to decide it for itself. The rules are short.

1. **A non-zero exit that carries a report is not a failure.** TruffleHog exits
   183 when it finds secrets. The codes that carry a report are declared per tool
   in the registry.
2. **Exit 0 with an empty or whitespace report is a failure, not a clean scan.**
   A report that did not arrive is not a report of nothing.
3. **A report that does not parse is `parse_error`, including valid JSON of the
   wrong shape.** The adapter's parser has to throw on anything it cannot read,
   and the wrapper turns the throw into a failure kind.
4. **A tool that writes diagnostics to stderr and no report has failed**, and the
   reason carries the last stderr line, because that is what an operator will
   search for.
5. **Only the tool's own declaration may call a report clean.** `emptyStream:
   'clean'` exists for JSON-lines emitters that write nothing when they find
   nothing. Without that declaration, rule 2 applies.

A tool that declares a file report and no reader is a programming error and
throws. An adapter that cannot express how its tool reports is a design problem,
not an exemption.

## What the CLI does with all of it

```text
SCANNER  | STATUS    | DURATION | FINDINGS
---------+-----------+----------+---------
opengrep | skipped   | -        | 0
  opengrep CLI not found (checked `opengrep --version`); install from https://github.com/opengrep/opengrep#installation
1 scanner(s) skipped and did not check anything: opengrep

Scan did not run: no scanner completed a scan: opengrep skipped (…)
```

The exit code is 1. No findings table is printed. Nothing is claimed about the
code.

The rule behind that is one function, `checkedNothing` in `src/cliOutcome.ts`: a
run where no scanner completed and no scanner found anything has nothing to say
about findings. It is kept out of `cli.ts` so it can be tested without spawning
the binary.

A completed run ends with the denominator, twice. This line is from a scan of one
adapter:

```text
Coverage: 1 of 1 scanners completed. Code: 1 of 1 source file analysed.
```

The first half counts tools. The second counts the files the code analysis read,
which is the other way a scan can be narrower than it looks. A file it could not
read appears there under a reason: `language_not_modelled`, `parse_failure`,
`excluded` or `analysis_not_run`.


## Licence gating

A deployment declares itself with `ARNIKO_DEPLOYMENT`. The value `self-hosted` is
the default and runs every scanner. The value `hosted` refuses any scanner whose
licence forbids providing that software to third parties as a service, and
reports it `skipped` with the licence named.

An unrecognised value throws rather than falling back, because a typo that
silently selected the permissive branch would be the failure that matters.

One scanner is opt-in rather than default: CodeQL's terms depend on the
codebase's licence and the operator's GitHub plan, which Arniko cannot see. It
runs when named with `--tools` and is omitted from `--all`.

## Adapters that treat a failure as clean

This defect shipped three times in one batch before the shared contract existed.
Opengrep read a fatal rule-load error as a clean scan because the process exited
0, betterleaks read a lost report as clean, and bearer read an empty document as
clean. Five instances in one batch is a missing abstraction, not five bugs.

`tests/scanners/false-clean-contract.test.ts` drives every CLI adapter through
the adversarial shapes. They are an empty report, an unparseable one, a lost
report, a timeout, a signalled stop, a binary that never started, and a file
report with no reader. Each case asserts both the failure kind and the reason,
and the absence of findings.
