---
title: The proof layer
sidebar_position: 4
---

# The proof layer

`exploitable` is the strongest claim Arniko makes, so it is the one claim the
product refuses to infer. A finding reaches that state when a generated check ran
against the code and produced the effect. Nothing else grants it.

## Three verdicts

A verification answers with one of three verdicts and no others.

| Verdict | Meaning | Finding state |
|---|---|---|
| `proven` | The check ran, the control passed, and the payload produced the effect | `exploitable` |
| `not-reproducible` | The check ran, the control passed, and the effect did not happen | `not-reproducible` |
| `inconclusive` | Anything else: no template, no sandbox, a timeout, a broken check, a failed control | `inconclusive` |

`inconclusive` is not a soft `proven`, and it is not a soft `not-reproducible`
either. A check that never ran proves nothing about the code, and the record says
which of those happened.

## How a check is built

The verifier resolves the target from source, generates a check for its CWE, runs
it in a container, and reads a report the framework wrote.

1. **Resolve the target.** `src/verify/probe.ts` answers three questions about a
   finding: which function contains the sink, which of its parameters feeds the
   sink, and whether that function can be called from outside. The taint walk is
   shallow on purpose. When it cannot follow the value it refuses with a reason,
   because a harness that fed the wrong parameter could prove something that is
   not the finding.
2. **Pick the framework.** Detection reads the project's manifest: `vitest`,
   `jest` or `pytest`. The result records the evidence it used, for example
   `package.json devDependencies: vitest`.
3. **Generate the check.** One template per CWE. A CWE with no template is
   refused with a reason, never extrapolated from the templates that exist.
4. **Run it in a sandbox.** No network, a read-only mount of the original tree, a
   writable scratch copy, a memory cap, a pid cap and a wall-clock limit. The
   verdict is read from the report file, not from the exit code.
5. **Read the report.** Two machine tags matter: the control assertion and the
   proof assertion. A run that does not report both is `inconclusive` whatever
   its exit code. The runner also requires the reporter to have seen at least as
   many assertions as the check contains, so an assertion that never executed
   cannot count.

The current templates are CWE-89 (SQL injection), CWE-78 (command injection),
CWE-22 (path traversal) and CWE-95 (code injection). Four CWEs, in two languages,
with three frameworks. Everything else is `inconclusive` with the CWE named.

## Why Docker is required

There is no weaker fallback that still counts as proof. A result produced without
the isolation above is `inconclusive`, because the verdict has to mean something.
The sandbox images are `node:24-bookworm-slim` and a locally built
`arniko-verify-python:3.12`. The image id is recorded in every proof record.

## The record

The output of a verification is a record, not a boolean. It carries the run id,
the verdict, a one-sentence reason, the CWE, the resolved target, the generated
check, the execution result and the graph's answer. When the verdict is
`proven`, it also carries the failing assertion that constitutes the proof.

```bash
arniko verify --finding src/users.ts:12 --cwe CWE-89
arniko scan --target . --prove --prove-limit 5 --prove-timeout 60
```

`arniko verify` runs one check on one finding. `arniko scan --prove` runs checks
on the findings whose value path the graph proved, so a proven one carries
`exploitable` instead of `reachable`. It is off by default: a scan reports, it
does not execute the code it was pointed at.

Exit code 0 for `proven`, 1 for `not-reproducible`, 2 for `inconclusive`. The
record goes to stdout and the verdict line to stderr.

`--graph-state` and `--graph-reason` let a caller pass the graph's answer in.
`--graph-state unreachable` refuses to spend a container, and the refusal is
recorded rather than folded into a verdict.

## The chokepoint

`src/verify/state.ts` holds the only transition that can promote a finding. It
throws when a record claims `proven` without a failing assertion or without an
execution. A caller that confuses "no effect observed" with "not exploitable"
fails loudly, instead of downgrading a finding on a broken check.

The reviewer's question for this layer is simple: if the underlying tool broke,
what would the user see? Here the answer is a record naming the step that broke.

<div className="limits">

**What the proof layer does not cover.** Four CWEs. Two languages. Frameworks
that write a JUnit XML or JSON report.

A vulnerability that needs a stateful sequence is outside what one generated check
can express today. Such a sequence is a database, a session or a stored value read
back later.

</div>
