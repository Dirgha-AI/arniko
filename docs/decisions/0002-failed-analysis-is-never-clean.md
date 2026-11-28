# 0002. A failed analysis is never a clean one

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/scanners/`, `src/orchestrator.ts`, `src/cli.ts`, `src/cliOutcome.ts`, `src/mcp/`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

Five instances of one defect turned up in a single batch. Opengrep read a fatal
rule error as a clean scan because the process exited `0`. Betterleaks and Bearer
read a lost report as clean. PurpleLlama reported eighteen findings for probes
that nothing answered.

Each adapter had made the "did it find anything?" decision in its own words, so
every new adapter was a coin flip on the product's central claim. The same shape showed up above the adapters: a scan where no scanner
completed printed an empty findings list and exited `0`.

## Decision

A tool has three outcomes. It found things, it ran and found nothing, or it
broke. The third is never allowed to look like the second. The rules that
separate them live in `src/scanners/execution.ts`, and `src/scanners/signals.ts`
holds one declaration per tool.

That declaration names the exit codes that carry a report (`ran`), where the
report arrives (`stdout` | `file` | `none`), and the tool's own "nothing found"
document (`empty`). Only a JSON-lines emitter that
writes nothing when it finds nothing may set `emptyStream: 'clean'`. An adapter
does not make the decision. A CLI entry without `signals` does not typecheck.

At the scan level, `checkedNothing` in `src/cliOutcome.ts` refuses to speak about
findings when no scanner completed, and the run exits non-zero.

## Consequences

- Empty output, unparseable output and a missing report are three different
  failures with three different reasons, each naming what happened.
- TruffleHog's exit 183 with findings is a success, and no adapter guesses that
  from the number; it reads `signals.ran`.
- A new adapter pays four artefacts: a `signals` entry, a captured-output
  fixture, a parser test, and a row in the false-clean table
  (`tests/scanners/false-clean-contract.test.ts`).
- `arniko scan` on a host with no scanner binaries exits non-zero and says so,
  which is a worse demo and a better product.

## What would reverse this

Nothing in the product's claim allows it. Only a tool whose licence forbids
machine-readable output would force a different reporting path, and then the
answer is to refuse to run it, not to guess.
