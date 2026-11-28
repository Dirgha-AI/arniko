---
title: How a scan runs
sidebar_position: 1
---

# How a scan runs

A scan has one input and one output. The input is a directory, a set of scanner
names and an environment. The output is one `arniko.findings/2` document. Every
step between them is deterministic, and nothing in the default path calls a
model.

```mermaid
flowchart TD
  A[scan target + tool list] --> B[orchestrator<br/>runs adapters in parallel]
  B --> C{adapter outcome}
  C -->|report| D[findings]
  C -->|skipped| E[skip reason]
  C -->|failed| F[failure kind + reason]
  D --> G[policy rules<br/>suppress / escalate]
  G --> H[code graph<br/>reachability per finding]
  H --> I[deterministic judge J0]
  I --> J[normaliser]
  E --> J
  F --> J
  J --> K[arniko.findings/2 document]
  K --> L[CLI table]
  K --> M[CLI JSON]
  K --> N[SARIF]
  K --> O[MCP tools]
  K --> P[pull request comment]
```

## The stages

**The orchestrator runs adapters.** `src/orchestrator.ts` starts the requested
scanners with a concurrency limit, defaulting to three. Each adapter answers with
findings, or with a skip reason, or with a failure kind. Adapters never throw
into the queue; a broken tool is data.

**Policy rules run next.** A rules file can suppress a finding your context makes
uninteresting, or escalate one that matters more here. It can only act on
findings a scanner produced. A rules file that fails to load fails the scan with
its reason rather than being ignored.

**The code graph answers reachability.** For each finding that carries a file and
a line, the orchestrator asks the graph whether an entry point reaches that
sink. The graph indexes once per repository and then answers incrementally.
Answers are recorded on the scan, so a score can be re-derived later.

**The deterministic judge turns evidence into a state.** `src/judge/resolver.ts`
applies four rules in order. A completed analysis with no path makes a finding
`unreachable`. Executable proof makes it `exploitable`.

Everything else is decided by what exists: a graph path gives `reachable`, a
scanner report with no analysis gives `present`, and an incomplete analysis gives
`unknown` with the reason.

**The normaliser writes one document.** `src/contract/normalise.ts` sorts
scanners by id and findings by severity, then state. It redacts excerpts. It
validates the result against the schema before returning it.

Two runs over the same input produce the same bytes.

**Each surface projects from that document.** The CLI table, the JSON, SARIF and
the MCP tools read the same object, so they cannot disagree about a finding.

## A pull request check is the same pipeline, twice

`arniko ci` scans the base commit and the head commit, diffs the findings, and
reports what changed rather than what exists. A finding that appears is a
regression, a finding that disappears is a fix or a deleted file. Both are
recorded with the state either side. The `--scope head` flag judges every finding
instead of the diff.

The gate policy is stated as states with an optional severity floor, defaulting
to `reachable:critical`. A default naming `exploitable` would never fire, because
no scanner produces executable proof and `ci` does not run one.

## What "no model" means here

The judgement protocol accepts model judges and runs none by default. Zero model
judges is a supported configuration, not a degraded mode: J0 runs either way and
the resolution rules are the same. `engine.judges` in the document lists what
ran.

A model vote cannot move a finding's `state` even when a judge is registered.
Rules three and four govern the model layer's recorded verdict. This is
deliberate. A verdict that depends on which model ran cannot be re-derived by an
auditor, and re-derivation is the property the contract exists to provide.

## Where it can be wrong

- A scanner that exits 0 with a report announcing its own rule-load failure is
  reported `skipped`, not clean. That rule is in
  `src/scanners/execution.ts`, and it applies to every adapter.
- A finding with no file and line gets no reachability answer. It stays `present`
  with low confidence.
- A taint path that leaves through a datastore and returns on a later request is
  not followed. The [reachability page](/concepts/reachability) lists every
  approximation.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan completed and reported no critical finding |
| `1` | A critical finding was reported, or no scanner completed |
| `2` | `arniko verify` reached an inconclusive verdict |

A scan where every scanner skipped exits 1 and prints `Scan did not run`.
