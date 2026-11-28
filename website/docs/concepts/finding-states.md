---
title: The six states
sidebar_position: 2
---

# The six states

A finding carries one state. The state answers a narrow question: how much is
known about this weakness in this codebase? It is not a severity and not a
priority.

A scanner's severity says how bad the weakness is in general. The state says what
Arniko proved about this instance of it.

Each state requires a specific piece of evidence. The document cannot claim a
state without it, because the TypeScript union in `src/contract/types.ts` makes
the unsupported claim uncompilable and the schema's `allOf` makes it unparseable.

| State | Claims | Required evidence |
|---|---|---|
| `exploitable` | A check ran and produced the effect | `stateSupport.kind: executable_proof` |
| `reachable` | Attacker-controlled input reaches the sink | `stateSupport.kind: graph_path` and a `path` |
| `present` | A scanner reported it, or it has no code location: reachability is undetermined or does not apply | `stateSupport.kind: scanner_output` or `presence_without_location` |
| `unreachable` | A completed analysis found no route | `stateSupport.kind: graph_analysis`, `path: null` |
| `not_applicable` | A policy rule excluded it | `stateSupport.kind: exclusion_rule` |
| `unknown` | It could not be analysed | `stateSupport.kind: unanalysed` and a reason |

## `exploitable`

The strongest claim Arniko makes, and the only one it refuses to derive. A
finding reaches this state when a generated check ran in a sandbox, its control
assertion passed, and its proof assertion produced the effect the check looks
for. The record of that run is the evidence, and the
[proof page](/concepts/proof) describes the three verdicts it can return.

No model consensus grants this state. A judge that claims `exploitable` without
evidence is discarded by name in the document, under
`judgement.judges[].discardedReason: exploitable_without_proof`.

## `reachable`

The graph found a path from an entry point to the sink, and the path is recorded
hop by hop with file and line. A reader can walk it.

`reachable` does not mean the value flow was proven. It means the code holding
the finding runs for a request, and the recorded route shows how. The confidence
field separates the two cases:

- `medium` when every hop was resolved statically.
- `low` when at least one hop came from a proposed binding, and
  `judgement.rule` reads `graph_reachable_inferred`.

A route built on a proposal is still checked. The graph has to walk the proposed
edge before the state changes. The proposal is recorded in the document's
`bindings` array with the proposer's id, version and response hash.

## `present`

The default state, and the honest one. A scanner reported the weakness, and
nothing determined whether an entry point reaches it. Most findings in a run
without the graph are here.

`present` with low confidence is not a soft `unreachable`. It is a statement that
the analysis did not happen, and the confidence records it.

The state has a second kind, and the difference matters. In `scanner_output`,
reachability was a question and nothing answered it. In
`presence_without_location`, reachability was never a question. A package
advisory, an IaC misconfiguration or a secret in a manifest has no file and line
to trace.

Arniko reports the vulnerable thing as present where the scanner found it, and
makes no code-path claim either way. Such a finding is never `reachable`
and never `unreachable`. It is counted in `coverage.notLocated`, apart from the
files an analysis skipped, so a reader can tell "the code said nothing about
this" from "this is not about code".

## `unreachable`

The graph completed and found no route from any entry point to the sink. The
analysis id is the evidence.

Two things make this state weaker than it reads. First, a binding failure counts
as no route, and only 41% of internal calls in the measured repository resolve to
a function that repository defines. Second, the graph does not model flow through a database, a queue or a
later request. Both are why the repository's own measurement says to read
`unreachable` as "the graph found no route", never as "no route exists".

The state is still worth having. It is the difference between a queue of two
hundred findings and a queue of nine.

## `not_applicable`

A policy rule excluded the finding, and the rule id is the evidence. This is the
state that makes an exclusion auditable. A suppressed finding stays in the
document, so a coverage report can say what was removed and why. A regulator
asking why a known weakness is out of scope gets the rule, not a silence.

## `unknown`

The analysis could not answer. The reason is required. It is a machine readable
code plus a sentence, for example `inconclusive:no template for
CWE-918`. Arniko never folds `unknown` into `unreachable`, because "we could not
tell" and "we looked and found nothing" are different facts.

## The words the product refuses to use

Nothing is ever called **clean**. A run reports findings in an analysed subset
and names the subset. The distinction is not stylistic. A scanner that silently
did not run and a scanner that ran and found nothing produce the same empty list
in every tool that does not separate them.

The first one is a lie about the code.

The [coverage page](/reference/coverage) covers that separation in full.
