# 0035. An LLM may propose, and only an oracle may promote a finding

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/oracle/`, `src/engage/`, `src/verify/`
- **Decision owner:** Department 3 — Verification and proof

## Context

`src/oracle/types.ts` is a frozen contract.
Line 22 closes `OracleKind` to five members.
The members are `differential`, `timing`, `out-of-band`, `canary` and `state-diff`.

Line 20 says why a sixth member is absent.
There is deliberately no `model` member.
An LLM is not an evidence source.

`OracleResult` has three arms (lines 58 to 61).
`proved` and `not-proved` each carry `DynamicEvidence`.
`inconclusive` carries a reason and a detail string.
The reasons are a closed list at lines 63 to 72.

Decision 0003 already bars a model verdict here.
`exploitable` requires an executed check on the static path.
The dynamic path needs the same bar, in the same words.

## Rejected alternatives

- **LLM-as-judge.** A model reads transcripts and decides `proved`.
  Rejected: the answer is not reproducible.
  A replay gives a different reading, not a check.
- **Static path as dynamic proof.** A graph route stands in for a live run.
  Rejected: a path shows a route, not an open route.
  Decision 0003 says this already.
- **Open kind registry.** Packs invent kind strings as needed.
  Rejected: kinds stop being comparable across receipts.
  New evidence needs a new record first.
- **Binary outcome.** `inconclusive` collapses into `not-proved`.
  Rejected: blocked and timed-out steps read as negatives.
  That hides exactly the failures a buyer must see.

## Decision

An LLM may propose the probe, the payload variant, and the next step.
Only an oracle may judge the observations and return `proved`.
`proved` needs `DynamicEvidence` with transcripts and a digest.
`inconclusive` is never a negative result, and the `OracleKind` list stays closed.

`not-proved` is a finding too.
It needs discriminating evidence that the effect did not occur.
An `inconclusive` step stays `unknown` with its reason attached (`src/engage/types.ts` lines 15 to 21).

## Consequences

- **Allowed:** a planner picks class, request and variants, in any order.
  Deterministic packs declare probe and oracle up front.
- **Allowed:** an oracle answers `inconclusive` with a named reason.
  The step records that reason, and the finding stays `unknown`.
- **Forbidden:** a `model` member in `OracleKind`, in any spelling.
  A model vote, consensus or verdict promoting a finding.
- **Forbidden:** reading `inconclusive`, timeout, scope block or step error as safe.
  Each needs its reason in the record.
- **Cost:** classes without a discriminating oracle stay `unknown`.
  `src/oracle/` pays it, and pack authors see it first.

## What would reverse this

A new mechanism that discriminates deterministically.
It must replay offline and beat a labelled corpus measurement.
A record argues that mechanism, then adds the kind.
