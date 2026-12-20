# 0037. Every claim in a dynamic report links a receipt id

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/exporters/`, `src/contract/`, `src/review/`, `src/engage/`, `docs/formats.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

`docs/formats.md` lines 3 to 6 set one rule.
Every format projects one contract document.
No format reads anything else.
Formats therefore cannot disagree about a finding.

`src/review/receipt.ts` lines 6 to 9 seal a chain.
`verifyReceipt` re-hashes it offline (lines 105 to 135).
Line 11 projects SARIF through `src/exporters`.
Lines 223 to 230 keep one digest for both files.

`src/engage/types.ts` line 64 names a receipt chain.
Steps already carry proved and inconclusive outcomes (lines 15 to 21).
A report claim without that chain is prose.
Prose can drift from the run it describes.

## Rejected alternatives

- **Report first, SARIF second.** The human report is written, then projected.
  Rejected: prose becomes a second source of truth.
  The two files can describe different runs.
- **SARIF only.** Rejected: an auditor reads narrative, not raw results.
  Scope and blast radius need sentences.
- **Receipts for `exploitable` only.** Rejected: coverage claims escape linking too.
  A silent omission hides a step.
- **Counts without links.** Rejected: a total nobody can re-derive is a bare number.

## Decision

Dynamic reporting ships two projections of one document.
SARIF serves machines, and a human report serves people.
Every claim in either one links a receipt id.
A claim without a receipt id fails the build.

Tampering with a step must fail offline verification, naming the step.
Omitting a step must fail the same way.

## Consequences

- **Allowed:** an auditor follows claim to finding to step to receipt.
  Each hop resolves without contacting us.
- **Forbidden:** report-only facts, added after the run.
  Exclusions pooled into one unexplained total.
- **Forbidden:** a claim whose receipt id does not resolve.
  The build fails before a reader sees it.
- **Cost:** `src/exporters/` and the report module thread ids everywhere.
  Unlinkable claims drop out, or read `unknown` with a reason.

## What would reverse this

A signature covering each claim itself, verified offline.
Tamper tests would show per-claim ids add nothing beyond it.
