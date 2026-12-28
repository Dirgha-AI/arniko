# 0012. A filtered scan records its policy

- **Status:** Accepted, amended 2026-11-24
- **Date:** 2026-11-24
- **Governs:** `src/contract/`, `src/detectors/`, `src/orchestrator.ts`, `src/cli.ts`, `src/exporters/`
- **Decision owner:** Department 1 — Scanners and adapters, with 4 for the contract field

## Context

A `suppress` rule removes a finding from the scan entirely: the orchestrator
splices the surviving findings back and rewrites the stored rows
(`src/orchestrator.ts:1001-1002` before this change). The rule engine returns
every application it made — `PolicyOutcome.applied`, `{ ruleId, action, matched }`
per rule — and the orchestrator dropped it. So a scan whose rules dropped forty
findings produced a document identical to a scan that only ever found the
remainder.

That is the narrowing this product forbids, reached by configuration rather than
by a parser. It is worse in one respect. A narrowed scan at least has a smaller
`coverage`. A filtered one has the same coverage and fewer findings, so the
document looks like a clean result rather than an incomplete one.

The `escalate` action had the mirror problem — a severity a rule raised carried
no record that the scanner had not assigned it.

## Decision

The contract document carries an optional `policy` block. It holds the rules that
matched (sorted by id), what each did, and the totals. The totals are recomputed
from the rules rather than trusted from a caller. `null` when no rule matched.

The orchestrator keeps the applications on the scan result and returns them on
`getState` and `getScanDetails`. It stores them in the scan row's existing
`metadata` JSONB. The CLI, the exporter and the MCP tool all pass them into the
document builder. The validator rejects a rule that matched nothing and a total
that disagrees with its rules.

This is an additive, optional field inside `arniko.findings/2`: no state, enum or
required field changed, so it stays wire-compatible inside the major and needs no
version bump (`plans/RELEASE-CADENCE.md`). A consumer that validates against the
published schema accepts documents with and without it.

## Amendment — two exclusion vocabularies, kept apart on purpose

`policy` and the per-finding `suppression` record both say "this finding does not
count", and they answer different questions. Merging them would lose the one
distinction a reader needs.

- `policy` records what the **engine** decided. A rule matched, the orchestrator
  kept the finding in `suppressed`, and the document carries it as
  `not_applicable` with the rule id as its `stateSupport.ref`. It is machine
  reasoning, and it belongs to the rule pack.
- `suppression` records what a **person** decided. Somebody accepted this finding
  on a date, for a reason, with their name on it. It is human accountability, and
  it belongs to the customer's risk acceptance.

Their lifetimes differ for the same reason. A policy is versioned with the rule
pack: change the pack and the next scan re-decides. A suppression is versioned
with the risk acceptance: it survives rule-pack changes because a person's
judgement is not the engine's to revoke. A `arniko:ignore` comment lives and dies
with its line of code, and a VEX statement with the supplier's advisory.

So the distinction stays in the schema and the reporting is unified instead. The
coverage line names the mechanism behind every dropped finding and never prints a
pooled total:

```
Excluded from the actionable set: 2 removed by a policy rule (pack-v1/generated-code);
1 accepted by a baseline (accepted.json); 1 accepted by a comment in the source;
1 refuted by a VEX document (lodash.vex.json).
```

`src/contract/present.ts` builds that line in `exclusionLine`, and a test asserts
each clause separately. A reader who cannot tell an engine's judgement from a
colleague's must trust neither, which is what a single pooled number would have
encouraged.

## Consequences

- A reader can tell a filtered scan from a narrow one, which was the point.
- The record survives the read path because it is stored beside the findings; a
  reloaded scan says what its rules did.
- `escalate` now has provenance: a severity that is not the scanner's own is
  attributable.
- A scan whose rules file failed to load still has no `policy` block. Its `error`
  says the rules were not applied. The two together distinguish "no rule
  matched" from "the rules never ran".
- The stored `metadata` grows with the number of rules that matched, which is
  bounded by the rules file.

## What would reverse this

A findings store that keeps suppressed rows with a disposition instead of
removing them: then the record is the row, and the document can be derived from
it. That is a larger change and would supersede this record rather than extend
it.
