# `src/detectors/` — post-scan policy rules

## Purpose

A rules file reclassifies or drops findings after the scanners ran: `suppress`
drops one, `escalate` raises its severity. Two actions, because two decisions
exist.

## Invariants

- **Rules cannot invent a finding.** They see only what a scanner reported, so an
  empty scan stays empty.
- **The ruleset is validated by the schema in this file** (`version: 1`), and an
  invalid file fails loudly rather than being partially applied.
- **A policy may exclude findings, so the exclusion is recorded.** The rule
  engine returns every application it made (`PolicyOutcome.applied`), the
  orchestrator keeps them on the scan result and in the scan row's metadata, and
  the contract document carries them in its `policy` block (ADR-0012). A
  suppressed finding stays in `findings` as `not_applicable`, with the rule id as
  its `stateSupport.ref`, and the `policy` block records the rule applications
  and their totals — do not add an action that changes the finding set without
  recording its applications here.
- **Every rule names its own id and description**, which appear in the record of
  what was suppressed.
- **Policy runs after scoring inputs are captured**, so a suppression does not
  change another finding's risk.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/detectors
```

`ruleEngine.test.ts` covers both actions, the schema refusals, and the
cannot-invent rule. `tests/orchestrator-policy.test.ts` covers the scan-level
integration, including a persistence failure after a policy rewrite.

## Owner

Department 1 — Scanners and adapters, whose adapters produce what the rules see.

## Never

- Never add an action that creates or merges findings.
- Never apply a rule to a finding the rule's own matcher does not match; the
  matcher is the whole justification.
- Never change how many findings a scan reports without the change being recorded somewhere a reader can see; D-011 is the open instance of that gap.
- Never load a rules file from a scan target without saying so; the path is
  explicit on the command line.
