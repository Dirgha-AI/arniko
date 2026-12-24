# 0032. A conformance annex is an evidence mapping, not a certification

- **Status:** Accepted
- **Date:** 2026-12-25
- **Governs:** `src/compliance/annex/`, `tests/compliance/annex.test.ts`, `tests/compliance/cli-annex.test.ts`, `docs/annex.md`, `.github/workflows/annex.yml`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Regulated buyers ask for a clause-by-clause annex: for each clause of IEC
62443-4-2, the EU Machinery Regulation or the Cyber Resilience Act, what
evidence does a run hold. The compliance report in `src/compliance/audit-report.ts`
maps findings to controls and states that no row says a control is met. An annex
that answers a buyer needs a determination per clause. The product's claim
forbids the easy one: a skipped scanner, a failed scanner or a finding the
analysis did not reach cannot read as a clause that is met.

The clause tables also need one source of truth. `src/compliance/control-mappings.ts`
already maps finding classes to IEC 62443-4-2 clauses, and
`src/capabilities/registry.ts` already maps scanners to the capabilities that
produce evidence. A second mapping written for the annex would drift from both.

## Decision

The annex carries four clause statuses: `met`, `not_met`, `not_applicable` and
`not_evidenced`. A finding clause is `met` only when every capability named for
it completed and no open finding (state `present`, `reachable` or `exploitable`)
maps to it. Both formats carry the disclaimer and the meaning of each status.

An artefact clause is `met` only when the artefact is present and complete and
every scanner capability it names completed. A process clause is always
`not_evidenced`, with the reason written down. A clause with no subject in the
run is `not_applicable`. The IEC mapping keys are derived from `CONTROL_MAPPINGS`,
and the Machinery and CRA tables use the same key vocabulary, checked against it
by a test.

## Consequences

- A buyer reads a clause table where `met` is a statement about this run's
  evidence, and `not_evidenced` names the missing scanner, artefact or process
  record instead of hiding it.
- A new scanner capability or mapping key must be added to the clause tables in
  the same change; the tests fail when a key or capability is unknown.
- The annex cannot be used as a certification, an audit opinion or a declaration
  of conformity, and the disclaimer says so in both formats.
- The cost is one more command surface and a clause table to maintain when an
  instrument changes. `src/compliance/` pays it.

## What would reverse this

An assessor that accepts a scanner's output as a conformity determination, or a
clause table that no longer shares its keys with `CONTROL_MAPPINGS`.
