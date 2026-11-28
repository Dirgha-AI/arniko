# `src/types/` — the scan vocabulary

## Purpose

`ScanTool`, `ScanStatus`, `ScanResult`, `ScanFinding`, `ScanTarget` — the types
the orchestrator, adapters and CLI share. This is the *scan* vocabulary; the
judgement vocabulary lives in `src/contract/types.ts` and is the one an external
consumer sees.

## Invariants

- **`ScanStatus` has one meaning per value.** `skipped` exists only for a single
  scanner whose binary was absent; it is not a scan-level "we did not look".
  `failed` means the scanner ran and broke.
- **A finding carries the file and line it was reported at**, and a scanner id
  that exists in the registry.
- **This file holds types and no logic**, so it can be imported by anything
  without a cycle.
- **A new field here is a change to the scan result shape**, which the CLI, the
  API and the database all read; it needs a test in each consumer.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

Indirectly, through `tests/scanners/parsers.test.ts`,
`tests/scanners/false-clean-contract.test.ts`, `tests/scanners.test.ts` and the
contract tests. There is no test file for this directory alone, because there is
no behaviour to test.

## Owner

Department 4 — Contract and reporting, since the scan shape is what every
projection starts from.

## Never

- Never add a `state`-like field here. States belong to the contract, with the
  evidence they require.
- Never widen `ScanStatus` for a local convenience; the vocabulary is small
  because every consumer switches on it.
- Never put a constant with behaviour here (a threshold, a default duration). It
  belongs with the module that uses it.
