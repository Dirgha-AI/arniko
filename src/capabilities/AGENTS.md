# `src/capabilities/` — what a scan was asked to prove, and what it can say

## Purpose

The finite vocabulary behind "did this scan prove anything". A report that counts
scanners ("4 of 4 completed") can be silent about a whole capability: two secret
scanners do not prove the code was analysed for injection. This module holds the
capability list, the scanner-to-capability mapping, the per-capability status a
scan's records derive, and the one verdict word a document may claim.

Three files, three questions. `registry.ts` answers which capabilities exist and
which registered scanners contribute to each. `status.ts` answers what each
capability ended as, from the scanner rows and the findings. `verdict.ts` answers
whether the document may call itself clean.

`src/contract/normalise.ts` calls the derivation when it writes a document, and
`src/contract/validate.ts` refuses a document whose block does not add up, so the
CLI, the exit code and every renderer read one answer.

## Invariants

- **A capability with no adapter stays in the list.** `sbom`, `license` and
  `malware` have no scanner mapped, and that is the point: a request for one of
  them must be answered `unsupported` rather than look like a clean result.
- **A requested scanner that maps to no capability is a row, never an omission.**
  It is `unsupported`, so `complete` cannot become true around it.
- **`ran_clean` needs every contributor completed.** One skipped contributor and
  the capability is `partial`, even if the completed ones found something.
- **`binary_corrupt` means every failed contributor failed its version probe.**
  Any other failure is `error`; the two describe different faults and are kept
  apart.
- **The derivation is fail-closed on mixed evidence.** A row that is neither
  completed, skipped nor failed is `error` with the reason it was not understood,
  not a silent skip.
- **`clean` requires positive evidence.** `scanVerdict` answers `clean` only when
  the coverage block exists, says `complete`, names no unverified capability, and
  every row is itself `ran_clean` or `findings`. A document written before the
  block existed is `inconclusive`.
- **The mapping is data.** `CAPABILITY_DEFINITIONS` is the single source for both
  the derivation and `capabilitiesForScanner`, so a scanner cannot be mapped one
  way for the report and another way for the row.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; there is no coverage floor for this module yet.

```bash
pnpm vitest run tests/honesty/capability-invariant.test.ts \
  tests/honesty/probe-version.test.ts tests/contract/sarif.test.ts
```

`tests/honesty/capability-invariant.test.ts` holds the fail-closed rules: a
capability whose only contributor was skipped is never clean, and a document
without the block is inconclusive. `tests/honesty/probe-version.test.ts` holds
the corrupt-versus-unsupported split. `tests/contract/sarif.test.ts` asserts the
coverage block a reader sees.

## Owner

Department 4 — Contract and reporting, with Department 1 — Scanners and adapters
for the registry. The vocabulary decides what a "clean" report may claim, so the
department that owns the contract owns the words; the department that owns the
adapters owns which scanner contributes where.

## Never

- Never add a capability without deciding which scanners contribute to it, and
  never add a scanner to the registry without adding it to a capability.
- Never let a missing, partial or unreadable capability row become `ran_clean`.
- Never compute the verdict from the finding count alone; a zero-finding document
  is only clean when every capability says it ran.
- Never restate the capability list in another module or a document; import it
  from `registry.ts`.
