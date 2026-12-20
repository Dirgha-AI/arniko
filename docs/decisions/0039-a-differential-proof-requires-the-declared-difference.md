# 0039. A differential proof requires the difference the probe declared, and a denial is never proof

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/oracle/`
- **Decision owner:** Department 3 - Verification and proof

## Context

The differential oracle proved a finding on any structural difference between baseline and candidate. That made a **fixed** server's `403` (against a `200` baseline) read as `proved` - a false positive - while a real BOLA, where the candidate returns the same JSON shape but another person's values, read as `inconclusive`. A difference is not the same claim as the difference that shows the vulnerability.

## Decision

A differential probe declares `expectedDifference`:

- `structural` - the candidate's response structure (status class, field set) differs from the baseline's;
- `content` - the candidate returns a 2xx body that differs from the baseline beyond volatile fields;
- `contains` - the candidate body contains a named literal that the baseline does not.

Regardless of declaration:

1. A candidate status of `401`, `403`, `404` or `429` is `not-proved` - a refusal is evidence the server said no, never that it leaked.
2. `proved` requires the declared difference to hold.
3. No declared difference that holds and both bodies byte-identical after normalisation is `not-proved`.
4. Anything else is `inconclusive` with a reason; inconclusive is not a negative.

The default for a probe with no declaration is `structural`, so old probes keep their meaning except for rule 1.

## Consequences

- The fixed twin's BOLA becomes `not-proved`; the vulnerable one becomes `proved` when declared `content`.
- `AttackProbe` gains an optional `expectedDifference` (additive).
- Existing differential tests are updated where they asserted `proved` on a denial.
