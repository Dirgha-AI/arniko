# 0041. A canary is exactly `arniko-cny-<8 hex>-<32 hex>`

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/oracle/`
- **Decision owner:** Department 3 - Verification and proof

## Context

The fixture described its leaked secret as `DAST-SECRET-CANARY-7f3a9c1e`, which is not a canary under the contract's shape, so the canary oracle refused it as "not a canary value". A value that only *looks* like a marker cannot be tracked: a pattern this loose would also match unrelated text.

## Decision

The canary shape stays exactly `arniko-cny-<8 hex>-<32 hex>` (prefix `arniko-cny-`). Anything else is refused as not a canary. The fixture's secret token was changed to that shape, and `secret.txt`, `seed.json` and the fixture test agree on it.

## Consequences

- No widening of `canaryPattern`; a future marker format is a new decision.
- The fixture is the thing that was wrong, not the contract.
