# `src/capabilities/` - what a scan was asked to prove

## Purpose

Group the scanner rows by security capability and derive one outcome per
capability, so a report cannot say "4 of 4 scanners completed" while a whole
capability was never asked about. The vocabulary is finite (`sast`, `secrets`,
`sca`, `iac`, `container`, `llm`, `supply_chain`, `sbom`, `license`, `malware`),
every registered scanner maps to the capabilities it contributes to, and a
capability with no adapter stays in the list rather than disappearing.

## Entry points

- `src/capabilities/registry.ts` - `CAPABILITIES`, `CAPABILITY_DEFINITIONS`,
  `capabilitiesForScanner`, `capabilityDefinition`, `mappedScanners`.
- `src/capabilities/status.ts` - `deriveCapabilities`, the per-capability
  outcome from scanner rows and findings; `isRegistryCapability`.
- `src/capabilities/verdict.ts` - `scanVerdict`, the one sentence a scan may
  say: `findings`, `clean` or `inconclusive`.

## Invariants

- **`ran_clean` needs every contributor completed.** A capability with any
  skipped or failed contributor is `partial`, the skip's own finite status, or
  `error` - never clean.
- **A failed contributor makes the capability `error`**, even beside a
  completed one that found something.
- **A scanner with no capability mapping is an `unsupported` row**, never
  omitted, so `complete` cannot become true around it.
- **`clean` requires positive evidence.** A document without a capability
  block is `inconclusive`, and `complete` is true only when every in-scope
  capability is `ran_clean` or `findings` with nothing unverified.
- **The status vocabulary is closed** (`CAPABILITY_STATUSES` in
  `src/contract/types.ts`) and an unknown status is a validation failure.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/honesty
```

`capability-invariant.test.ts` is the fail-closed matrix for the derivation and
the verdict; `probe-version.test.ts` covers the scanner-version probe rows.

## Owner

Department 4 — Contract and reporting.

## Never

- Never report a capability `ran_clean` when a contributor did not run.
- Never drop a requested capability because no adapter implements it.
- Never say `clean` from an absent block, an empty list or a partial run.
