# `src/vex/` — CSAF 2.0 VEX attestations

## Purpose

The TypeScript face of the Rust engine in `crates/dtrack-rs`, reached through the
napi addon `crates/arniko-vex-node`. It moves typed values across the boundary and
reports the engine's absence honestly.

## Invariants

- **The Rust crate decides meaning.** How a statement is interpreted, how the
  BLAKE3 digest is computed and how the ed25519 signature is made all live in the
  crate; this module does not re-implement any of it.
- **An absent addon throws `VexEngineUnavailableError` naming the missing file and
  the build command.** It never returns an unsigned document.
- **`probeVexEngine` reports exactly what is missing** — file, platform, build
  step — so `/health` can be accurate.
- **An attestation is signed, and a tampered statement or signature fails
  verification.** No branch may fall back to an unsigned result.
- **The build is `pnpm build:native`** (`scripts/build-native.mjs`), which writes
  `native/arniko-vex.<platform>.node`.

- **Two export formats, one mapping.** `emit.ts` writes OpenVEX 0.2.0 and
  `cyclonedx.ts` writes CycloneDX 1.6 VEX from the same six states; the state
  mapping table is in each header and neither writer invents a status. The
  document identity is derived from the scan id, never random, so the same run
  writes the same bytes.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/vex-native.test.ts tests/vex-absence.test.ts tests/vex-health.test.ts
```

Findings in and a signed document out, signature verified, tamper rejected, and
the absence path with the error naming the build command. Set
`ARNIKO_REQUIRE_VEX_NATIVE=1` to turn a skipped native test into a failure; CI
does that in the job that builds the addon.

## Owner

Department 4 — Contract and reporting.

## Never

- Never produce an "attestation" without a signature.
- Never swallow the absence of the engine and return `{}`.
- Never change the digest input on this side of the boundary; it is the crate's
  contract, and a change breaks every signature already issued.
- Never edit `native/` by hand; it is a build output.
