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
- **An absent version or licence is `unknown`, never a default.** The crate's
  `sbom_component` maps missing facts to `UNKNOWN`; the addon never substitutes
  `NOASSERTION` or a guessed value. The signed attestation carries a derived
  `coverage` record naming the components with an unknown version or licence;
  `verify_signature` recomputes it, and a document signed before the field
  existed still verifies.
- **The build is `pnpm build:native`** (`scripts/build-native.mjs`), which writes
  `native/arniko-vex.<platform>.node`.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/vex-native.test.ts tests/vex-absence.test.ts tests/vex-health.test.ts tests/compliance/sbom-unknown-coverage.test.ts
```

Findings in and a signed document out, signature verified, tamper rejected, and
the absence path with the error naming the build command. `sbom-unknown-coverage.test.ts`
checks that a component with no version or licence records `unknown` and that
the coverage record is signed. Set `ARNIKO_REQUIRE_VEX_NATIVE=1` to turn a
skipped native test into a failure; CI does that in the job that builds the addon.

## Owner

Department 4 — Contract and reporting.

## Never

- Never produce an "attestation" without a signature.
- Never swallow the absence of the engine and return `{}`.
- Never change the digest input on this side of the boundary; it is the crate's
  contract, and a change breaks every signature already issued.
- Never edit `native/` by hand; it is a build output.
