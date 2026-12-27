# 0033. An absent version or licence is unknown, never a default

- **Status:** Accepted
- **Date:** 2026-12-26
- **Governs:** `crates/dtrack-rs/`, `crates/arniko-vex-node/`, `src/compliance/sbom/`, `src/vex/`
- **Decision owner:** Department 4 — Contract and reporting

## Context

`crates/dtrack-rs/src/lib.rs` filled facts the source did not state. An absent
SPDX or CycloneDX version became `0.0.0`. An absent licence became
`MIT OR Apache-2.0`, or `MIT` for a `package-lock.json` entry. Every
`Cargo.lock` package was labelled `MIT OR Apache-2.0` although the lockfile
states no licence.

`crates/arniko-vex-node/src/lib.rs` turned a missing `spdxLicense` into
`NOASSERTION`. A `Cargo.lock` package with no version was dropped from the
component list. A `package-lock.json` or `yarn.lock` entry with no version was
skipped without a word.

Those values are inventions in a document a customer hands to an auditor. A
component with a made-up version also fails the wrong advisory match. A guessed
licence is worse: it states a permission nobody granted. The SBOM emitters
already refused to invent a licence, and `python.ts` already kept unpinned
requirements unresolved. The Rust lock-file VEX path and the remaining
resolvers did not.

## Decision

A fact the source does not state is recorded as `unknown`, and never replaced
by a plausible default. `dtrack-rs` exports `UNKNOWN` and `sbom_component`,
which map an absent or empty version or licence to `unknown` and build a
missing purl as `pkg:generic/<name>` (with `@<version>` only when a version is
stated). A lockfile entry with no version stays in the component list with
version `unknown` and a versionless purl; the TypeScript resolvers report the
same entry in `unresolved` with reason `no_version`. The signed VEX attestation
carries a derived `coverage` record naming the components with an unknown
version or licence; `verify_signature` recomputes it from the signed component
list, and a document signed before the field existed still verifies.

The SBOM inventory carries a `coverage` record: sources read and unreadable,
packages, unresolved dependencies, packages with an unknown licence, and the
gaps in sentences. Both emitters write it into the document. `complete` is true
only when every source was read and no dependency is unresolved. A missing
licence is a named gap, not a guessed value. SPDX 2.3 keeps its own
`NOASSERTION` token for a licence that is not stated, because the format
defines that word; ingestion maps it back to no licence, and the VEX
attestation records `unknown` rather than borrowing the SPDX token.

## Consequences

- A component whose version or licence the source does not state says
  `unknown` in the attestation and carries no licence in CycloneDX.
- A lockfile entry with no version is visible as unresolved, not silently
  absent from the document.
- A reader can tell a complete inventory from one with gaps without parsing
  warnings or re-deriving counts.
- The attestation's `coverage` field is optional on read, so old signatures
  still verify; a tampered coverage record fails verification.
- The root component of a tree that names no version now records `unknown`
  instead of `0.0.0`.
- A resolver that drops a lockfile entry must report it as unresolved; a test
  that expects a guessed default is wrong.

## What would reverse this

A source format that defines a different explicit unknown token for the field,
or a consumer contract that requires a concrete version string and accepts a
named gap instead.
