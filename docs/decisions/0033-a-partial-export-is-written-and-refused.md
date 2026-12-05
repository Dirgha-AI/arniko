# 0033. A partial export is written and named, and the command exits nonzero

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/exporters/`, `src/cli.ts`
- **Decision owner:** Department 4 — Contract and reporting

## Context

ADR-0032 makes a bundle's completeness derived from evidence and gives a partial
archive finite reasons. `src/exporters/bundle.ts` writes that form today. The
headless command had to decide what a partial scan produces, and the M8 brief
asks for a refusal path that exits nonzero for partial input.

The two alternatives both lose something. Writing nothing keeps a bad archive
off disk, but it also discards the proof that the scan ran and that named
scanners did not, which is the artifact a reviewer needs. Writing an archive
that reads as complete is the false-clean failure this product exists to
prevent. Exiting 0 for a partial archive is that same failure one layer up: a
pipeline that reads only the exit code would treat it as finished.

## Decision

`arniko export` writes the archive for a partial scan, marks it `partial`, names
every reason `bundle.ts` derived, and exits 1. An invalid document writes no
file and exits 1; a usage error exits 2. `--check` reads the written archive back
and compares every figure with the contract document it was built from and with
the canonical findings, plus every declared size and sha256 with the stored
bytes. A failed check exits 1 and calls the archive unverified; it does not
repair the file.

## Consequences

- **Allowed:** a reviewer receives an artifact that states what it does not
  cover, and a pipeline can gate on the exit code without reading the manifest.
- **Forbidden:** exiting 0 for a partial bundle, or writing a bundle whose
  `completeness` field is not derived from its own reasons.
- **Cost:** a partial export still creates a file at the named path, so a caller
  that wants no artifact at all must not write to that path; `src/exporters/`
  pays for the extra exit-code branch.

## What would reverse this

A consumer that must never receive a partial archive, or a distribution policy
that forbids creating the artifact on refusal, would justify a mode that writes
nothing instead. That would be a new record, not an edit to this one.
