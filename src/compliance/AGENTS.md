# `src/compliance/` — SBOM and control mappings

## Purpose

Four honest artefacts:

- a CycloneDX 1.6 SBOM generated from the installed tree;
- control-to-finding mappings for six frameworks, and the auditor document
  built from one of those maps;
- the licence report and policy gate in `license/` (its own module contract is
  `license/AGENTS.md`).

## Invariants

- **Every SBOM value is copied from evidence on disk.** Versions and edges come
  from `pnpm-lock.yaml`; hashes are the lockfile's `resolution.integrity` values,
  base64-decoded to the hex form CycloneDX requires — not a hash derived from a
  component name; licences are read from each package's own installed
  `package.json`, and a package that states no licence is emitted **without** a
  licence rather than with a guess.
- **No network access and no registry lookup.** The document describes the tree
  that is installed. `src/compliance/sbom/ingest.ts` and `validate.ts` are the
  offline read side for CycloneDX 1.6 and SPDX 2.3: structural validation and a
  round-trip back to the inventory, with no schema fetch and no guessed
  ecosystem. `docs/sbom.md` is the operator document.
- **No invented attestation.** There is no SLSA level unless a real pipeline
  attests one; the model-provenance code is opt-in and says when it has no
  evidence.
- **A control mapping is a review aid, not a certification.** An unmapped finding
  means the table has no entry, and no entry grants a compliance status.
- **Matching order is fixed**: CWE, then rule id, then category, then tool — and a
  scanner key is used only for a scanner whose findings are all of one class.
- **`audit-report.ts` accounts for every finding.** Each one is either under a
  control or in the unmapped list, and the counts are checked against each other
  before the document is returned. A failed or skipped scanner is named as a gap
  before any control is listed.
- **NIS2 and IEC 62443 clause text is read from `src/knowledge/controls.ts`**, not
  written a second time here. `clauseFor` is the bridge, and a test holds the two
  identifier lists equal.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/compliance
```

`sbom.test.ts` checks the real lockfile, its hashes and the document's structure.
`control-mappings.test.ts` checks the matching order and the no-status rule.
`audit-report.test.ts` checks that an unmapped finding is listed, that the counts
add up and that a failed scanner is a gap. `cli-sarif.test.ts` and
`cli-compliance.test.ts` cover the commands.

The `license-*.test.ts` files cover SPDX normalization, the findings class, the
0/1/2 policy gate, the rendered report and the `licenses` command.

## Owner

Department 4 — Contract and reporting.

## Never

- Never fabricate an integrity hash, a licence, a version or a supplier.
- Never claim a framework is "satisfied"; map findings to controls and stop
  there.
- Never add a network lookup to make an SBOM more complete.
- Never let an unparsed lockfile produce an empty SBOM that looks valid — fail
  with the reason.
