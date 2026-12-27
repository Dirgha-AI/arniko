# `src/compliance/` — SBOM and control mappings

## Purpose

Five honest artefacts:

- a CycloneDX 1.6 SBOM generated from the installed tree;
- control-to-finding mappings for six frameworks, and the auditor document
  built from one of those maps;
- the conformance annex in `annex/`: one auditable document per run mapping the
  run's evidence to IEC 62443-4-2, EU Machinery Regulation and CRA clauses,
  with the coverage, reachability split, SBOM and container digest;
- the licence report and policy gate in `license/` (its own module contract is
  `license/AGENTS.md`).

## Invariants

- **Every SBOM value is copied from evidence on disk.** Versions and edges come
  from `pnpm-lock.yaml`; hashes are the lockfile's `resolution.integrity` values,
  base64-decoded to the hex form CycloneDX requires — not a hash derived from a
  component name; licences are read from each package's own installed
  `package.json`, and a package that states no licence is emitted **without** a
  licence rather than with a guess.
- **An absent version or licence is `unknown`, never a default.** A lockfile
  entry with no version is reported in `unresolved` with reason `no_version`,
  never dropped and never given `0.0.0`. A root the tree does not version
  records `unknown`. `inventory.coverage` records sources read or unreadable,
  packages, unresolved dependencies, unknown licences and the gaps; both
  emitters write it into the document. `complete` is true only when every
  source was read and no dependency is unresolved.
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
- **The annex is an evidence mapping, not a certification.** A clause is `met`
  only when every capability named for it completed and no open finding maps to
  it. A skipped or failed scanner, an unrequested capability, an `unknown`
  finding, an absent artefact or a process obligation is `not_evidenced`, never
  `met`. Both formats carry the disclaimer and the status meanings.
- **The annex reuses the control table and the capability registry.** IEC mapping
  keys are derived from `CONTROL_MAPPINGS`; Machinery and CRA keys are checked
  against it by a test. A finding with no mapping is listed as unmapped with the
  keys the lookup tried, never dropped.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/compliance
```

`sbom.test.ts` checks the real lockfile, its hashes and the document's structure.
`sbom-unknown-coverage.test.ts` checks that a lockfile entry with no version is
unresolved, a missing licence is unknown, and the coverage record reaches both
documents. `control-mappings.test.ts` checks the matching order and the no-status rule.
`audit-report.test.ts` checks that an unmapped finding is listed, that the counts
add up and that a failed scanner is a gap. `annex.test.ts` checks the clause
tables, the four statuses, the conservation of findings and the disclaimer;
`cli-annex.test.ts` covers the command end to end. `cli-sarif.test.ts` and
`cli-compliance.test.ts` cover the other commands.

The `license-*.test.ts` files cover SPDX normalization, the findings class, the
0/1/2 policy gate, the rendered report and the `licenses` command.

## Owner

Department 4 — Contract and reporting.

## Never

- Never fabricate an integrity hash, a licence, a version or a supplier.
- Never fill an absent version with `0.0.0` or an absent licence with a
  default; record `unknown` and name the gap in `coverage`.
- Never claim a framework is "satisfied"; map findings to controls and stop
  there.
- Never mark an annex clause `met` on incomplete coverage, an unknown finding or
  a process obligation, and never call the annex a certification.
- Never add a network lookup to make an SBOM more complete.
- Never let an unparsed lockfile produce an empty SBOM that looks valid — fail
  with the reason.
