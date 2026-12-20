# `src/supplychain/`

## Purpose

The checks this repository runs on its own release: a signature over the
release checksums, the project's own SBOM, workflow and dependency pins,
version drift across the places a user reads the version, release metadata,
and a local scorecard. `scripts/supplychain.ts` is the command line over it.
`docs/supply-chain.md` is the release flow.

## Invariants

- **A check that cannot establish a fact fails.** A missing workflow, an
  unreadable version source or an absent key is an error, never a pass.
- **`package.json` is the canonical version.** Every other source is compared
  with it. The changelog is read by its newest date, and the Rust workspace
  version is information.
- **Nothing here fetches anything.** Every answer comes from files in the tree,
  so the result is reproducible and works offline.
- **A release with no signing key is not written.** `ReleaseKeyError` names the
  environment variable, and no signature file is produced.
- **The SBOM never reads the wall clock.** `metadata.timestamp` is
  `SOURCE_DATE_EPOCH`, then the commit time, then the Unix epoch.
- **The scorecard is a local approximation.** It says so in its output and its
  documentation. It is not the OpenSSF Scorecard and its score is not
  comparable with that tool's.

## Tests

```bash
pnpm exec vitest run tests/supplychain
```

`sbom.test.ts` builds the inventory of this repository, so it is the slowest
file here. The rest read in-memory fixtures or a temporary release directory.

## Owner

Department 7 — Release and distribution owns the release signing, the pins,
the drift check and the scorecard.

## Never

- Never let a check that could not establish its fact pass.
- Never fetch anything: the answer is read from the tree.
- Never write a release signature without the key, or read the wall clock into
  the SBOM.
- Never present the local scorecard as the OpenSSF Scorecard.
