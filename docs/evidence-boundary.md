# Local, CI, and connected evidence

`assessEvidenceBoundary` is a pure, offline guard exported from the package root
(`src/index.ts`) and implemented in `src/triage/evidenceBoundary.ts`. It is an
offline assessment of supplied native or connected metadata, not a connected
service, uploader, scanner, session, or finding-state decision.

The guard is not wired into CLI or HTTP routes, provider adapters, uploaders, or
session stores. No connected-repository route or provenance enforcement is claimed.
A valid connected worksheet is not proof of connection, remote analysis, or an
attested repository or audience.

## Inputs and results

Pass an `EvidenceBoundaryObservation` with an explicit `local`, `ci`, or
`connected` surface. The guard accepts typed inputs and safely rejects null,
undefined, missing, array, or unsupported runtime surfaces. Such input returns
`surface: "unknown"`, `complete: false`, and `surface_unknown`; it never falls
back to native evidence. Results do not echo supplied provider or account names.

```ts
import {
  assessEvidenceBoundary,
  type EvidenceBoundaryObservation,
} from "@dirgha/arniko";
```

Every result contains `complete: boolean`, `localCoverage`, `externalUpload`, and
`unknowns`. `complete: true` means the metadata required for that surface is
present and internally consistent, not that a provider was contacted.
`complete: false` names missing, malformed, stale, or partial evidence through
codes including `native_source_changed`, `local_coverage_unavailable`,
`local_coverage_incomplete`, and the three `connected_*_unknown` codes.
Coverage values retain `ready`, `failed`, `off`, or `idle`. Unsupported input and
unavailable native coverage use `localCoverage: "unknown"`. Native coverage and
upload metadata are `not_applicable` only to connected observations. These values
are not finding states or evidence that no finding exists.

## Native source and coverage

Local and CI observations require a completed native scan, analysis identity,
and current source identity. Each identity has a named path target, an optional
revision, and either `null` or an array of graph-style file paths and lowercase
SHA-1 values. A non-null revision or non-empty file list is required; exact target,
revision, file-list presence, paths, and hashes must match. A changed target,
revision, path, or hash is stale evidence. Missing, malformed, and mismatched
identity are distinct from changed source, and never authorize its reuse.

The guard does not read the working tree, index, or source files. Its caller must
supply current observations. Matching same-format hashes supports content
equality, not authorship or authenticity. A revision's guarantees belong to its
supplier, not this guard.

Native coverage is always required, including in CI with a recorded upload. The
graph must be `ready`; counts must be finite, non-negative, and satisfy
`seen = indexed + unanalysed`. Every unanalysed group needs a non-empty reason,
valid unique filenames, and a count covering those files. Named gaps produce
`local_coverage_incomplete`; missing, malformed, or non-ready coverage produces
`local_coverage_unavailable`. Upload metadata cannot repair either answer.

## CI uploads and connected claims

CI may declare `externalUpload` as `absent`, `recorded`, or `unknown`. Omitting
it yields `unknown`, not `absent`. These values describe the supplied metadata;
they neither create connected evidence nor replace valid local identity and
coverage. This guard performs no upload.

Connected observations require their own provider, revision, account identifier,
and tenant. The guard checks those fields without reading accompanying native
evidence. An import cannot inherit connected identity from that native input.
The fields establish neither successful authentication nor a scan of that revision.
No remote provider or connected-service behavior is implemented here.

Run the public-API and triage tests with a private temporary directory:

```bash
npx tsc -p tsconfig.tests.json --noEmit
npx vitest run tests/triage --no-coverage
npx vitest run tests/triage/evidenceBoundary.test.ts --coverage
```

Focused coverage complements, rather than replaces, the full-suite gate.
