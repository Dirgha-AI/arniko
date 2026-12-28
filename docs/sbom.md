# SBOM formats, ingest and the local advisory database

This page covers the supply-chain slice. It covers SBOM emission, reading, the
offline advisory database and matching checks. Nothing here opens a socket.

## Emitting an SBOM

```bash
arniko sbom --target .                          # CycloneDX 1.6 JSON (default)
arniko sbom --format spdx-json --output bom.spdx.json
SOURCE_DATE_EPOCH=1767225600 arniko sbom        # reproducible bytes
```

Both formats describe one inventory. The inventory comes from manifests and
lockfiles in the tree. Versions and edges come from lockfiles.

Hashes come from lockfile digests where present. Licences come from what the
tree states.

A package the tree does not pin is reported as unresolved. The entry quotes the
constraint. A lockfile entry with no version is reported as unresolved with
reason `no_version`; it is not dropped and no version is invented. A root the
tree does not version records `unknown`. A source that could not be read appears
in the document and exits the command `1`. A lockfile entry whose package URL
equals the root package is described once, as the root component.

Every inventory carries a `coverage` record: sources read and unreadable,
packages, unresolved dependencies, packages with an unknown licence, and the
gaps in sentences. `complete` is true only when every source was read and no
dependency is unresolved. CycloneDX writes it as `arniko:coverage:*` metadata
properties and warnings as `arniko:warning`. SPDX writes it in
`creationInfo.comment`. A package whose licence the tree does not state carries
no licence in CycloneDX. SPDX uses its own `NOASSERTION` token for a licence
that is not stated, and ingestion maps it back to no licence.

| format | `--format` | version |
|---|---|---|
| CycloneDX JSON | `cyclonedx-json` (default) | 1.6 |
| SPDX JSON | `spdx-json` | 2.3 |

### Lockfile coverage

Every ecosystem has a resolver, a committed fixture and a round-trip test.

| ecosystem | files read |
|---|---|
| npm | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json` |
| PyPI | `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, `pyproject.toml` |
| Go modules | `go.mod`, `go.sum` |
| Maven | `pom.xml`, `gradle.lockfile` |
| Cargo | `Cargo.lock`, `Cargo.toml` |
| RubyGems | `Gemfile.lock` |
| Composer | `composer.lock` |
| NuGet | `packages.lock.json` |

`tests/compliance/sbom-multi.test.ts` and `tests/compliance/sbom-a5.test.ts`
check this list. They fail if an ecosystem in `ECOSYSTEMS` has no resolver file
list or no fixture that resolves packages.

## Reading an SBOM

```ts
import { ingestSbom, validateCycloneDxDocument, validateSpdxDocument } from './compliance/sbom/index.js';

const inventory = ingestSbom(text); // accepts a JSON string or a parsed object
// inventory.format is 'cyclonedx' or 'spdx'
```

- `detectSbomFormat` recognises CycloneDX by `bomFormat`. It recognises SPDX by
  `spdxVersion`.
- `validateCycloneDxDocument` and `validateSpdxDocument` are offline structural
  validators. They check identity, version, unique component ids, digest shape,
  licence shape, package fields and edge endpoints. They return a list of
  `{ path, message }` issues. An empty list means valid.
- The tests also run the published CycloneDX 1.6 JSON schema, normal and strict.
  They corrupt a document to prove both validators reject it.
- `ingestSbom` validates first. It throws with the issue list when a document is
  malformed. It reads components, root identity, direct edges, dependency edges,
  hashes, licences, unresolved entries and unreadable sources back into the
  inventory shape. A component with no recognised ecosystem is refused by name.
  It is never placed in a guessed ecosystem.

Round-trip tests emit both formats for all eight ecosystems. They ingest the
documents and compare packages, hashes, licences, edges, direct roots,
unresolved entries and sources. SPDX has no scope field, so scope is compared
for CycloneDX only. SPDX expressions are kept as declared.

## Local vulnerability database

`arniko deps scan` matches packages against a local SQLite file. The path comes
from `--db`, then `ARNIKO_ADVISORY_DB`, then `~/.arniko/advisories.sqlite` (what
`arniko deps update` writes), then the bundled snapshot unpacked to
`~/.arniko/bundled-advisories.sqlite`. The file is self-describing:

- `meta.schema_version` — refused on mismatch rather than migrated. A rebuild is
  required when a build-time derivation changes.
- `meta.built_at` — the build instant.
- `source` — one row per ecosystem. Each row carries the upstream URL, licence,
  attribution, read date and provenance, archive digest, records read, advisories
  contributed and records rejected.

Freshness is assessed per ecosystem against `maxAgeDays`, default `30`. A
database older than the threshold is `stale`. Findings from its records are
still reported. Packages it does not mention are `unchecked` with
`advisory_database_stale`.

`coverage.complete` is false. A warning names the age and the threshold. An
unparseable read date is stale, not fresh.

`scanDependencies` accepts an injectable loader:

```ts
scanDependencies({
  projectPath,
  databasePath,
  openDatabase: (path) => openAdvisoryDatabase(path), // default
});
```

The loader receives the selected path. It returns the open database or a named
unavailable reason. A caller can supply an already-verified bundle or test
double.

It adds no network path. `updateAdvisoryDatabase` is the only socket opener.
`--offline` refuses to call it without local inputs.

## Matching agreement on the fixture corpus

The committed corpus lives under `tests/fixtures/dependencies/agreement/`. It
contains 42 package instances across npm, PyPI, Go modules and crates.io. The
expected findings in `expected.json` were derived by hand from committed
advisory fixture records. They were not copied from a run.

`tests/dependencies/a5.test.ts` scans the corpus offline against the fixture
database. It compares every package decision:

| metric | value |
|---|---|
| package decisions | 42 |
| matched packages | 27 |
| clean packages | 15 |
| canonical findings | 54 |
| exact package agreements | 42 / 42 |
| agreement rate | 100.0% (target ≥95%) |
| unchecked packages | 0 |

No external scanner comparison is claimed. The environment is offline and no
external dependency scanner is installed. The expected sets come only from
fixture advisory records.

This is a regression and honesty check for the matching engine. It is not a
benchmark against another tool.

## Limits

- SBOM generation covers eight package ecosystems. Offline matching covers npm,
  PyPI, Go modules, crates.io, Maven, RubyGems and Packagist. NuGet appears in
  the bill of materials but is not matched against advisories.
- There is no CPE matching and no distro ecosystem support. Those exclusions are
  recorded in [`docs/dependencies.md`](./dependencies.md).
- Reachability is not claimed for package findings. A match says the version is
  in the affected set.
- SPDX ingest needs a `purl` external reference to determine ecosystem. A
  package without one is refused rather than guessed.
