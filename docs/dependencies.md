# The dependency axis

Offline package-vulnerability matching. A scan reads the manifests and lockfiles
in a repository, resolves them to package identities, and matches them against a
locally held advisory database. Nothing in the scan path opens a socket: the only
code that reaches the network is the update step, which an operator runs on
purpose.

```bash
arniko deps update               # build ~/.arniko/advisories.sqlite from OSV (the only network step)
arniko deps scan --target .      # offline, against that file
```

`ARNIKO_ADVISORY_DB` or `--db` selects another database file.

## What a scan reports

Three outcomes per package, and only one of them means clean:

| outcome | meaning |
|---|---|
| `matched` | a fresh database placed the version inside an advisory's affected set |
| `clean` | a fresh database answered, and answered no |
| `unchecked` | the question was not answered, and the reason says why |

`coverage.complete` is true only when every resolved package was checked against
a fresh database and every declaration resolved. A run with `complete: false` has
not established that the tree is clean, whatever its findings list says.

The CLI's exit codes follow the same rule:

- `0` — everything was checked, and nothing reached `--fail-on` (default `high`)
- `1` — at least one finding reached `--fail-on`
- `2` — nothing reached it, but part of the tree was not checked

## The four ecosystems

| ecosystem | files read | version order |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` | SemVer 2.0 |
| PyPI | `poetry.lock`, `Pipfile.lock`, pinned `requirements*.txt` | PEP 440 |
| Go | `go.mod` (following `replace`) | Go module versions |
| crates.io | `Cargo.lock` | SemVer 2.0 |

A declaration that cannot become a package is reported, never dropped. A `link:`
entry, a path or git dependency, a crate with no registry source and a floating
specifier such as `urllib3>=1.26` each appear in `unresolved`. The entry carries a
reason code, and the file and locator it came from.

## Fix suggestions, as data only

A matched finding carries structured fix data. Arniko resolves the minimum fixed
version from the offline advisory data. That is the first `fixed` event at or
above the installed version across the matched ranges. It records the first
patched version and computes an upgrade path from the installed version through
any offline available-version catalogue you supply to the fixed version. Each hop records
the SemVer change (`patch`, `minor` or `major`) and whether the target still
satisfies the range the manifest declared for a direct dependency.

Nothing here executes. The suggestion is data rendered by the CLI report, the
dashboard and SARIF; no package manager command runs and no file is edited.

| suggestion class | when it applies |
|---|---|
| `upgrade` | a fixed version exists and satisfies the declared range |
| `pin` | a fixed version exists but falls outside the declared range |
| `remove` | a development-only dependency has no fixed version |
| `boundary_note` | a runtime dependency has no fixed version; the advisory data records none |
| `accept_with_justification` | template for citing the deterministic acceptance reference in a baseline entry |

A finding with no recorded fixed version says so honestly (`fixedVersion: null`,
"no fixed version is available in the advisory data") rather than inventing one.
Development-only dependencies are marked `devOnly` and sorted behind equally
risky runtime suggestions. Suggestions are prioritised through the same
reachability/risk model as every other finding, so an exploitable finding's
suggestion sorts before a present or unreachable one at the same severity.

The contract carries the data on `finding.fixes`, and SARIF 2.1.0 exports it in
`result.fixes` with the structured object preserved on
`properties["arniko/fix"]` for a lossless roundtrip.

## The database

`arniko deps update` fetches `<ecosystem>/all.zip` from the OSV bucket, verifies
the published `crc32c`, and builds one SQLite file. The file records, per feed,
the URL, the licence, the attribution line, the instant the records were read and
the SHA-256 of the archive. A full build of all four feeds is about 273,000
records and takes roughly 45 seconds; the npm archive is 222 MB.

A database is `fresh` for `maxAgeDays` (default 30) after its read date and
`stale` afterwards. A stale database still answers: it is real data, just old. A package it does not
mention is reported `unchecked`, not `clean`. Absence of a match in old data is
not evidence of absence.

The schema version is checked on open and refused rather than migrated. A file
built under different derivations would answer with the old rules. A confidently
wrong answer is worse than a recorded inability to answer.

`scanDependencies` accepts an injectable `openDatabase(path)` loader (default
`openAdvisoryDatabase`). It returns the open database or a named unavailable
reason, so a caller can supply a verified bundle or test double without adding
a network path.

Matching agreement is checked offline against a committed 42-package fixture
corpus: 27 matched packages, 15 clean, 54 canonical findings, 42/42 exact
package decisions = 100.0% agreement (target ≥95%), 0 unchecked. The expected
sets are derived by hand from the fixture advisory records; no external scanner
comparison is claimed. See [`docs/sbom.md`](./sbom.md) for the corpus and the
SBOM emit/ingest contract.

### Licences

Records come only from feeds Arniko may redistribute: the GitHub Advisory
Database, the PyPA database and the Go vulnerability database (CC-BY 4.0) and
RustSec (CC0 1.0). Chainguard/Wolfi (CC-BY-NC-ND plus a commercial-scanner
licence) is refused by name, and the distro feeds under CC-BY-SA are not ingested.
Attribution obligations travel with any database you redistribute. `NOTICE`
carries the full position.

## Decided exclusions

These are deliberate. Do not re-open them as bugs without the licence question
being answered first.

**Distro families — Debian, Alpine, RPM — are excluded.** Their OSV feeds (Debian, Ubuntu USN, Alpine SecDB) are published under **CC-BY-SA 4.0**. Share-alike attaches to adaptations. A database that parses those records and rewrites them into Arniko's normalised schema is plausibly a derivative work, which would put a share-alike obligation on the whole store.

That is a legal question, not an engineering one, and the call on 24 Nov 2026 was to leave them out.

They could be added in a different form. Those records could be consumed
**unmodified and cited**, with their licence and attribution carried per record
exactly as published. They would not be parsed and merged into a store of Arniko's
own shape. That
form needs the same legal read before anyone builds it.

**Chainguard / Wolfi** is excluded for the same class of reason and refused by
name in `src/dependencies/ecosystems.ts`. Its licence is CC-BY-NC-ND 4.0 plus a
licence for commercial scanners, which forbids redistribution and derivatives
outright.

## What it does not do

- No CPE fallback. Matching is by ecosystem package identity; the CPE path is
  large and noisy and is why other scanners need a separate matcher for it.
- No distro ecosystems (Debian, Alpine, RPM). This is a decided exclusion, not a
  backlog item — see below.
- No symbol-level reachability. A finding is `present`: the version is affected,
  and whether the vulnerable code is reachable is a separate question the code
  graph answers for source, not for a package version.
- A `GIT` range — one expressed in commit hashes — cannot be ordered, so it is
  reported per package as `advisory_range_unsupported` rather than assumed
  harmless.
- Severity is the feed's own label where it states one, else a CVSS v3.1 base
  score computed from the vector, else inherited from an alias record in the same
  database. A record with none of those is reported at `info` and a warning names
  it, because a severity threshold will not select it.
