# The dependency axis

Offline package-vulnerability matching, on by default. A scan reads the
manifests and lockfiles in a repository, resolves them to package identities,
and matches them against a locally held advisory database. Nothing in the scan
path opens a socket.

```bash
arniko scan .                    # includes the dependency scanner, against the bundled snapshot
arniko deps scan --target .      # the same matcher on its own
arniko deps update               # refresh ~/.arniko/advisories.sqlite from OSV (the only network step)
```

The default install ships a snapshot of the OSV feeds, so a first scan works
with no setup and no network. `arniko deps update` replaces it with fresher
data; `--db` or `ARNIKO_ADVISORY_DB` selects another database file.

## Where the advisory data comes from

The database is resolved in this order:

1. `--db <path>`, or the scanner's `databasePath` config;
2. `ARNIKO_ADVISORY_DB`;
3. `~/.arniko/advisories.sqlite`, the file `arniko deps update` writes;
4. the bundled snapshot in `data/advisories/arniko-advisories.sqlite.br`,
   unpacked once to `~/.arniko/bundled-advisories.sqlite`.

A database the operator updated wins over the bundled snapshot, because it is
newer by construction. A missing snapshot is reported as missing, never as an
empty database.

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

## The seven ecosystems

| ecosystem | files read | version order |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json` (exact pins only) | SemVer 2.0 |
| PyPI | `poetry.lock`, `Pipfile.lock`, pinned `requirements*.txt`, `pyproject.toml` (exact pins only) | PEP 440 |
| Go | `go.mod` (following `replace`) | Go module versions |
| crates.io | `Cargo.lock` | SemVer 2.0 |
| Maven | `pom.xml`, `gradle.lockfile` | Maven `ComparableVersion` |
| RubyGems | `Gemfile.lock` | `Gem::Version` |
| Packagist | `composer.lock` | Composer |

Maven, RubyGems and Packagist reuse the SBOM readers in `src/compliance/sbom/`,
so the bill of materials and the vulnerability scan cannot disagree about which
packages a tree contains. Maven versions follow `ComparableVersion`, where
`1.0` equals `1.0.0`, `1.0-SNAPSHOT` sorts below `1.0` and `1.0-sp` above it.
RubyGems versions follow `Gem::Version`, where `1.0.rc1` sorts below `1.0` and
`1.0.a10` above `1.0.a2`. Composer versions normalise a `v` prefix and four-part
releases, and refuse a branch alias such as `dev-main`.

A declaration that cannot become a package is reported, never dropped. A `link:`
entry, a path or git dependency, a crate with no registry source and a floating
specifier such as `urllib3>=1.26` each appear in `unresolved`. The entry carries a
reason code, and the file and locator it came from.

`package.json` and `pyproject.toml` are read when no lockfile sits beside them.
An exact pin names an installed version; a range does not, and is reported as
`missing_version` rather than guessed at.

## Discovery: which manifests a scan reads

A scan walks the tree below the target, because a repository's manifests live
in its packages and services as well as at the top level. Three kinds of
directory are not walked: build and vendor output (`node_modules`, `vendor`,
`dist`, `target`, …), hidden directories, and directories that hold tests,
examples, documentation, fixtures or non-shipping tooling.

The last group covers test, example, documentation and fixture directories, and
the conventional non-shipping names `experimental/`, `website/`, `site/`,
`android/`, `ios/`, `fastlane/` and `benchmark/`. A lockfile in a test fixture
describes a fixture, not the program the repository ships. Reporting it is how a
dependency scan's precision drops, so those directories are skipped by default.
They are named in `skipped` and in a warning, and `--include-tests` walks them
too.

A package named by two manifests in one tree is reported once. The same package
at two different versions is two packages.

## Precision-first reporting

- **Development-only dependencies are excluded by default.** A package that is
  only a development tool is not part of the runtime artifact. Its finding stays
  in the document as `not_applicable` with the `dev-dependency` exclusion, and
  `--include-dev` judges it like any other finding (the MCP `arniko_scan_path`
  tool takes `include_dev`). `arniko scan` prints
  `Dev dependencies: N finding(s) excluded (--include-dev to judge them).`
- **Test, example, documentation and fixture directories are not scanned** by
  default, as described above.
- **One finding per vulnerability.** Two feeds describing the same advisory
  (GHSA and PYSEC, or GHSA and GO) are grouped by canonical id.
- **A stale database does not flood the report.** Packages left unchecked only
  because the database is stale collapse to one `unknown` per ecosystem.
- **Every finding carries the fixed version** when the advisory records one.

On the 249-repository public corpus (pinned commits, 122,950 packages checked)
the scanner reported 8,275 findings across 127 repositories and excluded 4,589
development-only findings. One sample of 250 findings was labelled blind by an
independent reviewer against `benchmark/sca-holdout/CODEBOOK.md`: 209 true
positives, 35 false positives and 6 abstain. Precision is TP / (TP + FP) with
abstain excluded: 209/244 = 85.7%, Wilson 95% CI 80.7–89.5%. The
abstain-inclusive rate is 209/250 = 83.6%, and the design-weighted estimate is
85.8% with no binomial interval. The script computes it from the corpus counts
in `benchmark/sca-holdout/population.json`.

The 35 residual false positives split three ways. 25 are lockfiles in sample,
tutorial, website, demo, template, spike or paper-reproduction directories the
path policy does not name. 8 are development-only or build-tooling dependencies
the lockfile does not mark as development.

2 are findings for CVE-2023-54404, which the reviewer judged withdrawn upstream
and the GHSA feed still carries active. The sample, labels and arithmetic are in
`benchmark/sca-holdout/`.

## Fix suggestions, as data only

A matched finding carries structured fix data. Arniko resolves the minimum fixed
version from the offline advisory data. That is the first `fixed` event at or
above the installed version across the matched ranges.

It records the first patched version and computes an upgrade path from the
installed version to the fixed version through any offline available-version
catalogue you supply. Each hop records the SemVer change (`patch`, `minor` or
`major`) and whether the target still satisfies the range the manifest declared
for a direct dependency.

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
the SHA-256 of the archive. A full build of all seven feeds is about 296,000
advisories and takes roughly a minute; the npm archive is 222 MB.

The bundled snapshot is built by `scripts/build-advisory-snapshot.ts` from the
same feeds and compressed with Brotli. The seven-feed snapshot is about 17 MiB
compressed and 156 MiB unpacked; unpacking takes under a second and happens once
into `~/.arniko/bundled-advisories.sqlite`. The snapshot carries only the columns
a scan reads, and its `source` rows carry the same attribution and read dates as
an operator-built database.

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

Records come only from feeds Arniko may redistribute. Those are the GitHub
Advisory Database, the PyPA database, the Go vulnerability database, the Gradle
Advisory Database and the Drupal Advisory Database (CC-BY 4.0). RustSec is
CC0 1.0 and the OpenSSF Malicious Packages feed is Apache-2.0.

Chainguard/Wolfi (CC-BY-NC-ND plus a commercial-scanner licence) is refused by
name, and the distro feeds under CC-BY-SA are not ingested. The bundled snapshot
is a redistribution of those feeds, so `NOTICE` carries the attribution and
licence of each feed. Every built database carries the same rows in its `source`
table.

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
- RustSec's informational maintenance notices (`unmaintained` and `notice`) are
  not ingested: they name no vulnerability. Its `unsound` advisories are real
  soundness bugs and stay.
- Severity is the feed's own label where it states one, else a CVSS v3.1 base
  score computed from the vector, else inherited from an alias record in the same
  database. A record with none of those is reported at `info` and a warning names
  it, because a severity threshold will not select it.
