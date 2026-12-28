# `src/dependencies/` — offline package-vulnerability matching

`docs/dependencies.md` is the operator-facing document: usage, the outcomes a
scan reports, the freshness rules and the limits. This file is the contract.

## Purpose

Turn the manifests and lockfiles in a repository into package identities, and
match them against an advisory database held locally. No network on the scan
path: `database/update.ts` is the only file here that opens a socket, and it is a
separate command an operator runs.

The scanner is part of the default install (`DEFAULT_SCAN_TOOLS` in `src/cli.ts`,
`src/ci/scan.ts`, `src/api/routes.ts` and `src/mcp/tools.ts`). When no database
path is configured, `database/locate.ts` resolves one: `ARNIKO_ADVISORY_DB`, then
`~/.arniko/advisories.sqlite`, then the bundled snapshot
`data/advisories/arniko-advisories.sqlite.br` unpacked to
`~/.arniko/bundled-advisories.sqlite`. The snapshot is built by
`scripts/build-advisory-snapshot.ts` and committed; `data/` is in `package.json`
`files`.

## Invariants

- **A package is `clean` only when a fresh database answered and said no.** Every
  other case — no database, a stale one, a schema mismatch, an unreadable file, a
  feed that contributed no advisories, a range this matcher cannot order — is
  `unchecked` with a finite reason, and `coverage.complete` is false.
- **Freshness keys on contributed advisories, never on records read.** A download
  that arrives and parses nothing is a broken feed, and `buildAdvisoryDatabase`
  refuses to write a database where any feed contributed zero advisories.
- **Every declaration the adapters could not resolve is reported** with a reason,
  a file and a locator, and reaches the contract as an `unknown` finding.
- **Matching is interval membership, not a running flag.** An OSV range is a union
  of `[introduced, fixed)` intervals; both bounds are checked, because checking
  only the upper one reports a fixed package as affected.
- **The read date is evidence, not the clock.** A local `--from` build dates its
  records from the archive's own mtime, so an old mirror cannot build a fresh
  database.
- **The database loader is injectable and offline.** `scanDependencies` takes an
  optional `openDatabase(path)` loader (default `openAdvisoryDatabase`); it must
  never add a network path. The file carries `meta.schema_version`,
  `meta.built_at` and per-source read dates/provenance.
- **A schema-version mismatch is refused, not migrated.** A file built under other
  derivations would answer with the old rules; bump `DEPENDENCY_DB_SCHEMA_VERSION`
  whenever a derivation changes.
- **Fix suggestions are data, never executed.** A finding carries `fixedVersion`, `firstPatched`, `upgradePath` and deterministic remediation text; no command runs and no file is edited. No recorded fix is stated as `fixedVersion: null` with the words "no fixed version is available in the advisory data".
- **An `unanalysed` citation outranks nothing that ran.** It resolves to `unknown`
  only after a completed or failed graph analysis has had its say.
- **Discovery skips what does not ship.** Build and vendor directories, hidden
  directories, and test, example, documentation, fixture and non-shipping
  tooling directories (`website`, `site`, `experimental`, `android`, `ios`,
  `fastlane`, `benchmark`) are not walked unless `includeTests` is set; skipped
  directories that held a manifest are named in `skipped` and in a warning. A
  package named by two manifests is reported once.
- **Development-only findings are excluded by default.** `excludeDevDependencyFindings`
  marks them `not_applicable` with the `dev-dependency` exclusion; `--include-dev`
  judges them. The exclusion is applied where the test-path exclusion is applied:
  `arniko scan` and `arniko ci`.
- **A stale database collapses to one unknown per ecosystem.** `uncheckedFindings`
  with `collapseStale` summarises packages left unchecked only because the
  database is stale, so an aged snapshot does not turn every clean package into a
  finding.
- **The database stores only what a scan reads.** Schema v4 has no `name_raw`,
  `purl` or `ecosystem_specific` column and no advisory index; the bundled
  snapshot is Brotli-compressed (`data/advisories/arniko-advisories.sqlite.br`).

## Tests

`tests/dependencies/`:

- `versions.test.ts` — SemVer, PEP 440 and Go ordering, the fallback chain, CVSS v3.1
- `versions-extra.test.ts` — Maven, RubyGems and Composer ordering, name normalisation, purls
- `ranges.test.ts` — interval membership, multi-window gaps, `last_affected`, `limit`
- `adapters.test.ts` — the four lockfile ecosystems on real manifests, and what each refuses
- `adapters-extra.test.ts` — Maven, RubyGems and Packagist adapters, package.json and
  pyproject.toml fallbacks, yarn.lock, recursive discovery and the path policy,
  dev exclusion, stale collapse
- `zip.test.ts` — stored, deflated, Zip64 EOCD and per-entry Zip64, and the refusals
- `database.test.ts` — build provenance, alias severity, schema refusal, atomicity
- `scan.test.ts` — the acceptance tests, including every degraded-database state
- `contract-path.test.ts` — the shipped scanner → exporter path, not a helper
- `cli.test.ts` — exit codes 0 / 1 / 2 and the update/scan split
- `locate.test.ts` — default database resolution: flag, environment, updated file,
  bundled snapshot unpacked to the cache, and the none case
- `default-install.test.ts` — the scanner through default resolution, `includeTests`,
  stale collapse and the no-database failure
- `a5.test.ts` — offline agreement corpus (42/42 package decisions = 100.0%,
  target ≥95%), stale-DB warning, injectable loader, database format, no network

`tests/contract/unanalysed.test.ts` — the judgement seam, and that no model vote
raises it.

## Owner

Department 1 — Scanners and adapters.

## Never

- Never let an empty or unreadable advisory answer produce an empty findings list
  that reads as a clean tree.
- Never key freshness on the record count: a feed that parses nothing is broken.
- Never reach the network from the scan path, and never widen a locally-scoped
  update into a fetch of the feeds it was not given.
- Never ingest Chainguard/Wolfi records; the distro feeds are a legal decision
  recorded in `docs/dependencies.md`, not a backlog item.
- Never report a test, example, fixture or development-only dependency as a
  shipping finding by default; never drop one silently either — it stays in the
  document with its exclusion named.
- Never let a missing or stale bundled snapshot read as a clean tree.
- Never add a claim to a report that no command in it backs — the `unanalysed`
  seam shipped unreachable once because its tests called the helper directly.
