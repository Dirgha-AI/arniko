# 0039. Dependency scanning is part of the default install, against a bundled OSV snapshot

- **Status:** Accepted
- **Date:** 2026-12-28
- **Governs:** `src/dependencies/`, `src/scanners/dependencies.ts`, `src/cli.ts`, `src/ci/scan.ts`, `src/api/routes.ts`, `src/mcp/tools.ts`, `scripts/build-advisory-snapshot.ts`, `data/advisories/`, `docs/dependencies.md`, `NOTICE`, `DATA-LICENCE.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

The parity study on 249 public repositories measured the peer dependency scanners at 51.8% (trivy-vuln), 43.7% (OSV-Scanner) and 37.8% (Grype) precision on the same corpus. Arniko reported no dependency findings at all.

`src/dependencies/` already held an offline matcher for npm, PyPI, Go and crates.io. It was registered as the `dependencies` adapter but was not in `DEFAULT_SCAN_TOOLS`, and it read only four ecosystems. It also required an operator to run `arniko deps update` before a scan could check anything. A default install therefore answered a dependency question with "no advisory database".

The scan path must not open a socket. A default install that downloads advisories on first run would break that rule. A default install that checks nothing would leave the P0 gap open.

## Decision

The `dependencies` scanner is in the default tool set for `arniko scan`, `arniko ci`, the API and the MCP server. It reads seven ecosystems: npm, PyPI, Go, crates.io, Maven, RubyGems and Packagist. Maven, RubyGems and Packagist reuse the SBOM readers in `src/compliance/sbom/`, so the bill of materials and the vulnerability scan cannot disagree about which packages a tree contains.

Discovery walks the tree below the target and skips build and vendor directories, hidden directories, and test, example, documentation and fixture directories. `--include-tests` walks the last group too. Development-only dependency findings are excluded by default as `not_applicable` with the `dev-dependency` exclusion; `--include-dev` judges them.

When no database path is configured, `src/dependencies/database/locate.ts` resolves one: `ARNIKO_ADVISORY_DB`, then `~/.arniko/advisories.sqlite`, then the bundled snapshot `data/advisories/arniko-advisories.sqlite.br` unpacked once to `~/.arniko/bundled-advisories.sqlite`. The snapshot is built by `scripts/build-advisory-snapshot.ts` from the seven OSV feeds, compressed with Brotli, and committed. `NOTICE` and `DATA-LICENCE.md` record the redistribution and each feed's licence.

## Consequences

- A default install answers a dependency question offline with no setup step. An operator who runs `arniko deps update` gets fresher data, and that database wins over the snapshot.
- The package grows by the snapshot: about 17 MiB compressed, 156 MiB unpacked, 296,000 advisories. Every clone and install pays that size.
- A snapshot older than `maxAgeDays` (default 30) is stale. Matched findings are still reported, and packages left unchecked collapse to one `unknown` per ecosystem rather than one per package.
- Test, example, fixture and development-only dependencies are not reported as shipping findings by default. They stay in the document with their exclusion named, so the count is visible.
- The database schema is version 4. A file built under another schema is refused, not migrated.
- The snapshot is a redistribution of third-party records. Its attribution obligations travel with it.

## What would reverse this

A snapshot that grows past what a package install can carry, or a licence change in a feed that forbids redistribution. Either would move the snapshot to a separate download and make the default install report the database as missing until it is fetched.
