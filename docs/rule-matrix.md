# Rule and language matrix

Generated from the shipped packs and registries by `node --import tsx scripts/scanner-matrix.ts --write`. Do not edit by hand: `tests/scanners/rule-matrix.test.ts` fails when this page or `benchmark/rule-matrix.json` disagrees with the packs.

## First-party scanners

| Scanner | Transport | Coverage | Offline |
| --- | --- | --- | --- |
| `arniko-secrets` | in-process | 207 rules over 175 providers; 31 denylist entries | yes |
| `arniko-iac` | in-process | 451 checks across 7 frameworks | yes |
| `dependencies` | in-process | 7 ecosystems against a local advisory database | yes, bundled snapshot or local database |
| first-party SAST | opengrep local binary | 136 rules across 18 packs and 14 languages | yes, rules bundled |

## SAST language matrix

| Language | Packs | Rules | Classes |
| --- | --- | --- | --- |
| c | `arniko-core-c` | 8 | `buffer-overflow`, `command-injection`, `deserialization`, `format-string`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| csharp | `arniko-core-csharp` | 6 | `command-injection`, `deserialization`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| go | `arniko-core-go` | 8 | `command-injection`, `deserialization`, `hardcoded-credentials`, `insecure-tls`, `path-traversal`, `sql-injection`, `template-injection`, `weak-crypto` |
| html | `arniko-core-html` | 1 | `missing-sri` |
| java | `arniko-core-java`, `arniko-java-web` | 27 | `command-injection`, `constant-gcm-nonce`, `csrf-disabled`, `deserialization`, `documentbuilder-xxe`, `hardcoded-credentials`, `hardcoded-crypto-key`, `insecure-cookie`, `jwt-hardcoded-secret`, `jwt-none-algorithm`, `jwt-unverified-parse`, `ldap-injection`, `null-cipher`, `path-traversal`, `permit-all-requests`, `rsa-no-padding`, `saxparser-xxe`, `security-ignored`, `short-rsa-key`, `sql-injection`, `ssrf-request-url`, `trust-boundary`, `weak-crypto`, `weak-randomness`, `xmlinputfactory-xxe`, `xpath-injection`, `xss` |
| javascript | `arniko-core-javascript`, `arniko-core-javascript-gap`, `arniko-extra` | 22 | `command-injection`, `deserialization`, `formatted-sql-query`, `hardcoded-credentials`, `insecure-tls`, `insecure-websocket`, `path-join-resolve-traversal`, `path-traversal`, `regex-injection`, `sql-injection`, `ssrf-request-url`, `swarm-jwt-weak-verify`, `swarm-ratelimit-client-ip`, `swarm-tenant-header-key`, `swarm-timing-unsafe-secret-compare`, `swarm-trust-proxy-true`, `swarm-unbounded-fanout`, `swarm-user-input-eval`, `unsafe-formatstring`, `weak-crypto` |
| kotlin | `arniko-core-kotlin` | 8 | `command-injection`, `deserialization`, `hardcoded-credentials`, `insecure-tls`, `path-traversal`, `sql-injection`, `weak-crypto`, `weak-randomness` |
| php | `arniko-core-php` | 8 | `code-injection`, `command-injection`, `deserialization`, `file-inclusion`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| python | `arniko-core-python`, `arniko-core-python-gap`, `arniko-extra`, `arniko-python-web` | 25 | `code-injection`, `command-injection`, `deserialization`, `dynamic-urllib`, `formatted-sql-query`, `hardcoded-credentials`, `insecure-cookie`, `insecure-tls`, `insecure-websocket`, `ldap-injection`, `logger-credential-leak`, `non-literal-import`, `open-redirect`, `path-join-resolve-traversal`, `path-traversal`, `sql-injection`, `sqlalchemy-raw-sql`, `ssrf-request-url`, `swarm-jwt-weak-verify`, `swarm-ratelimit-client-ip`, `swarm-tenant-header-key`, `swarm-timing-unsafe-secret-compare`, `swarm-trust-proxy-true`, `swarm-unbounded-fanout`, `swarm-user-input-eval`, `trust-boundary`, `weak-crypto`, `weak-randomness`, `xpath-injection`, `xss`, `xxe` |
| ruby | `arniko-core-ruby` | 8 | `code-injection`, `command-injection`, `deserialization`, `hardcoded-credentials`, `mass-assignment`, `path-traversal`, `sql-injection`, `weak-crypto` |
| scala | `arniko-core-scala` | 8 | `command-injection`, `deserialization`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto`, `weak-randomness`, `xxe` |
| swift | `arniko-core-swift` | 6 | `command-injection`, `deserialization`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| typescript | `arniko-core-javascript`, `arniko-core-javascript-gap`, `arniko-extra` | 22 | `command-injection`, `deserialization`, `formatted-sql-query`, `hardcoded-credentials`, `insecure-tls`, `insecure-websocket`, `path-join-resolve-traversal`, `path-traversal`, `regex-injection`, `sql-injection`, `ssrf-request-url`, `swarm-jwt-weak-verify`, `swarm-ratelimit-client-ip`, `swarm-tenant-header-key`, `swarm-timing-unsafe-secret-compare`, `swarm-trust-proxy-true`, `swarm-unbounded-fanout`, `swarm-user-input-eval`, `unsafe-formatstring`, `weak-crypto` |
| yaml | `arniko-core-yaml` | 1 | `github-actions-pinning` |

## SAST packs

| Pack | Version | Source | Rules | Languages | Classes |
| --- | --- | --- | --- | --- | --- |
| `arniko-core-c` | 1.0.0 | `arniko-core` | 8 | c | `buffer-overflow`, `command-injection`, `deserialization`, `format-string`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| `arniko-core-csharp` | 1.0.0 | `arniko-core` | 6 | csharp | `command-injection`, `deserialization`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| `arniko-core-go` | 2.1.0 | `arniko-core` | 8 | go | `command-injection`, `deserialization`, `hardcoded-credentials`, `insecure-tls`, `path-traversal`, `sql-injection`, `template-injection`, `weak-crypto` |
| `arniko-core-html` | 1.0.0 | `arniko-core` | 1 | html | `missing-sri` |
| `arniko-core-java` | 2.1.0 | `arniko-core` | 12 | java | `command-injection`, `deserialization`, `hardcoded-credentials`, `insecure-cookie`, `ldap-injection`, `path-traversal`, `sql-injection`, `trust-boundary`, `weak-crypto`, `weak-randomness`, `xpath-injection`, `xss` |
| `arniko-core-javascript` | 1.4.0 | `arniko-core` | 11 | javascript, typescript | `command-injection`, `deserialization`, `hardcoded-credentials`, `insecure-websocket`, `path-traversal`, `regex-injection`, `sql-injection`, `unsafe-formatstring`, `weak-crypto` |
| `arniko-core-javascript-gap` | 1.0.0 | `arniko-core` | 2 | javascript, typescript | `formatted-sql-query`, `path-join-resolve-traversal` |
| `arniko-core-kotlin` | 1.1.0 | `arniko-core` | 8 | kotlin | `command-injection`, `deserialization`, `hardcoded-credentials`, `insecure-tls`, `path-traversal`, `sql-injection`, `weak-crypto`, `weak-randomness` |
| `arniko-core-php` | 2.1.0 | `arniko-core` | 8 | php | `code-injection`, `command-injection`, `deserialization`, `file-inclusion`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| `arniko-core-python` | 1.5.0 | `arniko-core` | 12 | python | `command-injection`, `deserialization`, `dynamic-urllib`, `hardcoded-credentials`, `insecure-websocket`, `logger-credential-leak`, `non-literal-import`, `path-traversal`, `sql-injection`, `sqlalchemy-raw-sql`, `weak-crypto` |
| `arniko-core-python-gap` | 1.0.0 | `arniko-core` | 2 | python | `formatted-sql-query`, `path-join-resolve-traversal` |
| `arniko-core-ruby` | 2.1.0 | `arniko-core` | 8 | ruby | `code-injection`, `command-injection`, `deserialization`, `hardcoded-credentials`, `mass-assignment`, `path-traversal`, `sql-injection`, `weak-crypto` |
| `arniko-core-scala` | 1.0.0 | `arniko-core` | 8 | scala | `command-injection`, `deserialization`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto`, `weak-randomness`, `xxe` |
| `arniko-core-swift` | 1.0.0 | `arniko-core` | 6 | swift | `command-injection`, `deserialization`, `hardcoded-credentials`, `path-traversal`, `sql-injection`, `weak-crypto` |
| `arniko-core-yaml` | 1.0.0 | `arniko-core` | 1 | yaml | `github-actions-pinning` |
| `arniko-extra` | 1.1.0 | `arniko-extra` | 10 | javascript, python, typescript | `insecure-tls`, `ssrf-request-url`, `swarm-jwt-weak-verify`, `swarm-ratelimit-client-ip`, `swarm-tenant-header-key`, `swarm-timing-unsafe-secret-compare`, `swarm-trust-proxy-true`, `swarm-unbounded-fanout`, `swarm-user-input-eval` |
| `arniko-java-web` | 1.0.0 | `arniko-java-web` | 15 | java | `constant-gcm-nonce`, `csrf-disabled`, `documentbuilder-xxe`, `hardcoded-crypto-key`, `jwt-hardcoded-secret`, `jwt-none-algorithm`, `jwt-unverified-parse`, `null-cipher`, `permit-all-requests`, `rsa-no-padding`, `saxparser-xxe`, `security-ignored`, `short-rsa-key`, `ssrf-request-url`, `xmlinputfactory-xxe` |
| `arniko-python-web` | 1.2.0 | `arniko-python-web` | 10 | python | `code-injection`, `insecure-cookie`, `ldap-injection`, `open-redirect`, `trust-boundary`, `weak-randomness`, `xpath-injection`, `xss`, `xxe` |

`arniko-extra` is bundled and offline but opt-in: name it with `ARNIKO_RULES_SOURCES=arniko-extra`. It is not in the default set, so the digests pinned by the published suite results stay unchanged.

## Secrets

Pack `arniko-secrets` version `2.4.0` holds 207 rules over 175 providers and 31 denylist entries. It reads any text file; it is language-agnostic.

Decode policy: base64, base64url, hex, url up to depth 2; 113 high-confidence rules run inside a decoded payload.

## IaC

| Framework | Checks |
| --- | --- |
| arm | 14 |
| cloudformation | 54 |
| dockerfile | 16 |
| gcp-asset | 15 |
| iam | 16 |
| kubernetes | 84 |
| terraform | 252 |
| **Total** | **451** |

The per-check catalog is in [iac-coverage.md](iac-coverage.md).

## Dependencies

| Ecosystem | Version order | Licence of upstream feed | Inputs |
| --- | --- | --- | --- |
| npm | semver | CC-BY-4.0 | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json` |
| PyPI | pep440 | CC-BY-4.0 | `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, `pyproject.toml` |
| Go | golang | CC-BY-4.0 | `go.mod`, `vendor/modules.txt` |
| crates.io | semver | CC0-1.0 | `Cargo.lock`, `rust-toolchain.toml` |
| Maven | maven | CC-BY-4.0 AND Apache-2.0 | `pom.xml`, `gradle.lockfile` |
| RubyGems | rubygems | CC-BY-4.0 AND Apache-2.0 | `Gemfile.lock` |
| Packagist | composer | CC-BY-4.0 AND MIT AND Apache-2.0 | `composer.lock` |

Limitation: Matches resolved packages against a locally held advisory database. A package with no fresh database row is unknown, not clean; no symbol-level reachability and no CPE fallback.

## Other in-process scanners

These run in-process and do not ship a rule pack; they are listed so the matrix does not imply they are absent.

- `agentic-security` (`AgenticSecurityScanner`)
- `custom` (`ExtensionChecksScanner`)
- `indirect-injection` (`IndirectInjectionScanner`)
- `slsa-model` (`ModelProvenance`)
- `tool-attestation` (`ToolAttestationScanner`)

## What this matrix does not claim

- A row means the scanner has a rule or check for the class in that language, not that it matches an external engine on recall or precision.
- The first-party SAST packs run through the local `opengrep` binary. If that binary is absent the SAST pack does not run, and the scan reports it as skipped rather than clean.
- Secrets rules are language-agnostic text patterns; they do not parse source and cannot follow taint.
- Dependency matching needs a locally built advisory database; without one the scanner reports unknown, not clean.
- IaC checks judge the seven frameworks listed above; unrendered templates and Terraform JSON syntax are excluded and named in the scan result.
