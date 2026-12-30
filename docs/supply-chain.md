# Supply chain

A release is more than a tarball. It is the tarball, its SBOM, the checksums
that cover both, and the signature over those checksums. This page documents
how Arniko builds that set, and what checks the repository runs on itself.

## What a release directory holds

`./scripts/package.sh` writes these files to `dist-pkg/`:

| File | Producer |
|---|---|
| `dirgha-arniko-<version>.tgz` | `pnpm pack` of the commit |
| `arniko_<version>-1_amd64.deb` | `dpkg-deb` |
| `arniko-<version>-1.fc41.x86_64.rpm` | `rpmbuild` |
| `sbom.cdx.json` | `pnpm supplychain:sbom` |
| `SHA256SUMS` | `pnpm supplychain checksums` |

The checksums cover every `.tgz`, `.deb`, `.rpm` and the SBOM in the
directory. Build all targets into a clean directory before signing. A stale
artifact from an earlier run is still an artifact, and it would be signed.

## Signed releases

Signing uses Ed25519. The private key is never in the repository. It comes
from one of two environment variables:

- `ARNIKO_RELEASE_SIGNING_KEY` holds the PEM itself.
- `ARNIKO_RELEASE_SIGNING_KEY_FILE` names a file that holds it.

```sh
ARNIKO_RELEASE_SIGNING_KEY_FILE=~/.config/arniko/release.pem \
  pnpm release:sign --dir dist-pkg
```

The command writes three files beside the artifacts:

- `SHA256SUMS` in the `sha256sum` format, sorted by name.
- `SHA256SUMS.sig`, the base64 Ed25519 signature over that file.
- `SHA256SUMS.pub`, the public key in PEM form.

A release with no key stops. The command prints the missing variable and
writes no signature. A half-signed release is worse than an unsigned one.

To verify:

```sh
ARNIKO_RELEASE_PUBLIC_KEY_FILE=SHA256SUMS.pub \
  pnpm release:verify --dir dist-pkg
```

Verification checks the signature first, then every hash. It fails on a
changed checksum, a changed signature, a wrong key, a missing artifact or a
changed artifact. A file added after signing is a warning, because the
signature does not cover it.

## The project SBOM

`pnpm supplychain:sbom` writes CycloneDX 1.6 for this repository. It reuses
the inventory and emitter that `arniko sbom` ships, so the document about
Arniko is made by Arniko.

The document is deterministic. `metadata.timestamp` is the only field that can
come from the clock, and it comes from `SOURCE_DATE_EPOCH`, then the commit
time, then the Unix epoch. It never reads the wall clock.

The serial number is derived from the component list. Two runs on the same
tree write identical bytes.

The generator validates the structure before writing: format, spec version,
serial, root component, unique refs, resolvable dependency edges and
well-formed hashes. The test suite also validates the document against the
official CycloneDX 1.6 schema.

The SBOM is not signed on its own. It is listed in `SHA256SUMS`, so the
signature over the checksums covers it.

## Pinned actions and dependencies

`pnpm supplychain pins` reads every workflow under `.github/workflows/` and
fails any `uses:` that names a tag or branch instead of a 40-character commit
SHA. Local actions (`./path`) are skipped. A `docker://` reference needs a
digest.

The same command reads the manifests:

- `package.json` may not use `*`, `latest`, an empty spec or a git URL.
- A version range needs a lockfile that pins the resolution.
- `Cargo.toml` may not use `"*"` or a git dependency without a `rev`.
- A git dependency's `rev` must be a 40-character commit.
- A Docker base image on a tag is a warning, not an error.

To fix a workflow finding, replace the tag with the commit and keep the
version as a comment:

```yaml
- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
```

## Version drift

`package.json` is the canonical version. `pnpm supplychain drift` compares it
with every place a user reads the version. That list covers the health
endpoint, SARIF driver, action default, action installer, Homebrew formula,
distribution docs, CI docs, website docs, changelog and the project SBOM when
one is named.

The changelog is read by its dated headings, not by position. An older release
section can sit above a newer one. The Rust workspace version is recorded as
information: the crates version on their own line.

A mismatch is an error and names both versions and the file. A missing or
unreadable source is an error too. Silent absence is how a release reports a
version it is not.

## Release metadata

`checkReleaseMetadata` inspects the fields a consumer trusts before running a
tarball: name, version, download URL, integrity hash and repository.

- The name must be exactly `@dirgha/arniko`.
- A near name is reported as a suspected typosquat. That covers one or two
  edits, look-alike Unicode characters, and short suffixes.
- The tarball must come from a published origin: the npm registry path for
  this package, or this repository's release downloads.
- The integrity hash must match the expected one when it is known.
- The version and repository must match.

The fixture test feeds it a release with a look-alike name, a foreign download
host and a changed hash, and requires errors for each.

## The local scorecard

`pnpm supplychain scorecard` runs ten checks and gates at 8/10.

This is a local approximation. It is not the OpenSSF Scorecard and its score
is not comparable with that tool's. The official scorecard queries a hosting
platform for branch protection and runs dedicated analyzers. This one reads files in the
tree and says so.

| Check | What it reads |
|---|---|
| binary-artifacts | tracked binaries, against a reviewed allowlist |
| branch-protection-hints | owners, PR template, PR-triggered CI, concurrency |
| pinned-dependencies | action SHAs, lockfiles, manifest specs |
| signed-releases | signing code, release script, documentation |
| security-policy | `SECURITY.md` and its reporting path |
| token-permissions | a top-level `permissions:` in every workflow, no `write-all` |
| dangerous-workflow | `pull_request_target`, untrusted interpolation, secrets in `if:` |
| dependency-update-tool | dependabot or renovate configuration |
| sbom | generator, package script and documentation |
| ci-tests | a pull-request workflow that runs the tests |

A check that cannot be established from the files fails. The score is a floor
of what is visible, not a claim about what is true.

## Running everything

```sh
pnpm supplychain:check                      # pins, drift, tags and the scorecard
pnpm exec vitest run tests/supplychain      # the tests behind each check
```
