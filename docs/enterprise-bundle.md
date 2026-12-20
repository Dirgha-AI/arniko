# The air-gapped enterprise bundle

A bundle is one archive an operator can carry across an air gap and install
without a registry. It holds the rule packs, the credential pack, the
exploit-feed snapshot, advisory databases, an SBOM and any binary asset you
package. A signed manifest lists every file, so a partial copy and a complete
one are distinguishable before anything runs.

The bundle is built and verified by `arniko bundle`. See
[decision 0028](decisions/0028-air-gapped-bundle.md) for why it is signed this
way.

## What is inside, and what is not

| Carried in the bundle | Comes from elsewhere |
| --- | --- |
| First-party rule packs (`rules/`) | Upstream registry rule sets, which need a licence acceptance and a network |
| The credential pack (`rules/secrets/`) | Scanner binaries such as `opengrep`, `trivy` or `bandit` |
| The KEV/EPSS/NVD snapshot (`feeds/`) | A PostgreSQL server, when scans are persisted |
| Advisory databases (`databases/`) | The Rust VEX addon, unless you package it as an asset |
| The SBOM (`sbom/`) | |
| Any asset you name, such as wasm or scanner binaries | |

A scanner binary is an asset like any other. Package it with `--asset` when the
target platform matches, and put it on `PATH` after install. A scan reports a
missing binary as `skipped` with a reason, never as a run that found nothing.

## Build

Generate a signing key once, on a machine you control:

```sh
arniko bundle keygen --out ./bundle-keys
# private key  ./bundle-keys/bundle-signing-key.pem (mode 0600)
# public key   ./bundle-keys/bundle-signing-key.pub
```

Keep the private key off the air-gapped host. The public key is what the host
pins. Write the SBOM with `arniko sbom --target . --format cyclonedx-json
--output arniko-sbom.json`, then build the archive:

```sh
arniko bundle build \
  --out arniko-enterprise.tar.gz \
  --key ./bundle-keys/bundle-signing-key.pem \
  --rules rules/first-party \
  --secrets-pack rules/secrets/arniko-secrets.yml \
  --feeds .arniko/feeds \
  --database /var/lib/arniko/advisories.sqlite \
  --sbom arniko-sbom.json \
  --asset native/arniko-vex.node
```

Every `--rules`, `--database` and `--asset` takes `source=bundle-path` when the
default landing path is not what you want. The defaults are `rules/<name>`,
`databases/<name>` and `assets/<name>`. The feeds directory lands at `feeds`.

The build is deterministic. Entries are sorted, times and owners are zero, and
`createdAt` is null unless you pass `--created-at` or set `SOURCE_DATE_EPOCH`.
Two builds of the same inputs are byte-identical, so a diff means an input
changed.

The command writes `manifest.json` (canonical JSON), `manifest.sig` (base64 of
the 64-byte Ed25519 signature) and `manifest.key` (the signer's public key,
hex). The manifest records each file's path, kind, size, SHA-256 and mode.

## Verify

```sh
arniko bundle verify arniko-enterprise.tar.gz --trust "$(cat bundle-keys/bundle-signing-key.pub)"
# verified arniko-enterprise.tar.gz: <n> files, signed by ed25519:… (pinned)
```

`--trust` is repeatable, and `ARNIKO_BUNDLE_TRUST` takes a comma-separated list.
A key is 64 hex characters or a PEM file.

| Alteration | Issue code | Effect |
| --- | --- | --- |
| One file's bytes changed | `file_hash_mismatch` | Refused |
| A manifest hash changed and re-signed | `file_hash_mismatch` for the file | Refused |
| A signature byte flipped | `signature_invalid` | Refused |
| Signed by an unpinned key | `signature_untrusted` | Refused |
| A listed file removed | `file_missing` | Refused |
| An extra file added | `file_unlisted` | Refused |
| No manifest | `manifest_missing` | Refused |
| An unknown manifest version | `format_unsupported` | Refused |
| A link or `..` entry | `archive_entry_unsafe` | Refused |

`arniko bundle inspect <archive>` prints what the archive claims and whether its
signature is sound for the key beside it. It makes no trust decision, and says so.

## Install and activate

```sh
arniko bundle install arniko-enterprise.tar.gz \
  --dest /opt/arniko/enterprise \
  --trust "$(cat bundle-keys/bundle-signing-key.pub)"
source /opt/arniko/enterprise/bundle.env
```

Install verifies the whole archive first, writes into a staging directory and
renames it into place. A refused bundle leaves the destination untouched.
`--force` replaces an existing install. `bundle.env` is generated from the
verified manifest, and `arniko bundle env <dir>` prints the same block:

```sh
export ARNIKO_ADVISORY_DB='/opt/arniko/enterprise/databases/advisories.sqlite'
export ARNIKO_FEED_CACHE='/opt/arniko/enterprise/feeds'
export ARNIKO_SECRET_PACK='/opt/arniko/enterprise/rules/secrets/arniko-secrets.yml'
export OPENGREP_RULES='/opt/arniko/enterprise/rules/first-party'
```

Every later use re-reads the manifest and checks the digest of each resource it
loads. The signature is checked once, at install, so the key you pin there is the
trust decision. A file changed after install is `file_hash_mismatch` with its
path, and the run stops rather than scanning with altered rules.

## Offline runbook

1. On a connected build host, fetch the feeds and advisory database as usual,
   then build and verify the bundle.
2. Record the archive's SHA-256 on both sides. `sha256sum arniko-enterprise.tar.gz`.
3. Copy the archive and the public key to the isolated host on approved media.
4. Check the checksum, then `arniko bundle verify` with the pinned key.
5. Install to a root-owned directory, then `source bundle.env`.
6. Run `arniko scan --target /srv/app --format table`. The rule packs and
   credential pack come from the bundle.
7. `arniko feeds status` reads the bundled snapshot. `arniko deps scan --target
   /srv/app` reads `ARNIKO_ADVISORY_DB`. Neither command reaches the network.
8. To refresh, build a new bundle on the connected side and repeat.

An image install also works with no network: the container image carries the
engine and rule pack, and the bundle adds the databases. See `INSTALL-OFFLINE.md`.

## No telemetry

Arniko has no telemetry client and no setting that enables one. The static test
`tests/bundle/telemetry.test.ts` refuses a telemetry SDK dependency, an import,
or a hard-coded collector host anywhere in `src`. The runtime test
`tests/bundle/egress-blocked.test.ts` patches sockets, DNS, HTTP(S) and `fetch`
to throw, proves the patch fires, then runs a full scan from bundle rules with
zero attempts.

If a future release adds opt-in telemetry, it needs a decision record and an
explicit off-by-default switch that those tests can read.

## Troubleshooting

| Message | Meaning |
| --- | --- |
| `signature_untrusted` | The archive is signed by a key you did not pin. Check the key, not the archive. |
| `signature_invalid` | The manifest or the signature was altered. Get a fresh archive. |
| `file_hash_mismatch` | A file changed after the manifest was signed, or after install. |
| `resource_missing` | The installed tree lacks a file the manifest names. Reinstall. |
| `manifest.json is not there` | The directory is not an installed bundle. |
