# 0030. An air-gapped bundle is signed, self-describing, and refuses an unpinned key

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/bundle/`, `docs/enterprise-bundle.md`, `INSTALL-OFFLINE.md`, `scripts/pack-offline.sh`
- **Decision owner:** Department 7 — Release and distribution

## Context

The offline tarball built by `scripts/pack-offline.sh` installs with no registry
because it carries the production dependency tree. It does not say what is
inside it, an operator cannot tell a complete copy from a truncated one, and
nothing proves the archive was the one the release produced. The same archive
also has no place for the rule packs, the credential pack, the exploit-feed
snapshot or the advisory database. An air-gapped scan therefore runs with
whatever happens to be on the host.

The pool module already signs a bundle with Ed25519 and verifies a Merkle path
per item. That design serves a public, append-only record set. An install
archive has a different shape. Every file is known at build time, the unit is the
whole archive, and the question a consumer asks is "may I run this tree".

## Decision

An enterprise bundle is one deterministic tar.gz holding the files plus
`manifest.json`, `manifest.sig` and `manifest.key`. The manifest is canonical
JSON listing every file's path, kind, size, SHA-256 and mode, and the resource
paths the CLI reads. The signature is Ed25519 over the exact manifest bytes.

Verification is fail-closed in this order. Parse the archive and the signed
manifest. Verify the signature with the key beside it, and require that key to be
one the operator pinned; then check every file's presence, size and digest, and
every archive file against the manifest. A bundle with any issue is refused
whole, and `install` writes nothing.

The installed tree is read only through the manifest. A resource that is
missing or changed is an error that names the path, never a fallback to the
package default or an empty rule set.

## Consequences

- **Allowed:** an operator pins a public key once and can re-verify every future
  archive themselves, with the same code and no network.
- **Forbidden:** treating the key inside the bundle as trust. A stranger can
  sign a bundle; only the pin makes it ours.
- **Cost:** the archive is larger than the bare tarball, because it carries the
  databases and the SBOM. It is built by an operator command, not by every scan.
- **Determinism:** `createdAt` is null by default, so a rebuild is diffable and
  a changed byte is visible.
- **Reversal:** if bundles are ever served from a repository, the manifest can
  carry a source URL and the installer can fetch it. The signature check does not
  change.
