# 0031. A bundle carries an attestation a stranger can check offline

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/exporters/`, `tests/exporters/`, `docs/formats.md`
- **Decision owner:** Department 4 - Contract and reporting

## Context

The export bundle holds a manifest and its payload. `bundleCheck.ts` compares
them. Both read the archive they were handed. A consumer still cannot tell
whether the bundle came from the scan it names. A manifest cannot contain its
own digest. A manifest and payload edited together still agree.

The alternatives were a second manifest and an online lookup. A second manifest
has the same self-reference problem. The brief forbids a network lookup. A
signature also had to stay inside the standard library. The policy says integrate
before building. For Ed25519 the maintained component is `node:crypto`. It adds
no dependency and has no network code.

## Decision

Every export bundle carries `attestation.json`. It records one SHA-256 over the
manifest and every payload entry. Entry names are sorted. JSON line endings are
folded to LF. It also records the tool version, the scanner ids and versions,
and the adapters that ran. It records the finding and claim counts. It carries
no path, hostname, secret or clock. One scan therefore exports to one digest.

A configured key signs the attestation. The key is Ed25519. It comes from
`ARNIKO_ATTESTATION_KEY` or `ARNIKO_ATTESTATION_KEY_FILE`. The signature travels
as `attestation.sig.json`. With no key the attestation says `unsigned`.

`arniko verify <bundle>` recomputes the digest from the stored bytes. It checks
every declared entry. It checks the signature when one is present. It exits 0
only for a signed bundle that matches. It exits 3 for an intact unsigned bundle.
It exits 1 for a mismatch, and 2 for a usage error. A pinned `--public-key`
turns a valid signature into authorship. The embedded key only proves the bundle
is unchanged.

## Consequences

- **Allowed:** a consumer with the archive and `arniko` can recompute the digest
  offline. The failing entry is named. A key holder can add authorship without
  changing the layout.
- **Forbidden:** calling an unsigned bundle valid. Signing with a key that is not
  Ed25519. Falling back to unsigned when a configured key cannot be read.
  Putting a clock, path or secret in the attestation.
- **Cost:** the bundle gains one entry. A signed bundle gains a second. The
  digest treats CRLF and LF as equal. That is the one byte-level change it will
  not catch. `src/exporters/attestation.ts` pays for the normalisation.

## What would reverse this

A format verified by a tool this repository does not ship would justify a new
record. So would a signature algorithm the Node standard library lacks. A
requirement to catch a line-ending-only rewrite would retire the CRLF
equivalence.
