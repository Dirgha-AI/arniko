# `src/bundle/` — the air-gapped enterprise bundle

## Purpose

Build, sign, verify and install one archive that lets Arniko scan with no
network. It carries rule packs, the credential pack, the exploit-feed snapshot,
advisory databases, an SBOM and any binary asset an operator packages. The
manifest lists every file with its size, SHA-256 and mode, and an Ed25519
detached signature covers the manifest's exact bytes.

The module also resolves an installed bundle for use. It is the only reader of
the bundle directory, and it re-checks each resource's digest on every load.

## Invariants

- **The signature decides, and only a pinned key counts.** A signature proves
  the bytes match a key. `verifyBundle` fails unless that key is one the caller
  pinned, and an empty trust list is a refusal, not a wildcard
  (`src/bundle/verify.ts`, `tests/bundle/bundle.test.ts`).
- **A manifest that does not verify says nothing about the files.** The
  signature is checked before any file is read against the manifest, so a
  tampered manifest cannot bless a tampered file (`src/bundle/verify.ts`).
- **Every alteration is named.** A changed file, a changed manifest hash, a
  flipped signature byte, a missing file and an unlisted file each produce a
  distinct issue code with the path (`src/bundle/types.ts`,
  `tests/bundle/bundle.test.ts`).
- **A missing resource is an error, never an empty fallback.** A rule pack,
  credential pack, feed directory or database the manifest names must exist and
  hash to what it recorded. An empty rule set would read as a tree with nothing
  in it (`src/bundle/resources.ts`, `tests/bundle/resources.test.ts`).
- **One deterministic archive.** Entries are sorted, times and owners are zero,
  and gzip is fixed, so two builds of the same inputs are byte-identical
  (`src/bundle/archive.ts`, `src/bundle/build.ts`,
  `tests/bundle/bundle.test.ts`).
- **Only regular files, only relative paths.** The reader refuses links,
  devices, absolute paths and `..`, so extraction cannot write outside the
  destination (`src/bundle/archive.ts`, `tests/bundle/archive.test.ts`).
- **Install is all or nothing.** Files are written to a staging directory and
  renamed into place. A refused bundle writes nothing (`src/bundle/install.ts`,
  `tests/bundle/resources.test.ts`).
- **No network, no telemetry.** Nothing in this module imports an HTTP, socket,
  DNS or TLS module or calls `fetch`. The egress-blocked scan proves it at
  runtime with every path patched to throw
  (`tests/bundle/egress-blocked.test.ts`, `tests/bundle/telemetry.test.ts`).

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; there is no coverage floor for this directory yet.

```bash
pnpm vitest run tests/bundle
```

`archive.test.ts` round-trips paths and bytes and refuses unsafe entry types.
`bundle.test.ts` covers the build, determinism, and every tamper case.
`resources.test.ts` covers install, use, overwrite and a changed or missing
resource. `egress-blocked.test.ts` runs a full scan with sockets, DNS and HTTP
patched to throw, using only bundle rules. `telemetry.test.ts` is the static
check: no telemetry SDK, host or network import. `cli.test.ts` walks the
commands.

## Owner

Department 7 — Release and distribution. It owns packaging, images, air-gap
bundles and the offline install.

## Never

- Never verify a bundle without a pinned key, or treat the signer key inside it
  as trust.
- Never extract a link entry, an absolute path or a path that climbs.
- Never let a missing bundle resource fall back to the package default or an
  empty set.
- Never write an archive with a timestamp unless the caller asked for one.
- Never add a network client, a telemetry client or a runtime dependency here.
