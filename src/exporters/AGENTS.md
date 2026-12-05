# `src/exporters/` — the agent report, SARIF and the attested bundle

## Purpose

Three projections of a scan: `findings.ts`, the report an agent harness reads;
`sarif.ts`, the SARIF 2.1.0 document CI systems consume; and `bundle.ts`, the
ZIP a customer hands to somebody else. All read the contract document; none
invents a shape.

`bundle.ts` builds the export ZIP: canonical findings, a machine-readable
summary, a share-safe manifest and an attestation. `zipWrite.ts` writes the
archive with `node:zlib` and no added dependency. The existing ZIP reader in
`src/dependencies/database/zip.ts` is what the tests read the output with.

`attestation.ts` owns the bundle digest, the attestation document and the
detached Ed25519 signature. `bundleCheck.ts` reads a written archive back and
re-derives every figure and digest; it also verifies the attestation. `cli.ts`
is `arniko export` and the bundle half of `arniko verify`.

## Invariants

- **`buildScanReport` normalises, validates and projects** through
  `src/contract`. The type it returns is an alias of the contract projection, not
  an interface of its own — the alias field names (`scanner`, `rule_id`,
  `description`, `tools`) exist for parsers already written against them and
  always carry the same value as the contract field.
- **SARIF levels and rules come from the contract's severity and state**, so the
  CLI, the SARIF file and the MCP tool cannot disagree about one finding.
- **An invalid document is not exported.** Validation failure throws; nothing
  writes a file a consumer cannot parse.
- **The schema version is the contract's**, not this module's.
- **A bundle's completeness is derived.** `bundle.ts` marks a bundle partial
  when the scan did not complete, a scanner failed or was skipped, or the code
  analysis failed, and names each reason with a finite code. The manifest carries
  no finding text and no target path, because an export leaves the host.
- **A bundle is built from a validated document.** An invalid document throws
  before a byte is produced.
- **`arniko export` never exits 0 for a partial bundle.** The archive is written
  and marked partial, because the artifact is honest, but the run exits 1 and
  names each reason. A document that fails the contract writes no file and exits
  1; a usage error exits 2.
- **`--check` checks the archive against the scan it names.** `bundleCheck.ts`
  reads the entries back and compares every finding figure with
  `findings.summary`, every scanner and coverage figure with the ids and groups
  that carry them, each declared size and sha256 with the stored bytes, the scan
  id and status across the entries, and the attestation's digest and signature.
  `arniko export --check` also passes the contract document, so a figure that
  agrees with the archive but not with the scan is caught. A bundle that fails a
  check is named as unverified, not repaired.
- **The digest is over the manifest and every payload, and nothing that moves.**
  `attestation.ts` sorts entry names, folds JSON CRLF to LF, and excludes the
  attestation and its signature because neither can cover itself. It reads no
  clock. Two exports of one scan have one digest and, with one key, identical
  bytes.
- **The attestation names no host.** It carries the tool and scanner versions,
  the adapter ids whose status is `completed`, the finding and claim counts, and
  the scan identity. It carries no path, hostname, secret or timestamp.
- **A signature is either checked or absent.** Ed25519 comes from `node:crypto`.
  A configured key that cannot be read fails the export instead of falling back
  to unsigned. With no key the attestation says `unsigned`, and
  `arniko verify` reports `unsigned` with exit 3, never `valid`.
- **Verification is offline.** `arniko verify <bundle>` reads the ZIP and the
  key, recomputes the digest and checks the signature. No module on that path
  imports an HTTP, DNS, TLS or socket package.
- **A pinned key is authorship; an embedded key is integrity.** `--public-key`
  makes the signature a statement about who signed. Without it the key travels
  with the bundle and the CLI says so.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/exporters/attestation.test.ts tests/exporters/bundle.test.ts \
  tests/exporters/cli.test.ts tests/contract/sarif.test.ts tests/mcp/findings.test.ts \
  tests/graph/scan-contract.test.ts tests/compliance/cli-sarif.test.ts
```

`tests/exporters/cli.test.ts` and the last two cases of `attestation.test.ts`
spawn `dist/cli.js`, so `pnpm build` must run first.

## Owner

Department 4 — Contract and reporting.

## Never

- Never add a field to the agent report that the contract does not carry.
- Never let a severity or a state be mapped again here; read it from the contract.
- Never export a document that failed validation.
- Never call a bundle complete because a field says so; derive it from evidence.
- Never let `--check` pass because the files parse; compare every figure and digest.
- Never write to stdout from a library function; the caller owns the stream.
- Never put a clock, a host path or a secret into the attestation.
- Never call an unsigned bundle verified, and never let a broken key fall back to one.
- Never add a network call to `arniko verify`.
