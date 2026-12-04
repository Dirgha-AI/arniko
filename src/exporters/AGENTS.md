# `src/exporters/` — the agent report and SARIF

## Purpose

Two projections of a scan: `findings.ts`, the report an agent harness reads, and
`sarif.ts`, the SARIF 2.1.0 document CI systems consume. Both read the contract
document; neither invents a shape.

`bundle.ts` builds the export ZIP: canonical findings, a machine-readable
summary and a share-safe manifest. `zipWrite.ts` writes the archive with
`node:zlib` and no added dependency. The existing ZIP reader in
`src/dependencies/database/zip.ts` is what the tests read the output with.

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

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/contract/sarif.test.ts tests/mcp/findings.test.ts \
  tests/graph/scan-contract.test.ts tests/compliance/cli-sarif.test.ts \
  tests/exporters/bundle.test.ts
```

## Owner

Department 4 — Contract and reporting.

## Never

- Never add a field to the agent report that the contract does not carry.
- Never let a severity or a state be mapped again here; read it from the contract.
- Never export a document that failed validation.
- Never write to stdout from a library function; the caller owns the stream.
