# `src/exporters/` — the agent report and SARIF

## Purpose

Two projections of a scan: `findings.ts`, the report an agent harness reads, and
`sarif.ts`, the SARIF 2.1.0 document CI systems consume. Both read the contract
document; neither invents a shape.

`bundle.ts` builds the export ZIP: canonical findings, a machine-readable
summary and a share-safe manifest. `zipWrite.ts` writes the archive with
`node:zlib` and no added dependency. The existing ZIP reader in
`src/dependencies/database/zip.ts` is what the tests read the output with.

`bundleCheck.ts` reads a written archive back and re-derives every figure and
digest: finding figures from the canonical findings beside them, scanner and
coverage figures from their ids and groups, and every figure from the contract
document when the caller still holds it. `cli.ts` is `arniko export`: it
validates one contract document, writes the bundle, and owns the exit code.

`postScripts.ts` is the declarative post-script format the bundle accepts. Its
step kinds are `mark`, `report` and `poc`; a strict schema refuses a shell,
command, install or path field. `applyPostScripts` checks each step against the
canonical findings and turns it into a record and inert plain-text entries. It
opens no file, starts no process and evaluates no text.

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
  when the scan did not complete, a scanner failed or was skipped, the code
  analysis failed, or a post-script step failed, and names each reason with a
  finite code. The manifest carries no finding text and no target path, because
  an export leaves the host.
- **A bundle is built from validated documents.** An invalid contract document
  throws before a byte is produced; an invalid post-script is refused before the
  bundle is built.
- **`arniko export` never exits 0 for a partial bundle.** The archive is written
  and marked partial, because the artifact is honest, but the run exits 1 and
  names each reason. A pipeline that reads only the exit code cannot mistake a
  partial export for a finished one. A document that fails the contract writes no
  file and exits 1; a usage error exits 2.
- **`--check` checks the archive against the scan it names.** `bundleCheck.ts`
  reads every entry back and compares every finding figure with
  `findings.summary`, every scanner and coverage figure with the ids and groups
  that carry them, each declared size and sha256 with the stored bytes, the
  post-script record and text with the document it came from, and the scan id and
  status across all three. `arniko export --check` also passes the contract and
  post-script documents, so a figure that agrees with the archive but not with
  the source is caught. A bundle that fails a check is named as unverified, not
  repaired.
- **A post-script is data, never code.** `postScripts.ts` accepts only `mark`,
  `report` and `poc`; a shell, command, install or path field is refused by the
  strict schema before a byte is written. A `mark` verdict
  (`verified|refuted|inconclusive`) is recorded in `postscripts.json` and never
  written into the contract's `state`; `exploitable` remains `src/verify/`'s
  only road (ADR-0030).
- **A post-script cannot invent a finding.** A step whose target `cfnd_` id is
  absent from the canonical findings is `failed` with `finding_not_in_bundle`,
  and a failed step makes the bundle partial with `postscript_failed:<id>` and
  exits 1. A `refuted` or `inconclusive` verdict is an outcome, not a failure.
- **Report and PoC text is attacker-influenced.** It is stored as inert UTF-8
  under `reports/<step id>.txt` and `pocs/<step id>.txt`, with a header and a
  manifest `contentPolicy` saying so; the manifest hashes the bytes. The entry
  name comes from the validated step id, never from a path in the file. Nothing
  reads it as a script or executes it.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/contract/sarif.test.ts tests/mcp/findings.test.ts \
  tests/graph/scan-contract.test.ts tests/compliance/cli-sarif.test.ts \
  tests/exporters/bundle.test.ts tests/exporters/cli.test.ts \
  tests/exporters/postscripts.test.ts
```

`tests/exporters/cli.test.ts` spawns `dist/cli.js` for one case, so `pnpm build`
must run first.

## Owner

Department 4 — Contract and reporting.

## Never

- Never add a field to the agent report that the contract does not carry.
- Never let a severity or a state be mapped again here; read it from the contract.
- Never export a document that failed validation.
- Never call a bundle complete because a field says so; derive it from evidence.
- Never let `--check` pass because the files parse; compare every figure and digest.
- Never execute, install, import or shell out to anything a post-script names.
- Never let a post-script verdict become the finding's state, or produce `exploitable`.
- Never write a post-script's text into a path taken from the document; the step id names the entry.
- Never write to stdout from a library function; the caller owns the stream.
