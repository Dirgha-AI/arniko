# 0001. One findings contract for every surface

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/contract/`, `src/exporters/`, `src/mcp/`, `src/cli.ts`, `schema/findings-2.schema.json`, `docs/contract.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

Findings used to live in whatever shape the normaliser happened to produce.
Every consumer parsed its own. The CLI table and the CLI JSON each assembled a
finding from `ScanResult`. So did the MCP tools, the SARIF export and the pull
request comment.

A field added for one surface was invisible to the others. A model judgement
would have made the answer depend on which model ran. That is not a formatting
problem.

The product's only saleable property is that its output is true and auditable. A
consumer that cannot re-derive an answer cannot trust it.

## Decision

There is one document, `arniko.findings/2`
(`schema/findings-2.schema.json`, `src/contract/types.ts`). Every surface
projects from a validated instance of it rather than from a scan result. The
schema is compiled with ajv. The invariants JSON Schema cannot express are
checked in `src/contract/validate.ts`.

Counts match the findings and the scanner list, a `reachable` finding has a
path, and the recorded verdict equals the finding's state. A document that fails
validation is a bug: the CLI exits non-zero and writes nothing, the MCP server
returns a tool error. If a surface needs a field the contract lacks, the
contract changes first.

## Consequences

- A consumer integrates once, against a published schema with a version in its
  URI. A major bump is its own release with both schemas shipped.
- `src/exporters/findings.ts` became an alias of the contract projection. Its
  legacy field names survive only because parsers in the field read them.
- Every new surface pays a projection step and cannot format a finding itself.
- `tests/contract/schema-types.test.ts` and `tests/contract/determinism.test.ts`
  are the guard: the TypeScript half and the schema half cannot drift.

## What would reverse this

A consumer that needs a shape the six states cannot express — for example a
long-lived findings store with its own migration story. That would be a second
document with a stated relationship to this one, not the removal of this one.
