# `src/contract/` — `arniko.findings/2`

## Purpose

The one output contract. A JSON Schema at `schema/findings-2.schema.json`,
identified as `urn:arniko:findings:2` and served at `GET /schema/findings/2.json`, and the hand-written
TypeScript half in `src/contract/types.ts`. Every surface — CLI table, CLI JSON,
MCP, SARIF, the pull request comment — projects from a validated document. A
surface that needs a field the contract lacks changes the contract first.

`canonicalFinding.ts` projects that document into the de-duplicated canonical
form (`schema/canonical-findings-1.schema.json`, `arniko.canonical-findings/1`).
It is a projection, not a second output contract (ADR-0028).

## Invariants

- **The schema and the types describe the same document.** `tests/contract/schema-types.test.ts`
  validates one fixture set against both. Neither may accept what the other
  rejects.
- **A state carries its evidence, structurally.** The TypeScript union makes an
  unsupported claim uncompilable; the schema's `allOf` makes it unparseable.
  `reachable` needs a path, `exploitable` needs executable proof, `unreachable`
  needs a completed analysis, `not_applicable` needs the rule, `unknown` needs
  the reason.
- **`validate.ts` also checks what JSON Schema cannot express**: the counts match
  the findings and the scanner list, a reachable finding has a path, and the
  recorded verdict equals the finding's state. A document that fails is a bug:
  the CLI exits non-zero and writes nothing, the MCP server returns a tool error.
- **Determinism.** `canonical.ts` sorts keys and normalises ordering, so two runs
  over one input are byte-identical whatever order scanners finish in.
  `tests/contract/determinism.test.ts` asserts it.
- **Presentation checks itself.** `present.ts` throws rather than print a bare
  severity or the word "clean" without a named subset.
- **A contract major bump is its own release with both schemas shipped**, and it
  bumps `CONTRACT_VERSION` / `CONTRACT_SCHEMA_URI` in `types.ts`.
- **A filtered scan says so.** The optional `policy` block records the rules a
  scan applied, what each did and how many findings it touched, because a
  suppressed finding is absent from `findings` and otherwise indistinguishable
  from a scan that found less (ADR-0012). Totals are recomputed from the rules,
  and the validator rejects a rule that matched nothing.
- **Nothing here is written by a model.** Judges annotate; the state comes from
  the deterministic layer.
- **A canonical finding is a claim record.** The merge key is kind, location,
  normalised rule and excerpt digest, and the representative claim supplies the
  state, severity and path as one whole. `summary.claims` minus
  `summary.findings` equals the absorbed claims. `canonicalFinding.ts` validates
  the derived ids and counts before the document leaves the module.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/contract tests/graph/scan-contract.test.ts
```

`schema-types`, `determinism`, `model-swap` (a model change leaves every
consumer-visible field byte-identical), `present`, `projection`, `sarif`,
`cli-streams`, `canonical-finding` (kinds, the merge, idempotence and the
canonical schema). Coverage floor: **90% lines** for `src/contract/**`, pinned
from the CI-measured figure.

## Owner

Department 4 — Contract and reporting. Its failure mode is output a customer
cannot hand to an auditor.

## Never

- Never add a consumer that builds its own shape from a `ScanResult` instead of
  projecting the contract document.
- Never widen a state or a skip vocabulary without updating the schema, the
  types, the projector and the glossary in one commit.
- Never treat a validation failure as a warning.
- Never put a model's opinion into `state`; it belongs in `judgement`.
