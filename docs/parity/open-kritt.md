# Parity with open-kritt

This page records what Arniko implements from open-kritt's public feature set,
what it does not, and where the licence line sits. The reference product is
`https://github.com/Kritt-ai/open-kritt` under AGPL-3.0.

**Sources checked on 2026-12-05:** the repository README and four public docs
pages (`scans/rankers`, `severity-ranker/why`, `scan-results/how-to-view`,
`workflows/import-and-export`). No source file was read, copied or translated.
Feature descriptions below come from that public documentation.

## The AGPL boundary

- **Clean-room.** Arniko's implementation is written from the behaviour the docs
  describe, not from open-kritt code. No file from that repository is vendored,
  translated or pasted.
- **No shared artefact.** open-kritt workflow JSON, ranker Markdown, finding
  payloads and prompts are not inputs Arniko parses or emits. Arniko keeps its
  own contract and its own config format.
- **No dependency.** Arniko stays Apache-2.0 OR MPL-2.0. Nothing in this
  milestone adds an AGPL package, binary or copy of source.
- **If a later slice needs their format**, reimplement it from documentation and
  prove it with our own fixtures. Do not copy their file.

## Feature matrix

| Capability | open-kritt, from public docs | Arniko | State |
|---|---|---|---|
| Canonical finding schema | A consistent finding schema across scans | `arniko.findings/2` is the output contract; `arniko.canonical-findings/1` is a de-duplicated projection with stable `cfnd_` ids | Implemented |
| De-duplication | Automatic, after a workflow and before ranking | Deterministic merge by kind, location, rule and excerpt digest; every claim kept in `sources` | Implemented |
| Severity ranker | Plain-Markdown rules applied by a model; full rerank or append | JSON rules with integer deltas; deterministic order; each priority records its components | Implemented, deterministic form |
| Export bundle | ZIP of canonical findings, structured data, reports and PoCs; share-safe manifest; complete or partial | ZIP of canonical findings, summary, manifest, post-script record, and report/PoC text labelled attacker-influenced; completeness derived from evidence and named reasons | Implemented |
| Workflow runner | Chained prompt steps, levels and bind routing | No workflow format or runner | Planned |
| External agent adapters | Codex, Claude Code and Grok Build | No agent harness adapter; models act only as judges and binders | Planned |
| Post-script verification | Post-scripts validate findings, build PoCs and write reports | `arniko.postscripts/1` is a declarative record validated by `src/exporters/postScripts.ts`: `mark` records `verified|refuted|inconclusive` with evidence, `report` and `poc` attach plain text. It runs nothing and cannot set `exploitable` | Partial: no execution step |
| Headless CLI | Import workflows, create scans, show status, export a scan | `scan`, `cost`, `sbom`, `export`, `shield`, `context`, `mcp`, `verify`, `dashboard`, `graph`; `export` writes a scan's bundle, with `--check` | Partial: no workflow import and no scan creation |
| Repository and dependency analysis | Agents analyse code and dependencies | Deterministic scanners and graph reachability | Different approach |

The last row is deliberate. Arniko is not an agent orchestrator. Its claim is a
state and the evidence that state requires, so parity here means the finding
pipeline, not the agent runtime.

## What this milestone added

- `schema/canonical-findings-1.schema.json`, the canonical finding schema.
- `src/contract/canonicalFinding.ts`, the projection, classifier, merge and
  validator. The canonical id is the merge key, so two runs agree.
- `src/scoring/rank.ts`, the configurable deterministic ranker.
- `src/exporters/bundle.ts` and `src/exporters/zipWrite.ts`, the bundle and a
  dependency-free ZIP writer. The existing ZIP reader in
  `src/dependencies/database/zip.ts` verifies the output in tests.
- `src/exporters/cli.ts` and `src/exporters/bundleCheck.ts`, `arniko export`.
  The command reads one contract document and writes the bundle. It exits 1 for
  an invalid or partial document. `--check` re-reads the archive and compares
  every figure and digest with the canonical findings and the document the
  bundle was built from.
- `src/exporters/postScripts.ts`, the declarative `arniko.postscripts/1` format
  and `arniko export --postscripts`. A step is `mark`, `report` or `poc`; a
  shell, command, install or path field is refused. A verdict is recorded with
  its evidence and never becomes the finding's state. Report and PoC text is
  inert UTF-8 under `reports/` and `pocs/`, labelled attacker-influenced and
  hashed by the manifest. A failed step makes the export partial; ADR-0030
  records the data-not-code boundary.

## Follow-on backlog

Each item is atomic: one module, one branch, one acceptance command.

| Id | Work | Acceptance |
|---|---|---|
| `parity-1` | Declarative workflow format and a deterministic runner, with an allowlist of step kinds | `pnpm vitest run tests/workflows` plus `pnpm typecheck` |
| `parity-2` | External agent adapters behind one interface, with a recorded invocation and no shell from untrusted files | Focused adapter suite on captured fixtures |
| `parity-3` | Verification records in the bundle: proof status, arrival evidence and the command that ran | Bundle test asserts a proof entry and its digest |
| `parity-5` | Report and PoC entries, held as plain text with a declared content policy | `tests/exporters/postscripts.test.ts` asserts the labelled `reports/` and `pocs/` entries, their manifest digests, and that no text is executed. Landed in arniko-M10. |
| `parity-6` | Append ranking: rank new findings into an existing order without reordering the old ones | Ranker test asserts stable priorities across runs |
| `parity-7` | Ranker config in the scan record, so a bundle can explain the order it shipped | Contract test asserts the config digest and rule ids |

`parity-4` landed in arniko-M8: `arniko export <scan.json> --out <bundle.zip>
[--check]`. The child-process test asserts the file and the exit code.

## Non-claims

This page does not claim feature equivalence with open-kritt, and it does not
claim that their ranker behaves as ours does. It records the public features we
target, the ones we shipped, and the licence boundary we keep.
