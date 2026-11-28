---
title: Findings contract
sidebar_position: 1
---

# Findings contract

One scan produces one document. Every surface reads that document: the CLI
table, the CLI JSON, SARIF, the MCP tools and the pull request comment. A surface
that needs a field the contract lacks does not get one until the contract has it.

```text
schema:  arniko.findings/2
format:  JSON Schema 2020-12
file:    schema/findings-2.schema.json
```

The schema ships in the repository. The `$schema` field inside each document
names `urn:arniko:findings:2`: a URN, because no host this project controls
serves it. Validate against `schema/findings-2.schema.json`, or against
`GET /schema/findings/2.json` on any running Arniko, which serves the same bytes.

## The document

| Field | Holds |
|---|---|
| `$schema` | The schema URI, as a constant |
| `schema` | `arniko.findings/2` |
| `engine` | Name, version, contract version, the judges and binders that ran |
| `scan` | Id, status, target, start and finish times, duration, error |
| `scanners` | One entry per requested scanner, sorted by id |
| `coverage` | Counts of requested, completed, skipped and failed scanners, plus the code analysis's own file coverage |
| `summary` | Findings per severity, plus a total |
| `states` | Findings per state |
| `risk` | Score, level and counts, when a caller computed one |
| `policy` | What a rules file did: which rules fired, how many findings were suppressed and how many escalated |
| `bindings` | Call edges a binder proposed and the graph then walked |
| `findings` | The findings, most actionable first |

A document that omits a requested scanner is rejected. Silence about a scanner is
the failure this contract exists to prevent, so `scanners` is a list of every
requested tool including the ones that never ran.

## A finding

Every finding carries the same base fields:

```json
{
  "id": "fnd_b5304f2a88ebeac2",
  "scanner": "opengrep",
  "rule": "demo.command-injection",
  "severity": "high",
  "title": "demo.command-injection",
  "message": "A request value reaches a shell command.",
  "cwe": "CWE-78",
  "location": { "file": "/repo/src/app.ts", "line": 8, "column": null },
  "excerpt": "  exec(`convert ${name} out.png`, () => undefined);",
  "remediation": null,
  "state": "reachable",
  "stateSupport": { "kind": "graph_path", "ref": "graph_d21c0c6900edc722" },
  "path": {
    "hops": [
      { "qualifiedName": "GET /convert", "file": "src/app.ts", "line": 6,
        "inference": "static", "bindingId": null },
      { "qualifiedName": "GET /convert", "file": "src/app.ts", "line": 8,
        "inference": "static", "bindingId": null }
    ],
    "sinkConfirmed": true,
    "inferredEdges": 0
  },
  "judgement": { "...": "see below" }
}
```

That finding is from a real scan of the quickstart project, with the id and the
analysis id kept.

**`id` is derived from content**, not from a counter. It is `fnd_` plus sixteen
hex characters over the tool, rule, file, line, title, message and an occurrence
index. The same finding on the same target keeps its id across runs, so a fix
that removes it is visible as an absence. The file is the path the scanner
reported, so a second copy of the code at another path gets a different id.

**`excerpt` is redacted before it enters the document.** Cloud keys, forge
tokens, provider keys and any long opaque token are replaced with `[redacted]`,
and the text is capped at 4,096 characters. A matched secret value has no field
to travel in.

**`ruleSource` records whose rule fired**, under which licence:
`first-party`, `registry` or `operator`, with whether Arniko may redistribute the
rules and whether a customer may use them commercially. It is `null` for a
scanner that applies no rules, such as a dependency scanner, and never for an
unknown one.

**`coverage.analysis` is the other denominator.** A scanner count says how many
tools ran.

It says nothing about the files the code graph did or did not read. The document
also carries `seen`, `indexed`, and a `notAnalysed` list grouped by reason:
`analysis_not_run`, `language_not_modelled`, `parse_failure` or `excluded`. A PHP
file is counted there rather than being quietly outside the analysis.

**`path` is present only on `reachable` and `exploitable` findings**, and it is
the evidence. A finding's `sinkConfirmed` is true only when the last hop is the
sink the rule names. The `inferredEdges` count covers hops that depend on a
binder's proposal.

## The judgement block

```json
{
  "verdict": "reachable",
  "confidence": "medium",
  "rule": "graph_reachable",
  "evidence": [
    { "kind": "graph_analysis", "ref": "graph_d21c0c6900edc722" },
    { "kind": "file_line", "ref": "src/app.ts:6" },
    { "kind": "file_line", "ref": "src/app.ts:8" }
  ],
  "model": { "agreement": "none", "verdict": null, "dissent": [] },
  "disagreement": null,
  "judges": [
    {
      "id": "J0", "kind": "deterministic", "version": "1",
      "promptHash": "sha256:c0944626…", "responseHash": "sha256:e50ceeeb…",
      "verdict": "reachable", "confidence": "medium",
      "evidence": ["…"],
      "discarded": false, "discardedReason": null
    }
  ]
}
```

`judgement.rule` names the rule that produced the verdict, and the set is finite:

| Rule | Fires when |
|---|---|
| `executable_proof` | A check ran and proved the effect |
| `j0_veto` | An analysis completed and found no path |
| `graph_reachable` | A complete path, every hop resolved statically |
| `graph_reachable_inferred` | A complete path with at least one proposed hop |
| `exclusion_rule` | A policy rule removed the finding from scope |
| `scanner_reported` | A scanner reported it and no analysis decided more |
| `unanalysed` | The analysis could not answer |

`judgement.verdict` always equals the finding's `state`. A validator that finds a
mismatch rejects the document.

A judge that cites nothing is dropped rather than down-weighted, and the drop is
recorded: `discarded: true` with one of `no_citation`,
`exploitable_without_proof` or `judge_failed`. A verdict without evidence is not
a weaker opinion. It is not an opinion.

## Validation

```ts
import { assertContractDocument, contractIssues } from '@dirgha/arniko';

assertContractDocument(document);      // throws with every issue
const issues = contractIssues(document); // or collect them
```

Validation is two passes. The schema is compiled with ajv. Then the invariants a
JSON Schema cannot express are checked.

Severity and state counts match the findings, and coverage counts match the
scanner list. A `reachable` finding has a path, and each verdict equals its
finding's state.

A document that fails validation is a bug, not a warning. The CLI exits non-zero
and writes nothing. The MCP server returns a tool error.

## Determinism

Two runs over the same input serialise to the same bytes. Scanner entries are
sorted by id. Findings are sorted by severity, then state, then their identifying
fields.

Every object's keys are sorted by code unit. Array order is what the writer set.

This is why a consumer can diff two documents and trust the difference.

## Projections

| Surface | Reads the document |
|---|---|
| `--format table` | A row per finding, with state, severity and confidence together |
| `--format json` | The document itself, canonical and pretty-printed |
| `--format sarif` | SARIF 2.1.0, with `properties.compliance` per result |
| MCP tools | The same findings, with alias keys for other harnesses |
| `arniko ci` comment | A verdict sentence, the state transition per finding, and a count for the rest. Written to stdout or `--output` |

Each projection says the same thing about a finding. That is the property the
contract buys: a table row, a SARIF result and an MCP payload cannot disagree.
