# Taint suppression limitation

`src/triage/taintSuppressionLimit.ts` is a pure admission guard for source-level
suppression of taint-path findings. It answers one narrow question for each supplied
path witness: does a supplied directive cover this witness's own path start?

It does not remove findings or assign `exploitable`, `reachable`, `present`,
`unreachable`, `not_applicable` or `unknown` to a finding. Its `unknown` assessment is
about suppression admission only; it is not a replacement for the finding's state or
its existing unanalysed reason. ADR 0060 records the decision.

## Inputs

Call `assessTaintSuppressionLimit(findings, directives)` with:

- `findings`: one `TaintPathFinding` per returned path witness. A contract-shaped
  finding already supplies `id`, `rule` and `path`. A graph-shaped `TraceResult` can be
  supplied with `id` and `rule` added beside its `entry`, `evidence` and `path`.
- `directives`: structured `TaintSourceDirective` records. `ref` identifies the parsed
  directive, `rule` is either its exact rule scope or an explicitly unscoped `null`,
  and `pathStart` is the exact source file and positive one-based line it covers.

The guard consumes evidence; it does not manufacture it. A caller must parse source
comments and establish their target coordinates elsewhere. The guard does not read
files, infer a directive from a string containing `taint`, match a sink location as a
source, or discover paths that were not supplied.

Graph-shaped arrays contain at least two hops. Every graph or contract hop must
have a non-empty file and positive integer line. Every graph `via` must be one of
`entry`, `call`, `param`, `return`, `assign`, `sink` or `global`, with `entry`
first and `sink` last. When the trace supplies `evidence`, only `taint` is
admissible; `callgraph` and `none` stay admission-unknown. A supplied `entry` must
agree with the first hop. Contract-shaped paths require `sinkConfirmed: true`;
optional endpoint labels must agree with entry-to-sink order.

The first recorded hop is the `pathStart`. For current graph traces this can be an
entry location rather than the exact source expression. An integration that needs
expression-level suppression must provide that location as explicit evidence; this
guard does not infer it from a function or entry line.

## Outcomes

| Outcome | Meaning |
|---|---|
| `admit` | This witness has supported path provenance and a matching directive. The directive reference is retained; this is not exclusion authority. |
| `retain` | This witness has a valid path, but no supplied directive covers its path start under the directive's rule scope. |
| `unknown` | Path provenance is missing, incomplete, callgraph-only or conflicting. Suppression is not admitted. |
| `refused` | A directive has no usable reference, rule scope or exact source point. Refusals are returned separately in `refusals`. |

Assessments correspond positionally to the input witnesses. `admit` is evidence for an
integration decision, not an instruction to delete every row with the same finding id
or rule. Two witnesses may share an id and still receive different outcomes. A caller
must not let an admitted witness hide a retained or unknown one.

Rule-scoped directives match only that rule. Explicitly unscoped directives still
require an independent exact path-start match for every witness. File paths are
compared exactly: aliases, case folding and relative-path canonicalisation are not
invented. If several directives admit one witness, the lexicographically first `ref`
is selected so directive input order does not change the evidence.

An empty directive array means **no directives were supplied to this evaluation**. It
does not prove that source contains no directives, that inline processing ran, or that
an inline-processing option was disabled.

## Example

Two independent traces return paths for the same rule. One starts at
`src/first.ts:4`; the other starts at `src/second.ts:8`. A directive scoped to that
rule covers only the first point. The assessments are therefore:

```text
fnd_first  admit   src/first.ts:4   directive src/first.ts:4
fnd_second retain  src/second.ts:8  source_path_not_covered
```

The second outcome is required even when both traces share a finding id. The first
trace is not evidence that the second source was analysed or annotated.

## Feature boundary

The public triage and root indexes export the deterministic guard and its complete
runtime/type API. It is not a complete alternative-source taint engine, an
inline-comment parser, a target/path-ignore mechanism, an external triage adapter, or
a CLI suppression mode. Current graph tracing returns a witnessed chain, not proof of all-source
coverage. Tests use independently supplied graph-shaped and contract-shaped
records to exercise that boundary; they do not claim that one trace enumerated
every source.

Integration requires an owning caller that preserves per-path identity, supplies
parsed directive provenance, and keeps retained, unknown and refused outcomes
visible. It must independently validate sink identity, exact source range/span and
source-revision identity before exclusion. File/line equality is coordinate matching,
not freshness: a stale annotation whose old location still exists can be admitted,
but that result carries no revision attestation. Revision or digest properties added
to an input are not interpreted by this guard. Integration must compare the revision
or digest observed with the annotation against the current source before using the
assessment, and `admit` alone never authorizes removal or suppression.

The guard is available for that caller but is not wired into suppression application.

## Checks

```bash
pnpm vitest run tests/triage/taintSuppressionLimit.test.ts
pnpm vitest run tests/triage
pnpm typecheck
pnpm typecheck:tests
```
