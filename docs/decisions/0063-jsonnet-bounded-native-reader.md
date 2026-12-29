# 0063. Jsonnet extraction is a bounded native reader

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/graph/parse/jsonnet.ts`, `src/graph/build.ts`, `src/graph/indexer.ts`, `src/graph/languages.ts`, `src/graph/language-identity.ts`, `src/graph/language-maturity.ts`, `tests/graph/jsonnet.test.ts`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

`src/graph/languages.ts` recognized neither `.jsonnet` nor `.libsonnet`.
A JSON reader would discard Jsonnet functions and calls.
An unverified grammar could turn unsupported constructs into executable
records. The probes for `tree-sitter-jsonnet`,
`@tree-sitter-grammars/tree-sitter-jsonnet`, and
`@ikatyang/tree-sitter-jsonnet` returned 404.
The installed `tree-sitter-wasm` inventory also contains no Jsonnet grammar.
Jsonnet objects inherit fields. Its lazy evaluation and host natives are
outside a syntax-only claim.

## Decision

Use a bounded TypeScript reader in `src/graph/parse/jsonnet.ts`, limited to
100,000 tokens and 160 nested expressions. It reads tested scalar, local,
object, function, call, and interpolation forms.

Literal `import` names repository-local code. `importstr` has a distinct
`ImportRec.kind` and an `fs_read` boundary; it adds no text-file code
dependency. Module entries have untainted parameters.

Reject unsupported and dynamic syntax without partial executable records.
Keep unresolved imported-field and ambiguous local calls open.
Do not import JavaScript source or sink conventions.
`std.extVar` does not prove attacker input. Jsonnet inherits no JSON or YAML
capabilities.

## Consequences

- The two suffixes have their own identity and a declared capability set, backed
  by the parser and SQLite-backed graph conformance tests.
- Nonliteral imports, `importbin`, dynamic field names, host natives, and
  unsupported object constructs cannot masquerade as analysed empty programs.
- A call through an imported field carries the literal source bound at that
  lexical site. An object-local import cannot authorise a call outside it.
- File-read reachability is evidence about the literal `importstr` site, not a
  successful filesystem read or attacker-controlled contents.
- Only a direct method of the file's outermost object can satisfy an imported
  field call. Nested methods, object locals, repeated local declarations and
  ambient `std.*`/environment calls stay open rather than gaining a named edge.
- A grammar or evaluator with wider tested coverage can replace the reader only
  with matching conformance tests, documented limits, and cache-version bumps.

## What would reverse this

A maintained grammar plus a tested extraction boundary that covers Jsonnet's
object, import, standard-library, and evaluation semantics would justify a wider
reader. A narrower implementation must revise the maturity declaration instead
of leaving the old capability flags in place.

## Convergence with the previous reader

The previous parser allowed partial executable output after a root error,
recorded `std.extVar` as a source, and retained only per-file source/sink
switches. The converged reader is all-or-failed, retains the two deserialization
call mechanisms, and stops treating `std.extVar` as proof of attacker input.
That restriction retains the earlier fixture corpus as conformance tests rather
than preserving an unsupported `exploitable` assertion.

The native `std.parseJson` and `std.parseYaml` calls are deserialization sinks. A file read remains a mechanism, not a claim that the file was opened.
The resulting paths can support `reachable`, not `exploitable`, unless a future
executed check supplies the evidence required for the latter.

## Convergence with the independent Circom reader

The later `main` history independently introduced `parse/circom.ts` at
`PARSER_VERSION = 32`, the same version this history used for the converged
bounded Jsonnet reader. Keeping `32` would therefore let rows from either
parser history masquerade as rows written by the merged parser. The integrated
version is `33`. Both readers and both extension identities remain registered
exactly once, and `parse/circom.ts` plus its fixture and tests remain intact.

This convergence does not change Jsonnet lexical call binding or persisted
record shapes: `RESOLVER_VERSION` stays `27` and `RECORD_VERSION` stays `10`.
Jsonnet and Circom both decline call-name process sources. That retains the
bounded rule that `std.extVar` is not automatically attacker-controlled rather
than restoring the former Jsonnet source table. The native Circom matcher and
bounded Jsonnet matcher are selected separately; this adds no Jsonnet rule
pack, execution proof, general evaluator or wider maturity claim.

## Convergence with the independent Cairo reader

The next `main` history independently introduced `parse/cairo.ts` at
`PARSER_VERSION = 33`, the same version used for the bounded-Jsonnet/Circom
convergence. A shared version from those two parents would allow a rebuilt index
to trust parser rows produced by a different parser history. The integrated
version is `34`, with an assertion that fails against `33` before the bump.

Cairo is dispatched separately through `parseCairoFile`; Jsonnet remains the
explicitly awaited bounded reader and Circom remains its own native parser.
Neither language matcher borrows Jsonnet's source or sink rules. Jsonnet's
unsupported constructs, including `importbin`, still fail without partial
executable records and `std.extVar` still is not automatically attacker input.
This convergence adds no persisted fields, Jsonnet resolver changes,
Cairo maturity claim or Jsonnet execution proof: `RESOLVER_VERSION = 27` and
`RECORD_VERSION = 10` keep their independent derivations.
