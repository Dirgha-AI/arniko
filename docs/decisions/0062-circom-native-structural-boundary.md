# 0062. Circom starts with a native structural reader and explicit capability limits

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/graph/parse/circom.ts`, `src/graph/languages.ts`, `src/graph/language-identity.ts`, `src/graph/language-maturity.ts`, `src/graph/indexer.ts`, `src/graph/sources.ts`, `src/graph/sinks.ts`, `src/graph/trace.ts`, `tests/graph/parse/circom.test.ts`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

SEM-LANG-034 requests one individually scoped native Circom language boundary,
not a claim of whole-language or taint parity. On 2026-12-29,
`npm view tree-sitter-circom` and `npm view @tree-sitter-grammars/tree-sitter-circom`
both returned `E404`; the installed `tree-sitter-wasm@2.0.5` manifest contained
no `circom` entry. There is therefore no established in-repository grammar to
load and no reason to add an install-time compiler or vendor an unverified grammar.

The extension and `Lang` alone are not a sufficient implementation. A new
language must not silently load the TypeScript grammar or inherit its input and
sink prefixes. `component main` is also not a request handler: naming it as one
would turn a circuit constraint into an invented attacker-input path.

## Decision

`.circom` resolves to the `circom` language and `circom` identity. Its reader is
the deterministic `parse/circom.ts`, implemented in TypeScript with no new
runtime dependency. A direct `getParser('circom')` throws rather than selecting
another language's grammar.

The reader accepts a small local structural subset. It covers `pragma`, `include`, and `template`, including `parallel`.
It also covers `function` declarations, `signal`, `component`, `var` and `let` declarations.
Control spans are `for` and `if`/`else`. Value edges cover calls, component construction,
assignments and constraint operators.

Templates and functions are function records. Construction is an ordinary call;
top-level wiring uses a synthetic module caller, never an entry. Function,
call and source-line spans use the existing `ParsedFile` fields. No record
field is added, so `PARSER_VERSION` moves to 27 and `RECORD_VERSION` remains 8.

Unsupported or malformed syntax returns a file `parseError` with a source line;
no partial records survive. An ambiguous construction stays in
`resolver.unresolved`. No include, entry, input, sink, taint or cross-file
resolution claim is made. In particular, input signals are not request input,
and `===` is a local constraint record, not a sink.

The maturity record declares only `parse`, `functions`, `calls` and `imports`.
It is not a GA/Beta designation. The focused tests, fixture and language registry
checks bound exactly this capability set.

## Consequences

- `PARSER_VERSION` 27 prevents an existing index from retaining the old
  unmodelled result for the same file bytes; a build proves the real extraction
  path rather than parsing alone.
- The explicit source, sink and trace exclusions prevent TypeScript defaults
  from silently strengthening the claim.
- A workable licensed grammar may replace the reader in a later change, with
  identity, maturity and parser-version review. It does not automatically add
  sources, sinks, taint, semantic constraint checking or reachability.
- Conservative rejection is visible in parse failures, not recorded as a
  language with no findings or an analysed empty file.

## What would reverse this

A buildable licensed grammar with equivalent identity and parse-error behaviour
could replace the deterministic reader. A semantic compiler integration,
verified source rules, or cross-file resolution evidence would be separate
changes with their own conformance tests and versions; none is implied by this
reader.
