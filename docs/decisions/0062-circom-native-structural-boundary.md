# 0062. Circom starts with a native structural reader and explicit capability limits

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/graph/parse/circom.ts`, `src/graph/build.ts`, `src/graph/languages.ts`, `src/graph/language-identity.ts`, `src/graph/language-maturity.ts`, `src/graph/indexer.ts`, `src/graph/sources.ts`, `src/graph/sinks.ts`, `src/graph/trace.ts`, `tests/graph/parse/circom.test.ts`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

SEM-LANG-034 requests a native Circom boundary, not taint parity. Both `npm view
tree-sitter-circom` and `npm view @tree-sitter-grammars/tree-sitter-circom`
returned `E404` on 2026-12-29; installed `tree-sitter-wasm@2.0.5` has no
`circom` entry. There is no established grammar to load and no reason to vendor
an unverified one or require a compiler.

The TypeScript grammar and its source/sink prefixes are invalid for this language.
`component main` is not a request handler: constraints prove no attacker input.

## Decision

`.circom` resolves to the `circom` language and identity. The deterministic,
dependency-free reader refuses direct `getParser('circom')` grammar requests.

The bounded reader covers `pragma`, `include`, `template` (including `parallel`),
`function`, `signal`, `component`, `var` and `let`, plus `for` and `if`/`else`.
It records calls, construction, assignments and constraints, including `-->` and
`==>`. Literals are decimal or hexadecimal integers. Plain signals are template-local;
signals inside functions are rejected. Expressions validate token/delimiter
boundaries, and index references retain every array dimension.
Repeated names use `path#template Name:line` or `path#function Name:line`, so an
ambiguous construction stays unresolved. Local references retain the exact owner.

Templates and functions are function records; construction is an ordinary call.
Top-level wiring uses a synthetic module caller, never an entry. Existing fields
carry source spans. No field is added: `PARSER_VERSION` moves to 28 (27 introduced
Circom) and `RECORD_VERSION` remains 8.

Unsupported or malformed syntax in the bounded reader returns a source-line
`parseError`; no partial records survive. No include-derived resolution, entry,
input, sink, taint or cross-file resolution claim is made. Input signals are not
request input, and `===` is a local constraint record, not a sink.

Maturity declares only `parse`, `functions`, `calls` and `imports`, not GA or Beta.
The focused tests, fixture and language registry checks bound this capability set.

## Consequences

- `PARSER_VERSION` 28 prevents reuse of an old unmodelled result for the same file bytes; a real index build proves extraction rather than parsing alone.
- Explicit source, sink and trace exclusions prevent TypeScript defaults from silently strengthening the claim.
- A workable licensed grammar may replace the reader later, subject to identity,
  maturity and parser-version review; it does not automatically add capabilities.
- Rejection is a visible parse failure, not an analysed empty file.

## What would reverse this

A buildable licensed grammar with equivalent identity and parse errors could
replace the reader. Compiler integration, source rules and cross-file resolution
require separate evidence, tests and versions; none is implied by this reader.
