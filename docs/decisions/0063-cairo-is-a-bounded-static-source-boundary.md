# 0063. Cairo is a bounded static-source extraction boundary

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/graph/parse/cairo.ts`, `src/graph/languages.ts`, `tests/graph/parse/cairo.test.ts`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

The available `tree-sitter-cairo@0.0.2` package (MIT) has an older `nan`-based
native loader. The supplied technical notes found its Cairo grammar incompatible
with the repository's pinned parser ABI. The installed WASM manifest has no
Cairo grammar. No package was added and no grammar build was claimed. Reading
successful-looking declarations without recording unsupported constructs would
turn source recognition into invented analysis.

## Decision

Cairo uses a TypeScript tokenizer and token walker, not a vendored grammar or a
new native build step. It records concrete Cairo 1 declarations, lexical spans,
local references, calls and imports, and exposes malformed input with
`parseError`. It does not expand macros or infer a module's implementation.

The existing resolver may bind a unique same-file function. It must not invent
cross-file imports, trait targets, sources, sinks or taint paths. An explicit
external/executable attribute is enough for a function's entry candidacy; it is
not an executed check, dispatch resolution or proof of a route. Ambiguous calls
stay in the graph's unresolved-site records. Zero extracted
functions is not an entry-point penalty, and parser acceptance is not parity.

## Consequences

The native reader needs no installation toolchain or grammar dependency. Its
identity and maturity records declare structural capability with a four-file
corpus. Value-flow semantics, nonlocal dispatch and lifecycle status remain
unsupported until an independently owned change proves them.

`PARSER_VERSION` advances whenever Cairo record derivation changes. Cairo adds
no record field, so `RECORD_VERSION` remains unchanged. Any new Cairo source or
sink rule must separately establish its source-level effect and evidence.

## What would reverse this

A compatible grammar plus a conformance corpus could replace the tokenizer. A
separately reviewed resolver, with module and trait semantics proven by tests,
could bind the calls that this reader leaves unresolved. Neither fact is
claimed by this record.
