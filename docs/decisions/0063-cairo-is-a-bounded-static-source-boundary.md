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

The existing resolver binds only a unique same-file bare name or an exact same-
file `::` path. It must not invent cross-file imports, trait targets, sources,
sinks or taint paths; every other call, including one with no local candidate,
stays explicitly unresolved. Attributes and `pub` remain source records, never
entry evidence, since this reader establishes no contract or executable
lifecycle. Binary operand reads are retained. Macro calls, including explicit
`::<...>` generic prefixes, and their whole balanced `()`, `{}` and `[]`
argument trees are skipped, not expanded. An unclosed generic macro prefix
records a line-tagged `parseError`. Recovery consumes a balanced body and its
closing-line remainder, or a delimiter-less statement through its terminator
and trailing line. An unclosed body has no trustworthy boundary, so it discards
the remaining unsafe range; recovery across later declarations is not promised
for that unbalanced shape. None of these suppressed tokens becomes ordinary
dispatch, and structurally separate later declarations resume where possible.
Balanced nested type arguments and optional `!!` remain inside the macro
boundary.
Parameter declarators are deliberately narrow; a missing name or type is
malformed rather than silently accepted. Zero extracted functions is not an
entry-point penalty, and parser acceptance is not parity. Cairo spans are
declaration and container line ranges, not published byte offsets.

## Consequences

The native reader needs no installation toolchain or grammar dependency. Its
identity and maturity records declare structural capability with a four-file
corpus. Value-flow semantics, nonlocal dispatch and lifecycle status remain
unsupported until an independently owned change proves them. Local reference
records do not become Cairo `ValueEdge`s: parameter, return, synthetic-result
and local assignment propagation are all excluded. The no-entry explanation
states this boundary rather than presenting attribute-bearing functions as
possible entries.

`PARSER_VERSION` advances whenever Cairo record derivation changes;
`RESOLVER_VERSION` and `GRAPH_PROVIDER_VERSION` advance when its binding or
entry answer changes. Cairo adds no record field, so `RECORD_VERSION` remains
unchanged. Any new Cairo source or sink rule must separately establish its
source-level effect and evidence.

## What would reverse this

A compatible grammar plus a conformance corpus could replace the tokenizer. A
separately reviewed resolver, with module and trait semantics proven by tests,
could bind the calls that this reader leaves unresolved. Neither fact is
claimed by this record.
