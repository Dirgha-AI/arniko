# 0063 — One deterministic Move reader; dialect evidence is not nonlocal resolution

- **Status:** Accepted
- **Date:** 2026-07-29
- **Decision owner:** Department 2 — Code graph and analysis
- **Governs:** `src/graph/`, `src/graph/parse/`

## Context

Aptos Move and Sui Move share `.move` core syntax, but disagree about standard
libraries, module idioms and object semantics. No supported grammar package was
found for the graph's loader. Recognising the extension but fabricating a dialect,
an object edge or a remote user would violate the graph's evidence contract.

## Decision

Register one `move` language, identity and deterministic TypeScript reader.
`parse/move.ts` reads modules, attributes, `use` declarations and aliases,
resources, constants, functions, visibility, generics, parameters, native
signatures, local calls, assignments and returns. It quotes qualified names,
preserves line anchors and records delimiter, string, comment or unsupported
declaration failures on `ParsedFile.parseError`. It does not require a grammar
package, native build or install-time toolchain.

Binding is exact and local to one file. Unique names in other Move files are not
evidence for address linking, module resolution or object dispatch. Aptos
`event`/`signer` calls retain their callee and value references. A parsed
transaction entry uses the graph's `cli`/`script` entry kind with untainted
parameters. That is a caller-provided argument boundary, not evidence of a
remote, unauthenticated principal. `PARSER_VERSION` is bumped; no record shape changes.

A file which names neither dialect remains modelled Move core. Events are not a
generic filesystem-write sink, transaction visibility is not authorization, and
a literal/reference is not execution. Maturity records only tested capabilities.
The Sui row extends this reader's exact standard-library and object-call
recognition without registering a second language.

## Consequences

The real indexer includes valid Move files and exposes rejected files as parse
failures. Regression tests cover Aptos declarations, calls, local flow,
dialect-unknown input, nonlocal-name resistance and indexing failures.
Unresolved module, generic and nonlocal calls remain reasons not to make an
absence claim. Any future dialect execution model needs its own evidence. A
permissively licensed grammar that loads under the existing loader without an
install-time build would justify reconsidering the reader, not the evidence
limits.
