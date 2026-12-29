# Languages, identity and maturity

Arniko maps a file to one language identity: the reader that reads it. An
identity makes no claim about analysis scope, rule inventory or maturity.

`arniko graph languages` prints the identity and maturity table. Add `--json`
for the versioned document, or a language name for one language and its limits.

## Identity mapping boundary

One record per native language in `src/graph/language-identity.ts` holds the
public id, canonical name, aliases, extensions and grammar package. A name
resolves by id, canonical name or alias without regard to case. An extension
maps through `langOf` to exactly one identity, and an unknown name is refused
with the known ids. An extension that maps to no identity is never parsed by a
fallback grammar; the walk reports it as `language_not_modelled`.

## Maturity model

A maturity record in `src/graph/language-maturity.ts` is a declared, tested
capability set for one identity, beside the corpus that proves it. A language
with no record is `undeclared`: its status carries a reason and claims nothing.

| Lifecycle | What reads the files |
|---|---|
| `extractor` | A native tree-sitter grammar and graph extractor |
| `infrastructure` | The IaC parser and check evaluator, not the code graph |
| `data` | A grammar that validates the document, with no executable graph |

The lifecycle vocabulary is distinct from product or feature maturity. Each
record carries ten capability flags: `parse`, `functions`, `classes`, `calls`,
`imports`, `entries`, `sinks`, `sources`, `taint` and `crossFile`.

A flag is true only when the conformance corpus proves it. The record also lists
its limits and the test paths. A maturity label does not promise a rule inventory
or nonlocal analysis scope.

## Declared languages

The registry is the source of truth. A declaration lands with its conformance
corpus, which exercises grammar, source and span identity plus the unsupported
or unresolved states the declaration relies on.
