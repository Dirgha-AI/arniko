# Languages, identity and maturity

Arniko maps a file to one language identity. The identity names the reader that
reads the file. It makes no claim about analysis scope, rule inventory or
maturity.

`arniko graph languages` prints the identity and maturity table. Add `--json`
for the versioned document, or a language name for one language and its limits.

## Identity mapping boundary

Every native language has one identity record in
`src/graph/language-identity.ts`. The record holds the public id, the canonical
name, the accepted aliases, the extensions and the grammar package. The `Lang`
binding names the extractor that reads the file.

- A name resolves by id, canonical name or alias, without regard to case.
- An extension maps through `langOf` to exactly one identity.
- `.move` maps to the `move` reader for both Aptos and Sui. Core parsing does not
  infer a dialect, and `move-on-aptos` / `move-on-sui` are registry aliases.
- A built-in reader is named `native:<path>` in the identity's `grammar` field.
- An unknown name is refused with the known ids.
- An unknown source extension is reported as `language_not_modelled`.
- Extensions are partitioned across identities: `.jsx` is the `jsx` identity,
  read by the JavaScript grammar and never folded into `javascript`.
- A `.h` header is the `cpp` identity, read by the C++ grammar; a `.c` file is
  the `c` identity.

A file whose extension maps to no identity is never parsed by a fallback
grammar. The walk counts it in the census under the reason
`language_not_modelled`.

## Maturity model

A maturity record is a declared, tested capability set for one identity. The
record lives in `src/graph/language-maturity.ts`, beside the corpus that proves
it. A language with no record is `undeclared`. Its status carries a reason and
no capability is claimed.

The lifecycle vocabulary is distinct from product or feature maturity. It has
three values:

| Lifecycle | What reads the files |
|---|---|
| `extractor` | A tree-sitter grammar or declared native reader and graph extractor |
| `infrastructure` | The IaC parser and check evaluator, not the code graph |
| `data` | A grammar that validates the document, with no executable graph |

Each declared record carries ten capability flags: `parse`, `functions`,
`classes`, `calls`, `imports`, `entries`, `sinks`, `sources`, `taint` and
`crossFile`. A flag is true only when the conformance corpus proves it. The
record also lists its limits and the test paths that prove the declaration.

Move declares `parse`, `functions`, `classes`, `calls`, `imports` and `entries`.
Resources count as type declarations, not object-oriented classes. Local values
and calls do not establish nonlocal flow. Aptos events and Sui object/transfer
calls are observation calls, not vulnerability sinks. Sui scoped visibility and
literal `has` abilities are declaration evidence, never ownership, authorization
or execution proof; `public(package)` is non-global. No sink, source, taint or
cross-file maturity is established. Dialect-unknown input stays modelled Move
core. A parse error is `parse_failure`, not an empty analysis.

Hack declares `parse`, `functions`, `classes`, `calls`, `imports` and `sinks`.
A class body is a namespace (`C.m`); `use` is an import; the PHP sink table
applies because the standard-library names are the same. A variable callee
stays a dynamic call site; no source, taint or cross-file maturity is
established. A parse error is `parse_failure`, not an empty analysis.

Dart declares `parse`, `functions`, `classes`, `calls`, `imports`, `entries`,
`sinks` and `sources`. `main` parameters are the command line, `Process.run`
and `Process.start` are command sinks, `File` read/write methods are file
sinks and `stdin.readLineSync` is a stdin source. A method called on a call's
result stays dynamic; no taint or cross-file maturity is established. A parse
error is `parse_failure`, not an empty analysis.

A maturity label does not promise a rule inventory or nonlocal analysis scope.
Read the capability flags and the limits for what a language actually does.

## Declared languages

The registry is the source of truth. A declaration lands in the same change as
its conformance corpus, which exercises grammar and source and span identity
plus the unsupported or unresolved states the declaration relies on.
