# `src/extensions/` — checks a customer writes

## Purpose

Let a customer write a check without forking Arniko: a declarative text document,
a rule collection under a top-level `rules` key, an infrastructure pack in the
format the shipped pack already uses, or a plugin module. Load them, run them
against a tree, prove them with fixtures, and report them as one scanner
(`custom`) in a normal scan.

## Invariants

- **A clean answer needs a read.** A check that reports nothing after reading no
  file is `failed`, or `skipped` with the patterns it asked for. It is never
  `completed` with zero findings.
- **A finding points at something that exists.** A plugin finding must name a file
  the run read and a line inside it. The engine checks against the file set's own
  record, never the number the check wrote.
- **One vocabulary per job.** Infrastructure checks are read with `src/iac`'s
  `PackSchema` and judged by `scanIac`. This module adds an `examples` block and an
  outcome mapping; it does not add a second condition language.
- **An unknown version is refused, never ignored.** A document that is not
  `arniko.check/1`, or a plugin whose `sdk` range excludes this build, fails to
  load with the version named.
- **`paths` narrows one check, `targets` names its files.** A check's optional
  `paths.include` / `paths.exclude` block narrows the check's own file set; at
  least one is required, an unknown key is refused, and a glob that does not
  compile fails at load. It never widens `targets.include`.
- **A rule collection rule uses the same `paths` block as a check.** The rule's
  `paths` narrows its own file set after language selection, through the same
  schema and glob compiler; at least one of `include` and `exclude` is required.
  It never admits another language or a file outside the target selection.
- **A bundle is all or nothing.** One document that does not validate stops the
  run. Half a policy applied silently is worse than none.
- **A collection's version bounds can always be checked.** Top-level
  `min-version` / `max-version` are strict SemVer, inclusive, and compared with
  this Arniko installation's package version. An invalid or unknown version,
  an inverted interval or an out-of-range version loads no collection rules.
  `loadCheckSet` accepts an injected version for tests; only omission uses the
  package manifest. No environment flag or external-runtime version bypasses
  the gate.
- **A rule collection is refused, not converted.** Structural pattern syntax is
  not read; a rule selects files by its native `languages`; an unknown or
  unsupported language is an error naming the supported set.
- **A rule collection rule is read with the native parser.** A parser that
  cannot be loaded fails the check naming the language; a selected file that
  does not parse fails the check with `parse_error` naming the file. A text
  condition reads the file's text, not the syntax tree: comments, strings,
  interpolation, scopes and import aliases are not resolved.
- **A multi-language rule is accounted for member by member.** Each declared
  language is dispatched separately and the outcome carries one `members` entry
  per language; a member that had no file to read is named, and a member that
  failed fails the rule naming the member.
- **Capture display is opt-in and load-checked.** A text condition with
  `captures: true` substitutes `$NAME` in the finding title with the matched
  named group; `$$` is a literal dollar. The title is redacted and bounded, the
  evidence line is unchanged, and captures never change matching. A capture
  condition with no named group, or a `$NAME` no capture-enabled condition
  binds, fails at load; a non-participating optional group fails the check.
- **Rule metadata is opaque, bounded plain data.** Nested scalar, null, array
  and plain-map values survive; keys are canonically ordered without expanding
  dots. Malformed, cyclic, accessor-bearing, non-finite, prototype-sensitive or
  excessive input rejects its whole collection with the exact `rules.N` path;
  dotted keys are quoted to distinguish them from nested properties. Each rule
  may retain 1,024 entries and containers, counting every container and each own
  property or reserved array entry.
- **A rule's severity is literal or explicitly derived.** The existing author
  spellings retain their native mapping. Only a native rule may opt into the
  `computed` likelihood/impact matrix in `severity.ts`, with both inputs exactly
  `low`, `medium` or `high`. A literal conflict, partial or unknown pair fails
  the collection instead of falling back. Derived metadata has no privileged
  meaning in `arniko.check/1`.
- **Severity is not measured risk.** Neither literal nor derived rule severity
  becomes a risk or reachability rating: a rule finding stays `present` with
  `scanner_output` support. Computed metadata is author configuration, not
  observed likelihood, impact or reachability.
- **The harness fails on what it cannot prove.** A check with no vulnerable
  example, no clean example, a fixture it did not fire on, or an example it only
  partly read is a failure.

## Tests

```bash
pnpm vitest run tests/extensions/severity-interface.test.ts
pnpm vitest run tests/extensions
```

The first command proves the native likelihood/impact matrix, computed input
validation, bounded metadata-description fallback, public loader execution and
the unchanged `arniko.check/1` control.

`rule-metadata.test.ts`, `spec.test.ts`, `rules.test.ts`, `severity-interface.test.ts`, `engine.test.ts`, `plugin.test.ts`, `iac.test.ts`,
`runner.test.ts`, `harness.test.ts`, `scanner.test.ts`, `compat.test.ts`,
`cli.test.ts`, `rule-version.test.ts`. No coverage floor is pinned yet; the
version-gate suite also imports the emitted loader from a source-less temporary
install. The suites cover every branch that
decides clean, skipped or failed.

## Owner

Department 1 — Scanners and adapters. The module exists to add scanners the
organisation did not write, so it is held to the same false-clean rule every
adapter in `src/scanners/` is held to.

## Never

- Never report a check as `completed` clean when it read nothing, skipped every
  file it matched, or could not parse one.
- Never let a check claim a finding state stronger than `present`. Reachability
  needs a path, and a check has none to offer.
- Never add an operator or a document field that `src/iac` or the schema in this
  module does not already define.
- Never run a bundle that did not validate, and never treat a fixture failure as a
  warning.
