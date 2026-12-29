# External comment syntax

`parseExternalComment` in `src/triage/externalComments.ts` parses one complete
external compatibility comment. It is a syntax helper only. It does not read
source files, choose comment placement, apply a suppression or change a finding.
Native `arniko:ignore` parsing is separate and unchanged.

The package root exports `parseExternalComment`, `externalDirectiveMatches` and
the `ExternalCommentLanguage` and `ExternalDirective` types. The triage barrel
re-exports the same API.

## Accepted grammar

A comment must match one of these forms exactly, after trimming outer whitespace:

| Language | Form | Rule |
|---|---|---|
| `javascript` | `// ...` | One line only. |
| `javascript` | `/* ... */` | One line, or a block whose only non-empty content is one directive line, optionally decorated with a leading `*`. |
| `hash` | `# ...` | One line only. |

The comment body must be one of two directive shapes:

- `nosemgrep` with nothing after it. This is a valid unqualified directive.
- `nosemgrep:` followed by comma-separated rule ids.

Rule ids must match `[A-Za-z0-9][A-Za-z0-9_./-]*`. Matching is exact and
case-sensitive. Horizontal whitespace around the colon and commas is allowed.
Rule ids are not trimmed, prefix-matched, case-folded or split on spaces.

## Outcomes

`parseExternalComment` returns one of three results:

- `{ error: null, ruleIds: null }` for a valid unqualified directive.
- `{ error: null, ruleIds: [...] }` for a valid exact rule list.
- `{ error: "...", ruleIds: null }` for a malformed directive.

Unrelated text and unsupported comment forms return `null`. Malformed input
returns an error object and never matches. `externalDirectiveMatches` returns
true only for a valid directive whose rule list is absent or contains the exact
rule id. A `null` or malformed directive matches nothing.

Malformed examples include an empty list after the colon, a trailing or repeated
comma, whitespace-separated ids, an invalid id character and extra prose after
the token. A block comment whose first non-empty line starts the token but has
more content lines is malformed. A block comment whose prose comes first is not a
directive.

## Explicitly unsupported

Only JavaScript line and block comments and hash comments are accepted. Other
comment syntaxes are unsupported and return `null`. Uppercase or near-miss tokens
such as `NoSemgrep` or `nosemgrep_extra` are unrelated text. String literals are
never parsed as comments. Multi-line line comments are not directives.

## Boundary

This parser is not wired into the CLI, the scanners, `applySuppressions` or the
inline reader. It does not decide whether a comment applies to the same line or
the next line. It does not check rule ids against loaded rules or findings. It
does not record a reason and does not change a finding state. Source placement
and application belong to a separate decision record and change.

ADR 0061 records this grammar. The behavior is covered by
`tests/triage/externalComments.test.ts`.
