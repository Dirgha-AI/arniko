# 0061. External compatibility comments have a bounded syntax

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/externalComments.ts`, `tests/triage/externalComments.test.ts`, `docs/external-comment-syntax.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

The native inline parser reads reason-bearing `arniko:ignore` directives in
`src/contract/inline.ts`. It has no representation for an external compatibility
comment or its optional rule list. Treating every occurrence of the compatibility
token as an unqualified exclusion would let prose, misspellings and malformed
rule lists suppress silently. Treating rule names as substrings would let a
similarly named rule suppress a finding it did not name.

The parser needs a small grammar with distinguishable outcomes. It must not
settle where comments are read in a source file. It must not settle how a
suppression is applied to a finding.

## Decision

`src/triage/externalComments.ts` parses one complete comment into three outcomes.
A valid directive has no rule restriction or an exact rule-id list. A malformed
directive carries an error. Unrelated text returns `null`.

Accepted comment forms are JavaScript line comments, bounded JavaScript block
comments and hash comments. A block comment may carry one directive line with
optional leading `*` decoration. The lowercase token must be the only directive
content. A colon may introduce a comma-separated list of rule ids. Rule ids match
`[A-Za-z0-9][A-Za-z0-9_./-]*` exactly and case-sensitively. Malformed input
returns an error and never matches. The package root and triage barrel export the
parser, the matcher and both types.

This record decides syntax only. Native directives are unchanged. Source
placement, rule-id existence checks and application to findings are outside this
record. The parser is not wired into the CLI or `applySuppressions`.

## Consequences

- Allowed: a consumer can distinguish a valid unqualified comment, a valid exact
  id list, malformed input and unrelated text. A separate decision record may
  later define placement and application over these parsed results.
- Forbidden: prefix, substring, case-folded or whitespace-separated rule-id
  matching. Interpreting prose or a malformed list as an unqualified directive is
  forbidden. Treating `arniko:ignore` as an external directive is forbidden.
- Cost: only the three comment forms above are accepted. Other comment syntaxes
  and source or application semantics stay explicitly unsupported here.

## What would reverse this

A demonstrated compatibility need for another comment grammar or rule-id
character set would justify a new record. Positive and adversarial fixtures would
have to accompany that need. Source placement or finding-application changes
would be separate records rather than silent extensions of this parser.
