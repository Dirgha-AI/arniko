# Inline suppression placement

`src/contract/inlinePlacement.ts` exposes
`inlinePlacementSuppressions(document, options)`. It composes new source-line
annotations with the existing native reader without editing that reader. This
is Arniko source-text behavior, not another processor or a compatibility claim.

## Syntax and placement

Every annotation requires ` -- reason`, including its bare form:

```js
const fixture = 'value'; // nosemgrep -- reviewed local fixture
// nosemgrep: namespace.rule-one, namespace.rule-two -- reviewed local fixture
```

IDs match `finding.rule` exactly and case-sensitively. Separate multiple IDs
with commas; inexact names, empty or whitespace-containing items and duplicate
items do not select a rule. A suffix alone is not a reason. Existing
`arniko:ignore` forms and mandatory reasons remain unchanged and take precedence.
Both readers receive one source snapshot.

Supported forms are `//`, `#`, `--`, `;`, `/* ... */` and `<!-- ... -->`;
JSX `{/* ... */}` also works. A semicolon directive must be comment-only, never
beside a statement terminator. The token must start the comment after optional
whitespace or a block-continuation `*`. Prose, longer tokens and quoted strings
are not annotations. The lexer carries simple comment and string state; it is
not a language parser.

| Layout | Finding line selected |
| --- | --- |
| Annotation beside code | Its own line |
| Comment-only annotation | The immediately following line |
| Annotation inside a block | The line containing the annotation |

Blank lines are not skipped, and a trailing directive does not cover the next
call. A multiline block targets the annotation's next line only when it ends
there or beside code. A later closing delimiter never relocates it:

```js
/*
 * nosemgrep -- wrong placement for the call below
 */
const fixture = 'value';
```

## Evidence, refusals and disabling

A successful match returns native-shaped inline evidence: annotation
`file:line`, exact reason, `acceptedBy: null`, no expiry and deterministic scan
provenance. The finding and its analysis evidence are unchanged. The suppression
policy, not this matcher, records an exclusion. No reachability, exploitability
or applicability state is derived. Native exclusions preserve their source and
provenance.

Malformed, reasonless, duplicated-colocated, wrong-rule or stray-delimiter
annotations yield explicit refusals when colocated with a finding. Unrelated
annotations yield no outcome. Missing files yield no match; read failures are
never converted into exclusions. Two annotations for one finding are ambiguous.

`enabled: false` yields no matches or refusals and performs no reads. Scan calls
supply the existing `--no-inline` choice through `applySuppressions`.

## Native limits

This implements source-line placement only. It does not establish all-source,
`pattern-sources:`, `pattern-sinks:` or taint `patterns:` suppression behavior.
Those remain separate, unimplemented contract capabilities requiring parsed
contracts, verified identity, exact spans and reviewed integration.

See [decision 0062](decisions/0062-inline-suppression-placement.md).
