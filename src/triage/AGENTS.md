# `src/triage/` — severity, identity, duplicates

## Purpose

One vocabulary for the things every adapter and every report surface disagrees
about: how severe a finding is, what identifies it across runs, and when two
findings are one. Pure and offline; no scanner runs here.

## Invariants

- **`unknown` is not `info`.** A finding nobody rated is `unknown`. The
  five-level scan model projects it to `info` at the edge (`severityForScanModel`),
  and the assessment keeps the original answer.
- **A CVSS vector wins over a label**, and the base score is computed here, not
  trusted from the tool. v3.0, v3.1 and v4.0 are supported; v4's lookup table is
  the specification's normative data.
- **A secret never enters a key.** Values are hashed with a domain separator and
  discarded. The fingerprint, the correlation key and every log line carry the
  digest only.
- **Merge only on equal fingerprints.** Correlation is a weaker relation and
  never collapses two locations into one row.
- **Ids are content-derived.** Messages and titles are not identity, paths are
  normalised against the scan root, and duplicate suffixes come from a content
  digest rather than the input order.
- **Numbers are pinned.** The corpus metrics and the false-merge estimate are
  asserted in tests; a change that moves one says why.
- **A weak-crypto finding is excluded only on positive evidence of a
  non-security role.** `cryptoRole.ts` marks a CWE-327 finding `not_applicable`
  with the `crypto-role` exclusion only for a non-security context (keyed HMAC,
  WebSocket Accept, protocol checksum, cache filename, lookup key, URL
  identifier, MIME boundary, Content-ID and similar). A security role, undecided
  context or unreadable source keeps it.
- **A public client key is excluded only on positive evidence of a client
  context.** `publicClientKeys.ts` marks a credential finding `not_applicable`
  with the `public-client-key` exclusion only for a Firebase web or Android
  client key, a Google installed-app or desktop OAuth secret, a public analytics,
  maps or CrUX key, or a Supabase anon JWT naming its issuer and `anon` role.
  Signals come from the alert line and its enclosing literal or block, never an
  unrelated window; multiple candidates stay reported. Service-account JSON, web
  OAuth client, server-side key, undecided context, unreadable source and
  policy-escalated findings stay reported.
- **Fixture, mock, stub and snapshot files are test paths.** `testPaths.ts`
  covers `*.fixture.*`, `*.mock.*`, `*.stub.*`, `*.snap`, `__mocks__/`,
  `mocks/` and `__snapshots__/` beside the test directories and test file names.
- **A deliberation is an observation, not a closure.** `deliberation.ts` records
  one local `accept`, `override` or `ignore` over an imported external finding:
  the native finding keeps its id and state, the external finding keeps its own
  id, source, model and verdict, and the actor, purpose, rationale and time stay
  apart from both. `deliberationPolicy.ts` enforces the local
  `DeliberationPermission` (default deny; a finding-gate decision is not
  authorization). A refusal, cancellation, conflict, partial observation or
  failure is a record with a reason and a failure code, never a state change.
- **Confidence filtering uses explicit rule-author metadata.** `confidenceFilter.ts`
  reads an id-keyed side dictionary of `kind: "rule_author"` labels (`low`,
  `medium`, `high`), ORs selections, explains missing or malformed entries and
  never falls back to `judgement.confidence` or edits findings.
- **Finding category filtering reads explicit metadata.** `categoryFilter.ts`
  takes only `security`, `correctness` and `maintainability` from an identity
  map, ORs selections, throws `TypeError` on invalid selections before reading
  metadata, explains each exclusion and never infers categories from other fields.
- **Code lifecycle filtering reads explicit workflow context.** `codeLifecycle.ts`
  calls only an explicitly primary branch `production`; every valid change
  request is `pre_production`. Missing, invalid, conflicting or other refs are
  `unknown` with a reason. Invalid selections throw `TypeError` before reading
  context or findings, and exclusions keep nested provenance and evidence.
- **Rule and ruleset filtering is exact and local.** `ruleFilter.ts` ORs selected
  rules or rulesets and ANDs across active facets; empty, malformed or sparse
  selections throw. Ids match exactly and case-sensitively; whitespace-only ids
  are missing. Supplemental ruleset names are explicit caller input, never
  inferred from rule text or policy, and exclusions keep original findings.
- **Finding presentation is display-only grouping and ordering.**
  `presentFindings` groups existing findings by exact rule id (null is a real
  group) or returns a flat list, sorts groups by highest severity or count and
  findings by descending severity then stable id. Malformed options throw
  `TypeError`; findings, state and evidence are never edited or deduplicated.
- **Finding-time filtering is a local presentation, not a detection filter.**
  `findingTime.ts` selects supplied observation or deliberation timestamps and
  statuses; only a recorded or partial local deliberation counts as triage, and
  invalid, future or absent timestamps keep action-specific reasons without
  editing findings.
- **Evidence surfaces are explicit and never inferred.** `evidenceBoundary.ts`
  assesses a supplied `local`, `ci` or `connected` observation. Native surfaces
  require a completed scan, matching source identity and ready independent graph
  coverage; uploads never supply coverage. Connected metadata needs its own
  provider, revision, account and tenant. Invalid surfaces are `unknown`.
- **Taint suppression needs per-witness source-path evidence.** `taintSuppressionLimit.ts`
  admits one path witness only when a rule-scoped directive covers its exact
  start file and line; other witnesses stay retained, bad provenance is
  `unknown`, malformed directives are `refused`, and admission is never exclusion authority.
- **External compatibility comments have a bounded syntax.** `externalComments.ts`
  parses one complete JavaScript line, block or hash comment: lowercase `nosemgrep`
  alone or with an exact rule-id list; malformed input errors and never matches.

## Tests

`tests/triage/` covers CVSS vectors and severity precedence, fingerprint
stability and merge/correlate behaviour, pinned metrics and the false-merge
estimate, crypto-role and public-client-key exclusions, test paths and
deliberation (`deliberation.test.ts`). Row tests: `confidenceFilter.test.ts` and
`.public.test.ts` (matching, malformed context, exports); `categoryFilter.test.ts`
and `.exports.test.ts` (selection, unsupported metadata, exports);
`codeLifecycle.test.ts` and `.public.test.ts` (branch classification, refusals);
`ruleFilter.test.ts` and `.public.test.ts` (facets, sparse validation, provenance);
`findingPresentation.test.ts` (grouping, ordering, malformed input);
`findingTime.test.ts` and `findingTimePackage.test.ts` (windows, statuses, exports);
`evidenceBoundary.test.ts` (surfaces, identity, coverage gaps, connected fields);
`taintSuppressionLimit.test.ts` (per-witness paths, scopes, refusals, exports).
`externalComments.test.ts` (bounded grammar, malformed errors, root exports).

## Owner

Department 4 — Contract and reporting. Severity and identity are words the
contract prints, so the department that owns the contract owns them.

## Never

- Never order by a field the document does not carry.
- Never fold two findings into one without keeping the survivor's own id.
- Never map an unknown severity to the lowest one; it is reported as unknown.
