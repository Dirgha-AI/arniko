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
  non-security role.** `cryptoRole.ts` reads the source around a CWE-327
  finding and marks it `not_applicable` with the `crypto-role` exclusion only
  when the context shows a non-security use (keyed HMAC, WebSocket Accept
  identifier, protocol checksum header, format header self-check, SAML artifact
  handle, cache filename, query hash, lookup key, URL identifier, MIME
  boundary, email Content-ID, upload metadata checksum, documented
  content-change detection, cipher-enumeration tool). A security role and an
  undecided context both stay reported; unreadable source keeps the finding.
- **A public client key is excluded only on positive evidence of a client
  context.** `publicClientKeys.ts` reads the source around a credential finding
  and marks it `not_applicable` with the `public-client-key` exclusion only for
  a Firebase web or Android client key, a Google installed-app or desktop OAuth
  client secret, a public analytics, maps or CrUX key, or a Supabase anon JWT
  whose payload names the Supabase issuer and the `anon` role. Signals are read
  from the alert line and the object literal or script block that encloses it,
  never a window of unrelated lines; an alert line with more than one candidate
  value stays reported. A service-account JSON, a web OAuth client, a
  server-side key and an undecided context stay reported; unreadable source
  keeps the finding. A finding a policy rule escalated (`metadata.policyEscalated`,
  set by both `applyRules` and `applyRulesForCi`) stays reported.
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

- **Confidence filtering uses explicit rule-author metadata.**
  `confidenceFilter.ts` reads a finding-id-keyed side dictionary whose entries
  declare `kind: "rule_author"` and `low`, `medium` or `high`. Selected labels
  use OR. Missing or malformed values require an explained exclusion; native
  judgement confidence is never a fallback. Findings and evidence are unchanged.
- **Finding-time filtering is a local presentation, not a detection filter.**
  `findingTime.ts` selects separately supplied observation or deliberation
  timestamps and deliberation statuses. Only a recorded or partial local
  deliberation qualifies as triage; unsuccessful deliberations retain
  `triaged_not_recorded` before any timestamp reason. Calendar, clock and offset
  components are validated rather than normalized into evidence; `-00:00` is
  not a known instant. Invalid, future and absent selected timestamps retain
  their action-specific reasons, without editing a finding or inventing history.

## Tests

`tests/triage/`: CVSS against known vectors (v4 values from the specification's
reference calculator), severity precedence, fingerprint stability and
permutation invariance, merge/correlate behaviour, pinned metrics and the
false-merge estimate with a planted fault; the crypto-role classifier and
exclusion on non-security and security snippets; the public-client-key
classifier and exclusion on client and server fixtures; the test-path filter
on the fixture corpus; `tests/triage/deliberation.test.ts` covers accept,
override and ignore, default-deny permission, missing context, malformed and
partial external terms, identity conflicts, cross-tenant redaction, failure and
cancellation retention, and the audit row.
`tests/triage/confidenceFilter.test.ts` covers exact author-confidence matching,
missing and malformed context, identity and frozen inputs. The package-root
runtime and type consumer is `tests/triage/confidenceFilter.public.test.ts`.
`tests/triage/findingTime.test.ts`
covers independent opened/triaged actions, exact windows, invalid and missing
history, all six deliberation statuses with timestamp-reason precedence,
component-valid instants and unchanged finding evidence.
`tests/triage/findingTimePackage.test.ts` covers the package-root function and
type exports.

## Owner

Department 4 — Contract and reporting. Severity and identity are words the
contract prints, so the department that owns the contract owns them.

## Never

- Never order by a field the document does not carry.
- Never fold two findings into one without keeping the survivor's own id.
- Never map an unknown severity to the lowest one; it is reported as unknown.
