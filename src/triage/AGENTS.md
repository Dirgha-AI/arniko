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

## Tests

`tests/triage/`: CVSS against known vectors (v4 values from the specification's
reference calculator), severity precedence, fingerprint stability and
permutation invariance, merge/correlate behaviour, pinned metrics and the
false-merge estimate with a planted fault; the crypto-role classifier and
exclusion on non-security and security snippets.

## Owner

Department 4 — Contract and reporting. Severity and identity are words the
contract prints, so the department that owns the contract owns them.

## Never

- Never order by a field the document does not carry.
- Never fold two findings into one without keeping the survivor's own id.
- Never map an unknown severity to the lowest one; it is reported as unknown.
