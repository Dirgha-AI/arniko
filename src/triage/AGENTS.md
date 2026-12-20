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

## Tests

`tests/triage/`: CVSS against known vectors (v4 values from the specification's
reference calculator), severity precedence, fingerprint stability and
permutation invariance, merge/correlate behaviour, pinned metrics and the
false-merge estimate with a planted fault.

## Owner

Department 4 — Contract and reporting, which owns the severity, identity and
duplicate vocabulary every report is written in.

## Never

- Never merge two findings that are not the same fingerprint; a correlation
  groups, it does not merge.
- Never store a secret's value in a fingerprint: it is hashed and discarded.
- Never let a path-dependent id survive: identities are relative and
  POSIX-normalised.
