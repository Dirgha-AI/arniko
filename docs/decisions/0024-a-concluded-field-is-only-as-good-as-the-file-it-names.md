# 0024. A concluded field is only as good as the file it names

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/knowledge/`, `data/`, `DATA-LICENCE.md`, `docs/banking-kg.md`, `docs/energy-kg.md`
- **Decision owner:** Department 4 — Sector knowledge

## Context

Record [0002](0002-failed-analysis-is-never-clean.md) settles what a check owes a
reader: a failed analysis is never a clean one. The knowledge graphs have the same
defect one layer down, and it does not look like a defect from outside.

A record field carries `basis: documented` when the repository states the fact.
The first banking build produced that word from a token grep. It counted a token
across a whole repository and wrote the total beside the one file it happened to
name. Two things followed.

The count was wrong. `moov-io/iso20022` was recorded as `cmd/iso20022/cmd_test.go
carries iso-20022 (541 matches)`; that file holds one. A reader checking the
claim against the file finds a number that cannot be reproduced, and stops
trusting the other fields.

The claim was wrong. Loose patterns matched identifiers that mean something else:

- `apache/kafka`, clearing-and-settlement at high confidence, because an
  integration test contains the string `target2` and the RTGS pattern was
  case-insensitive.
- `hyperledger/fabric` and `invoiceninja`, open-banking-edge, because Go and
  minified JavaScript declare a variable named `fdx`.
- `OpenSourceRisk/Engine`, interbank-messaging, because a CUDA loop counter is
  named `mti`.
- `prowide/prowide-iso20022`, interbank-messaging, because the project's own
  module name contains the standard's name.
- `openssl/openssl`, cardholder-data-environment, because `PKCS11` appears in a
  comment about a MAC algorithm.

Each of those records answered `documented` from a value it never read. The
downstream effect is the one record 0002 is about. Brama returns
`clearing-and-settlement-integrity` for a Kafka finding at high confidence, and a
reader has no way to tell that verdict from one backed by code.

## Decision

A field may claim `documented` only when a build pass has re-read the file it
names, at the record's own `head_sha`, and counted the evidence in that file.

- The count written into a record is the count in the file named beside it, never
  a repository total.
- The pattern used for that count is case-sensitive and narrow enough to reject a
  token embedded in an identifier.
- Comment lines are blanked. Test files, IDE configuration, suppression lists and prose are refused as *the file
  that establishes a boundary*. A mention says the author knew the name of a
  standard. It does not say the file implements one. The
  `standards` counts are a different question: how often a standard's name appears
  in the repository. They count what they find, test files included, and the record
  names the file each count came from.
- Fewer than two matches downgrades the record to `inferred`, with the file and
  the count written into the record's rationale.
- The pass is idempotent and its output is kept, so a reader can re-run it from
  the `head_sha` and compare.
- An inferred boundary caps a verdict's confidence at medium by rule, so an
  inference can never read as a measurement.

`build/verify.py` implements this for the banking corpus. The energy corpus needs
the same pass before its `documented` fields carry the same weight.

## Consequences

- Eight of the first forty-one documented boundaries survive. 106 are `inferred`,
  and the rule layer treats them as evidence that caps confidence.
- A corpus built by grep now has a build step that costs one HTTP request per
  documented claim. The corpus cannot be regenerated without network access to the
  commit it names.
- A token set is no longer enough to build a corpus. Each standard needs a
  pattern that means "implements this" rather than "mentions this", and that
  pattern is part of the build, not of the record.
- A reviewer can reject a record by opening its named file, which is the property
  that makes the graph evidence rather than labels.

## What would reverse this

A repository that states a fact in prose and nowhere in code, where the prose is
itself the implementation — a specification repository, for example. Such a
record would need its own basis, and that basis would have to say what was read
in place of a file's bytes.
