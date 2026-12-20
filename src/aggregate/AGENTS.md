# `src/aggregate/` — imported runs, the history, and the faces over it

## Purpose

Take in what other security tools produce as SARIF, keep it in one finding
shape, and answer the questions a sequence of runs raises: what is new, what is
gone, what is suppressed, and how a rule or a package moves over time. The
history is one append-only JSONL file; the dashboard is one static HTML file; the
API is read-only JSON over the same store.

## Invariants

- **Append-only.** `runs.jsonl` is never rewritten. A duplicate run id is
  refused, and a correction is another run. A reader can always see both.
- **A suppressed finding is still a finding.** VEX marks it and keeps it.
  `summary.total = summary.actionable + summary.suppressed`, and the severity
  tallies count every finding with the suppressed ones repeated apart. Nothing
  is silently dropped from a count.
- **A removal is not a fix until something looked.** The diff is `comparable:
  false` when the newer run ran fewer producers than the older one or reported
  an incomplete execution, and the reason is printed beside the counts.
- **Imported is not invented.** A field the SARIF document did not carry stays
  null. The producer's level, fingerprints and suppressions are kept verbatim;
  the severity is this module's mapping and is labelled as such.
- **Unreadable is named.** A line that will not parse, a run with no driver, a
  result with no rule id: each is an issue with its line or index, never a
  silence that looks like a short history or a clean target.
- **VEX excludes only `not_affected`.** `fixed` claims a remedy this run did not
  verify, `under_investigation` is no answer, and `affected` agrees with the
  finding. A statement about another product excludes nothing and says so.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/aggregate
```

`tests/aggregate/sarif.test.ts` (six producers in six shapes, the export/import
roundtrip per producer, the refusals), `tests/aggregate/history.test.ts`
(append-only, duplicate and inconsistent runs, unreadable lines, diff classes,
the not-comparable rule, trend zero points), `tests/aggregate/vex.test.ts`
(OpenVEX and CycloneDX suppression by vulnerability and product, `fixed` does
not suppress, a missing justification is counted), `tests/aggregate/dashboard.test.ts`
(the four sections, self-containment, escaping of every untrusted field, table
captions and scopes), `tests/aggregate/api.test.ts` (a real server on an
ephemeral port: runs, findings filter, diff, trend, 404, 400 and 405),
`tests/aggregate/cli.test.ts` (import → list → diff → trend → dashboard, VEX at
import, and the refusals).

## Owner

Department 4 — Contract and reporting. The module reads other tools' SARIF and
writes the reports a customer hands to an auditor, so it answers for that
reading wherever a history is quoted.

## Never

- Never rewrite, compact or reorder `runs.jsonl`, and never delete a run to make
  a diff read better.
- Never remove a finding because a VEX statement refuted it, and never count a
  suppressed finding as absent.
- Never call a finding fixed because it left the newer document, and never print
  a diff without its comparability.
- Never present a mapped severity as the producer's own, and never fill a field
  the source document omitted.
- Never serve the API on a non-loopback address by default.
