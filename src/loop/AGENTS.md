# `src/loop/` — objectives measured from finding state transitions

## Purpose

Answer "did it get better, and is that a fix or a measurement" over a sequence of
scan documents: pair each finding across two documents, classify the movement with
the evidence each side carried, compute the rates over that movement, derive the
work it implies, and keep the sequence in a journal so a claim about a trend can be
re-checked later.

## Invariants

- **A movement is a claim with its evidence attached.** `narrowed_proven` needs an
  analysis on the head side and `narrowed_excluded` needs the excluding rule named;
  a finding that stops being claimed because the analysis did not run is
  `evidence_regressed`, never a fix. The transition table is the definition, and
  each row's reason is written to be checked against the two documents.
- **Every movement stays in the denominator.** Reporting fewer findings cannot
  raise a rate: a retirement is in the rate it moved in, and a rate whose head
  document completed fewer scanners than its base is marked not comparable rather
  than printed as an improvement.
- **A retirement needs three things to be a retirement.** `retired_observed` only
  when the scanner that reported it completed in both documents and the file still
  exists at the named commit; `retired_deleted_file` when it does not; and
  `retired_unobserved` when the scanner did not run. A bug counter cannot tell
  those three apart, which is why this module does not.
- **A loop proposes and never applies.** Tasks are derived mechanically with the
  target state and the evidence a state requires, never "fix the vulnerability",
  and nothing here writes to a repository. The boundary block in the report says
  what it did, what it did not do, and what it could not analyse.
- **The journal is tamper-evident, not trust-evident.** Each entry covers its own
  fields and the previous entry's digest, so an edit, a removal or a reorder
  breaks it; `verify` also says how many documents it actually re-digested and
  names the ones that are no longer on disk. It cannot prove a document came from
  a scan rather than a text editor, and the report says so.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/loop
```

`transitions.test.ts` (each movement, including the three a lost scanner produces
and the pairing rules), `journal.test.ts` (an edited entry, a removed entry, a
replaced document, and a document that is gone), `kpi.test.ts` (the rates and the
not-comparable rule), `tasks.test.ts`, `report.test.ts`, and `e2e.test.ts` (two
commits of a fixture repository through the shipped scan path, compared end to
end).

## Owner

Department 4 — Contract and reporting. The loop reads the contract's states and
writes a report about them, so it answers for that reading wherever a trend is
quoted.

## Never

- Never call a finding fixed because it left the document. Absence is one of the
  three retirement kinds or it is `evidence_regressed`.
- Never drop a movement from a denominator, and never print a rate beside a head
  document that ran fewer scanners than its base without saying it.
- Never write to the repository a loop is measuring, and never apply a task.
- Never let a suppression or an exclusion read as a fix: it keeps its rule id.
