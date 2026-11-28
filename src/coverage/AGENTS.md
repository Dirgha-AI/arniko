# `src/coverage/` — what one scan can speak for

## Purpose

The per-scan census. One module answers one question: given the record a scan
wrote, how much of the target can that scan speak for, and what can it not say.

`src/ci/census.ts` answers the same question about a diff, and
`src/graph/coverage.ts` produces the file half for a scan as it runs. This module
is what a stored scan reads later: it turns the row into a coverage sentence, the
scanners that did not finish, and the findings counted by the state the scan
recorded for each. `/ui`, the history route and the contract document read it
rather than deriving their own answer.

## Invariants

- **A census that was not taken is `not_measured`, with the reason.** Four cases
  reach it: no stored census, a census written by another version of the record,
  a census whose groups and indexed count do not add up to the files it saw, and
  a target with no source tree. None of them renders as coverage.
- **The counts come from the scan's own record.** No read walks the target: two
  readers of one scan answer the same, and a scan does not change its answer
  because the tree moved.
- **One reader for the stored record.** `readableCensus` shape-checks it and
  refuses one whose parts do not add up. Every surface that shows a census uses
  it, because a malformed row reaching a route's own arithmetic throws, and a
  throw in the history route takes the whole page down with it.
- **A policy that removed findings is reported, not subtracted.** `line` carries
  the rule ids and the count, because the stored rows are the post-policy set.
- **A finding with no recorded state is `unstated`, never `present`.** `present`
  is a verdict a scan that looked can give; `unstated` is the record saying it
  does not answer, and the two are counted apart.
- **`nothing_analysed` outranks every other verdict.** It comes from
  `checkedNothing` in `src/cliOutcome.ts`, imported rather than restated, so a
  scan the CLI calls empty is empty here too, whatever its census claims.
- **The sentence is the contract's.** `line` is built from `analysisLine` and
  `scannerCoverageSentence` in `src/contract/present.ts`, the same functions
  `coverageLine` uses, so the CLI and the page cannot describe one scan two ways.
- **The record carries its version.** `CENSUS_RECORD_VERSION` moves when a
  stored record's meaning changes, and a reader that finds another number answers
  `not_measured` rather than interpreting a record with rules it was not written
  under.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; there is no coverage floor for this module yet.

```bash
pnpm vitest run tests/coverage/census.test.ts \
  tests/orchestrator-analysis-census.test.ts tests/api-ui.test.ts
```

`tests/coverage/census.test.ts` holds the three ways a record can be short and
asserts each one answers `not_measured`. `tests/orchestrator-analysis-census.test.ts`
asserts the write side against PGlite: a repository scan stores its census, a
container scan stores the reason it has none, and a graph that refused leaves the
finding `unknown` rather than `unreachable`.

## Owner

Department 5 — Platform and API. The module exists to answer the dashboard, and
the department that owns the page owns the answer it prints. Its failure mode is
a page that reads more coverage than the scan had.

## Never

- Never derive coverage at read time by walking the target again.
- Never turn an absent or unreadable census into `seen: 0` or a full count.
- Never fold `unstated` into a state, and never print a finding without the time
  its evidence was gathered (ADR-0018).
- Never restate the coverage wording here; import it from `src/contract/present.ts`.
