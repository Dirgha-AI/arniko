# 0034. Test and fixture paths are excluded by default, and the count is shown

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/triage/testPaths.ts`, `src/triage/index.ts`, `src/cli.ts`, `src/ci/scan.ts`, `tests/triage/test-paths.test.ts`, `tests/ci/test-paths.test.ts`
- **Decision owner:** Department 4 — Contract and reporting

## Context

The 32-repository precision study (`benchmark/real-repos/`) labelled 136
non-informational alerts: 20 true positives and 115 false positives. Of the
false positives, 68 sat in test or fixture paths. They were 59 secrets in
`tests/`, `test/`, `fixtures/` and `*Test.java` files. Four were Dockerfile
checks under `Tests/`, one was a PHP fuzzing helper under `test_old/`, and four
were `Math.random()` calls under `httpclient5-testing/`. All 68 were labelled
false positive by the blind reviewers. None was a finding about the program the
repository ships.

A repository's tests hold deliberately broken code: fake credentials, sample
keys, vulnerable snippets copied from documentation. Reporting those beside
production findings is how a scan's precision drops without a single wrong edge
in the graph. It also buries the findings a reader should act on.

## Decision

A finding whose file path names a test or fixture file is excluded by default.
The path rule lives in `src/triage/testPaths.ts` (`isTestPath`). A directory
named `test`, `tests`, `__tests__`, `spec`, `specs`, `testdata`, `fixtures`,
`testing`, `test_old` or `test-ca` matches. So does a directory with a test word
as a hyphen, underscore or dot separated part (`httpclient5-testing`,
`test-CA`). A file named `test_*`, `test-*`, `*_test.*`, `*.test.*`, `*.spec.*`,
`*_spec.*`, `Test.<ext>`, `ITest.<ext>`, or `*Test.<ext>` / `*Tests.<ext>` for
the modelled languages (including `.tsx` and `.jsx`) matches. The suffix match
requires a boundary, so `contest.ts` and `latest.ts` are production files.

An excluded finding is not dropped. It stays in the contract document as
`not_applicable` with `exclusion: { kind: 'exclusion_rule', ref: 'test-path' }`.
The count is therefore visible and the answer is re-derivable. `arniko scan` and
`arniko ci` print `Test paths: N finding(s) excluded (--include-tests to judge
them).` beside the graph line. `--include-tests` (and
`ScanTreeOptions.includeTests` for CI) judges every finding like any other. The
graph's parameter narrowing uses the same path rule, so a closure a test passes
to a helper does not make the production call site reach it.

## Consequences

- A scan's default output no longer reports findings in test or fixture paths.
  On the 32-repository study, with `arniko-secrets` 2.3.0's allowlists
  suppressing the 61 credential alerts (59 of them test-path alerts), the
  filter removes 9 of the 60 matched alerts, all 9 false positives. Precision
  on the remaining 51 alerts is 40.0% (20 TP, 30 FP, 1 abstain). The pre-sprint
  baseline was 14.8% on all 136 alerts (default install, 32-repository study);
  the rule pruning and tightening in the same change remove 15 more false
  positives.
- A repository that keeps production code under a directory named `test` loses
  those findings unless it passes `--include-tests`. The summary line names the
  flag.
- A finding another rule already excluded keeps that exclusion. The test-path
  rule does not overwrite it.
- The filter is a path rule, not a content rule. A real secret committed in a
  test fixture is excluded by default, and `--include-tests` is the way to see
  it.

## What would reverse this

A study showing that test-path findings are acted on would reverse this. That
could be a real credential in a fixture that leaked, or a test helper shipped in
the package. A repository layout where the rule hides production code often
enough would also reverse it.
