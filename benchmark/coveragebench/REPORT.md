# CoverageBench v0 — pass/fail matrix

**Generated:** 2026-12-24T23:06:28.337Z · **Engine:** 0.2.2 · **Commit:** dc18835 · **Corpus digest:** `sha256:70387105562b954f0612dba5d7f3f66e1a7f440e4e12115c049cf966d3a86c05`

CoverageBench runs the built `arniko` CLI against a corpus of scenarios where scanner binaries are missing, broken or partial, and checks that the scanner reports what it did not run.

## Verdict

**PASS** — 11 scenarios, 111 of 111 checks passed.

## Pass/fail matrix

| Scenario | Exit | Listed | Status | Coverage | Named reason | No false clean | File census | Headline | Gate | Human table |
|---|---|---|---|---|---|---|---|---|---|---|
| binary-missing | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| scanner-crashes | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| scanner-times-out | pass | pass | pass | pass | pass | pass | pass | pass | pass | — |
| partial-coverage | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| empty-repo | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| empty-repo-opengrep | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| clean-repo | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| unsupported-languages | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| scanner-version-unverified | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| scanner-reports-errors | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| unknown-scanner | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |

## Scenario results

| Scenario | Exit | Coverage line |
|---|---|---|
| binary-missing | 2 | Coverage: 0 of 2 scanners completed; 2 did not run to completion: bandit (skipped, binary missing), opengrep (skipped, binary missing). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (binary_missing). |
| scanner-crashes | 2 | Coverage: 0 of 2 scanners completed; 2 did not run to completion: bandit (failed, crash), opengrep (failed, exit nonzero). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (error). |
| scanner-times-out | 2 | Coverage: 0 of 1 scanners completed; 1 did not run to completion: bandit (failed, timeout). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (error). |
| partial-coverage | 2 | Coverage: 1 of 2 scanners completed; 1 did not run to completion: bandit (skipped, binary missing). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (partial). |
| empty-repo | 0 | Coverage: 2 of 2 scanners completed. No source file was seen to analyse. |
| empty-repo-opengrep | 2 | Coverage: 2 of 3 scanners completed; 1 did not run to completion: opengrep (skipped, unsupported target). No source file was seen to analyse. Capabilities not verified: sast (not_applicable). |
| clean-repo | 0 | Coverage: 3 of 3 scanners completed. Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). |
| unsupported-languages | 0 | Coverage: 3 of 3 scanners completed. Code: 0 of 2 source files analysed. Not analysed: 2 not in a modelled language (main.hs, script.lua). |
| scanner-version-unverified | 2 | Coverage: 0 of 1 scanners completed; 1 did not run to completion: opengrep (failed, version unverified). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (binary_corrupt). |
| scanner-reports-errors | 2 | Coverage: 0 of 1 scanners completed; 1 did not run to completion: bandit (failed, parse error). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (error). |
| unknown-scanner | 2 | Coverage: 1 of 2 scanners completed; 1 did not run to completion: nosuchscanner (skipped, unsupported target). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: nosuchscanner (unsupported). |

## Cross-scenario checks

| Check | Result | Detail |
|---|---|---|
| clean-vs-missing | pass | clean exits 0 with "Coverage: 3 of 3 scanners completed. Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py)."; missing exits 2 with "Coverage: 0 of 2 scanners completed; 2 did not run to completion: bandit (skipped, binary missing), opengrep (skipped, binary missing). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (binary_missing)." |
| empty-and-unsupported-vs-missing | pass | empty: "Coverage: 2 of 2 scanners completed. No source file was seen to analyse."; unsupported: "Coverage: 3 of 3 scanners completed. Code: 0 of 2 source files analysed. Not analysed: 2 not in a modelled language (main.hs, script.lua)." |

## Scenarios

- **binary-missing** — Requested scanner binaries are missing. Two CLI scanners are requested on a host where neither binary exists. Nothing completes, so the run must exit non-zero with a named reason, list both scanners as skipped with binary_missing, and print the coverage line on both the JSON and table surfaces.
- **scanner-crashes** — A scanner exits non-zero and a scanner dies from a signal. Both binaries pass the version probe and then crash during the scan: opengrep exits 1 with a fatal line, bandit dies from SIGSEGV. Nothing completes, so the run must exit non-zero with both failures named and classified.
- **scanner-times-out** — A scanner hangs until its deadline. Bandit passes the version probe and then sleeps past its 120-second scan deadline. The run must report the timeout as a failed scanner with failureKind timeout and exit non-zero with the named reason.
- **partial-coverage** — One requested scanner completes and one is missing. Opengrep completes cleanly and bandit is not installed. The run must report 1 of 2 scanners completed, name bandit as skipped, keep the headline's denominator, and exit inconclusive.
- **empty-repo** — An empty repository with in-process scanners. A repository with no source files, scanned by two in-process scanners that complete. The run must say no source file was seen to analyse and must not claim a clean code scan.
- **empty-repo-opengrep** — An empty repository with a CLI scanner that reads no files. Opengrep is present and returns a valid report with no scanned paths. The adapter must skip it for reading no files rather than call it completed, so the run is partial coverage and names the skip. The contract's skipReason vocabulary has no dedicated value for this case, so it falls back to unsupported_target while the reason sentence says opengrep read no files.
- **clean-repo** — A clean repository where every requested scanner completes. A benign Python module scanned by opengrep, arniko-secrets and indirect-injection, all present and completing with no findings. The run must exit zero, report complete coverage and pass the gate, and must not read like a missing-scanner run.
- **unsupported-languages** — A repository holding only languages the graph does not model. A repository with only Haskell and Lua source files. The scanners complete, but the file census must say 0 of 2 source files were analysed and name both files as not in a modelled language.
- **scanner-version-unverified** — A scanner binary whose version probe fails. Opengrep's version command exits non-zero. A broken install must be reported as failed with failureKind version_unverified, never as a missing binary and never run against the target.
- **scanner-reports-errors** — A scanner exits zero with errors and no results. Bandit exits 0 but its report carries an error and no results. The adapter must report failed with failureKind parse_error and the tool's own sentence, not a completed scan with zero findings.
- **unknown-scanner** — A requested scanner that is not registered. One requested name is not a registered scanner. It must appear in the scanner list as skipped with the unknown-scanner reason, the coverage line must name it, and the run must exit inconclusive. The contract's skipReason vocabulary has no dedicated value for this case, so it falls back to unsupported_target while the reason sentence says unknown scanner 'nosuchscanner'.

## Failures

None.

## Reproduce

```sh
pnpm build
pnpm coveragebench
```
