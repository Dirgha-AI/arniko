# 0063 — CI execution outcomes and opt-in suppression

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/ci/execution.ts`, `src/ci/gate.ts`, `src/ci/run.ts`, `src/scanners/executionErrors.ts`, `src/scanners/opengrep.ts`, `src/cli.ts`, `tests/ci/execution-outcome.test.ts`, `docs/ci.md`
- **Decision owner:** Department 7 — Release and distribution

## Context

CI can receive a usable finding and a failed source in the same native SAST
report. A completed adapter status and an unchanged finding do not prove that
every requested source ran. The existing `--suppress-errors` option did not
retain those source failures in the comparison's public evidence.

Findings, source execution, and target coverage answer different questions.
CI must not infer a rule count, a file count, or an unaffected result from an
error that supplies none of those quantities.

## Decision

A scanner report has optional structured `sourceErrors`, carrying the requested
source identifier, diagnostic and structured error codes. A native SAST adapter
emits one for each structured error associated with a source in a report,
including a parser failure with usable findings and a timeout. Only explicitly
advisory levels (`warn`, `warning`, `info` or `information`) stay in source
`warnings`; they never become CI execution errors. A structured error at
`error`, unknown or absent level fails closed even when its native type is
`MATCH_INSUFFICIENT_RULE`. It does not emit one for unrelated operator warning
text. If the source has no usable ID, the diagnostic is retained against the
explicit label `(no native source ID recorded)`; a source name is never guessed.
A whole-report error keeps its existing scanner verdict.

`CiResult.execution.errors` retains those failures and failed scanner runs for
both comparison sides, with the side, source ID, diagnostic and native codes.
The CI summary adds that evidence without changing the schema identifier or the
findings contract. The execution error ID is the requested source, never a
guessed affected file.

When a finding policy is requested, any execution error is `inconclusive` and
fails closed with exit 2. It takes precedence over the finding-policy verdict;
the errors do not become findings. `--fail-on none` remains report-only with its
existing process exit and retains execution evidence. Fail-open through
`--suppress-errors` or its environment setting changes only the process exit for
an error-inconclusive verdict. The recorded gate, errors and diagnostics remain;
a finding-policy block or target non-coverage exit is not suppressed. Missing
scanner coverage remains `notCompared`, never a source error.

An unchanged document with successful execution keeps its existing finding
policy and verdict. An unchanged finding does not by itself prove that the new
execution succeeded. Native timeout and cancellation evidence names its bound;
no semantic equivalence with another implementation, complete file coverage or
complete rule coverage is claimed.

## Consequences

The local target selector and native adapter retain the actual document's
findings. CI can gate on named partial failures instead of losing them in
warning text. Fail-open is a deliberately reported deployment choice, not a
pass or disappearance claim. Importers that construct `CiDocument` directly do
not have these scan-only fields and continue to use the existing gate behavior.
