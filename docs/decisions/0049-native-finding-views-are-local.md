# 0049. Native finding views are local and evidence-preserving

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/findingTime.ts`, `tests/triage/findingTime.test.ts`, `docs/finding-time.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

The findings contract records analysis evidence, not a hosted triage history.
`src/triage/deliberation.ts` records a local decision over an imported observation
without changing native truth. There is no native way to select a result set by local observation or
deliberation time. Implementing that operation as a scan filter would change
what is analysed and could make an incomplete or failed scan look like an
empty result.

## Decision

Finding-time selection is a deterministic, read-only operation over findings
plus explicit local observation and deliberation timestamps. It never mutates a
finding, launches a scan, derives a verdict or claims connected-service state.
One time action runs first, followed by any separately applied metadata facets.

An absent selected timestamp does not match. Invalid or future selected timestamps
are retained as explicit exclusions rather than silently disappearing.
Only a `recorded` or `partial` deliberation represents recorded local triage;
other statuses remain as `triaged_not_recorded`, with that status exclusion
taking precedence over timestamp classification.

Timestamps accept at most
millisecond precision, so Date parsing cannot truncate a future instant into the
qualified set. Impossible calendar or clock components and out-of-range offsets
are invalid; `-00:00` is also invalid because it has no known offset.

Every exclusion remains attributable to the time action that caused it.
Local observation and deliberation timestamps retain separate provenance.
A view over one document cannot be presented as a connected deployment or a
whole-repository conclusion.

## Consequences

Callers can build deterministic local time-filtered views without schema changes
or a network. They must provide the timestamps they wish to query and must show
invalid or excluded records rather than equating a narrow result with no
findings. The operation adds no scanner, rule-policy or hosted-management
capability, and it does not establish an external product compatibility claim.

## What would reverse this

A connected implementation with independently recorded deployment and operation
identity would justify a new decision. Until then, local views must not borrow
that surface's meaning.
