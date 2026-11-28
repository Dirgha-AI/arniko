# 0022. An unread fixture is not silence

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/rules/`, `docs/rule-packs.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

The scanner adapters have read a failed tool run as a clean result three times.
Empty stdout, output that did not parse and a report file that never arrived each
produced zero findings. Record 0002 settled that for a scan.

A rule test has the same shape one level down. "The rule produced no finding on
its safe twin" and "nothing read the safe twin" have the same finding count.

Opengrep skips files by extension and by directory without an error. A safe
fixture renamed to `.txt` is absent from the report's `paths.scanned`, and nothing
else in the report says so:

```
{"results":[],"errors":[],"paths":{"scanned":["tree/trav/safe/a.py"]}}
```

## Decision

A rule is `pass` only when the engine read every file of its own `vulnerable/`,
`safe/` and `negative/` fixtures. `src/rules/verdict.ts` compares the fixture
files it knows about against the engine's own `paths.scanned`, and a rule with an
unread fixture is `not-read` with the file named. A directory that cannot be
opened reaches the same state.

The fixture tree is copied outside the repository before the engine reads it,
because Opengrep skips `tests/` and `vendor/` by default and a fixture tree under
either scans as nothing.

## Consequences

- A fixture in an extension the engine does not claim fails the run instead of
  passing. A `.txt` safe twin is not evidence, and the operator learns it from
  the run rather than from a green tick.
- A note kept inside a fixture directory is read as a claim nothing will check.
  Notes belong beside the fixtures, not in `vulnerable/`, `safe/` or `negative/`.
- The check costs a set comparison per rule and forbids the simpler verdict that
  counts findings.

## What would reverse this

An engine that reports the files it attempted and the files it skipped as
separate lists with reasons. Then the comparison could read the engine's own
account instead of ours.
