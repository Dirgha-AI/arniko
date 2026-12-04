# `src/workflows/` - declarative scan and verify workflows

## Purpose

Read a YAML or JSON workflow, check it, plan a deterministic order, dry-run it,
and run each step through a handler the caller registers. A file may ask for
`scan` or `verify` and nothing else. The module owns the format, the refusals and
the run record; the handlers own what a scan or a verification actually does.

## Invariants

- **A workflow is data, never code.** No field names a command, a shell, a script
  or an environment. `RESERVED_FIELDS` refuses those names explicitly, unknown
  fields are refused rather than ignored, and the allowlist is the closed
  `STEP_TYPES` list. A file cannot make the runner start a process.
- **Validation finishes before planning.** Issues are collected rather than
  thrown, so a structurally valid file reports all of its faults. A document
  that is planned has passed the shape checks, the duplicate-id check, the
  dependency check, the cycle check and the path confinement check.
- **A skipped step is never a completed one.** Each skip carries a named cause:
  `handler_not_registered`, `dependency_not_completed: <id>` or
  `max_steps_exceeded`. A handler that throws is `failed` with `handler_threw`,
  and an answer that is not an outcome is `handler_contract_violation`. There is
  no "clean" value and no empty success.
- **A step runs only after every dependency completed.** A failed or skipped
  dependency skips its dependants, so a verification never runs against a scan
  that produced no result.
- **The order is a function of the document.** Topological, with declaration
  order as the only tie-break. No map iteration order, no locale compare and no
  completion timing reaches the plan.
- **The run report is deterministic.** It carries no timestamps and no durations.
  The same document and the same handler answers serialise byte for byte.
- **Hostile input is bounded.** Parsing goes through `src/safety/input-limits.ts`
  with a 256 KiB cap, depth 32 and the product alias limit. A file past a cap is
  refused, not truncated, and a half-parsed file is never continued.
- **The document is frozen.** `checkWorkflow` deep-freezes what it returns, so a
  handler cannot change an argument a later step still has to read.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/workflows
```

`parse.test.ts` covers YAML and JSON, a non-mapping, malformed text, a missing
file, the input cap and the depth cap. `validate.test.ts` covers every refusal
code, including invalid documents, duplicate ids, unknown dependencies, cycles,
self-dependencies and unsafe paths. `plan.test.ts` covers the topological order,
the declaration-order tie-break, a diamond and a hand-built cycle.
`dryrun.test.ts` covers the plan output, `executed: 0`, handler registration and
canonical determinism. `run.test.ts` covers completion, a dependency output
passed forward, failure, dependency skips, a missing handler, a throw, a broken
handler contract, the step limit and run determinism.

## Owner

Department 1 — Scanners and adapters, because a workflow is the scan fan-out in
data form and its failure mode is the one this department exists to prevent: a
step that did not run reading as one that found nothing.

## Never

- Never add a `command`, `shell`, `script`, `exec` or expression field to the
  format, and never accept one through an unknown-key path.
- Never run a step whose dependency did not complete.
- Never count a skipped step as completed, and never give a skip an unnamed cause.
- Never add a step type without its argument schema, its handler, its refusals,
  its tests and a decision record when it widens what a file can do.
- Never accept an absolute path, a drive letter, a backslash or a `..` segment in
  a workflow argument.
- Never let a handler throw end the run, and never turn a throw into a success.
- Never build a second list of scanner ids here; the scanner registry owns that
  list and the handler reads it.
- Never write to stdout from this module.
