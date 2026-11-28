# `src/monitors/` — runtime governance

## Purpose

Runtime/agent behaviour monitoring: an eBPF analyzer and loader, and a governance
module that compares an agent's actions against a learned baseline.

**Nothing here is wired.** No file in `src/` imports this directory, no test
covers it, and no shipped command reaches it. Treat it as scaffolding awaiting a
decision, not as a capability.

## Invariants

- **Unwired code makes no claim.** It is not in the README's capability table, not
  in a release note, and not in a coverage floor.
- **A baseline is data, not a policy.** The governance module may raise an alert
  from a deviation; it may not block an action without a recorded reason.
- **eBPF loading requires privileges the product does not assume.** A loader that
  cannot attach must report why, never silently do nothing.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

None. `tests/` has no file that imports `src/monitors/`. This is recorded in
`docs/testing.md` and in the defect register.

## Owner

Department 8 — Enterprise readiness.

## Never

- Never describe runtime monitoring as available while this directory has no
  caller.
- Never extend it without wiring it to a command or a route and testing it
  through that caller.
- Never claim an eBPF attach succeeded on the strength of an empty event stream.
