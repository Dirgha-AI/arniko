# `src/suite/` - the umbrella registry

## Purpose

Arniko is the umbrella and the single security entry point (decision 0042).
This module is the one list of what the suite contains - scanning and dynamic
engagement in-process, and the policy gate, witness verifier, decision model,
authority bounds and lab as separate packages reached as child processes - plus
the doctor that reports which are installed, and the fail-closed runner that
starts them without a shell.

## Invariants

- **A missing module is a row with a reason, never a silent skip.** `suite
  doctor` exits 1 only when a REQUIRED module is missing; an optional one is
  reported with what its absence changes.
- **No shell.** A child process is started with an argv array; nothing is
  concatenated into a command line.
- **Fail closed.** `arniko gate` without Lokahi refuses with exit 2 and a named
  reason; it never runs the action ungated.
- **One name per thing.** No module may declare the package name `arniko`
  except the umbrella itself; the decision model is `arniko-ddm`. A test
  enforces this.
- **The registry is the source of truth** for the module map; docs quote it,
  not the reverse.

## Tests

`tests/suite/suite.test.ts`.

## Owner

Department 5 — Platform and API, with Department 4 — Contract and reporting owning the module map.

## Never

- Never add a module without an install line and an "ifMissing" sentence.
- Never let a probe throw out of the doctor; it becomes a failure row.
- Never default a gate to allow.
