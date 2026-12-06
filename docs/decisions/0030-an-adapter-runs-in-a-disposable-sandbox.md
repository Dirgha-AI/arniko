# 0030. An adapter run is sandboxed, and a failed sandbox is `adapter_error`

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/adapters/`, `tests/adapters/`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

ADR-0028 put an allowlisted agent CLI behind a port. `src/adapters/run.ts` spawned
it with the scan target as its working directory. The only containment was the
CLI's own flag. The reference adapter passes `--sandbox read-only`
(`src/adapters/codex.ts:25`). That flag stops Codex writing to that directory. It
says nothing about the host network, the rest of the filesystem, or a CLI whose
flags nobody verified.

That is the wrong boundary. The workspace is a target an attacker may have
written. The adapter is a process the operator installed. The port's own
documentation said the operator's CLI configuration owned network use
(`src/adapters/AGENTS.md`). A sentence in a document is not enforcement.

ADR-0025 set the principle for the verifier. A sandbox that cannot enforce its
limits is not available. An unavailable sandbox is a stated outcome, not a
quieter run. The adapter port has the same claim, and one word for it: a sandbox
failure must never read as a finding or a clean scan.

## Decision

Every adapter process runs under bubblewrap (`bwrap`). That includes the version
probe. Bubblewrap is LGPL-2.0-or-later, invoked as a separate process and never
linked into Arniko's own code.

The sandbox removes the network namespace by default. Its root is a fresh tmpfs.
The directories a runtime needs are mounted read-only; anything else does not
exist inside it. Its only writable directory is a copy of the target at `/work`,
which is the child's working directory.

The copy is made before the process starts. It is deleted after the process
ends, on success and on failure. `RLIMIT_CPU` and `RLIMIT_AS` are applied with
`prlimit` when present. The run record states the limits that were set, and
`null` for one the platform could not enforce.

The request stays data. `AgentRequest` gains no field. Network mode, limits and
backend are runner options. The only value an operator may set is
`adapters.network`: `none` by default, `egress` as an explicit opt-in. An unknown
value is refused, not read as the default.

Any sandbox failure is `failed` with `failureKind: adapter_error`. That covers a
missing backend, a copy that fails or exceeds its cap, bubblewrap's own setup
error, and a copy that survives the run. A run that never started carries
`executed: false`. It has no synthetic output and no findings. `adapter_error`
belongs to the advisory and run-record vocabulary. It is not a scanner
`failureKind` in `arniko.findings/2`.

## Consequences

- **Allowed:** an adapter runs only where the sandbox can be built. The network
  is removed unless the operator opted in. The process cannot write back to the
  target.
- **Forbidden:** calling a host process an adapter run. Falling back to a direct
  spawn when the backend is missing. Adding a request or config field that names
  a sandbox, a binary or an argument. Reading a missing backend as a skipped or
  clean run.
- **Cost:** Linux only. A host without `bwrap` answers every enabled adapter with
  `adapter_error`. The port is off by default, so a default scan pays nothing.
  The copy costs disk and time in proportion to the target, capped at 2 GiB and
  200,000 entries by `LIMITS`.
- **Not claimed:** the read-only runtime directories are still readable. A
  target with credentials can expose them to the agent. Under `network: egress`
  the agent can pass them to its provider. That is an operator decision, and
  this record does not make it silently.

## What would reverse this

A maintained sandbox primitive that works on every platform Arniko supports. It
would have to enforce the network, filesystem and resource limits from an
unprivileged process. So would bubblewrap gaining native rlimit options.
