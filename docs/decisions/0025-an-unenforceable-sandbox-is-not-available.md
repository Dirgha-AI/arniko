# 0025. A sandbox that cannot enforce its limits is not available

- **Status:** Accepted
- **Date:** 2026-11-26
- **Governs:** `src/verify/`
- **Decision owner:** Department 3 — Verification and proof

## Context

`sandboxAvailable()` in `src/verify/sandbox.ts` answered from `docker version`
alone. On a host whose cgroup cannot take limits, the daemon answers and every
run fails at container start: `docker: Error response from daemon: failed to
create task ... OCI runtime create failed`. A nested container in a threaded
cgroup does exactly this.

The verifier then put that string in the finding's own `reason`. A host that
could not run the sandbox read as a finding that could not be proven. Observed on
the release host on 2026-11-26: 36 of 39 failing tests were that string, and none
of them was about the code under test.

`src/verify/AGENTS.md` already said docker is required and there is no weaker
fallback. The availability check did not enforce that rule.

## Decision

`sandboxAvailable()` starts one small container with the same limits a sandbox
uses, and answers from that. A refusal becomes "no sandbox available: ..." and
every finding on that host is `inconclusive` with the refusal as its reason. A
host with no local image to start answers yes, because nothing there can prove
otherwise and the suites that need one pull or build their own.

## Consequences

- **Allowed:** a host that runs a limited container runs the suites; one that
  cannot says so, and its verdicts are `inconclusive`.
- **Forbidden:** reading `docker version` as availability, and letting an OCI
  start failure stand as a finding's reason.
- **Cost:** one container start per process, about a second, paid once by
  `src/verify/sandbox.ts`.

## What would reverse this

A daemon query that answers "can this host apply limits" without starting a
container, on every runtime this product supports.
