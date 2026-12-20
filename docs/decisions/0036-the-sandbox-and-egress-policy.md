# 0036. Scope is enforced below the agent, at the egress proxy

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/scope/`, `src/engage/`, `src/verify/`
- **Decision owner:** Department 3 — Verification and proof

## Context

`src/scope/types.ts` is a frozen contract.
Lines 46 to 48 allow exactly two verdicts.
Selectors, methods, paths and ports come from the mandate.
`allow` carries the mandate digest for receipts.

The static verifier runs with no network today.
`src/verify/sandbox.ts` lines 5 to 6 fix that.
`src/verify/types.ts` line 175 records `network: 'none'`.
A live target breaks that model.

Advice is not enforcement.
A planner instruction can be ignored or misread.
A tool can follow a redirect off-scope.
DNS can rebind between check and connect.

Decision 0025 adds the availability rule.
A sandbox that cannot enforce limits is unavailable.

## Rejected alternatives

- **Prompt rule.** The agent is told to stay in scope.
  Rejected: the constrained component grades its own homework.
- **Planner-side config.** Each tool reads an allowlist file.
  Rejected: a tool can ignore its config file.
  The check sits away from the connection.
- **Hostname check, then free resolve.** The name is checked once, then DNS moves.
  Rejected: a redirect can also leave scope unchecked.
- **Permanent no-network.** Rejected for live steps: mandated targets stay unreachable.
  Static verification keeps `network: 'none'`.

## Decision

The allowlist is compiled from the verified mandate.
The proxy enforces it below the agent, on every connection.
The tool container has no direct egress route.
DNS answers are pinned, and redirects are re-judged.

Enforcement fails closed.
`deny` is the answer whenever the proxy cannot judge.
A scope outage is a denial, never a pass.

## Consequences

- **Allowed:** in-scope requests through the proxy, each with a scope receipt.
  Out-of-scope attempts fail at the proxy, with its deny line.
- **Forbidden:** direct egress from the tool container.
  Agent-edited allowlists and unchecked redirects.
- **Forbidden:** resolving names outside the pin.
  Reusing an answer past its engagement.
- **Cost:** the proxy sits on every dynamic request.
  `src/verify/` and the sandbox module pay it, per engagement.

## What would reverse this

Signed IP-literal targets would retire the DNS part.
A kernel-level policy with receipts could replace the proxy.
A record would move enforcement, and say why.
