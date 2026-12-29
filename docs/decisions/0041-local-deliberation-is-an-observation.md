# 0041. Local deliberation over imported findings is an observation, not a closure

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/`, `src/audit/`, `tests/triage/deliberation.test.ts`
- **Decision owner:** Department 8 — Enterprise readiness

## Context

Imported external findings arrive with their own identity, source, model and
verdict. A person or a local policy may accept one, override its verdict or
ignore it. The repository had no record for that action. The triage module owns
severity, identity and duplicate folding (`src/triage/`). The audit service
appends one row per authenticated action (`src/audit/auditService.ts`). The
policy types declare gates over a findings document (`src/policy/types.ts`).
None could record a local decision over an external observation without
borrowing the native finding's state or treating a finding-gate decision as
authorization. The permission lives in `src/triage/types.ts` because
`src/policy/**` is a founder-gate path and the permission is not a finding gate.

## Decision

`src/triage/deliberation.ts` records one local `accept`, `override` or `ignore`
action over an imported external finding as a `DeliberationRecord`. The record
keeps the native finding's id and state unchanged before and after. It keeps
the external finding's own id, source, model and verdict in a separate
namespace. It keeps the actor, purpose, rationale, decision time and source
snapshot hash apart from both. `src/triage/deliberationPolicy.ts` checks the
local `DeliberationPermission` declared in `src/triage/types.ts`. Default deny,
and a finding-gate decision is not authorization. A refusal, cancellation,
conflict, partial observation or reported failure is a record with a reason and
a failure code, never a state change. `src/audit/auditService.ts` appends one
`finding.deliberate` row with the actor, purpose, role and trust. It never
derives a state or carries raw source text.

## Consequences

- Allowed: a local person or policy records an observation over an imported
  finding, with provenance. The audit trail names who decided and why.
- Forbidden: changing a native finding's state or closing it from a
  deliberation. Sharing an external finding id with a native `fnd_` id. An
  external model acting as a deliberation actor. Storing raw source unless the
  permission allows it. Carrying another tenant's verdict or id in a
  cross-tenant refusal.
- Cost: every deliberation needs an explicit local permission and a complete
  context. A caller that cannot supply them gets a rejected record.

## What would reverse this

A hosted triage service that owns external-finding identity and authorization
would move the permission boundary behind its own adapter. The native-state
separation would still hold.
