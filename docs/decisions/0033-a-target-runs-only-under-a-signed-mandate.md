# 0033. A target runs only under a signed mandate that verifies

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/scope/`, `src/engage/`
- **Decision owner:** Department 3 — Verification and proof
- **Roadmap id:** D-102

## Context

A target is a thing that may be tested. A mandate is the signed statement of who
authorised that, for which hosts, in which window, and with what blast radius
(`src/scope/types.ts:4-6`). The same header states the gate plainly. Nothing in
this product runs without a mandate that verifies (`:6-7`).

The mandate carries its limits in signed fields. `authorisedBy` is a name plus a
key id, never a bare string (`:56-57`). `notBefore` and `notAfter` bound the
window (`:59-60`).

`selectors`, `methods`, `paths` and `ports` bound where requests may go
(`:61-65`). `allowInsecure` and `blastRadius` bound how (`:66-67`).

Two fields make the statement checkable. `rateLimitPerMinute` caps requests per
minute across the whole engagement (`:68-69`). `signature` is an Ed25519 signature
over the RFC 8785 canonical form of every other field (`:70-71`).

Verification is separate from judgement. `MandateVerification` returns `valid`,
a list of failure reasons drawn from `ScopeReason`, and a digest (`:74-80`). The
digest is a sha256 over the canonical form, and receipts use it as the mandate
id (`:78`). An engagement stores both `mandateId` and `mandateDigest`
(`src/engage/types.ts:55-56`), so a report can name the exact signed statement.

Three alternatives lost. A config file the planner reads loses because the planner
is the thing being constrained. A flag on the command line loses for the same
reason, and it leaves nothing signed to show a target owner's legal team. An
unsigned JSON mandate loses because anyone can edit a host list after the fact.

## Decision

Every target runs under one mandate, and the mandate must verify before the first
request leaves the process. Verification recomputes the signature over the
canonical form and confirms the signer named by `keyId`. A mandate that does not
verify, or that is revoked, expired, or not yet in its window, allows nothing to
run. The verified digest, not the mandate's own `id`, is what engagements and
receipts cite.

Scope is enforced below the agent, in the predicate and the egress path. It is
never enforced by an instruction the agent is asked to follow.

## Consequences

- **Allowed:** a run whose mandate verifies, inside its window, at its declared
  blast radius and rate.
- **Forbidden:** skipping verification for a local target, a fixture, or a test.
  A fixture uses a mandate signed for the fixture.
- **Forbidden:** treating the mandate as configuration. No field may be edited,
  widened, or reinterpreted after signing. Change means a new signature.
- **Forbidden:** accepting a bare signer string, or a signature over anything
  other than the canonical form of all other fields.
- **Forbidden:** running on a mandate whose verification failed, even once, even
  to learn whether the target is reachable.
- **Cost:** `src/scope/` pays for canonicalisation, signature checks, and a
  revocation source. Every engagement pays one verification before it starts,
  and re-verification when a window, revocation, or quota state changes.

## What would reverse this

A platform that issues short-lived, revocable authorisations natively, with
offline verification, could mint the mandate instead of a human signer. The
signer would change. The rule that nothing runs unverified would not.
