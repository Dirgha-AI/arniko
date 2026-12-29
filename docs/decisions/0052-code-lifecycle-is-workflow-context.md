# 0052. Code lifecycle is workflow context

- **Status:** Accepted
- **Date:** 2026-12-29
- **Governs:** `src/triage/codeLifecycle.ts`, `src/index.ts`, `tests/triage/codeLifecycle.test.ts`, `tests/triage/codeLifecycle.public.test.ts`, `docs/finding-lifecycle.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

The finding fields in `src/contract/types.ts:366-455` carry identity, source,
location, judgement and state support. They do not record workflow scope.
Deriving lifecycle from a rule, language, severity or state would invent a fact.
ADR 0042 likewise separates observations about a finding from its own state.

A branch name does not establish a primary role. Repository owners choose those
names. A change request targeting the primary branch is still a proposed change.
Absent, malformed or contradictory ref data cannot establish either lifecycle.

## Decision

`src/triage/codeLifecycle.ts` classifies only explicit run/ref context supplied
separately from contract findings. `src/index.ts` exports the API. A branch with
`primary: true` is `production`. A valid change request is `pre_production`,
including a primary target or a primary label on its own scope; change-request
kind takes priority.

Its absent or null target stays pre-production. A branch
with any target, even null, has conflicting scope.

Every other ref, and every missing,
invalid or conflicting scope, is `unknown` with a reason. Selection never guesses
a lifecycle from a branch name or a non-primary branch. The filter keeps only
explicitly selected `production` and/or `pre_production` findings.

Before classification or finding iteration it rejects a non-array or unsupported
selection with `TypeError`. Invalid configuration is never a finding exclusion. Empty
findings with a valid selection return the assessment and two empty arrays. Otherwise
it returns all exclusions with lifecycle and reason; unknown keeps its reason.

Both accepted and excluded entries retain the original
finding objects. The filter reads no finding content and rewrites no identity,
state, evidence, judgement, source or failure data.

## Consequences

- Allowed: explicit CI or run metadata can support a local production or
  pre-production view without changing the findings document.
- Forbidden: guessing lifecycle from `main`, another ref, a test path, a scanner
  result, rule or language maturity, an execution result or missing context.
  Unknown lifecycle must not become a finding state or erase exclusions.
- Cost: callers must provide the workflow facts they actually established.
  Unknown-context views exclude each finding with a reason instead of guessing.

## What would reverse this

A versioned run contract recording deployment promotion and verified branch roles
could support a new decision. Branch-name conventions alone are not new evidence.
