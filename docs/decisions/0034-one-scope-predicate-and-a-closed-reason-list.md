# 0030. One scope predicate answers for every request, with a closed reason list

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/scope/`, `src/oracle/`
- **Decision owner:** Department 3 — Verification and proof
- **Roadmap id:** D-103

## Context

The scope predicate is the only place that answers whether a request may go out
(`src/scope/types.ts:6-7`). It judges one `ScopeRequest` at a time. That request
carries a method, a lowercase host with no port, a path, a port, and whether the
scheme is plain HTTP (`:20-28`).

The verdict has exactly two arms. `allow` carries the mandate digest, so a receipt
can name the mandate that allowed the request (`:45-48`). `deny` carries one
reason from `ScopeReason` and a human readable `detail` (`:48`).

`ScopeReason` is a closed list of thirteen codes at `:30-43`. It is frozen. The
codes group by what failed, as the four groups below show.

- Host matching: `host-not-listed`, `suffix-mismatch`, `cidr-miss`.
- Request limits: `method-not-permitted`, `path-not-permitted`,
  `port-not-permitted`, `insecure-forbidden`.
- Mandate state: `window-expired`, `window-not-started`, `mandate-unverified`,
  `mandate-revoked`.
- Engagement limits: `rate-exceeded`, `destructive-without-quorum`.

A blocked request has a downstream meaning too. An oracle that was refused by
scope reports `request-blocked-by-scope` and stays `inconclusive`
(`src/oracle/types.ts:63-72`). It never reads as proof the target is safe.

Three alternatives lost. A check inside each tool loses because tools diverge,
and one missed tool is an out-of-scope request. A boolean verdict loses because
an operator cannot tell a typo in a host list from an expired mandate. Free text
reasons lose because text cannot be tested, counted, or gated on.

## Decision

One predicate in `src/scope/` answers for every request. Redirects and follow-on
fetches are judged as new requests. It returns `allow` with the mandate digest,
or `deny` with exactly one `ScopeReason` from the list above and a detail string.

The thirteen codes are normative and frozen. A new refusal situation needs a
superseding record before it needs a new code. Denial propagates as
`inconclusive` downstream. It never becomes a negative finding.

## Consequences

- **Allowed:** a request the predicate allows under a verified mandate, with the
  digest recorded beside it.
- **Forbidden:** inventing a fourteenth reason, a synonym code, or a catch-all.
  Map the situation to one listed code, or write the superseding record first.
- **Forbidden:** collapsing distinct codes into one generic denial. The reason is
  the part a test, a receipt, and an operator act on.
- **Forbidden:** checks in the planner, a prompt, or a tool that substitute for
  the predicate. They may explain a denial. They may not replace one.
- **Forbidden:** answering `allow` without the mandate digest, `deny` without a
  reason and detail, or retrying a denied request with a variation to get past it.
- **Forbidden:** reusing a verdict for a different request, or past the window,
  rate, or quorum state it was judged under.
- **Cost:** `src/scope/` pays for one predicate that every caller must use.
  Callers pay a judgement per request and carry the digest into receipts.

## What would reverse this

A refusal ground that operators genuinely cannot act on under any of the thirteen
codes, shown by a test vector that fails today. That earns a superseding record
and a fourteenth code. Convenience, symmetry, and tidier grouping do not.
