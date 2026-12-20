# `src/scope/` - the signed mandate and the scope predicate

## Purpose

The one place that answers "may this request go out". It parses a mandate,
verifies its Ed25519 signature over the canonical form, and judges every
outbound request against it. Nothing in the product runs without a mandate
that verifies, and no other module is allowed to answer the scope question.

## Invariants

- **Fail closed.** A mandate that cannot be parsed, canonicalised, or verified is
  refused; an unknown signing key is refused; a request shape the code does not
  recognise is refused. There is no pass-through arm.
- **The reason list is closed.** Every deny carries a `ScopeReason` from the
  frozen contract in `types.ts` and nothing else.
- **Host matching is on label boundaries.** `*.example.com` matches
  `api.example.com` and never `api.example.com.evil.tld`, and not the apex.
- **CIDR is IPv4 only and canonical.** A selector with host bits set is refused,
  not guessed at. IPv6 is refused at parse time.
- **Paths decode to a fixpoint.** Any decoding depth that reaches a dot segment,
  a backslash or a control character is refused, and a path still encoded after
  the bounded passes is refused.
- **Order is cheapest-trust first.** Signature, revocation, window, quorum,
  host, method, port, path, scheme, and only then the rate counter — a refused
  request spends no allowance.
- **`src/scope/types.ts` is frozen.** Change it by decision record, not by edit.

## Tests

`tests/scope/mandate-scope.test.ts` (45 vectors: allow/deny, suffix confusion,
CIDR boundaries, window, quorum, rate, double-encoded traversal).

## Owner

Department 3 — Verification and proof.

## Never

- Never add a `pass` or default-allow branch for a missing mandate or key.
- Never let a caller skip signature verification; a supplied verification is
  honoured only when its digest equals this mandate's digest.
- Never widen `OracleKind` or `ScopeReason` here.
