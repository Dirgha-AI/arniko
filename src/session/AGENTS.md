# `src/session/` - identities, roles, tenants and attributable replay

## Purpose

The session matrix gives verification more than one identity to compare: at
least two users, two roles and two tenants, each with a credential that can be
applied to a request. It replays one request per actor and records an
attributable transcript with no raw credential in it, so a cross-tenant or
cross-role observation can be reported honestly.

## Invariants

- **The role set is closed.** Roles are `viewer`, `member` and `admin`; an
  unknown role or action is refused, never defaulted.
- **Tenant isolation is absolute.** `SessionMatrix.can` returns false whenever
  the principal's tenant differs from the resource tenant, for every role
  including `admin`.
- **A matrix must be able to compare.** Construction refuses fewer than two
  users, two roles or two tenants, duplicate ids, and an empty credential.
- **Credentials are applied, never stored.** `Actor.applyTo` returns a new
  header map; `Actor.redactedHeaders` replaces the credential value with
  `[redacted]`. A replay transcript carries no raw credential in headers.
- **Transcripts are attributable.** Every `ActorTranscript` names its
  `actorId` and carries an `evidenceRef` naming that actor.
- **Digest equality is a signal, not proof.** `sameResource` is true when two
  different actors received the same response body digest; that is the BOLA
  signal and requires ownership and differential evidence before promotion.
- **A failed send is not a transcript.** If `send` throws, `multiActorReplay`
  propagates the error rather than inventing a response.

## Tests

`tests/session/session.test.ts` — tenant isolation, role checks, credential
injection and redaction, one send per actor with attribution, `sameResource`
true and false cases, and no raw secret in any returned transcript.

## Owner

Department 3 — Verification and proof.

## Never

- Never let a principal act on another tenant's resource, whatever its role.
- Never write a raw credential value into a header map returned as redacted or
  into a replay transcript.
- Never treat `sameResource` alone as proof of a broken access control.
