# 0038. Scope judges the route; a query payload is data

- **Status:** Accepted
- **Date:** 2026-12-19
- **Governs:** `src/scope/`, `src/oracle/`
- **Decision owner:** Department 3 - Verification and proof

## Context

`isUnsafeRequestPath` used to run its decode-to-fixpoint dot-segment check over the whole request-target, query string included. A penetration probe legitimately puts traversal, injection or HTML in `?name=..%2f..`; refusing it meant the scope predicate blocked the very attacks the product exists to send. The first dry run hit this on the path-traversal seed: `scope denied: path-not-permitted`.

## Decision

Scope judges the **route** (pathname) and treats the query string as data. Control characters are still refused anywhere in the request-target, because they are how a path smuggles a new header or request line. A dot segment, backslash or still-encoded sequence in the pathname is refused at any decoding depth; inside the query it is not.

## Consequences

- A traversal payload in `?name=` is allowed; `/api/..%2f..` as a route is denied.
- The target server remains responsible for not writing query data to the filesystem. Scope's job is authorisation of the endpoint, not input validation of the payload.
- Tests: two vectors in `tests/scope/mandate-scope.test.ts` pin both sides.
