# `src/auth/` — credentials, principals, tenancy

## Purpose

Turn a bearer token into a `Principal` — who you are, which organisation you act
in, and what role you hold — and nothing in the request can change that answer.
Also the identity store: users, organisations, memberships, API keys.

## Invariants

- **A key is stored as a SHA-256 digest, never in clear.** `arniko_sk_` is the
  prefix so a leaked key is recognisable; the token itself is returned once at
  issuance.
- **Comparison is constant-time** (`timingSafeEqual` on digests). Do not compare
  tokens with `===`.
- **`NODE_ENV=production` refuses to start without a credential source.** A
  database key store that cannot be read, or no configured key, aborts startup
  rather than serving an unauthenticated deployment.
- **The development key is refused in production.** `DEFAULT_DEVELOPMENT_KEY` is
  the only credential that exists without configuration and only outside
  production.
- **A minimum length of 16 is enforced before hashing**, so a truncated secret
  cannot become a valid key.
- **One principal, one organisation, one role.** `ROLES` is `owner`, `admin`,
  `member`, `viewer`; `canScan` is the only role predicate that matters for the
  scan routes.
- **The auth mode is reported at boot** (`database`, `database+env-allowlist`,
  `env-allowlist`, `development-key`, `unconfigured`) so an operator can see what
  the process believes.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/api-identity.test.ts tests/api-scan-integration.test.ts
```

Both drive real HTTP against the Hono app on PGlite: issuance, hashing, 401
without a credential, cross-tenant 404, role refusal, and the startup refusal of
a short key.

## Owner

Department 5 — Platform and API owns the implementation today. Department 8 —
Enterprise readiness owns SSO, SCIM and the RBAC model that extends it.

## Never

- Never log a token, a digest or an `Authorization` header.
- Never accept a token shorter than the minimum, or a key whose format is not one
  Arniko issues, as a valid principal.
- Never resolve a principal from a claim in the body, a query parameter or a
  non-authentication header.
- Never add a role without updating `ROLES`, `canScan`, the audit vocabulary and
  `docs/identity.md`.
