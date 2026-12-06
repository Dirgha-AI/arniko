# `src/api/` — the HTTP surface

## Purpose

The route modules the Hono application mounts: scan routes, findings reads,
dashboard aggregates, the shield routes. Every handler resolves a `Principal`
first, acts inside that principal's organisation, and audits what it did.

## Invariants

- **Identity comes from the credential, never from the request body or a
  header.** `x-user-id` is not identity; `getPrincipal(c)` after
  `requireAuth` is.
- **Every `/:id` read and write is scoped to `principal.organisationId`.** A row
  belonging to another tenant answers `404`, not `403`, so the endpoint does not
  confirm existence. `scanInTenant` in `routes.ts` is the one check.
- **Role gates come from `canScan` / `ROLES` in `src/auth/types.ts`**, not from
  inline string comparisons.
- **Every mutating route writes an audit record** with a dotted action name
  (`scan.create`, `findings.read`, `project.list`) and an outcome
  (`success` | `denied` | `error`).
- **A refused scan is `503` with `Retry-After` while draining**, and `403` when
  the role cannot scan. Neither is an empty findings list.
- **The dashboard panels never fill a gap.** The per-finding evidence panel
  (`src/api/ui.ts`) shows scanner version, SARIF rule id, CycloneDX purl, VEX
  digest and the signed indicator only when the scan record carries them, and
  says "Not recorded" otherwise. The "what was not checked" panel names each
  requested scanner as ran, missing, not run or failed, and claims nothing
  about scanners the scan never requested.
- **A pool is never created per request.** The dashboard uses the injected
  `ArnikoDb`; `dashboard-real.ts` and `db/persistence.ts` are unwired leftovers
  and are not part of the surface (see `docs/testing.md`).

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/api-identity.test.ts tests/api-scan-integration.test.ts \
  tests/observability.test.ts tests/e2e/api.test.ts tests/api/ui-panels.test.ts
```

HTTP-level: create, read back, 401 without a credential, 404 across tenants, 400
on a bad body, 503 while draining.

## Owner

Department 5 — Platform and API. Its failure mode is a second model of what a
scan said: a route that formats findings itself instead of projecting the
contract document.

## Never

- Never trust a header, a query parameter or a body field to name the tenant.
- Never answer with a findings array built ad hoc; project
  `src/contract/project.ts`.
- Never add a route without an audit action and a tenant scope.
- Never return `[]` where the scan failed or did not run.
