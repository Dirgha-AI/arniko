---
title: Identity and access
sidebar_position: 2
---

# Identity and access

The HTTP API has one identity model. A request carries a bearer token that
resolves to a person acting inside one organisation, or it is refused. No header
can name a tenant.

```http
Authorization: Bearer arniko_sk_…
```

`X-API-Key` carries the same secret and is accepted for compatibility. `X-User-Id`
is ignored entirely.

<div className="limits">

**No single sign-on.** A credential is an API key issued by this deployment.
There is no SAML, OIDC or SCIM, no session cookie and no browser login. A person
who needs access is given a key.

</div>

## The model

| Table | What it holds |
|---|---|
| `arniko_organisations` | The tenant boundary |
| `arniko_projects` | Containers for scans inside an organisation |
| `arniko_users` | A person, identified by email |
| `arniko_memberships` | A person's role in an organisation |
| `arniko_api_keys` | Bearer credentials, stored as SHA-256 digests |
| `arniko_audit_log` | Append-only, hash-chained record of API actions |

A key belongs to a user **and** to one organisation, with an optional default
project. Presenting the key resolves the tenant, and nothing in the request body
or headers can change that. A person in two organisations holds two keys.

## Roles

| Role | Read | Start a scan | Manage the organisation |
|---|---|---|---|
| `owner` | Yes | Yes | Yes |
| `admin` | Yes | Yes | Yes |
| `member` | Yes | Yes | No |
| `viewer` | Yes | No | No |

A viewer that posts a scan is answered 403, and the attempt is written to the
audit log.

## Tenancy boundaries

A scan belongs to the project the request names, else the key's default project,
else the oldest project in the organisation.

Every read resolves the scan's organisation and compares it with the caller's. A
scan in another organisation is answered `404`, never `403`, so the API cannot be
used to test whether a scan exists somewhere else. The same rule covers a project
named in a request body and the per-user dashboard route.

A local CLI scan carries no organisation. It belongs to no tenant and is not
readable through the API at all.

## Two ways a deployment gets credentials

**Keys in the database.** `scripts/create-api-key.mjs` creates the organisation,
project and user when they are missing, then prints the key once. Only the digest
is stored, so a lost key is replaced rather than recovered.

```bash
node scripts/create-api-key.mjs \
  --email you@example.com --organisation acme --project platform \
  --role owner --name "Your Name"
```

**Keys in the environment.** `ARNIKO_API_KEYS` is a comma-separated allowlist,
hashed at boot. Every key in it acts as the owner of the built-in `development`
organisation, which is the single-tenant shape: one organisation, no project
management, every request in one place.

Startup refuses a key shorter than 16 characters, naming it. Such a key could
never authenticate, and booting with it would mean announcing that auth is on
while answering 401 to that key for as long as the process runs.

## The development token

With no database and no allowlist, a build outside production accepts one
credential: `arniko-dev-insecure-token`. It is refused whenever `NODE_ENV` is
`production`. `ARNIKO_DEV_API_KEY` replaces it, and production ignores that
variable too.

## The audit log

Every action that changes state, and every read of findings, is appended to
`arniko_audit_log`. Rows are hash-chained, so removing one breaks the chain.

The log records who acted, in which organisation and project, on which scan, and
from what address and user agent. The file `docs/identity.md` in the repository
documents the row shape and the query that walks the chain.
