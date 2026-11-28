# Identity, tenancy and audit

Arniko's HTTP API has one identity model. A request either carries a bearer
token that resolves to a person acting inside one organisation, or it is
refused. There is no path in which a request is anonymous, and no header can
name a tenant.

```
Authorization: Bearer arniko_sk_…
```

`X-API-Key: arniko_sk_…` carries the same secret and is accepted for
compatibility. `X-User-Id` is ignored entirely - it is not read by any route.

## The model

| Table | What it is |
|---|---|
| `arniko_organisations` | The tenant boundary. |
| `arniko_projects` | Containers for scans inside an organisation. |
| `arniko_users` | A person, identified by email. |
| `arniko_memberships` | A person's role in an organisation. |
| `arniko_api_keys` | Bearer credentials. Only the SHA-256 digest is stored. |
| `arniko_audit_log` | Append-only, hash-chained record of API actions. |

An API key belongs to a user **and** to one organisation, with an optional
default project. That is what makes tenant resolution unambiguous: presenting
the key resolves the tenant, and nothing in the request body or headers can
change it. A person who belongs to several organisations holds one key per
organisation.

Roles, ranked:

| Role | Read scans and findings | Start scans | Manage the organisation |
|---|---|---|---|
| `owner` | yes | yes | yes |
| `admin` | yes | yes | yes |
| `member` | yes | yes | no |
| `viewer` | yes | **no** | no |

A viewer may read everything in its organisation and may not start a scan;
`POST /api/arniko/scans` answers `403` and the attempt is audited.

### Scans belong to a project

`POST /api/arniko/scans` files the scan into the project the request names
(`projectId`: an id or a slug). Failing that it uses the key's default project,
and failing that the oldest project in the organisation. A project in another organisation answers `404`,
exactly as a project that does not exist does.

### Reads answer 404 across tenants

Every read resolves the scan's organisation and compares it with the caller's.
A scan in another tenant is answered `404 Scan not found`, never `403`, so the
API cannot be used to test whether a scan exists somewhere else. The same rule
applies to `/dashboard/users/:userId/risk`: a user id that is not the caller's
answers `404`.

Local CLI scans (`arniko scan --target .`) carry no organisation. They belong to
no tenant and are not readable through the API at all.

## Issuing and revoking keys

```bash
# Create the organisation, project and user if they are missing, then print the key once
node scripts/create-api-key.mjs \
  --email salik@dirgha.ai --organisation dirgha --project platform \
  --role owner --name "Salik Shah"

node scripts/create-api-key.mjs --list
node scripts/create-api-key.mjs --revoke arniko_sk_abcd1234   # prefix, id or digest
```

Only the digest is stored, so a lost key is replaced, never recovered. A
revoked key stops authenticating on the next request; `arniko_api_keys.revoked_at`
is checked on every lookup.

## What happens when no key is configured

The behaviour depends on `NODE_ENV`, and the process always says which mode it
is in on the first line of its log.

**`NODE_ENV=production`** - the server refuses to start. There is no anonymous
production mode:

```
[auth] refusing to start: NODE_ENV=production and no API key is configured.
```

A credential means at least one of: a key in `arniko_api_keys` (requires
`ARNIKO_DATABASE_URL`), or a non-empty `ARNIKO_API_KEYS`.

**Anything else** - the server starts in development mode and accepts the
documented development token:

```
[auth] DEVELOPMENT MODE: no API key is configured, so the documented development
token 'arniko-dev-insecure-token' is accepted as owner of the 'development'
organisation. Set ARNIKO_API_KEYS or seed arniko_api_keys before exposing this
server.
```

Set `ARNIKO_DEV_API_KEY` to replace that token with one of your own. The
development token is refused as soon as any real key is configured, and always
refused when `NODE_ENV=production`.

**`ARNIKO_API_KEYS` in any mode** - the comma-separated allowlist is still
honoured for single-tenant deployments. The values are hashed in memory at
boot, compared in constant time, and every request acts as `owner` of the
built-in `development` organisation. The server says so at boot and recommends
seeding `arniko_api_keys` instead.

## Audit log

Every authenticated action that changes or exposes data appends exactly one row
to `arniko_audit_log`: `scan.create`, `findings.read` (both JSON and SARIF) and
`finding.resolve`. Rows record the actor, the key, the organisation, the
project, the outcome, the request's IP and user agent, and the details of the
action (target, tools, finding count, format).

`previous_hash` / `current_hash` are the SHA-256 chain computed by
`src/integrations/siem.ts`. Each row names the hash of the row written immediately
before it. The process resumes the chain from the newest row on start rather than
starting a fresh one. The database enforces the rest: a
trigger rejects `UPDATE` and `DELETE` on the table.

```sql
SELECT sequence, occurred_at, action, outcome, actor_user_id, project_id, details
  FROM arniko_audit_log
 ORDER BY sequence DESC
 LIMIT 20;
```

With no database configured, events are chained in memory and not persisted;
the server warns once when that happens.

## Migrations

The migrations in `drizzle/` are the one description of the database.
`src/db/schema.sql` is generated from them:

```bash
pnpm db:generate                        # after changing src/db/schema.ts
node scripts/sync-schema-sql.mjs        # regenerate src/db/schema.sql
node scripts/sync-schema-sql.mjs --check
```

The container runs `node scripts/init-database.mjs` before the server. It applies
every pending migration through drizzle's migrator and records them in
`drizzle.__drizzle_migrations`. It then verifies that the tables carry every column
this build queries, including the tenancy columns and the append-only trigger. A missing column exits non-zero so the container aborts instead of
serving a database it cannot use.

The baseline migration is written idempotently: `CREATE TABLE IF NOT EXISTS`,
`ADD COLUMN IF NOT EXISTS`, and foreign keys guarded by `duplicate_object`. An
existing deployment bootstrapped from the old hand-installed `schema.sql` adopts
the migration log on its first run without a reset. A local
`docker run` with `ARNIKO_DATABASE_URL` pointing at such a database is the safe
way to rehearse an upgrade.

## Migrating a caller from the unauthenticated API

Before this change `x-user-id` named the tenant, three endpoints skipped it
entirely, and `ARNIKO_API_KEYS` was compared with `Array.includes`.

1. Create the organisations, projects and keys you need:
   `node scripts/create-api-key.mjs --email … --organisation … --project …`.
2. Send `Authorization: Bearer <key>` on every `/api/*` request and delete
   `x-user-id` from the client.
3. Pass `projectId` on `POST /api/arniko/scans` if the key has no default
   project; it is returned in the response as `projectId`.
4. Expect `404` for scans that are not in the key's organisation - that is
   deliberate, and replaces the previous behaviour of returning another
   tenant's findings.
5. Read `arniko_scans.organisation_id` / `project_id` instead of `user_id` for
   tenant-scoped queries. `user_id` now holds the acting person's id.
