# `src/db/` — storage

## Purpose

Persistence for scans, findings, identity and audit. Two clients exist: a raw
`pg`/`ArnikoDb` for the aggregates and a Drizzle handle for the typed tables.
`src/db/schema.sql` is the SQL a deployment applies; `drizzle/` holds the
migrations that generate it.

## Invariants

- **The migrations are the one description of the database.** `schema.sql` is
  derived: `node scripts/sync-schema-sql.mjs` rewrites it and
  `--check` fails when it is stale. `tests/db-migrations.test.ts` asserts the two
  agree, so never hand-edit `schema.sql`.
- **Startup verifies the columns the code writes.** `scripts/init-database.mjs`
  checks every required column after migrating and exits nonzero when one is
  missing, which aborts container startup instead of serving a deployment that
  cannot persist a scan.
- **A persistence failure is visible, never swallowed.** The orchestrator keeps
  the findings, marks the report `failed` with the persistence error, and the CLI
  refuses to claim success. See `src/cliOutcome.ts`.
- **Tenancy is a column, not a convention.** Every scan, finding and project
  belongs to an `organisation_id`, and every read filters on it.
- **Tests use PGlite, not a real database**, through the same query API.
- **`persistence.ts` loads on demand.** `src/orchestrator.ts` imports it with
  `import()` only when a connection string or injected client exists, so a scan
  with no database never loads the driver.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/db-migrations.test.ts tests/api-identity.test.ts \
  tests/orchestrator-postscan-db.test.ts tests/orchestrator.test.ts
```

## Owner

Department 5 — Platform and API.

## Never

- Never edit `src/db/schema.sql` by hand or edit a migration that has been
  applied; add a new numbered migration and regenerate.
- Never let a read path return rows from another organisation.
- Never drop a column the code still writes without the startup check catching
  it in the same change.
- Never treat a failed write as a successful scan.
