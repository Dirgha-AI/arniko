/**
 * Applies the migrations in `drizzle/` to the configured Postgres database and
 * refuses to report success when the resulting tables cannot serve the code
 * that queries them.
 *
 * The migrations are the one description of the database; `src/db/schema.sql`
 * is generated from them by `scripts/sync-schema-sql.mjs`. Each migration is
 * applied once and recorded in `drizzle.__drizzle_migrations`, so running this
 * on every container start is safe and an existing deployment that was created
 * by an older hand-installed schema adopts the log on its first run (the
 * baseline is written idempotently for exactly that reason).
 *
 * After migrating, every column both clients touch is checked. A missing
 * column exits nonzero, which aborts container startup instead of leaving a
 * deployment that answers /health while every database route fails.
 *
 *   ARNIKO_DATABASE_URL=postgres://… node scripts/init-database.mjs
 */
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';

const here = dirname(fileURLToPath(import.meta.url));
const migrationsFolder = resolve(here, '../drizzle');

const connectionString = process.env.ARNIKO_DATABASE_URL || process.env.DATABASE_URL;

// Columns the application writes or reads, from src/orchestrator.ts (Drizzle),
// src/db/client.ts and src/api (raw SQL), and src/auth (Drizzle).
const REQUIRED = {
  arniko_scans: [
    'id',
    'user_id',
    'organisation_id',
    'project_id',
    'target_type',
    'target_id',
    'tools',
    'status',
    'started_at',
    'created_at',
    'updated_at',
    'duration_ms',
    'error',
    'completed_at',
    'metadata',
  ],
  arniko_findings: [
    'id',
    'scan_id',
    'tool',
    'severity',
    'title',
    'description',
    'remediation',
    'evidence',
    'location',
    'cwe',
    'owasp',
    'metadata',
    'created_at',
  ],
  arniko_organisations: ['id', 'slug', 'name', 'created_at'],
  arniko_projects: ['id', 'organisation_id', 'slug', 'name'],
  arniko_users: ['id', 'email'],
  arniko_memberships: ['id', 'organisation_id', 'user_id', 'role'],
  arniko_api_keys: [
    'id',
    'user_id',
    'organisation_id',
    'project_id',
    'key_hash',
    'key_prefix',
    'revoked_at',
    'last_used_at',
  ],
  arniko_audit_log: [
    'id',
    'sequence',
    'occurred_at',
    'actor_user_id',
    'actor_api_key_id',
    'organisation_id',
    'project_id',
    'action',
    'resource_type',
    'resource_id',
    'outcome',
    'severity',
    'details',
    'previous_hash',
    'current_hash',
  ],
  arniko_shield_events: ['id', 'user_id', 'event_type', 'severity', 'input_hash', 'reason'],
};

if (!existsSync(migrationsFolder)) {
  console.error(`Migration directory not found at ${migrationsFolder}; nothing to apply.`);
  process.exit(1);
}
if (!connectionString) {
  console.error('ARNIKO_DATABASE_URL (or DATABASE_URL) is not set.');
  process.exit(1);
}

const client = new pg.Client({ connectionString });
await client.connect();

try {
  await migrate(drizzle(client), { migrationsFolder });
  console.log('Migrations applied.');

  const missing = [];
  for (const [table, columns] of Object.entries(REQUIRED)) {
    const { rows } = await client.query(
      'SELECT column_name FROM information_schema.columns WHERE table_name = $1',
      [table]
    );
    const present = new Set(rows.map((row) => row.column_name));
    if (present.size === 0) {
      missing.push(`${table} (table missing)`);
      continue;
    }
    for (const column of columns) {
      if (!present.has(column)) missing.push(`${table}.${column}`);
    }
  }

  // The audit log is append-only; a database without the trigger would accept
  // a rewritten history.
  const { rows: triggers } = await client.query(
    "SELECT tgname FROM pg_trigger WHERE tgname = 'arniko_audit_log_append_only'"
  );
  if (triggers.length === 0) missing.push('arniko_audit_log (append-only trigger missing)');

  if (missing.length > 0) {
    console.error(
      [
        'Database schema cannot serve this build. Missing: ' + missing.join(', ') + '.',
        'The migrations in drizzle/ and src/db/schema.ts describe different tables in this build.',
        'Refusing to start rather than serve a deployment that cannot persist a scan.',
      ].join('\n')
    );
    process.exitCode = 1;
  } else {
    console.log('Database schema is up to date.');
  }
} catch (error) {
  console.error(`Database initialisation failed: ${error.message}`);
  process.exitCode = 1;
} finally {
  await client.end();
}
