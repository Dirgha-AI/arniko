/**
 * The migrations are the description of the database, and `src/db/schema.sql`
 * is generated from them. These tests apply the migration files to a real
 * Postgres (PGlite) and fail if the generated schema has drifted, so neither
 * case can rot quietly.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';

const migrationsDir = fileURLToPath(new URL('../drizzle/', import.meta.url));
const schemaSqlPath = fileURLToPath(new URL('../src/db/schema.sql', import.meta.url));

const migrationFiles = readdirSync(migrationsDir)
  .filter((name) => /^\d+_.*\.sql$/.test(name))
  .sort();

const migrationSql = migrationFiles
  .map((name) => readFileSync(`${migrationsDir}${name}`, 'utf8'))
  .map((sql) => sql.split('--> statement-breakpoint').join('\n'))
  .join('\n\n');

const REQUIRED = {
  arniko_organisations: ['id', 'slug', 'name'],
  arniko_projects: ['id', 'organisation_id', 'slug', 'name'],
  arniko_users: ['id', 'email'],
  arniko_memberships: ['organisation_id', 'user_id', 'role'],
  arniko_api_keys: ['id', 'user_id', 'organisation_id', 'project_id', 'key_hash', 'revoked_at'],
  arniko_audit_log: [
    'id',
    'sequence',
    'action',
    'resource_type',
    'outcome',
    'organisation_id',
    'project_id',
    'previous_hash',
    'current_hash',
  ],
  arniko_scans: ['id', 'user_id', 'organisation_id', 'project_id', 'status', 'tools'],
  arniko_findings: ['id', 'scan_id', 'severity'],
  arniko_shield_events: ['id', 'user_id', 'event_type'],
};

describe('database migrations', () => {
  it('applies to an empty database', async () => {
    const client = new PGlite();
    await client.exec(migrationSql);

    for (const [table, columns] of Object.entries(REQUIRED)) {
      const { rows } = await client.query<{ column_name: string }>(
        'SELECT column_name FROM information_schema.columns WHERE table_name = $1',
        [table]
      );
      const present = new Set(rows.map((row) => row.column_name));
      expect(present.size, `${table} should exist`).toBeGreaterThan(0);
      for (const column of columns) {
        expect(present.has(column), `${table}.${column} should exist`).toBe(true);
      }
    }
    await client.close();
  });

  it('is safe to apply twice (an existing deployment adopts the log)', async () => {
    const client = new PGlite();
    await client.exec(migrationSql);
    await client.exec(migrationSql);
    await client.close();
  });

  it('keeps src/db/schema.sql in step with the migrations', () => {
    const schemaSql = readFileSync(schemaSqlPath, 'utf8');
    for (const name of migrationFiles) {
      const statements = readFileSync(`${migrationsDir}${name}`, 'utf8')
        .split('--> statement-breakpoint')
        .map((statement) => statement.trim())
        .filter((statement) => statement.length > 0)
        .map((statement) => statement.replace(/;\s*$/, ''));
      for (const statement of statements) {
        expect(
          schemaSql.includes(statement),
          `src/db/schema.sql is missing a statement from ${name}: ${statement.slice(0, 60)}…`
        ).toBe(true);
      }
    }
  });
});
