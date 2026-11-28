#!/usr/bin/env node
/**
 * Regenerate `src/db/schema.sql` from the migration files in `drizzle/`.
 *
 * The migrations are the one description of the database. `schema.sql` stays in
 * the tree because it is what people read and what earlier deployments were
 * bootstrapped with, but it is derived: `tests/db-migrations.test.ts` fails if
 * the two disagree.
 *
 *   node scripts/sync-schema-sql.mjs          # rewrite the file
 *   node scripts/sync-schema-sql.mjs --check  # exit 1 if it is stale
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const migrationsDir = resolve(root, 'drizzle');
const schemaPath = resolve(root, 'src/db/schema.sql');

/** Every `<n>_<name>.sql` migration, in order. */
export function migrationFiles(dir = migrationsDir) {
  return readdirSync(dir)
    .filter((name) => /^\d+_.*\.sql$/.test(name))
    .sort();
}

/** The textual form of one migration: breakpoints become statement separators. */
export function renderMigration(sql) {
  return sql
    .split('--> statement-breakpoint')
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0)
    .map((statement) => statement.replace(/;\s*$/, ''))
    .join(';\n\n');
}

export function renderSchemaSql(dir = migrationsDir) {
  const parts = migrationFiles(dir).map((name) => `-- migration ${name}\n\n${renderMigration(readFileSync(join(dir, name), 'utf8'))}`);
  return [
    '-- Project Arniko - database schema',
    '--',
    '-- Generated from drizzle/ by scripts/sync-schema-sql.mjs. Do not edit by hand.',
    '-- Apply with `node scripts/init-database.mjs`, which runs the migrations and',
    '-- then verifies that the tables carry the columns this build queries.',
    '',
    parts.join('\n\n'),
    '',
  ].join('\n');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const generated = renderSchemaSql();
  if (process.argv.includes('--check')) {
    const current = existsSync(schemaPath) ? readFileSync(schemaPath, 'utf8') : '';
    if (current !== generated) {
      console.error('src/db/schema.sql is stale: run `node scripts/sync-schema-sql.mjs`.');
      process.exit(1);
    }
    console.log('src/db/schema.sql matches the migrations.');
  } else {
    writeFileSync(schemaPath, generated);
    console.log(`Wrote ${schemaPath} from ${migrationFiles().length} migration file(s).`);
  }
}
