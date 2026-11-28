/**
 * Test helpers for the dependency suite.
 *
 * `buildFixtureDatabase` exists because a build from local files dates its
 * records from the archive's own modification time, by design — an operator
 * copying in a year-old mirror must not get a database that reads as fresh. Tests
 * that need to control the age of the data therefore pin the read date after the
 * build, which is test setup on stored rows, not a change to any derivation.
 */

import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { updateAdvisoryDatabase } from '../../src/dependencies/database/update.js';
import { ECOSYSTEMS, type Ecosystem } from '../../src/dependencies/ecosystems.js';

export const OSV_FIXTURES = fileURLToPath(new URL('../fixtures/dependencies/osv', import.meta.url));

export interface FixtureBuildOptions {
  output: string;
  /** Sets every source row's read date, so age-dependent behaviour is testable. */
  readAt: string;
  ecosystems?: readonly Ecosystem[];
}

export async function buildFixtureDatabase(options: FixtureBuildOptions): Promise<string> {
  const ecosystems = options.ecosystems ?? ECOSYSTEMS;
  await updateAdvisoryDatabase({
    output: options.output,
    fromPaths: Object.fromEntries(ecosystems.map((ecosystem) => [ecosystem, join(OSV_FIXTURES, ecosystem)])),
  });
  pinReadDate(options.output, options.readAt);
  return options.output;
}

export function pinReadDate(database: string, readAt: string): void {
  const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as {
    DatabaseSync: new (path: string) => {
      prepare(sql: string): { run(...args: unknown[]): unknown };
      close(): void;
    };
  };
  const handle = new DatabaseSync(database);
  try {
    handle.prepare('UPDATE source SET read_at = ?').run(readAt);
  } finally {
    handle.close();
  }
}
