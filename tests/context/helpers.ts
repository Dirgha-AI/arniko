/**
 * Reading a fixture directory as the parsers see it: every file in it, with the
 * path relative to that directory, exactly as `discover()` reports paths.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const FIXTURES = fileURLToPath(new URL('../fixtures/context', import.meta.url));

export function fixtureFiles(directory: string): Array<{ manifest: string; text: string }> {
  return readdirSync(join(FIXTURES, directory), { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => ({
      manifest: entry.name,
      text: readFileSync(join(FIXTURES, directory, entry.name), 'utf8'),
    }))
    .sort((left, right) => left.manifest.localeCompare(right.manifest));
}

export function fixtureDirectory(directory: string): string {
  return join(FIXTURES, directory);
}
