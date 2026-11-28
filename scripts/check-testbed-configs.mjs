#!/usr/bin/env node
/**
 * Does every module the root configs import exist in this tree?
 *
 * The testbed image copies the root by name, and a config that names a module the
 * image never copied fails when something runs the suite inside the container —
 * hours after the build called the image good, and in a place where the error
 * reads as a broken suite rather than a missing file. This runs during the build
 * so the image cannot be built that way, and it names the import that is absent.
 *
 * Checked against the tree it is run in, so it is also useful on a checkout:
 *   node scripts/check-testbed-configs.mjs
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';

const root = process.argv[2] ?? process.cwd();
const isConfig = (name) => name.endsWith('.config.ts') || name === 'vitest.exclude.ts';
const configs = readdirSync(root).filter(isConfig);

if (configs.length === 0) {
  console.error(`no configs found in ${root}; this check would pass by checking nothing`);
  process.exit(1);
}

const missing = [];
for (const config of configs) {
  const source = readFileSync(join(root, config), 'utf8');
  for (const match of source.matchAll(/(?:from|import)\s+['"](\.[^'"]+)['"]/g)) {
    const specifier = match[1];
    // TypeScript writes `./x.js` for `./x.ts`, so both spellings are candidates.
    const candidates = [specifier, specifier.replace(/\.js$/, '.ts')];
    const resolved = candidates.some((candidate) => existsSync(join(dirname(join(root, config)), candidate)));
    if (!resolved) missing.push(`${config} imports ${specifier}`);
  }
}

if (missing.length > 0) {
  console.error(`the tree is missing modules its configs import:\n  ${missing.join('\n  ')}`);
  process.exit(1);
}

console.log(`every config import resolves (${configs.join(', ')}) in ${relative(process.cwd(), root) || '.'}`);
