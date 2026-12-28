/**
 * Maven: `pom.xml` and `gradle.lockfile`.
 *
 * A `pom.xml` states the project's direct dependencies and their versions; a
 * `gradle.lockfile` states resolved coordinates. The parsing, property
 * substitution and unresolved-version accounting live in the SBOM reader
 * (`src/compliance/sbom/java.ts`) and are shared with it.
 */

import { readdir } from 'node:fs/promises';
import { resolveJava } from '../../compliance/sbom/java.js';
import type { AdapterOutput } from '../types.js';
import { fromSbomResult } from './sbom.js';

export async function readMaven(root: string): Promise<AdapterOutput> {
  const present = new Set(
    (await readdir(root, { withFileTypes: true }).catch(() => []))
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name),
  );
  const result = await resolveJava({ root, present });
  return fromSbomResult('Maven', result, 'no pom.xml or gradle.lockfile in the scanned directory');
}
