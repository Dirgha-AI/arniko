/**
 * Packagist (Composer): `composer.lock`.
 *
 * The lockfile states every resolved package and its version, and separates
 * `packages-dev` from the runtime set. The parsing lives in the SBOM reader
 * (`src/compliance/sbom/others.ts`) and is shared with it.
 */

import { readdir } from 'node:fs/promises';
import { resolveComposer } from '../../compliance/sbom/others.js';
import type { AdapterOutput } from '../types.js';
import { fromSbomResult } from './sbom.js';

export async function readPackagist(root: string): Promise<AdapterOutput> {
  const present = new Set(
    (await readdir(root, { withFileTypes: true }).catch(() => []))
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name),
  );
  const result = await resolveComposer(root, present);
  return fromSbomResult('Packagist', result, 'no composer.lock in the scanned directory');
}
