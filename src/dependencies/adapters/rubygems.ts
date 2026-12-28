/**
 * RubyGems: `Gemfile.lock`.
 *
 * The lockfile states every resolved gem and its version. The parsing lives in
 * the SBOM reader (`src/compliance/sbom/others.ts`) and is shared with it.
 */

import { readdir } from 'node:fs/promises';
import { resolveGem } from '../../compliance/sbom/others.js';
import type { AdapterOutput } from '../types.js';
import { fromSbomResult } from './sbom.js';

export async function readRubyGems(root: string): Promise<AdapterOutput> {
  const present = new Set(
    (await readdir(root, { withFileTypes: true }).catch(() => []))
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name),
  );
  const result = await resolveGem(root, present);
  return fromSbomResult('RubyGems', result, 'no Gemfile.lock in the scanned directory');
}
