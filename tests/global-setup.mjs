/**
 * Vitest `globalSetup`: restore the captured fixtures that live in the tree as
 * tarballs before any test file is imported.
 *
 * `tests/scanners/*.test.ts` read `tests/fixtures/output/**` at module scope, so
 * the extraction has to happen before collection, not in a `beforeAll`. The
 * work itself lives in `scripts/ensure-captured-fixtures.mjs` so the same code
 * path serves a manual `node scripts/ensure-captured-fixtures.mjs` run.
 */

import { ensureCapturedFixtures } from '../scripts/ensure-captured-fixtures.mjs';

export default function setup() {
  ensureCapturedFixtures();
}
