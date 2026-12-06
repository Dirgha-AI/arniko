/**
 * The release version has one source.
 *
 * `package.json` is what `scripts/package.sh` names the tarball from and what a
 * tag must match. The CLI, `/health` and the generated CI templates used to
 * carry their own `0.2.1`, which is how a readiness surface came to report a
 * version the tree no longer was. These tests hold the readers to the manifest
 * and fail if a stale literal comes back.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { releaseVersion } from '../../src/version/release.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const read = (path: string): string => readFileSync(join(repoRoot, path), 'utf8');
const version = (JSON.parse(read('package.json')) as { version: string }).version;

describe('the release version', () => {
  it('reads the version package.json declares', () => {
    expect(version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(releaseVersion()).toBe(version);
  });

  it('leaves no hard-coded version in the health payload or the SARIF driver', () => {
    // `2.1.0` is the SARIF spec version and is not this product's version, so
    // only a leading `0.` is a release claim here.
    expect(read('src/app.ts')).not.toMatch(/\b(?:version|typescript):\s*['"]0\.\d+\.\d+['"]/);
    expect(read('src/api/routes.ts')).not.toMatch(/\bversion:\s*['"]0\.\d+\.\d+['"]/);
  });

  it('leaves no hard-coded release version in the CI templates', () => {
    expect(read('src/ci/github-action.ts')).not.toMatch(/RELEASE_VERSION\s*=\s*['"]0\.\d+\.\d+['"]/);
  });
});
