/**
 * The shipped corpora, checked against what npm would actually put in the
 * tarball.
 *
 * `files` in package.json is a whitelist. A data directory missing from it is
 * in the checkout and not in the install, so every test that reads the corpora
 * from the checkout passes while a user gets "no graph directory". The same
 * holds for the licence: npm includes `LICEN[CS]E*` on its own, which does not
 * match `DATA-LICENCE.md`, so CC0 terms recorded there leave with nothing but
 * the package metadata.
 *
 * `npm pack --dry-run --json` is the only way to ask the question the user's
 * install answers. It reads the built tree against the same rules npm publishes
 * with.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

const CORPUS = [
  { sector: 'banking', records: 114 },
  { sector: 'energy', records: 121 },
] as const;

interface PackEntry {
  path: string;
}

function packedPaths(): string[] {
  // `--ignore-scripts` skips package.json's `prepack` (tsc). pacote's
  // directory fetcher still runs `prepare` on a directory pack, and
  // `scripts/prepare.mjs` makes that a no-op when dist/ is already built, so
  // the pack does not rewrite the dist/cli.js other suites spawn in parallel
  // (tests/packaging/prepare.test.ts pins that). The question here is what
  // `files` puts in the tarball, which neither script changes.
  const result = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`npm pack exited ${result.status}: ${result.stderr}`);
  const parsed = JSON.parse(result.stdout) as Array<{ files: PackEntry[] }>;
  const files = parsed[0]?.files;
  if (!files) throw new Error(`npm pack printed no file list: ${result.stderr}`);
  return files.map((entry) => entry.path);
}

describe('the shipped corpora', () => {
  const packed = packedPaths();

  for (const { sector, records } of CORPUS) {
    const dir = join(repoRoot, 'data', `${sector}-graph`);

    it(`ships all ${records} ${sector} records, not just the directory`, () => {
      const onDisk = readdirSync(dir).filter((name) => name.endsWith('.json'));
      expect(onDisk.length).toBe(records);
      const inTarball = packed.filter(
        (path) => path.startsWith(`data/${sector}-graph/`) && path.endsWith('.json'),
      );
      expect(inTarball.length).toBe(records);
    });
  }

  it('ships the terms the corpora are offered under', () => {
    expect(existsSync(join(repoRoot, 'DATA-LICENCE.md'))).toBe(true);
    expect(packed).toContain('DATA-LICENCE.md');
  });

  it('names every shipped corpus in the licence document', () => {
    const licence = readFileSync(join(repoRoot, 'DATA-LICENCE.md'), 'utf8');
    for (const { sector } of CORPUS) {
      expect(licence, `DATA-LICENCE.md does not mention ${sector}`).toContain(`${sector}-graph`);
    }
  });
});

/**
 * The path an install takes: the built CLI, no override in the environment.
 *
 * Every other knowledge test spawns `src/cli.ts` through tsx, so the bundle is
 * resolved from the checkout. An installed package resolves it from
 * `dist/knowledge/../../data`, and a build-layout change would pass all of them
 * and break every install. This is also the one place the environment variables
 * are absent rather than set to the empty string.
 */
describe.skipIf(!existsSync(join(repoRoot, 'dist', 'cli.js')))('the built CLI with no override', () => {
  for (const { sector, records } of CORPUS) {
    it(`answers ${sector} records from the shipped corpus`, () => {
      const env = { ...process.env };
      delete env.ARNIKO_BANKING_GRAPH;
      delete env.ARNIKO_ENERGY_GRAPH;
      const result = spawnSync(process.execPath, [join('dist', 'cli.js'), sector, 'records'], {
        cwd: repoRoot,
        encoding: 'utf8',
        env,
      });
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain(`${records} records`);
    });
  }
});
