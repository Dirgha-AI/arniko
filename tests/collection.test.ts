/**
 * What the suite collects.
 *
 * `include` names tests/, and every fixture tree sits inside it, so the exclude
 * list is what keeps a dependency tree a fixture installs — and a sample
 * vulnerability someone writes into a fixture — out of the run. A bare
 * 'node_modules' is a literal path rather than a pattern and matches no file, so
 * one `npm install` in a fixture added zod's own error suite and
 * smtp-address-parser's tests: hundreds of files and thousands of cases, all
 * third-party, failing the local run for a reason this repository cannot fix.
 *
 * This asks vitest what it collects instead of matching the pattern strings,
 * because the question is what the engine resolves, not what the list looks
 * like. A control collection with no excludes proves each planted file is within
 * reach of `include`, so the assertion cannot pass by being unable to see it.
 *
 * Both vitest configs are checked. `vitest.audit.config.ts` carried the same bare
 * 'node_modules' as `vitest.config.ts` did, and a pattern only one of them holds
 * is a run that collects what the other rejects.
 */

import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vitestConfig from '../vitest.config.js';
import auditConfig from '../vitest.audit.config.js';
import { FIXTURE_EXCLUDE, TEST_EXCLUDE } from '../vitest.exclude.js';

const REPO_ROOT = join(import.meta.dirname, '..');
const VITEST = join(REPO_ROOT, 'node_modules', 'vitest', 'vitest.mjs');

/** Every fixture root this repository has, and the probe planted in each. */
const FIXTURE_ROOTS = ['tests/fixtures', 'tests/e2e/fixtures', 'tests/verify/fixtures'];
const PROBE = 'collection-probe';
const PLANTED_IN_FIXTURE = FIXTURE_ROOTS.map((root) => `${root}/${PROBE}/planted.test.ts`);
const PLANTED_IN_DEPENDENCY = `tests/fixtures/${PROBE}/node_modules/planted-dep/index.test.ts`;

/** Every planted path, so a failure names the one that got through. */
const PLANTED = [...PLANTED_IN_FIXTURE, PLANTED_IN_DEPENDENCY];

const CONFIG_IN_USE = [vitestConfig, auditConfig];

function collected(configPath?: string, filter?: string): string[] {
  const args = [VITEST, 'list', '--filesOnly'];
  if (configPath !== undefined) args.push('--config', configPath);
  if (filter !== undefined) args.push(filter);
  const output = execFileSync(process.execPath, args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    // Under the suite's own 30s timeout, so a hung child reports as this test
    // failing rather than as a timeout with no name attached.
    timeout: 20_000,
  });
  return output
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/** Plants a test in every fixture root and in a dependency of one, then removes them. */
function withPlantedFiles<T>(body: (controlConfig: string, control: () => string[]) => T): T {
  const scratch = mkdtempSync(join(tmpdir(), 'arniko-collection-'));
  const controlConfig = join(scratch, 'control.config.mjs');
  // The same include with no excludes: whatever this finds, a real config has to
  // reject if it lives under a fixture tree or a node_modules directory.
  writeFileSync(
    controlConfig,
    `export default { test: { root: ${JSON.stringify(REPO_ROOT)}, include: ['tests/**/*.test.ts'], exclude: [] } };\n`,
  );

  mkdirSync(join(REPO_ROOT, 'tests', 'fixtures', PROBE, 'node_modules', 'planted-dep'), { recursive: true });
  writeFileSync(
    join(REPO_ROOT, 'tests', 'fixtures', PROBE, 'node_modules', 'planted-dep', 'index.test.ts'),
    "import { it } from 'vitest';\nit('a dependency case', () => {});\n",
  );
  for (const root of FIXTURE_ROOTS) {
    mkdirSync(join(REPO_ROOT, root, PROBE), { recursive: true });
    writeFileSync(
      join(REPO_ROOT, root, PROBE, 'planted.test.ts'),
      "import { it } from 'vitest';\nit('a fixture case', () => {});\n",
    );
  }

  try {
    return body(controlConfig, () => collected(controlConfig, `/${PROBE}/`));
  } finally {
    for (const root of FIXTURE_ROOTS) rmSync(join(REPO_ROOT, root, PROBE), { recursive: true, force: true });
    rmSync(scratch, { recursive: true, force: true });
  }
}

describe('the suite collects this repository, not the fixtures or dependencies it reads', () => {
  it('reaches every planted file when nothing is excluded, so the check cannot pass unseen', () => {
    withPlantedFiles((_controlConfig, control) => {
      const reachable = control();
      for (const planted of PLANTED) {
        expect(reachable, `${planted} is outside include as well as exclude`).toContain(planted);
      }
    });
  }, 60_000);

  for (const [index, config] of CONFIG_IN_USE.entries()) {
    const name = index === 0 ? 'vitest.config.ts' : 'vitest.audit.config.ts';

    it(`${name}: collects nothing under node_modules or a fixture tree`, () => {
      withPlantedFiles((_controlConfig, control) => {
        // The control run is what makes the empty result mean "excluded" rather
        // than "the planted files were invisible to both runs".
        expect(control().length, 'the control run cannot see the planted files').toBeGreaterThanOrEqual(
          PLANTED.length,
        );

        const actual = collected(name === 'vitest.config.ts' ? undefined : join(REPO_ROOT, name), `/${PROBE}/`);
        expect(actual, `${name} collected a planted file`).toEqual([]);
      });
    }, 60_000);

    it(`${name}: keeps the defaults and the fixture exclusion`, () => {
      expect([...(config.test?.exclude ?? [])]).toEqual([...TEST_EXCLUDE]);
      expect([...(config.test?.exclude ?? [])]).toContain(FIXTURE_EXCLUDE);
    });
  }

  it('collects this repository\'s own tests, so an empty run cannot pass for a healthy one', () => {
    const actual = collected();
    expect(actual).toContain('tests/collection.test.ts');
  }, 60_000);

  it('keeps the fixture trees on disk, because the scanners read them', () => {
    for (const root of FIXTURE_ROOTS) expect(existsSync(join(REPO_ROOT, root)), `${root} is missing`).toBe(true);
  });
});
