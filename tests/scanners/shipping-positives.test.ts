/**
 * SANC-408: shipping-positive fixtures for the five rules that had no shipping
 * finding in the 249-repository corpus.
 *
 * The corpus result for `dynamic-urllib`, `non-literal-import`,
 * `insecure-websocket`, `regex-injection` and `unsafe-formatstring` was zero
 * shipping findings. Zero findings is not precision proof: it can mean the
 * rule never met a shipping positive, or that its fixture only lived under a
 * test path the scanner excludes. Each rule here carries a vulnerable file at
 * a shipping path (`src/...`), a safe twin and a negative, and the test proves
 * two things at once: the rule fires on the vulnerable file with the real
 * engine, and the path the finding lands on is not a test path, so the
 * scanner would report it as a shipping finding rather than exclude it.
 *
 * Runs where opengrep is installed; absent binary is a skip, never a pass.
 */

import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isTestPath } from '../../src/triage/testPaths.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const RULES = join(REPO, 'rules', 'first-party');
const FIXTURES = join(REPO, 'tests', 'fixtures', 'shipping-positives');

const RULES_BY_FIXTURE: Readonly<Record<string, string>> = {
  'dynamic-urllib': 'arniko.dynamic-urllib.python',
  'non-literal-import': 'arniko.non-literal-import.python',
  'insecure-websocket': 'arniko.insecure-websocket',
  'regex-injection': 'arniko.regex-injection.javascript',
  'unsafe-formatstring': 'arniko.unsafe-formatstring.javascript',
};

const KINDS = ['vulnerable', 'safe', 'negative'] as const;

function filesIn(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return statSync(path).isDirectory() ? filesIn(path) : [path];
  });
}

const hasOpengrep = ((): boolean => {
  const run = spawnSync('opengrep', ['--version'], { encoding: 'utf8' });
  return run.status === 0;
})();

describe.skipIf(!hasOpengrep)('shipping-positive fixtures for the five zero-evidence rules', () => {
  it('fires on each shipping positive and not on its safe or negative twin', () => {
    const failures: string[] = [];
    for (const [name, rule] of Object.entries(RULES_BY_FIXTURE)) {
      const root = join(FIXTURES, name);
      const tree = mkdtempSync(join(tmpdir(), `arniko-shipping-${name}-`));
      try {
        cpSync(root, tree, { recursive: true });
        const run = spawnSync(
          'opengrep',
          ['scan', '--config', RULES, '--json', '--quiet', '--disable-version-check', '--no-git-ignore', tree],
          { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
        );
        expect(run.status, run.stderr).toBe(0);
        const results = (JSON.parse(run.stdout) as { results: Array<{ check_id: string; path: string }> }).results;
        const hits = results.filter(
          (result) => result.check_id === rule || result.check_id.endsWith(`.${rule}`) || result.check_id.includes(`.${rule}.`)
        );
        for (const kind of KINDS) {
          for (const file of filesIn(join(root, kind))) {
            const rel = relative(join(root, kind), file);
            if (isTestPath(rel)) failures.push(`${name}/${kind}/${rel}: fixture path is a test path, not a shipping path`);
            const fired = hits.some((hit) => relative(tree, hit.path).startsWith(`${kind}/`));
            if (kind === 'vulnerable' && !fired) failures.push(`${name}: ${rule} did not fire on ${rel}`);
            if (kind !== 'vulnerable' && fired) failures.push(`${name}: ${rule} fired on ${kind}/${rel}`);
          }
        }
      } finally {
        rmSync(tree, { recursive: true, force: true });
      }
    }
    expect(failures).toEqual([]);
  }, 120_000);
});
