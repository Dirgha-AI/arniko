/**
 * The coverage page against the pack.
 *
 * `docs/iac-coverage.md` is the page a buyer reads before trusting a number, and
 * its tables are generated only when somebody remembers to run the script. This
 * test is the remembering: it runs the same generator in check mode, so a check
 * added without regenerating the page fails the suite.
 */

import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadChecks } from '../../src/iac/checks.js';
import { iacPackDirectory } from '../../src/iac/index.js';

const SCRIPT = fileURLToPath(new URL('../../scripts/iac-coverage.mjs', import.meta.url));

describe('docs/iac-coverage.md', () => {
  it('states the pack the pack actually ships', () => {
    let output = '';
    try {
      output = execFileSync(process.execPath, [SCRIPT, '--check'], { encoding: 'utf8' });
    } catch (error) {
      const failure = error as { stderr?: string; stdout?: string };
      expect(failure.stderr ?? failure.stdout ?? 'the coverage check failed').not.toContain('is stale');
      throw error;
    }
    expect(output).toContain(`${loadChecks(iacPackDirectory()).checks.length}-check pack`);
  });
});
