/**
 * Rewriting a finding's location against the scanned tree.
 *
 * Bandit reports the absolute path it was given. Left alone it breaks the
 * comparison against git's paths and puts an absolute URI into SARIF, which code
 * scanning refuses, so every adapter's location is normalised here.
 */

import { describe, expect, it } from 'vitest';
import { relativeFindings } from '../../src/ci/scan.js';
import type { Finding } from '../../src/orchestrator.js';

function finding(file: string, title = 'a finding'): Finding {
  return { tool: 'bandit', severity: 'high', title, description: title, message: title, file, line: 1 };
}

describe('finding locations', () => {
  it('rewrites a path under the scanned tree to a repository path', () => {
    const [rewritten] = relativeFindings([finding('/tmp/arniko-ci-abc/head/app/conf.py')], '/tmp/arniko-ci-abc/head');
    expect(rewritten?.file).toBe('app/conf.py');
  });

  it('leaves a path that is already relative alone', () => {
    const [rewritten] = relativeFindings([finding('app/conf.py')], '/tmp/tree');
    expect(rewritten?.file).toBe('app/conf.py');
  });

  it('leaves a path outside the tree absolute, rather than placing it somewhere it is not', () => {
    const [rewritten] = relativeFindings([finding('/etc/passwd')], '/tmp/tree');
    expect(rewritten?.file).toBe('/etc/passwd');
  });

  it('leaves a finding with no location alone', () => {
    const [rewritten] = relativeFindings([finding('x')].map(({ file: _file, ...rest }) => rest), '/tmp/tree');
    expect(rewritten?.file).toBeUndefined();
  });

  it('does not mutate the finding it was given', () => {
    const original = finding('/tmp/tree/app/conf.py');
    relativeFindings([original], '/tmp/tree');
    expect(original.file).toBe('/tmp/tree/app/conf.py');
  });
});
