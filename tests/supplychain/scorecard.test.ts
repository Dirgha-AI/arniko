/**
 * The local scorecard: the repository clears its own gate, an unprepared tree
 * does not, and each check can fail on its own.
 */

import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { diskFiles, memoryFiles, runScorecard, SCORECARD_MAX, SCORECARD_THRESHOLD, scorecardGate, type ScorecardReport } from '../../src/supplychain/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const SHA = '11d5960a326750d5838078e36cf38b85af677262';

function check(report: ScorecardReport, id: string) {
  const found = report.checks.find((entry) => entry.id === id);
  if (!found) throw new Error(`no check ${id}`);
  return found;
}

const goodWorkflow = `name: CI
on:
  pull_request:
permissions:
  contents: read
concurrency:
  group: ci
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@${SHA} # v4
      - run: pnpm test
`;

describe('local scorecard', () => {
  it('scores this repository at or above the gate', async () => {
    const report = await runScorecard(diskFiles(repoRoot));
    expect(report.max).toBe(SCORECARD_MAX);
    expect(report.threshold).toBe(SCORECARD_THRESHOLD);
    expect(report.score).toBeGreaterThanOrEqual(SCORECARD_THRESHOLD);
    expect(report.passed).toBe(true);
    expect(scorecardGate(report)).toBe(true);
    expect(report.checks.map((entry) => entry.id)).toEqual([
      'binary-artifacts',
      'branch-protection-hints',
      'pinned-dependencies',
      'signed-releases',
      'security-policy',
      'token-permissions',
      'dangerous-workflow',
      'dependency-update-tool',
      'sbom',
      'ci-tests',
    ]);
  });

  it('scores an unprepared tree below the gate', async () => {
    const report = await runScorecard(
      memoryFiles({
        '.github/workflows/ci.yml': 'name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n',
      }),
    );
    expect(report.score).toBeLessThan(SCORECARD_THRESHOLD);
    expect(report.passed).toBe(false);
    expect(scorecardGate(report)).toBe(false);
  });

  it('fails the dangerous-workflow check on untrusted interpolation', async () => {
    const report = await runScorecard(
      memoryFiles({
        '.github/workflows/ci.yml': goodWorkflow.replace('on:\n  pull_request:', 'on:\n  pull_request_target:').replace('      - run: pnpm test', '      - run: echo "${{ github.event.pull_request.title }}"'),
      }),
    );
    expect(check(report, 'dangerous-workflow').passed).toBe(false);
    expect(check(report, 'dangerous-workflow').detail).toMatch(/pull_request_target|interpolated/);
  });

  it('fails the token-permissions check when a workflow declares none', async () => {
    const report = await runScorecard(
      memoryFiles({
        '.github/workflows/ci.yml': goodWorkflow.replace('permissions:\n  contents: read\n', ''),
      }),
    );
    expect(check(report, 'token-permissions').passed).toBe(false);
  });

  it('fails the binary check on an unreviewed binary and passes the allowlisted one', async () => {
    const bad = await runScorecard(memoryFiles({ 'tool.exe': 'MZ', 'src/a.ts': '' }));
    expect(check(bad, 'binary-artifacts').passed).toBe(false);
    expect(check(bad, 'binary-artifacts').detail).toContain('tool.exe');

    const allowed = await runScorecard(memoryFiles({ 'wasm/lokahi_gate.wasm': 'wasm' }));
    expect(check(allowed, 'binary-artifacts').passed).toBe(true);
  });

  it('fails the pinned-dependencies check on a tag ref', async () => {
    const report = await runScorecard(
      memoryFiles({
        '.github/workflows/ci.yml': goodWorkflow.replace(`actions/checkout@${SHA}`, 'actions/checkout@v4'),
        'pnpm-lock.yaml': 'lockfileVersion: 9',
        'package.json': JSON.stringify({ version: '0.0.0', dependencies: { pkg: '1.0.0' } }),
      }),
    );
    expect(check(report, 'pinned-dependencies').passed).toBe(false);
  });

  it('fails the security-policy and ci-tests checks when the evidence is absent', async () => {
    const report = await runScorecard(memoryFiles({ 'README.md': '# nothing here' }));
    expect(check(report, 'security-policy').passed).toBe(false);
    expect(check(report, 'ci-tests').passed).toBe(false);
    expect(report.score).toBe(2); // binary-artifacts and dangerous-workflow pass in an empty tree
  });
});
