/**
 * Pinning: a tag ref must fail, a commit SHA must pass, and a wildcard
 * dependency must fail with or without a lockfile.
 */

import { describe, expect, it } from 'vitest';
import { checkManifestPins, checkWorkflowPins, scanActionRefs } from '../../src/supplychain/index.js';

const SHA = '11d5960a326750d5838078e36cf38b85af677262';

function workflow(uses: string[]): string {
  return `name: CI\non: [pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n${uses.map((value) => `      - uses: ${value}`).join('\n')}\n`;
}

describe('workflow action pins', () => {
  it('passes a commit SHA and fails a tag or branch', () => {
    expect(checkWorkflowPins([{ path: '.github/workflows/ci.yml', text: workflow([`actions/checkout@${SHA} # v4`]) }]).ok).toBe(true);

    for (const ref of ['actions/checkout@v4', 'actions/checkout@main', 'actions/checkout']) {
      const report = checkWorkflowPins([{ path: '.github/workflows/ci.yml', text: workflow([ref]) }]);
      expect(report.ok).toBe(false);
      expect(report.findings[0]?.rule).toBe('pins/action-tag-ref');
    }
  });

  it('names the file and line of the unpinned action', () => {
    const report = checkWorkflowPins([{ path: '.github/workflows/ci.yml', text: workflow(['actions/checkout@v4']) }]);
    expect(report.findings[0]).toMatchObject({ file: '.github/workflows/ci.yml', line: 9 });
  });

  it('requires a digest for a docker:// action and skips a local action', () => {
    expect(checkWorkflowPins([{ path: 'w.yml', text: workflow(['docker://alpine:3.19']) }]).ok).toBe(false);
    expect(checkWorkflowPins([{ path: 'w.yml', text: workflow([`docker://alpine@sha256:${'a'.repeat(64)}`]) }]).ok).toBe(true);
    expect(checkWorkflowPins([{ path: 'w.yml', text: workflow(['./.github/actions/local']) }]).ok).toBe(true);
  });

  it('reads owner/repo/subdir@ref as one action', () => {
    const refs = scanActionRefs('w.yml', `      - uses: owner/repo/sub@${SHA}\n`);
    expect(refs).toHaveLength(1);
    expect(refs[0]).toMatchObject({ repository: 'owner/repo/sub', ref: SHA });
  });
});

describe('dependency pins', () => {
  it('fails a wildcard, latest, or an unpinned git spec', () => {
    for (const spec of ['*', 'latest', 'git+https://example.invalid/pkg.git']) {
      const report = checkManifestPins({ packageJson: JSON.stringify({ dependencies: { pkg: spec } }), lockfiles: ['pnpm-lock.yaml'] });
      expect(report.ok).toBe(false);
    }
  });

  it('allows a range only when a lockfile pins it', () => {
    const packageJson = JSON.stringify({ dependencies: { pkg: '^1.2.3' } });
    expect(checkManifestPins({ packageJson, lockfiles: [] }).ok).toBe(false);
    expect(checkManifestPins({ packageJson, lockfiles: ['pnpm-lock.yaml'] }).ok).toBe(true);
  });

  it('fails a cargo git dependency without a rev and passes a 40-character one', () => {
    const unpinned = '[dependencies]\nthing = { git = "https://example.invalid/thing" }\n';
    const pinned = `[dependencies]\nthing = { git = "https://example.invalid/thing", rev = "${SHA}" }\n`;
    const lockfiles = ['Cargo.lock'];
    expect(checkManifestPins({ cargoToml: unpinned, lockfiles }).ok).toBe(false);
    expect(checkManifestPins({ cargoToml: pinned, lockfiles }).ok).toBe(true);
    expect(checkManifestPins({ cargoToml: '[dependencies]\nthing = "*"\n', lockfiles }).ok).toBe(false);
  });

  it('reports a docker tag as a warning, not an error', () => {
    const report = checkManifestPins({ dockerfiles: [{ path: 'Dockerfile', text: 'FROM node:22-alpine\n' }] });
    expect(report.ok).toBe(true);
    expect(report.findings[0]).toMatchObject({ rule: 'pins/docker-tag', severity: 'warning' });
  });
});
