import { describe, expect, it } from 'vitest';
import {
  baselineInvocation,
  discoveryInvocation,
  explicitTreeInvocation,
} from '../../src/cli/ciBaseline.js';
import { BaselineError } from '../../src/ci/baseline.js';
import { CiUsageError } from '../../src/ci/types.js';

const commit = (c: string) => c.repeat(40);
const ids = { fork: commit('a'), base: commit('b'), head: commit('c'), old: commit('d') };
const git = (...args: string[]) => {
  if (args[0] === 'show-ref') throw Object.assign(new Error('no remote'), { status: 1 });
  const rev = args[2];
  if (args[0] === 'rev-parse' && rev === 'main^{commit}') return ids.base;
  if (args[0] === 'rev-parse' && rev === 'feature^{commit}') return ids.head;
  if (args[0] === 'rev-parse' && rev === 'old^{commit}') return ids.old;
  if (args[0] === 'merge-base' && args[1] === '--all') return ids.fork;
  if (args[0] === 'merge-base' && args[1] === '--is-ancestor') return '';
  throw new Error(`unexpected Git operation: ${args.join(' ')}`);
};
const args = {
  base: null as string | null, head: 'feature',
  baselineRef: null as string | null, baselineCommit: null as string | null,
  noBaselineCommit: false,
};
const invoke = (options: Partial<typeof args> = {}, environment: NodeJS.ProcessEnv = {}) =>
  baselineInvocation({ ...args, ...options }, '/repo', false, { environment, runner: git });


describe('native baseline triggers', () => {
  it('resolves a baseline ref against the actual head and retains its provenance', () => {
    expect(invoke({ baselineRef: 'main' })).toEqual({
      sides: { base: ids.fork, head: ids.head },
      baseline: {
        kind: 'comparison', base: ids.fork, head: ids.head,
        mode: 'auto', source: 'ref-flag', sourceRef: 'main', baseRevision: ids.base,
      },
      label: expect.stringContaining(ids.fork), discovery: false,
    });
  });

  it('resolves an exact commit and native environment precedence', () => {
    expect(invoke({}, { ARNIKO_BASELINE_COMMIT: 'old' })).toMatchObject({
      sides: { base: ids.old, head: ids.head },
      baseline: { mode: 'explicit', source: 'environment' },
    });
    expect(invoke({ baselineRef: 'main' }, { ARNIKO_BASELINE_COMMIT: 'old' })).toMatchObject({
      sides: { base: ids.fork, head: ids.head },
      baseline: { mode: 'auto', sourceRef: 'main', baseRevision: ids.base },
    });
    expect(invoke({ baselineCommit: 'auto' }, { GITHUB_BASE_REF: 'main', GITHUB_EVENT_NAME: 'pull_request' }))
      .toMatchObject({ baseline: { mode: 'auto', sourceRef: 'main' } });
  });

  it('uses PR base only when the corresponding CI event establishes it', () => {
    expect(invoke({}, { GITHUB_EVENT_NAME: 'pull_request', GITHUB_BASE_REF: 'main' })).toMatchObject({
      baseline: { mode: 'auto', source: 'pull-request', sourceRef: 'main', baseRevision: ids.base },
    });
    expect(invoke({}, { GITHUB_EVENT_NAME: 'pull_request_target', GITHUB_BASE_REF: 'main' })).toMatchObject({
      baseline: { mode: 'auto', source: 'pull-request', sourceRef: 'main', baseRevision: ids.base },
    });
    expect(invoke({}, { SEMGREP_BASELINE_COMMIT: 'old' })).toMatchObject({
      baseline: { mode: 'explicit', source: 'environment' }, discovery: false,
    });
    expect(discoveryInvocation('/repo', 'feature')).toMatchObject({ discovery: true, baseline: null });
  });

  it('requires an explicit opt-in or a named PR base, never an implicit head-only run', () => {
    expect(() => invoke({}, { CI: 'true', GITHUB_ACTIONS: 'true' })).toThrow(CiUsageError);
    expect(() => baselineInvocation({ ...args }, '/repo', true, {
      environment: { CI: 'true', GITHUB_ACTIONS: 'true' }, runner: git,
    })).toThrow(CiUsageError);
  });

  it('preserves explicit directory comparisons and rejects both forms together', () => {
    expect(explicitTreeInvocation({ ...args, base: './old', head: './new' })).toEqual({
      sides: { base: './old', head: './new' }, baseline: null,
      label: './old and ./new', discovery: false,
    });
    expect(() => explicitTreeInvocation(args)).toThrow(CiUsageError);
    expect(() => invoke({ baselineRef: 'main', baselineCommit: 'old' })).toThrow(CiUsageError);
  });

  it('does not suppress contradictory baseline flags into head-only discovery', () => {
    expect(() => baselineInvocation(
      { ...args, baselineRef: 'HEAD', noBaselineCommit: true }, '/repo', true, { runner: git },
    )).toThrow(CiUsageError);
    expect(() => baselineInvocation(
      { ...args, noBaselineCommit: true, baselineCommit: 'HEAD' }, '/repo', true, { runner: git },
    )).toThrow(CiUsageError);
  });

  it('fails closed on unresolved comparison and opts out without requiring a base ref', () => {
    expect(() => invoke({}, { ARNIKO_BASELINE_COMMIT: 'not-available' })).toThrow(BaselineError);
    expect(baselineInvocation({ ...args, noBaselineCommit: true }, '/repo', false)).toMatchObject({
      discovery: true, sides: { base: 'feature', head: 'feature' },
    });
    expect(baselineInvocation({ ...args }, '/repo', true, { environment: { ARNIKO_BASELINE_COMMIT: 'not-available' } }))
      .toMatchObject({ discovery: true, baseline: { kind: 'head-only', reason: 'disabled', error: expect.any(String) } });
  });
});
