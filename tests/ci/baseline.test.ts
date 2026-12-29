/** Baseline selection uses real Git, never a guessed branch or an absent record. */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BaselineError,
  resolveCiBaseline,
  selectCiBaseline,
  type CiGitRunner,
} from '../../src/ci/baseline.js';

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function repository(): { root: string; git: CiGitRunner; commit(message: string, path: string, content: string): string } {
  const root = mkdtempSync(join(tmpdir(), 'arniko-ci-baseline-'));
  roots.push(root);
  const git: CiGitRunner = (...args) => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=main');
  git('config', 'user.name', 'CI fixture');
  git('config', 'user.email', 'ci@example.invalid');
  git('config', 'commit.gpgsign', 'false');
  const commit = (message: string, path: string, content: string): string => {
    writeFileSync(join(root, path), content);
    git('add', '--all');
    git('commit', '--quiet', '-m', message);
    return git('rev-parse', 'HEAD');
  };
  const fork = commit('fork', 'app.ts', 'fork\n');
  commit('base tip moved after fork', 'base.ts', 'base\n');
  git('checkout', '--quiet', '-b', 'feature', fork);
  commit('private work', 'feature.ts', 'private\n');
  return { root, git, commit };
}

function resolve(root: string, options: Parameters<typeof selectCiBaseline>[0], git: CiGitRunner) {
  const selected = selectCiBaseline(options);
  if (selected.kind === 'head-only') throw new Error('test requires a comparison');
  return resolveCiBaseline(root, selected, git);
}

describe('local CI baseline selection', () => {
  const pr = { base: 'main', event: 'pull_request' };

  it('chooses the fork point, not the evolved base tip, on a pull request', () => {
    const { root, git } = repository();
    const fork = git('rev-parse', 'feature~1');
    const baseTip = git('rev-parse', 'main');
    const resolved = resolve(root, ({ pr }), git);
    expect(resolved).toMatchObject({
      kind: 'comparison',
      base: fork,
      head: git('rev-parse', 'HEAD'),
      mode: 'auto',
      source: 'pull-request',
    });
    expect(resolved.base).not.toBe(baseTip);
    expect(resolved).toMatchObject({ sourceRef: 'main', baseRevision: baseTip });
    expect(git('merge-base', baseTip, 'HEAD')).toBe(fork);
  });

  it('prefers the command line over the environment and resolves an exact baseline', () => {
    const { root, git } = repository();
    const base = git('rev-parse', 'feature~1');
    const resolved = resolve(root,
      ({ baselineCommit: base, environment: { ARNIKO_BASELINE_COMMIT: 'main' }, pr }),
      git,
    );
    expect(resolved).toMatchObject({ kind: 'comparison', base, mode: 'explicit', source: 'flag' });
  });

  it('uses the environment before the PR default and supports an explicit opt-out', () => {
    expect(selectCiBaseline({ environment: { ARNIKO_BASELINE_COMMIT: 'main' }, pr })).toEqual({
      kind: 'comparison', revision: 'main', head: 'HEAD', mode: 'explicit', source: 'environment',
    });
    expect(selectCiBaseline({ pr, noBaselineCommit: true })).toEqual({
      kind: 'head-only', head: 'HEAD', reason: 'disabled',
    });
    expect(selectCiBaseline({})).toEqual({ kind: 'head-only', head: 'HEAD', reason: 'no-baseline' });
  });

  it('checks that an automatic baseline is an ancestor of both actual tips', () => {
    const calls: string[][] = [];
    const fork = 'a'.repeat(40);
    const base = 'b'.repeat(40);
    const head = 'c'.repeat(40);
    const git: CiGitRunner = (...args) => {
      calls.push(args);
      if (args[0] === 'show-ref') throw Object.assign(new Error('no remote ref'), { status: 1 });
      if (args[0] === 'rev-parse' && args.includes('main^{commit}')) return `${base}\n`;
      if (args[0] === 'rev-parse' && args.includes('HEAD^{commit}')) return `${head}\n`;
      if (args[0] === 'merge-base' && args[1] === '--all') return `${fork}\n`;
      if (args[0] === 'merge-base' && args[1] === '--is-ancestor') return '';
      throw new Error(`unexpected Git call: ${args.join(' ')}`);
    };
    expect(resolve('.', { pr }, git)).toMatchObject({ base: fork, head });
    expect(calls).toContainEqual(['merge-base', '--is-ancestor', fork, base]);
    expect(calls).toContainEqual(['merge-base', '--is-ancestor', fork, head]);
  });

  it('refuses unrelated or unverifiable histories instead of selecting a base tip', () => {
    const { root, git } = repository();
    git('checkout', '--quiet', '--orphan', 'unrelated');
    git('commit', '--quiet', '--allow-empty', '-m', 'unrelated root');
    expect(() => resolve(root, ({ pr }), git)).toThrow(BaselineError);
    expect(() => resolve(root, ({ pr }), git)).toThrow(/merge-base|ancestor|history/);
  });

  it('does not replace an unreadable remote base with an unrelated local branch', () => {
    const { root, git } = repository();
    expect(() => resolve(root, { pr }, (...args) => {
      if (args[0] === 'show-ref') throw Object.assign(new Error('permission denied reading remote refs'), { status: 128 });
      return git(...args);
    })).toThrow(/permission denied|show-ref/);
    git('update-ref', 'refs/remotes/origin/main', git('rev-parse', 'main'));
    expect(() => resolve(root, { pr }, (...args) => {
      if (args.includes('refs/remotes/origin/main^{commit}')) {
        throw Object.assign(new Error('cannot resolve remote commit'), { status: 1 });
      }
      return git(...args);
    })).toThrow(/cannot resolve remote commit|rev-parse/);
  });

  it('names multiple equally-best bases and bad revisions as comparison errors', () => {
    const { root, git } = repository();
    expect(() => resolve(root, ({ baselineCommit: 'auto', pr }), (...args) => {
      if (args[0] === 'merge-base' && args[1] === '--all') return `${'a'.repeat(40)}\n${'b'.repeat(40)}\n`;
      return git(...args);
    })).toThrow(/multiple merge bases/);
    expect(() => resolve(root, ({ baselineCommit: 'missing-ref' }), git)).toThrow(/missing-ref/);
  });

  it('uses the native ref environment before the PR default', () => {
    expect(selectCiBaseline({
      environment: { ARNIKO_BASELINE_REF: 'refs/heads/release', GITHUB_BASE_REF: 'main' },
      pr: { base: 'main', event: 'pull_request' },
    })).toEqual({
      kind: 'comparison', revision: 'auto', head: 'HEAD', mode: 'auto',
      source: 'ref-environment', base: 'refs/heads/release',
    });
    expect(selectCiBaseline({ pr: { base: 'main', event: undefined } })).toEqual({
      kind: 'head-only', head: 'HEAD', reason: 'no-baseline',
    });
  });

  it('refuses two command-line baseline selection kinds', () => {
    expect(() => selectCiBaseline({ baselineCommit: 'main', baselineRef: 'release' }))
      .toThrow(/mutually exclusive/);
  });

  it('does not treat an automatic opt-out as a missing Git repository', () => {
    expect(() => selectCiBaseline({ noBaselineCommit: true, environment: { ARNIKO_BASELINE_COMMIT: 'auto' }, pr })).not.toThrow();
  });
});
