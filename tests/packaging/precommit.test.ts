/**
 * The pre-commit gate, run against a real repository.
 *
 * The property that matters is the one a hook exists for: what is about to be
 * committed is what gets judged. A hook that scans the worktree instead would
 * pass a staged secret whenever the same file also has an unstaged edit, and the
 * commit would carry the secret. The second case here is exactly that, and it
 * fails if the hook reads anything but the index.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { PRE_COMMIT_STATES, preCommitPolicy } from '../../src/ci/precommit.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

/** A token shaped like the ones the credential pack matches. */
function githubToken(): string {
  const body = 'abcdefghijklmnopqrstuvwxyz0123456789ABCD';
  return `ghp_${body}`;
}

const made: string[] = [];

afterEach(() => {
  while (made.length > 0) rmSync(made.pop() as string, { recursive: true, force: true });
});

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function run(cwd: string, args: string[]): Run {
  const result = spawnSync('node', [cli, ...args], { cwd, encoding: 'utf8', timeout: 120_000 });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function git(cwd: string, args: string[]): string {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
  if (result.status !== 0) throw new Error(`git ${args.join(' ')}: ${result.stderr}`);
  return result.stdout ?? '';
}

function repoWithBaseCommit(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-precommit-'));
  made.push(dir);
  git(dir, ['init', '-q', '.']);
  git(dir, ['config', 'user.email', 'test@example.com']);
  git(dir, ['config', 'user.name', 'Test']);
  writeFileSync(join(dir, 'app.js'), 'export const answer = 42;\n');
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-qm', 'base']);
  return dir;
}

describe('the policy a commit is judged by', () => {
  it('blocks a new critical finding in any state that is a finding', () => {
    const rules = preCommitPolicy(null);
    const states = rules.map((rule) => rule.state);
    for (const state of PRE_COMMIT_STATES) expect(states).toContain(state);
    expect(rules.every((rule) => rule.severity === 'high')).toBe(true);
  });

  it('never blocks a finding the operator already suppressed', () => {
    expect(preCommitPolicy(null).map((rule) => rule.state)).not.toContain('not_applicable');
    expect(preCommitPolicy('critical').map((rule) => rule.state)).not.toContain('not_applicable');
  });

  it('reads a bare severity as a severity, not as a state', () => {
    const rules = preCommitPolicy('critical');
    expect(rules.length).toBe(PRE_COMMIT_STATES.length);
    expect(rules.every((rule) => rule.severity === 'critical')).toBe(true);
  });

  it('passes a state policy through to the pull request gate parser', () => {
    expect(preCommitPolicy('reachable:critical')).toEqual([{ state: 'reachable', severity: 'critical' }]);
  });

  it('refuses a word that is neither a severity nor a state', () => {
    expect(() => preCommitPolicy('sever')).toThrow(/neither a severity/);
  });

  it('turns the gate off for none', () => {
    expect(preCommitPolicy('none')).toEqual([]);
  });
});

describe('arniko pre-commit', () => {
  it('passes a clean index', () => {
    const dir = repoWithBaseCommit();
    const { status, stdout } = run(dir, ['pre-commit', '--tools', 'arniko-secrets']);
    expect(status).toBe(0);
    expect(stdout).toContain('Gate: passed');
  }, 120_000);

  it('fails a staged critical finding, and names the file', () => {
    const dir = repoWithBaseCommit();
    writeFileSync(join(dir, 'leak.js'), `export const token = "${githubToken()}";\n`);
    git(dir, ['add', 'leak.js']);

    const { status, stdout } = run(dir, ['pre-commit', '--tools', 'arniko-secrets']);
    expect(status).toBe(1);
    expect(stdout).toContain('leak.js');
  }, 120_000);

  it('passes a secret that is in the worktree but not staged', () => {
    const dir = repoWithBaseCommit();
    writeFileSync(join(dir, 'later.js'), `export const token = "${githubToken()}";\n`);

    const { status } = run(dir, ['pre-commit', '--tools', 'arniko-secrets']);
    expect(status).toBe(0);
  }, 120_000);

  it('still fails when the same file also has an unstaged edit', () => {
    const dir = repoWithBaseCommit();
    const file = join(dir, 'config.js');
    writeFileSync(file, `export const token = "${githubToken()}";\n`);
    git(dir, ['add', 'config.js']);
    writeFileSync(file, `// edited after staging\nexport const token = "${githubToken()}";\n`);

    const { status } = run(dir, ['pre-commit', '--tools', 'arniko-secrets']);
    expect(status).toBe(1);
  }, 120_000);

  it('judges the first commit of a repository against nothing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-precommit-'));
    made.push(dir);
    git(dir, ['init', '-q', '.']);
    git(dir, ['config', 'user.email', 'test@example.com']);
    git(dir, ['config', 'user.name', 'Test']);
    writeFileSync(join(dir, 'leak.js'), `export const token = "${githubToken()}";\n`);
    git(dir, ['add', '-A']);

    const { status, stdout, stderr } = run(dir, ['pre-commit', '--tools', 'arniko-secrets']);
    expect(stderr).toContain('First commit');
    expect(status).toBe(1);
    expect(stdout).toContain('leak.js');
  }, 120_000);

  it('exits 2 outside a git repository instead of passing', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-notgit-'));
    made.push(dir);
    const { status, stderr } = run(dir, ['pre-commit']);
    expect(status).toBe(2);
    expect(stderr).toContain('not a git repository');
  }, 120_000);

  it('leaves no ref behind for the commit it built from the index', () => {
    const dir = repoWithBaseCommit();
    mkdirSync(join(dir, 'src'), { recursive: true });
    writeFileSync(join(dir, 'src', 'a.js'), 'export const x = 1;\n');
    git(dir, ['add', '-A']);
    const before = git(dir, ['for-each-ref', '--format=%(refname)']);

    run(dir, ['pre-commit', '--tools', 'arniko-secrets']);

    expect(git(dir, ['for-each-ref', '--format=%(refname)'])).toBe(before);
  }, 120_000);
});
