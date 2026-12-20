/**
 * `arniko ci` as a process.
 *
 * The exit codes are the command's contract with a pipeline, so they are checked
 * by running the CLI rather than by calling the handler: a wrong code is the same
 * defect as a wrong finding.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function ci(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', 'ci', ...args], {
    encoding: 'utf8',
    cwd: process.cwd(),
    env: { ...process.env, ARNIKO_GRAPH: 'off' },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe('arniko ci exit codes', () => {
  it('exits 3 and says what is missing when --base or --head is absent', () => {
    const result = ci(['--head', 'HEAD']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('--base');
    expect(result.stdout).toBe('');
  });

  it('exits 3 on a policy it cannot read, and lists the states it takes', () => {
    const result = ci(['--base', 'HEAD', '--head', 'HEAD', '--fail-on', 'exploidable']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('not a finding state');
    expect(result.stderr).toContain('exploitable');
  });

  it('exits 3 outside a git repository', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-ci-nogit-'));
    worked.push(dir);
    const result = ci(['--base', 'main', '--head', 'HEAD', '--target', dir]);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('not a git repository');
  });

  it('exits 3 on a ref that does not resolve', () => {
    const result = ci(['--base', 'refs/heads/no-such-branch', '--head', 'HEAD', '--target', process.cwd()]);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('git rev-parse');
    expect(result.stdout).toBe('');
  });

  it('documents its exit codes in the help text', () => {
    const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', '--help'], { encoding: 'utf8' });
    expect(result.stdout).toContain('CI EXIT CODES');
    expect(result.stdout).toContain('arniko ci --base origin/main --head HEAD');
  });
});
