/**
 * `arniko review` as a process: the parts a pipeline reads.
 *
 * The full loop is asserted in `run.test.ts`; this file pins the command's
 * contract — help, exit codes and the refusal to run a provider with no base
 * URL. It spawns the real dispatcher, so a command that is in `src/cli.ts` but
 * not wired is caught here.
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

function review(args: string[], env: Record<string, string | undefined> = {}): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(
    process.execPath,
    [join(process.cwd(), 'node_modules/tsx/dist/cli.mjs'), 'src/cli.ts', 'review', ...args],
    {
      encoding: 'utf8',
      cwd: process.cwd(),
      env: {
        ...process.env,
        ARNIKO_GRAPH: 'off',
        ARNIKO_REVIEW_BASE_URL: undefined,
        ARNIKO_REVIEW_API_KEY: undefined,
        ...env,
      },
    },
  );
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe('arniko review', { timeout: 600_000 }, () => {
  it('documents the command and its exit codes', () => {
    const result = review(['--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('arniko review');
    expect(result.stdout).toContain('EXIT CODES');
    expect(result.stdout).toContain('advisory review unavailable');
  });

  it('exits 2 and says what is missing without --base or --all', () => {
    const result = review([]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('--base');
    expect(result.stdout).toBe('');
  });

  it('exits 2 on an unknown option', () => {
    const result = review(['--all', '--targt', '.']);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('--targt');
  });

  it('exits 2 outside a git repository', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-review-nogit-'));
    worked.push(dir);
    const result = review(['--all', '--target', dir]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('not a git repository');
  });

  // Each case spawns the full CLI, which takes minutes to import on a loaded
  // host; the describe's timeout covers that, and the refusal itself is
  // immediate once the process is up.
  it('exits 2 when a provider is named without ARNIKO_REVIEW_BASE_URL', () => {
    const result = review(['--all', '--reviewer', 'provider:gpt-4.1']);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('ARNIKO_REVIEW_BASE_URL');
  });
});
