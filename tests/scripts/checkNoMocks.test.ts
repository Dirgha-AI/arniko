/**
 * WP-00 no-mocks guard: the guard script is itself tested so a broken guard
 * cannot silently pass every pull request.
 */

import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const script = fileURLToPath(new URL('../../scripts/check-no-mocks.sh', import.meta.url));

function runGuard(...args: string[]): { status: number; output: string } {
  try {
    const output = execFileSync('bash', [script, ...args], { encoding: 'utf8' });
    return { status: 0, output };
  } catch (error) {
    const failure = error as { status?: number; stdout?: string; stderr?: string };
    return { status: failure.status ?? 1, output: `${failure.stdout ?? ''}${failure.stderr ?? ''}` };
  }
}

describe('check-no-mocks guard (WP-00)', () => {
  it('catches planted mock patterns and accepts a clean tree', () => {
    const result = runGuard('--self-test');
    expect(result.status).toBe(0);
    expect(result.output).toContain('self-test passed');
  });

  it('reports the protected test paths clean', () => {
    const result = runGuard();
    expect(result.status).toBe(0);
    expect(result.output).toContain('clean');
  });

  it('refuses a protected path that does not exist instead of passing vacuously', () => {
    const result = runGuard('tests/this-path-does-not-exist');
    expect(result.status).toBe(1);
    expect(result.output).toContain('refusing to pass');
  });
});
