/**
 * Engine resource limits through the built CLI: `--max-memory`, `--timeout` and
 * `--timeout-threshold` reach the opengrep adapter as its own argv, keep their
 * explicit zero values, and a bad value exits 3 before the engine is probed.
 * `pnpm build` must run first.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface Run { status: number | null; stdout: string; stderr: string; output: string }

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function fixture(): { root: string; log: string; env: NodeJS.ProcessEnv } {
  const root = mkdtempSync(join(tmpdir(), 'arniko-limits-'));
  dirs.push(root);
  const bin = join(root, 'bin');
  mkdirSync(bin, { recursive: true });
  const rules = join(root, 'rules.yml');
  writeFileSync(rules, 'rules: []\n');
  writeFileSync(join(root, 'a.py'), 'value = 1\n');
  const log = join(root, 'engine.log');
  const stub = join(bin, 'opengrep');
  writeFileSync(
    stub,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "probe" >> "$ARNIKO_ENGINE_LOG"; echo "2.0.0"; exit 0; fi
for arg in "$@"; do printf '%s\\n' "$arg" >> "$ARNIKO_ENGINE_LOG"; done
echo '{"results":[],"errors":[],"paths":{"scanned":["a.py"]}}'
`,
  );
  chmodSync(stub, 0o755);
  return {
    root,
    log,
    env: {
      ...process.env,
      ARNIKO_DATABASE_URL: '',
      DATABASE_URL: '',
      ARNIKO_LOG_LEVEL: 'error',
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      OPENGREP_RULES: rules,
      ARNIKO_ENGINE_LOG: log,
    },
  };
}

function scan(root: string, env: NodeJS.ProcessEnv, extra: string[]): Run {
  const result = spawnSync(
    process.execPath,
    [cli, 'scan', '--target', root, '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json', ...extra],
    { cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, env },
  );
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

function engineArgv(log: string): string[] {
  return readFileSync(log, 'utf8').split('\n').filter(Boolean);
}

describe('engine resource limits on arniko scan', () => {
  it('forwards --max-memory, --timeout and --timeout-threshold to the engine', () => {
    const { root, log, env } = fixture();
    const result = scan(root, env, ['--max-memory', '64', '--timeout', '3', '--timeout-threshold', '2']);
    expect(result.status, result.output).toBe(0);
    const argv = engineArgv(log);
    for (const [flag, value] of [
      ['--max-memory', '64'],
      ['--timeout', '3'],
      ['--timeout-threshold', '2'],
    ] as const) {
      const index = argv.indexOf(flag);
      expect(index, flag).toBeGreaterThanOrEqual(0);
      expect(argv.slice(index, index + 2)).toEqual([flag, value]);
    }
    expect(argv.filter((arg) => arg === '--timeout')).toHaveLength(1);
  }, 30_000);

  it('preserves explicit zero values that disable the engine limits', () => {
    const { root, log, env } = fixture();
    const result = scan(root, env, ['--max-memory', '0', '--timeout', '0', '--timeout-threshold', '0']);
    expect(result.status, result.output).toBe(0);
    const argv = engineArgv(log);
    for (const flag of ['--max-memory', '--timeout', '--timeout-threshold'] as const) {
      const index = argv.indexOf(flag);
      expect(index, flag).toBeGreaterThanOrEqual(0);
      expect(argv[index + 1], flag).toBe('0');
    }
  }, 30_000);

  it('leaves the engine flags out when they are not configured', () => {
    const { root, log, env } = fixture();
    const result = scan(root, env, []);
    expect(result.status, result.output).toBe(0);
    const argv = engineArgv(log);
    for (const flag of ['--max-memory', '--timeout', '--timeout-threshold']) {
      expect(argv, flag).not.toContain(flag);
    }
  }, 30_000);

  it.each([
    ['--max-memory', '-1'],
    ['--max-memory', '1.5'],
    ['--max-memory', 'not-a-number'],
    ['--max-memory', '9007199254740992'],
    ['--max-memory', ''],
    ['--timeout', '-1'],
    ['--timeout', '2.5'],
    ['--timeout', 'NaN'],
    ['--timeout-threshold', '-1'],
    ['--timeout-threshold', '1.5'],
    ['--timeout-threshold', 'Infinity'],
    ['--max-memory', undefined],
    ['--timeout', undefined],
    ['--timeout-threshold', undefined],
  ])('refuses %s %s before the engine is probed', (flag, value) => {
    const { root, log, env } = fixture();
    const args = value === undefined ? [flag] : [flag, value];
    const result = scan(root, env, args);
    expect(result.status, result.output).toBe(3);
    expect(result.output).toContain(flag);
    expect(result.output).toContain('non-negative safe integer');
    expect(existsSync(log), 'the engine must not be probed').toBe(false);
  }, 30_000);
});
