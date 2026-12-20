/**
 * `arniko verify` from the command line.
 *
 * The CLI is the entry point a person uses, so one case proves the whole path:
 * argument parsing, the verifier, the printed record, and the exit code that a
 * script can branch on.
 */

import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import type { ProofRecord } from '../../src/verify/index.js';
import { sandboxRunnable } from '../support/environment.js';

const REPO_ROOT = join(import.meta.dirname, '..', '..');

// The daemon answering is not the capability this suite needs: the sandbox sets
// resource limits, and a host whose cgroup refuses them fails every run with
// docker's complaint rather than the code's verdict. `sandboxRunnable` starts a
// limited container to find out, and says why when it cannot.
const sandbox = sandboxRunnable();
if (!sandbox.ok) console.warn(`[verify cli] skipped, this host cannot run the sandbox: ${sandbox.reason}`);

interface CliRun {
  status: number;
  record: ProofRecord;
}

function runCli(finding: string, cwe: string): CliRun {
  let status = 0;
  let stdout = '';
  try {
    stdout = execFileSync('npx', ['tsx', 'src/cli.ts', 'verify', '--finding', finding, '--cwe', cwe], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 480_000,
    });
  } catch (error) {
    const failure = error as { status?: number; stdout?: string };
    status = failure.status ?? 1;
    stdout = failure.stdout ?? '';
  }
  return { status, record: JSON.parse(stdout) as ProofRecord };
}

describe.skipIf(!sandbox.ok)('arniko verify', () => {
  it(
    'prints a proof record and exits 0 when the finding is proven',
    () => {
      const file = 'tests/verify/fixtures/ts/code-injection/vulnerable/src/calc.ts';
      const { status, record } = runCli(`${file}:2`, 'CWE-95');
      expect(record.verdict).toBe('proven');
      expect(record.assertion?.id).toBe('ARNIKO_PROOF:cwe-95:code-executed');
      expect(record.execution?.network).toBe('none');
      expect(status).toBe(0);
    },
     480_000,
  );

  it(
    'exits 1 when the check runs and the payload produces no effect',
    () => {
      const file = 'tests/verify/fixtures/ts/code-injection/safe/src/calc.ts';
      const { status, record } = runCli(`${file}:3`, 'CWE-95');
      expect(record.verdict).toBe('not-reproducible');
      expect(status).toBe(1);
    },
     480_000,
  );

  it('refuses an unknown --graph-state instead of running a check the graph vetoed', () => {
    let status = 0;
    let stderr = '';
    try {
      execFileSync('npx', ['tsx', 'src/cli.ts', 'verify', '--finding', 'src/x.ts:1', '--cwe', 'CWE-89', '--graph-state', 'nonsense'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 120_000,
        stdio: ['ignore', 'ignore', 'pipe'],
      });
    } catch (error) {
      status = (error as { status?: number }).status ?? 1;
      stderr = String((error as { stderr?: string }).stderr ?? '');
    }
    expect(status).toBe(3);
    expect(stderr).toContain('--graph-state must be one of');
  });

  it('honours --graph-state unreachable before any container runs', () => {
    let status = 0;
    let stdout = '';
    try {
      stdout = execFileSync(
        'npx',
        ['tsx', 'src/cli.ts', 'verify', '--finding', 'src/x.ts:1', '--cwe', 'CWE-89', '--graph-state', 'Unreachable'],
        { cwd: REPO_ROOT, encoding: 'utf8', timeout: 120_000, stdio: ['ignore', 'pipe', 'ignore'] },
      );
    } catch (error) {
      status = (error as { status?: number }).status ?? 1;
      stdout = String((error as { stdout?: string }).stdout ?? '');
    }
    const record = JSON.parse(stdout) as ProofRecord;
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('found no path to the sink');
    expect(record.execution).toBeUndefined();
    expect(status).toBe(2);
  });

  it('exits 2 for a finding it cannot verify, and still prints the record', () => {
    const { status, record } = runCli('tests/verify/fixtures/ts/code-injection/safe/src/calc.ts:3', 'CWE-502');
    expect(status).toBe(2);
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('not one of the CWEs');
  });
});
