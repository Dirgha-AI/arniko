/**
 * CLI diagnostic verbosity (SEM-OPS-029).
 *
 * `--verbose` shows the matched rules and parse failures, `--debug` adds
 * per-scanner and coverage accounting, and `--quiet` leaves only the findings.
 * None of them changes what is scanned or how a finding is judged: the exit
 * code and findings are the same at every level.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  debugDiagnosticsEnabled,
  debugLines,
  diagnosticsEnabled,
  resolveVerbosity,
  verboseDiagnosticsEnabled,
  verboseLines,
} from '../src/cli/verbosity.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const KEY_ID = 'AKIA' + 'Q7XZ2M4PNB6TLK3D';
const SECRET_KEY = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';
const CREDENTIAL = `export const awsKey = '${KEY_ID}';\nexport const awsSecret = '${SECRET_KEY}';\n`;

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function run(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): Run {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-verbosity-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  return root;
}

function scan(root: string, extra: string[] = [], env: NodeJS.ProcessEnv = {}): Run {
  return run(
    ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', ...extra],
    root,
    env,
  );
}

describe('verbosity selection', () => {
  it('defaults to normal and resolves one flag at a time', () => {
    expect(resolveVerbosity({ quiet: false, verbose: false, debug: false })).toEqual({ verbosity: 'normal' });
    expect(resolveVerbosity({ quiet: true, verbose: false, debug: false })).toEqual({ verbosity: 'quiet' });
    expect(resolveVerbosity({ quiet: false, verbose: true, debug: false })).toEqual({ verbosity: 'verbose' });
    expect(resolveVerbosity({ quiet: false, verbose: false, debug: true })).toEqual({ verbosity: 'debug' });
  });

  it('refuses two levels and names both flags', () => {
    const conflict = resolveVerbosity({ quiet: true, verbose: true, debug: false });
    expect('error' in conflict && conflict.error).toMatch(/--quiet and --verbose select different diagnostic levels/);
    const all = resolveVerbosity({ quiet: true, verbose: true, debug: true });
    expect('error' in all && all.error).toMatch(/--quiet and --verbose and --debug/);
  });

  it('quiet prints no diagnostics; verbose and debug add theirs', () => {
    expect(diagnosticsEnabled('quiet')).toBe(false);
    expect(diagnosticsEnabled('normal')).toBe(true);
    expect(verboseDiagnosticsEnabled('verbose')).toBe(true);
    expect(verboseDiagnosticsEnabled('debug')).toBe(true);
    expect(verboseDiagnosticsEnabled('normal')).toBe(false);
    expect(debugDiagnosticsEnabled('debug')).toBe(true);
    expect(debugDiagnosticsEnabled('verbose')).toBe(false);
  });
});

describe('diagnostic lines', () => {
  it('lists unique matched rules in sorted order and the parse failures', () => {
    expect(
      verboseLines({ rules: ['rule-b', 'rule-a', 'rule-b'], parseFailures: ['src/broken.ts'], sourceErrors: [] }),
    ).toEqual(['Verbose rules: rule-a, rule-b.', 'Verbose parse failures: src/broken.ts.']);
  });

  it('says so when nothing matched and nothing failed to parse', () => {
    expect(verboseLines({ rules: [], parseFailures: [], sourceErrors: [] })).toEqual([
      'Verbose rules: none matched.',
      'Verbose parse failures: none.',
    ]);
  });

  it('names rule source errors beside the rules', () => {
    expect(
      verboseLines({
        rules: ['rule-a'],
        parseFailures: [],
        sourceErrors: [{ id: 'opengrep/registry', reason: 'pinned source unavailable' }],
      }),
    ).toContain('Verbose rule source opengrep/registry: pinned source unavailable');
  });

  it('reports per-scanner timing and coverage accounting for --debug', () => {
    expect(
      debugLines({
        scanners: [
          { id: 'arniko-secrets', status: 'completed', durationMs: 147.4, reason: null },
          { id: 'opengrep', status: 'skipped', durationMs: null, reason: 'binary_missing' },
        ],
        coverage: { seen: 3, indexed: 2, notAnalysed: 1, graphStatus: 'failed', graphReason: 'no grammar' },
      }),
    ).toEqual([
      'Debug scanner arniko-secrets: status=completed durationMs=147',
      'Debug scanner opengrep: status=skipped reason=binary_missing',
      'Debug coverage: seen=3 indexed=2 notAnalysed=1 graph=failed (no grammar)',
    ]);
  });
});

describe('verbosity on the CLI', () => {
  it('prints the run diagnostics by default', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const result = scan(root);
    expect(result.status).toBe(0);
    expect(result.output).toContain('Starting scan of');
    expect(result.output).toContain('arniko-secrets');
  });

  it('--quiet leaves only the findings and the exit code is unchanged', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const normal = scan(root);
    const quiet = scan(root, ['--quiet'], { ARNIKO_LOG_LEVEL: 'info' });
    expect(normal.status).toBe(0);
    expect(quiet.status).toBe(normal.status);
    expect(quiet.output).not.toContain('Starting scan of');
    expect(quiet.output).not.toContain('Graph: off');
    expect(quiet.output).not.toContain('scanner |');
    expect(quiet.output).not.toContain('| STATUS');
    expect(quiet.output).not.toContain('scan.finished');
    expect(quiet.output).toContain('a.ts:2');
  });

  it('--quiet carries a tripped gate in the exit code with no gate sentence printed', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const gate = ['--fail-on', 'low'];
    const normal = run(
      ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', ...gate],
      root,
    );
    const quiet = run(
      ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', ...gate, '--quiet'],
      root,
    );
    expect(normal.status).toBe(1);
    expect(normal.output).toContain('Gate:');
    expect(quiet.status).toBe(1);
    expect(quiet.output).not.toContain('Gate:');
    expect(quiet.output).toContain('a.ts:2');
  });

  it('--quiet keeps a machine format free of stderr diagnostics', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const result = scan(root, ['--format', 'json', '--quiet']);
    expect(result.status).toBe(0);
    expect(result.stderr).toBe('');
    const document = JSON.parse(result.stdout) as { findings: unknown[] };
    expect(document.findings).toHaveLength(1);
  });

  it('--verbose names the matched rule and the parse-failure line', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const result = scan(root, ['--verbose']);
    expect(result.status).toBe(0);
    expect(result.output).toContain('Verbose rules: arniko.secret.generic-api-key.');
    expect(result.output).toContain('Verbose parse failures: none.');
    expect(result.output).not.toContain('Debug scanner');
  });

  it('--verbose names a file the graph could not parse', () => {
    const root = fixture({ 'a.ts': CREDENTIAL, 'broken.py': 'def broken(:\n  pass\n' });
    const result = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--fail-on', 'none', '--verbose'], root);
    // The graph saw a file it could not parse, so the run is inconclusive (2).
    expect(result.status).toBe(2);
    expect(result.output).toContain('Verbose parse failures: broken.py.');
  });

  it('--debug includes the verbose lines plus scanner and coverage accounting', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const result = scan(root, ['--debug']);
    expect(result.status).toBe(0);
    expect(result.output).toContain('Verbose rules: arniko.secret.generic-api-key.');
    expect(result.output).toContain('Debug scanner arniko-secrets: status=completed');
    expect(result.output).toContain('Debug coverage: seen=1');
  });

  it('refuses two levels with a usage error before any scan runs', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const result = scan(root, ['--quiet', '--verbose']);
    expect(result.status).toBe(3);
    expect(result.output).toContain('--quiet and --verbose select different diagnostic levels');
    expect(result.output).not.toContain('Starting scan of');
  });

  it('refuses the flags on commands other than scan, before or after the command', () => {
    const root = fixture({ 'a.ts': CREDENTIAL });
    const after = run(['cost', '--quiet'], root);
    expect(after.status).toBe(3);
    expect(after.output).toContain('only applies to `arniko scan`');
    const before = run(['--verbose', 'cost'], root);
    expect(before.status).toBe(3);
    expect(before.output).toContain('only applies to `arniko scan`');
  });
});
