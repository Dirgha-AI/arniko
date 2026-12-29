/**
 * Rule selection and validation through the built CLI: `--exclude-rule`,
 * `--strict` and `--validate`.
 *
 * `--exclude-rule` is observed on all three native scanners: the IaC check pack
 * (a Dockerfile fixture), the credential pack (a fixture holding a
 * credential-shaped pair) and the engine adapter (a stand-in binary that records
 * the arguments it was handed). `--strict` is observed on a stand-in engine that
 * reports a finding and a warning-level error. `--validate` is observed on rule
 * files written by the test and on the shipped packs.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`, the thing a
 * user actually runs.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { scannerPathEnv } from './support/fake-opengrep.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const KEY_ID = 'AKIA' + 'Q7XZ2M4PNB6TLK3D';
const SECRET_KEY = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';
const CREDENTIAL = `export const awsKey = '${KEY_ID}';\nexport const awsSecret = '${SECRET_KEY}';\n`;
const DOCKERFILE = 'FROM node:20\nUSER root\nRUN echo hi\n';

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
  const root = mkdtempSync(join(tmpdir(), 'arniko-rules-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  return root;
}

/** A stand-in engine that records its arguments and writes one report. */
function recordingOpenGrep(report: unknown): { bin: string; log: string } {
  const bin = mkdtempSync(join(tmpdir(), 'arniko-rules-bin-'));
  dirs.push(bin);
  const log = join(bin, 'argv.log');
  const body = `require('node:fs').appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + '\\n');\nprocess.stdout.write(${JSON.stringify(JSON.stringify(report))});\n`;
  const script = join(bin, 'opengrep-stub.cjs');
  writeFileSync(script, body);
  if (process.platform === 'win32') {
    writeFileSync(join(bin, 'opengrep.cmd'), `@echo off\r\nnode "%~dp0opengrep-stub.cjs"\r\n`);
  } else {
    const executable = join(bin, 'opengrep');
    writeFileSync(executable, `#!/usr/bin/env node\n${body}`);
    chmodSync(executable, 0o755);
  }
  return { bin, log };
}

function recordedArgv(log: string): string[][] {
  return readFileSync(log, 'utf8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as string[]);
}

function ruleYaml(id: string, extra = ''): string {
  return `rules:\n  - id: ${id}\n    message: a message\n    severity: ERROR\n    languages: [typescript]\n    pattern: foo()\n${extra}`;
}

describe('--exclude-rule skips a rule in every native scanner', () => {
  it('drops the named checks from the IaC pack and leaves the others', () => {
    const root = fixture({ Dockerfile: DOCKERFILE });
    const base = run(['scan', '--target', root, '--tools', 'arniko-iac', '--no-graph', '--fail-on', 'none', '--format', 'json'], root);
    expect(base.status, base.output).toBe(0);
    const baseRules = (JSON.parse(base.stdout) as { findings: Array<{ rule: string }> }).findings.map((f) => f.rule);
    expect(baseRules).toContain('ARNIKO_DOCKER_LAST_USER_NOT_ROOT');
    expect(baseRules).toContain('ARNIKO_DOCKER_HEALTHCHECK');

    const one = run(
      ['scan', '--target', root, '--tools', 'arniko-iac', '--no-graph', '--fail-on', 'none', '--format', 'json', '--exclude-rule', 'ARNIKO_DOCKER_HEALTHCHECK'],
      root
    );
    expect(one.status, one.output).toBe(0);
    const oneRules = (JSON.parse(one.stdout) as { findings: Array<{ rule: string }> }).findings.map((f) => f.rule);
    expect(oneRules).toContain('ARNIKO_DOCKER_LAST_USER_NOT_ROOT');
    expect(oneRules).not.toContain('ARNIKO_DOCKER_HEALTHCHECK');

    const both = run(
      [
        'scan', '--target', root, '--tools', 'arniko-iac', '--no-graph', '--fail-on', 'none', '--format', 'json',
        '--exclude-rule', 'ARNIKO_DOCKER_HEALTHCHECK', '--exclude-rule', 'ARNIKO_DOCKER_LAST_USER_NOT_ROOT',
      ],
      root
    );
    expect(both.status, both.output).toBe(0);
    expect((JSON.parse(both.stdout) as { findings: unknown[] }).findings).toEqual([]);
  });

  it('drops the named rule from the credential pack', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL });
    const base = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json'], root);
    expect(base.status, base.output).toBe(0);
    const baseRules = (JSON.parse(base.stdout) as { findings: Array<{ rule: string }> }).findings.map((f) => f.rule);
    expect(baseRules).toContain('arniko.secret.generic-api-key');

    const excluded = run(
      ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json', '--exclude-rule', 'arniko.secret.generic-api-key'],
      root
    );
    expect(excluded.status, excluded.output).toBe(0);
    expect((JSON.parse(excluded.stdout) as { findings: unknown[] }).findings).toEqual([]);
  });

  it('passes each rule id to the engine as --exclude-rule, and passes none without the flag', () => {
    const root = fixture({ 'src/config.ts': 'export const x = 1;\n' });
    const report = { version: '2.0.0', results: [], errors: [], paths: { scanned: ['src/config.ts'] } };
    const withFlag = recordingOpenGrep(report);
    const excluded = run(
      ['scan', '--target', root, '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json', '--exclude-rule', 'test.one', '--exclude-rule', 'test.two'],
      root,
      scannerPathEnv(withFlag.bin)
    );
    expect(excluded.status, excluded.output).toBe(0);
    const scanArgv = recordedArgv(withFlag.log).filter((argv) => argv.includes('--exclude-rule'));
    expect(scanArgv.length).toBeGreaterThan(0);
    const pairs = scanArgv[0]!.flatMap((arg, index, all) => (arg === '--exclude-rule' ? [all[index + 1]] : []));
    expect(pairs).toEqual(['test.one', 'test.two']);

    const withoutFlag = recordingOpenGrep(report);
    const plain = run(['scan', '--target', root, '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json'], root, scannerPathEnv(withoutFlag.bin));
    expect(plain.status, plain.output).toBe(0);
    expect(recordedArgv(withoutFlag.log).some((argv) => argv.includes('--exclude-rule'))).toBe(false);
  });
});

describe('rule selection flags are strict about what they accept', () => {
  it('refuses --include-rule as an unknown option instead of ignoring it', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL });
    const result = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--include-rule', 'x'], root);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('Unknown option: --include-rule');
    expect(result.stdout).not.toMatch(/Coverage:/);
  });

  it('refuses --exclude-rule with no rule id', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL });
    const result = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--exclude-rule'], root);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('--exclude-rule needs a rule id');
    expect(result.stdout).not.toMatch(/Coverage:/);
  });
});

describe('--strict turns a scanner warning into a nonzero exit', () => {
  const report = {
    version: '2.0.0',
    results: [
      {
        check_id: 'test.rule',
        path: 'src/config.ts',
        start: { line: 1, col: 1 },
        end: { line: 1, col: 5 },
        extra: { severity: 'ERROR', message: 'a finding', lines: 'export const x = 1;', metadata: {} },
      },
    ],
    errors: [{ level: 'warn', type: 'invalid-config', message: 'rule file had an invalid key' }],
    paths: { scanned: ['src/config.ts'] },
  };

  it('exits 0 by default, 1 with --strict, and 0 again with --no-strict', () => {
    const root = fixture({ 'src/config.ts': 'export const x = 1;\n' });
    const { bin } = recordingOpenGrep(report);
    const base = ['scan', '--target', root, '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json'];
    const env = scannerPathEnv(bin);

    const plain = run(base, root, env);
    expect(plain.status, plain.output).toBe(0);
    expect(plain.output).not.toContain('Strict:');

    const strict = run([...base, '--strict'], root, env);
    expect(strict.status, strict.output).toBe(1);
    expect(strict.output).toContain('Strict: 1 warning treated as an error');
    expect(strict.output).toContain('invalid-config: rule file had an invalid key');

    const relaxed = run([...base, '--strict', '--no-strict'], root, env);
    expect(relaxed.status, relaxed.output).toBe(0);
    expect(relaxed.output).not.toContain('Strict:');
  });
});

describe('--validate checks rule configuration and runs no search', () => {
  it('accepts a valid rule file and prints the count without scanning', () => {
    const root = fixture({ 'rules/mine.yml': ruleYaml('my.rule') });
    const result = run(['scan', '--validate', join(root, 'rules', 'mine.yml')], root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('Validated 1 rule(s) in 1 file(s): no errors.');
    expect(result.output).not.toMatch(/Coverage:/);
    expect(result.output).not.toContain('SCANNER');
  });

  it('rejects a YAML parse error', () => {
    const root = fixture({ 'rules/bad.yml': 'rules: [\n' });
    const result = run(['scan', '--validate', join(root, 'rules', 'bad.yml')], root);
    expect(result.status).toBe(1);
    expect(result.output).toContain('YAML parse error');
    expect(result.output).toContain('Rule validation failed');
  });

  it('rejects a duplicate rule id across two files', () => {
    const root = fixture({ 'rules/a.yml': ruleYaml('my.rule'), 'rules/b.yml': ruleYaml('my.rule') });
    const result = run(['scan', '--validate', join(root, 'rules')], root);
    expect(result.status).toBe(1);
    expect(result.output).toContain("duplicate rule id 'my.rule'");
  });

  it('rejects a duplicate pattern inside one rule', () => {
    const root = fixture({
      'rules/dup.yml': 'rules:\n  - id: my.rule\n    message: a message\n    severity: ERROR\n    languages: [typescript]\n    patterns:\n      - foo()\n      - foo()\n',
    });
    const result = run(['scan', '--validate', join(root, 'rules', 'dup.yml')], root);
    expect(result.status).toBe(1);
    expect(result.output).toContain('duplicate pattern in patterns');
  });

  it('rejects a rule missing its message, a known severity and a pattern', () => {
    const root = fixture({
      'rules/incomplete.yml': 'rules:\n  - id: my.rule\n    severity: URGENT\n    languages: []\n',
    });
    const result = run(['scan', '--validate', join(root, 'rules', 'incomplete.yml')], root);
    expect(result.status).toBe(1);
    expect(result.output).toContain('missing message');
    expect(result.output).toContain("severity 'URGENT' is not one of");
    expect(result.output).toContain('languages must be a non-empty list');
    expect(result.output).toContain('no pattern, patterns, pattern-either or pattern-regex');
  });

  it('rejects a missing path, a non-YAML file and an empty directory instead of passing with zero rules', () => {
    const root = fixture({ 'notes.txt': 'not a rule file\n' });
    mkdirSync(join(root, 'empty'));
    const missing = run(['scan', '--validate', join(root, 'missing.yml')], root);
    expect(missing.status).toBe(1);
    expect(missing.output).toContain('could not be read');
    const notYaml = run(['scan', '--validate', join(root, 'notes.txt')], root);
    expect(notYaml.status).toBe(1);
    expect(notYaml.output).toContain('not a YAML rule file');
    const empty = run(['scan', '--validate', join(root, 'empty')], root);
    expect(empty.status).toBe(1);
    expect(empty.output).toContain('no rule files found');
  });

  it('validates the shipped rule sources when no path is given, and starts no scanner', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL });
    const result = run(['scan', '--validate'], root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toMatch(/Validated \d+ rule\(s\) in \d+ file\(s\): no errors\./);
    expect(result.output).not.toMatch(/Coverage:/);
    expect(result.output).not.toContain('SCANNER');
  });
});
