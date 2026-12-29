/**
 * The output contract as a user types it, through the shipped binary: editor
 * formats, format-specific output files, the local-only `--output` destination
 * and the matches-only list. `pnpm build` must run before this file.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { fakeOpenGrep, scannerPathEnv } from './support/fake-opengrep.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const fixture = join(repoRoot, 'tests', 'fixtures', 'cli-smoke');

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function runCli(args: string[], env: NodeJS.ProcessEnv = {}): CliRun {
  const result = spawnSync(process.execPath, [cli, 'scan', ...args], {
    cwd: fixture,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  if (result.error) throw result.error;
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

const finding = {
  check_id: 'generic.secrets.security.detected-aws-access-key-id-value',
  path: 'src/config.ts',
  start: { line: 3, col: 12 },
  end: { line: 3, col: 32 },
  extra: {
    severity: 'ERROR',
    message: 'AWS Access Key ID detected',
    lines: "  awsKey: '[redacted]',",
    metadata: { cwe: 'CWE-798: Use of Hard-coded Credentials' },
  },
};

const bin = fakeOpenGrep({ version: '2.0.0', results: [finding] });
const cleanBin = fakeOpenGrep({ version: '2.0.0', results: [], errors: [], paths: { scanned: ['src/config.ts'] } });
const scanOnce = ['--tools', 'opengrep', '--no-graph', '--target', fixture];

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('editor and text output selectors', () => {
  it('writes Emacs compile-mode lines with --emacs and nothing else on stdout', () => {
    const run = runCli([...scanOnce, '--emacs'], scannerPathEnv(bin));
    expect(run.status).toBe(0);
    const lines = run.stdout.trimEnd().split('\n');
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      expect(line).toMatch(/^src\/config\.ts:3:0: (high|medium|low|critical) (present|reachable|unknown|not_applicable|unreachable|exploitable)( excluded)?: /);
    }
    expect(run.stderr).toContain('Coverage:');
  });

  it('writes Vim quickfix lines with --vim, distinct from --emacs', () => {
    const emacs = runCli([...scanOnce, '--emacs'], scannerPathEnv(bin));
    const vim = runCli([...scanOnce, '--vim'], scannerPathEnv(bin));
    expect(vim.status).toBe(0);
    const lines = vim.stdout.trimEnd().split('\n');
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      expect(line).toMatch(/^src\/config\.ts:3:0: .+ \((high|medium|low|critical), (present|reachable|unknown|not_applicable|unreachable|exploitable)(, excluded)?\)$/);
    }
    expect(vim.stdout).not.toBe(emacs.stdout);
  });

  it('selects the plain-text report with --text', () => {
    const run = runCli([...scanOnce, '--text'], scannerPathEnv(bin));
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('Findings (');
    expect(run.stdout).toContain('Coverage:');
  });

  it('refuses two selectors, or a selector beside a different --format', () => {
    const two = runCli([...scanOnce, '--emacs', '--vim'], scannerPathEnv(bin));
    expect(two.status).toBe(3);
    expect(two.output).toContain('select different formats');
    expect(two.output).not.toContain('Starting scan');

    const conflict = runCli([...scanOnce, '--emacs', '--format', 'json'], scannerPathEnv(bin));
    expect(conflict.status).toBe(3);
    expect(conflict.output).toContain('conflicts with --format json');
    expect(conflict.output).not.toContain('Starting scan');

    const same = runCli([...scanOnce, '--emacs', '--format', 'emacs'], scannerPathEnv(bin));
    expect(same.status).toBe(0);
    expect(same.stdout).toMatch(/^src\/config\.ts:3:0: /);
  });
});

describe('format-specific output files', () => {
  it('writes JUnit XML with --junit-xml without needing -o', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-junit-'));
    const file = join(directory, 'junit.xml');
    const run = runCli([...scanOnce, '--junit-xml', file], scannerPathEnv(bin));
    expect(run.status).toBe(0);
    expect(existsSync(file)).toBe(true);
    const xml = readFileSync(file, 'utf8');
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(xml).toContain('<testsuites');
  });

  it('writes a GitLab SAST report with --gitlab-sast without needing -o', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-gitlab-sast-'));
    const file = join(directory, 'gl-sast.json');
    const run = runCli([...scanOnce, '--gitlab-sast', file], scannerPathEnv(bin));
    expect(run.status).toBe(0);
    expect(existsSync(file)).toBe(true);
    const report = JSON.parse(readFileSync(file, 'utf8')) as {
      version: string;
      vulnerabilities: Array<{ category: string; location: { file: string } }>;
      scan: { type: string; status: string };
    };
    expect(report.version).toBe('15.0.0');
    expect(report.scan.type).toBe('sast');
    expect(report.vulnerabilities.length).toBeGreaterThan(0);
    expect(report.vulnerabilities[0]?.category).toBe('sast');
    expect(report.vulnerabilities[0]?.location.file).toBe('src/config.ts');
  });

  it('refuses a format-specific output flag with no value', () => {
    for (const flag of ['--junit-xml', '--gitlab-sast', '--sarif']) {
      const run = runCli([...scanOnce, flag], scannerPathEnv(bin));
      expect(run.status, flag).toBe(3);
      expect(run.output).toContain(`${flag} needs a file path`);
      expect(run.output).not.toContain('Starting scan');
    }
  });
});

describe('--output writes a local file only', () => {
  it('writes the report to the file and keeps stdout free of the document', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-output-'));
    const file = join(directory, 'report.json');
    const run = runCli([...scanOnce, '--format', 'json', '-o', file], scannerPathEnv(bin));
    expect(run.status).toBe(0);
    const document = JSON.parse(readFileSync(file, 'utf8')) as { findings: unknown[] };
    expect(document.findings.length).toBeGreaterThan(0);
    expect(run.stdout).not.toContain('"findings"');
  });

  it('refuses --output with no value instead of silently printing to stdout', () => {
    const run = runCli([...scanOnce, '--output'], scannerPathEnv(bin));
    expect(run.status).toBe(3);
    expect(run.output).toContain('--output needs a file path');
    expect(run.output).not.toContain('Starting scan');
  });

  it('refuses a URL destination and creates no file for it', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-url-'));
    const run = runCli([...scanOnce, '--output', 'https://example.invalid/upload'], {
      ...scannerPathEnv(bin),
      ARNIKO_TEST_CWD: directory,
    });
    expect(run.status).toBe(3);
    expect(run.output).toContain('remote URL destinations are not supported');
    expect(run.output).not.toContain('Starting scan');
    expect(existsSync(join(fixture, 'https:'))).toBe(false);
  });

  it('refuses a directory for --output and the format-specific output flags', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-dir-'));
    for (const flag of ['--output', '--sarif', '--junit-xml', '--gitlab-sast']) {
      const run = runCli([...scanOnce, flag, directory], scannerPathEnv(bin));
      expect(run.status, flag).toBe(3);
      expect(run.output).toContain(`${flag} ${directory} is a directory; give a file path`);
      expect(run.output).not.toContain('Starting scan');
    }
  });
});

describe('--files-with-matches', () => {
  it('refuses to run without --experimental', () => {
    const run = runCli([...scanOnce, '--files-with-matches'], scannerPathEnv(bin));
    expect(run.status).toBe(3);
    expect(run.output).toContain('--files-with-matches is experimental; pass --experimental to enable it');
    expect(run.output).not.toContain('Starting scan');
  });

  it('prints only target names containing a finding, once each, and no counts', () => {
    const run = runCli([...scanOnce, '--files-with-matches', '--experimental'], scannerPathEnv(bin));
    expect(run.status).toBe(0);
    expect(run.stdout).toBe('src/config.ts\n');
    expect(run.stderr).toContain('Coverage:');
  });

  it('prints nothing when the scan found nothing, and still says so on stderr', () => {
    const run = runCli([...scanOnce, '--files-with-matches', '--experimental'], scannerPathEnv(cleanBin));
    expect(run.status).toBe(0);
    expect(run.stdout).toBe('');
    expect(run.stderr).toContain('Coverage:');
  });

  it('refuses to combine with --format or a format selector', () => {
    for (const extra of [['--format', 'json'], ['--emacs']]) {
      const run = runCli([...scanOnce, '--files-with-matches', '--experimental', ...extra], scannerPathEnv(bin));
      expect(run.status).toBe(3);
      expect(run.output).toContain('cannot be combined with --format');
    }
  });

  it('refuses a format selector on a command other than scan', () => {
    const result = spawnSync(process.execPath, [cli, 'sbom', '--emacs'], {
      cwd: fixture,
      encoding: 'utf8',
      env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
    });
    expect(result.status).toBe(3);
    expect(`${result.stdout}${result.stderr}`).toContain('--emacs only applies to `arniko scan`');
  });
});

