/**
 * The extra output streams: `--<format>-output <file>` beside the primary
 * `--format`.
 *
 * One scan produces one contract document, and every stream is a projection of
 * it. A pipeline that wants JSON for its own tooling and SARIF for code
 * scanning should not have to run the scan twice.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { fakeOpenGrep, scannerPathEnv } from './support/fake-opengrep.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
  output: string;
}

function runCli(args: string[], cwd: string, env: NodeJS.ProcessEnv = {}): CliRun {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ...env },
  });
  if (result.error) throw result.error;
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  return { status: result.status, stdout, stderr, output: `${stdout}${stderr}` };
}

const report = {
  version: '2.0.0',
  results: [
    {
      check_id: 'rule-one',
      path: 'src/app.py',
      start: { line: 2, col: 1 },
      end: { line: 2, col: 8 },
      extra: { severity: 'ERROR', message: 'one finding', lines: 'exit(1)', metadata: {} },
    },
  ],
  errors: [],
  paths: { scanned: ['src/app.py'] },
};

const bin = fakeOpenGrep(report);

function scratchTree(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-cli-streams-'));
  writeFileSync(join(root, 'app.py'), 'import sys\nexit(1)\n');
  return root;
}

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('--<format>-output streams', () => {
  it('writes every requested format beside the primary output', () => {
    const root = scratchTree();
    const run = runCli(
      [
        'scan',
        '--tools',
        'opengrep',
        '--target',
        root,
        '--format',
        'table',
        '--no-graph',
        '--json-output',
        join(root, 'out.json'),
        '--sarif-output',
        join(root, 'out.sarif'),
        '--gitlab-sast-output',
        join(root, 'out.gitlab-sast.json'),
        '--gitlab-secrets-output',
        join(root, 'out.gitlab-secrets.json'),
        '--junit-xml-output',
        join(root, 'out.junit.xml'),
        '--emacs-output',
        join(root, 'out.emacs'),
        '--vim-output',
        join(root, 'out.vim'),
        '--text-output',
        join(root, 'out.txt'),
        '--csv-output',
        join(root, 'out.csv'),
        '--checkstyle-output',
        join(root, 'out.checkstyle.xml'),
        '--github-output',
        join(root, 'out.github'),
      ],
      root,
      scannerPathEnv(bin)
    );
    expect(run.status).toBe(0);
    const json = JSON.parse(readFileSync(join(root, 'out.json'), 'utf8')) as { findings: unknown[] };
    expect(json.findings).toHaveLength(1);
    const sarif = JSON.parse(readFileSync(join(root, 'out.sarif'), 'utf8')) as { runs: Array<{ results: unknown[] }> };
    expect(sarif.runs[0]?.results).toHaveLength(1);
    const gitlabSast = JSON.parse(readFileSync(join(root, 'out.gitlab-sast.json'), 'utf8')) as {
      vulnerabilities: unknown[];
    };
    expect(gitlabSast.vulnerabilities).toHaveLength(1);
    const gitlabSecrets = JSON.parse(readFileSync(join(root, 'out.gitlab-secrets.json'), 'utf8')) as {
      vulnerabilities: unknown[];
    };
    expect(gitlabSecrets.vulnerabilities).toEqual([]);
    expect(readFileSync(join(root, 'out.junit.xml'), 'utf8')).toContain('<testsuite');
    expect(readFileSync(join(root, 'out.emacs'), 'utf8')).toContain('error(rule-one)');
    expect(readFileSync(join(root, 'out.vim'), 'utf8')).toContain(':E:rule-one:');
    expect(readFileSync(join(root, 'out.txt'), 'utf8')).toContain('rule-one');
    expect(readFileSync(join(root, 'out.csv'), 'utf8')).toContain('rule-one');
    expect(readFileSync(join(root, 'out.checkstyle.xml'), 'utf8')).toContain('<checkstyle');
    expect(readFileSync(join(root, 'out.github'), 'utf8')).toContain('::');
    expect(run.output).toContain('json report written to');
  });

  it('keeps stdout a clean document when the primary format is machine-readable', () => {
    const root = scratchTree();
    const run = runCli(
      [
        'scan',
        '--tools',
        'opengrep',
        '--target',
        root,
        '--format',
        'json',
        '--no-graph',
        '--sarif-output',
        join(root, 'out.sarif'),
      ],
      root,
      scannerPathEnv(bin)
    );
    expect(run.status).toBe(0);
    const document = JSON.parse(run.stdout) as { findings: unknown[] };
    expect(document.findings).toHaveLength(1);
    expect(run.stderr).toContain('sarif report written to');
  });

  it('refuses a stream with no path, an unknown stream, and a stream on a non-scan command', () => {
    const root = scratchTree();
    const missing = runCli(['scan', '--target', root, '--json-output'], root, scannerPathEnv(bin));
    expect(missing.status).toBe(3);
    expect(missing.output).toContain('--json-output needs a file path');
    const unknown = runCli(['scan', '--target', root, '--bogus-output', join(root, 'x')], root, scannerPathEnv(bin));
    expect(unknown.status).toBe(3);
    expect(unknown.output).toContain('Unknown option: --bogus-output');
    const elsewhere = runCli(['sbom', '--target', root, '--json-output', join(root, 'x')], root, scannerPathEnv(bin));
    expect(elsewhere.status).toBe(3);
    expect(elsewhere.output).toContain('--<format>-output only applies to');
  });
});
