/**
 * Target scope through the built CLI: `--max-target-bytes`,
 * `--scan-unknown-extensions` / `--skip-unknown-extensions` and `--lang`.
 *
 * The credential scanner is the native file walker these tests observe: a
 * fixture file holds a credential-shaped pair, so a selected file is named in
 * the report and a skipped file is not. `--lang` is observed on a stand-in
 * engine that records the arguments it was handed.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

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

function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

function fixture(files: Record<string, string>): string {
  const root = scratch('arniko-scope-');
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  return root;
}

function scan(root: string, extra: string[] = [], env: NodeJS.ProcessEnv = {}): Run {
  const cwd = statSync(root).isDirectory() ? root : dirname(root);
  return run(
    ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json', ...extra],
    cwd,
    env
  );
}

function findingRules(result: Run): string[] {
  return (JSON.parse(result.stdout) as { findings: Array<{ rule: string }> }).findings.map((finding) => finding.rule);
}

describe('--max-target-bytes skips files larger than the cap', () => {
  it('skips a file over the 1,000,000-byte default and scans the small one', () => {
    const root = fixture({
      'src/small.ts': CREDENTIAL,
      'src/big.ts': `${CREDENTIAL}${'// padding line\n'.repeat(80_000)}`,
    });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('src/small.ts');
    expect(result.stdout).not.toContain('src/big.ts');
    expect(result.output).toMatch(/1 size/);
  });

  it('accepts KB, MB and GB units, and zero or negative disables the filter', () => {
    const root = fixture({
      'src/small.ts': CREDENTIAL,
      'src/big.ts': `${CREDENTIAL}${'// padding line\n'.repeat(80_000)}`,
    });
    for (const value of ['2MB', '2000KB', '1GB', '0', '-1']) {
      const result = scan(root, ['--max-target-bytes', value]);
      expect(result.status, `${value}: ${result.output}`).toBe(0);
      expect(result.stdout, value).toContain('src/big.ts');
    }
    const tooSmall = scan(root, ['--max-target-bytes', '1KB']);
    expect(tooSmall.stdout).not.toContain('src/big.ts');
    expect(tooSmall.output).toMatch(/1 size/);
  });

  it('refuses a value that is not a byte count', () => {
    const root = fixture({ 'src/small.ts': CREDENTIAL });
    const result = scan(root, ['--max-target-bytes', 'abc']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain("--max-target-bytes needs a byte count such as 1500000 or 1.5MB, got 'abc'");
  });

  it('parses byte counts with decimal units', async () => {
    const { parseMaxTargetBytes } = await import('../src/cli/targets.js');
    expect(parseMaxTargetBytes('1500000')).toEqual({ value: 1_500_000 });
    expect(parseMaxTargetBytes('1.5MB')).toEqual({ value: 1_500_000 });
    expect(parseMaxTargetBytes('2KB')).toEqual({ value: 2000 });
    expect(parseMaxTargetBytes('1GB')).toEqual({ value: 1_000_000_000 });
    expect(parseMaxTargetBytes('0')).toEqual({ value: 0 });
    expect(parseMaxTargetBytes('-5')).toEqual({ value: -5 });
    expect('error' in parseMaxTargetBytes('1.5XB')).toBe(true);
  });
});

describe('--scan-unknown-extensions and --skip-unknown-extensions', () => {
  it('skips an explicit file with an unknown extension by default and exits 2', () => {
    const root = fixture({ 'notes.xyz': CREDENTIAL });
    const result = scan(join(root, 'notes.xyz'));
    expect(result.status).toBe(2);
    expect(result.output).toContain('unknown-extension');
    expect(result.output).toContain('Scan did not run: unknown extension');
  });

  it('scans the explicit file when --scan-unknown-extensions is given, and --skip-unknown-extensions negates it', () => {
    const root = fixture({ 'notes.xyz': CREDENTIAL });
    const scanned = scan(join(root, 'notes.xyz'), ['--scan-unknown-extensions']);
    expect(scanned.status, scanned.output).toBe(0);
    expect(findingRules(scanned)).toContain('arniko.secret.generic-api-key');

    const skipped = scan(join(root, 'notes.xyz'), ['--scan-unknown-extensions', '--skip-unknown-extensions']);
    expect(skipped.status).toBe(2);
    expect(skipped.output).toContain('unknown extension');
  });

  it('does not filter files discovered by walking a directory', () => {
    const root = fixture({ 'notes.xyz': CREDENTIAL });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('notes.xyz');
  });

  it('selects an explicit file with a known extension without the flag', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL });
    const result = scan(join(root, 'src', 'app.ts'));
    expect(result.status, result.output).toBe(0);
    expect(findingRules(result)).toContain('arniko.secret.generic-api-key');
  });
});

describe('--lang names the language of an explicit file with an unknown extension', () => {
  function recordingOpenGrep(): { bin: string; log: string } {
    const bin = scratch('arniko-lang-bin-');
    const log = join(bin, 'argv.log');
    const body = `require('node:fs').appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + '\\n');\nprocess.stdout.write(JSON.stringify({version:"2.0.0",results:[],errors:[],paths:{scanned:["script.xyz"]}}));\n`;
    writeFileSync(join(bin, 'opengrep-stub.cjs'), body);
    if (process.platform === 'win32') {
      writeFileSync(join(bin, 'opengrep.cmd'), '@echo off\r\nnode "%~dp0opengrep-stub.cjs"\r\n');
    } else {
      const executable = join(bin, 'opengrep');
      writeFileSync(executable, `#!/usr/bin/env node\n${body}`);
      chmodSync(executable, 0o755);
    }
    return { bin, log };
  }

  it('selects the file and passes --lang to the engine adapter', () => {
    const root = fixture({ 'script.xyz': 'print("hi")\n' });
    const { bin, log } = recordingOpenGrep();
    const result = run(
      ['scan', '--target', join(root, 'script.xyz'), '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json', '--lang', 'python'],
      root,
      { PATH: `${bin}:${process.env['PATH'] ?? ''}` }
    );
    expect(result.status, result.output).toBe(0);
    const argv = readFileSync(log, 'utf8')
      .split('\n')
      .filter((line) => line.trim() !== '')
      .map((line) => JSON.parse(line) as string[]);
    const langArgv = argv.find((entry) => entry.includes('--lang'));
    expect(langArgv, 'the engine was never handed --lang').toBeDefined();
    expect(langArgv![langArgv!.indexOf('--lang') + 1]).toBe('python');
  });

  it('accepts the short -l alias and normalizes it', () => {
    const root = fixture({ 'script.xyz': 'print("hi")\n' });
    const { bin, log } = recordingOpenGrep();
    const result = run(
      ['scan', '--target', join(root, 'script.xyz'), '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json', '-l', 'py'],
      root,
      { PATH: `${bin}:${process.env['PATH'] ?? ''}` }
    );
    expect(result.status, result.output).toBe(0);
    const argv = readFileSync(log, 'utf8')
      .split('\n')
      .filter((line) => line.trim() !== '')
      .map((line) => JSON.parse(line) as string[]);
    const langArgv = argv.find((entry) => entry.includes('--lang'));
    expect(langArgv![langArgv!.indexOf('--lang') + 1]).toBe('python');
  });

  it('refuses a language name it does not know', () => {
    const root = fixture({ 'script.xyz': 'print("hi")\n' });
    const result = run(['scan', '--target', join(root, 'script.xyz'), '--lang', 'cobol'], root);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain("--lang needs a language name");
    expect(result.stderr).toContain("got 'cobol'");
  });
});

describe('paths and language selection never combine', () => {
  it('refuses paths in a rule collection and languages on a check document', async () => {
    const { parseRuleCollection } = await import('../src/extensions/rules.js');
    const { parseCheckDocument } = await import('../src/extensions/spec.js');
    const { WILDCARD_DOCUMENT } = await import('./extensions/fixtures.js');
    const rule = "version: arniko.rules/1\nrules:\n  - id: acme/one-rule\n    message: one rule\n    severity: high\n    languages: [python]\n    paths:\n      include: ['**/*.py']\n    match:\n      all:\n        - kind: text\n          pattern: eval\n";
    const collection = parseRuleCollection(rule, 'paths.rules.yaml');
    expect(collection.collection).toBeNull();
    expect(collection.issues.some((issue) => issue.path === 'rules.0.paths' && /languages/.test(issue.message))).toBe(true);
    const check = parseCheckDocument(WILDCARD_DOCUMENT.replace('match:', 'languages: [typescript]\nmatch:'), 'languages.check.yaml');
    expect(check.check).toBeNull();
    expect(check.issues.map((issue) => issue.message).join(' ')).toMatch(/languages/i);
  });
});
