/**
 * Rule-defined local autofix through the shipped binary: `--autofix` applies the
 * replacements a rule document defines, `--no-autofix` negates it, and a
 * malformed rule document or contradictory flags are usage errors before any
 * scan runs. `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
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
  const result = spawnSync(process.execPath, [cli, 'scan', ...args], {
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

function target(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-autofix-target-'));
  mkdirSync(join(root, 'src'), { recursive: true });
  writeFileSync(join(root, 'src', 'app.py'), 'import os\n\neval(user_input)\nprint("done")\n');
  writeFileSync(join(root, 'package.json'), '{"name":"autofix-fixture","version":"1.0.0"}');
  return root;
}

const finding = {
  check_id: 'arniko.test.eval',
  path: 'src/app.py',
  start: { line: 3, col: 1 },
  end: { line: 3, col: 16 },
  extra: {
    severity: 'ERROR',
    message: 'eval on untrusted input',
    lines: 'eval(user_input)',
    metadata: { cwe: 'CWE-95' },
  },
};

const bin = fakeOpenGrep({ version: '2.0.0', results: [finding] });

function scanArgs(root: string, extra: string[]): string[] {
  return ['--tools', 'opengrep', '--no-graph', '--target', root, ...extra];
}

beforeAll(() => {
  if (!existsSync(cli)) {
    throw new Error(`No built CLI at ${cli}. The integration tests run the shipped binary; run \`pnpm build\` first.`);
  }
});

describe('--autofix and --no-autofix', () => {
  it('applies a literal rule fix to the target file and keeps stdout a clean document', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix: ast.literal_eval(user_input)\n');
    const run = runCli(scanArgs(root, ['--format', 'json', '--fix-rules', rules, '--autofix']), root, scannerPathEnv(bin));
    expect(run.status, run.output).toBe(0);
    expect(JSON.parse(run.stdout)).toHaveProperty('findings');
    expect(run.stderr).toContain('Autofix: 1 patched');
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toBe(
      'import os\n\nast.literal_eval(user_input)\nprint("done")\n',
    );
  });

  it('applies a fix-regex replacement', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    writeFileSync(
      rules,
      'rules:\n  - id: arniko.test.eval\n    fix-regex:\n      regex: "eval\\\\((.+)\\\\)"\n      replacement: "ast.literal_eval($1)"\n',
    );
    const run = runCli(scanArgs(root, ['--fix-rules', rules, '--autofix']), root, scannerPathEnv(bin));
    expect(run.status, run.output).toBe(0);
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toBe(
      'import os\n\nast.literal_eval(user_input)\nprint("done")\n',
    );
  });

  it('leaves the file untouched without --autofix, and --no-autofix negates it', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix: safe()\n');
    const dry = runCli(scanArgs(root, ['--fix-rules', rules]), root, scannerPathEnv(bin));
    expect(dry.status, dry.output).toBe(0);
    expect(dry.output).toContain('dry run: nothing written');
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toContain('eval(user_input)');

    const negated = runCli(scanArgs(root, ['--fix-rules', rules, '--no-autofix']), root, scannerPathEnv(bin));
    expect(negated.status, negated.output).toBe(0);
    expect(negated.output).toContain('dry run: nothing written');
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toContain('eval(user_input)');
  });

  it('refuses --autofix without --fix-rules, and the contradictory pair', () => {
    const root = target();
    const missing = runCli(scanArgs(root, ['--autofix']), root, scannerPathEnv(bin));
    expect(missing.status).toBe(3);
    expect(missing.output).toContain('--autofix needs --fix-rules');
    expect(missing.output).not.toContain('Starting scan');

    const rules = join(root, 'fixes.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix: safe()\n');
    const both = runCli(scanArgs(root, ['--fix-rules', rules, '--autofix', '--no-autofix']), root, scannerPathEnv(bin));
    expect(both.status).toBe(3);
    expect(both.output).toContain('contradict each other');
    expect(both.output).not.toContain('Starting scan');
  });

  it('refuses --fix-rules with no value', () => {
    const root = target();
    const run = runCli(scanArgs(root, ['--fix-rules']), root, scannerPathEnv(bin));
    expect(run.status).toBe(3);
    expect(run.output).not.toContain('Starting scan');
  });

  it('refuses a malformed rule document before anything scans', () => {
    const root = target();
    const rules = join(root, 'bad.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix-regex:\n      regex: "("\n      replacement: x\n');
    const run = runCli(scanArgs(root, ['--fix-rules', rules, '--autofix']), root, scannerPathEnv(bin));
    expect(run.status).toBe(3);
    expect(run.output).toContain('does not compile');
    expect(run.output).not.toContain('Starting scan');
  });

  it('reports a rejected fix and leaves the file byte-identical', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix: "def ("\n');
    const before = readFileSync(join(root, 'src', 'app.py'), 'utf8');
    const run = runCli(scanArgs(root, ['--fix-rules', rules, '--autofix']), root, scannerPathEnv(bin));
    expect(run.status, run.output).toBe(0);
    expect(run.output).toContain('1 rejected');
    expect(run.output).toContain('did not parse');
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toBe(before);
  });
});

describe('SARIF fixes', () => {
  it('embeds fixes, artifactChanges, deletedRegion and insertedContent in --format sarif', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix: ast.literal_eval(user_input)\n');
    const run = runCli(scanArgs(root, ['--format', 'sarif', '--fix-rules', rules]), root, scannerPathEnv(bin));
    expect(run.status, run.output).toBe(0);
    const sarif = JSON.parse(run.stdout) as {
      runs: Array<{ results: Array<{ fixes?: Array<{ description: { text: string }; artifactChanges: Array<{ artifactLocation: { uri: string; uriBaseId?: string }; replacements: Array<{ deletedRegion: Record<string, number>; insertedContent: { text: string } }> }> }> }> }>;
    };
    const fix = sarif.runs[0]?.results?.[0]?.fixes?.[0];
    expect(fix?.description.text).toContain('arniko.test.eval');
    const change = fix?.artifactChanges[0];
    expect(change?.artifactLocation).toMatchObject({ uri: 'src/app.py', uriBaseId: '%SRCROOT%' });
    expect(change?.replacements[0]?.deletedRegion).toMatchObject({ startLine: 3, startColumn: 1, endLine: 3, endColumn: 17 });
    expect(change?.replacements[0]?.insertedContent.text).toBe('ast.literal_eval(user_input)');
    // A SARIF fix artifact is a suggestion: the scan did not write the file.
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toBe('import os\n\neval(user_input)\nprint("done")\n');
  });

  it('writes the same fixes to a --sarif file', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    const out = join(root, 'out.sarif');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix: safe()\n');
    const run = runCli(scanArgs(root, ['--sarif', out, '--fix-rules', rules]), root, scannerPathEnv(bin));
    expect(run.status, run.output).toBe(0);
    const sarif = JSON.parse(readFileSync(out, 'utf8')) as {
      runs: Array<{ results: Array<{ fixes?: Array<{ artifactChanges: Array<{ replacements: Array<{ deletedRegion: Record<string, number>; insertedContent: { text: string } }> }> }> }> }>;
    };
    const replacement = sarif.runs[0]?.results?.[0]?.fixes?.[0]?.artifactChanges[0]?.replacements[0];
    expect(replacement?.deletedRegion).toMatchObject({ startLine: 3, startColumn: 1, endLine: 3, endColumn: 17 });
    expect(replacement?.insertedContent.text).toBe('safe()');
    expect(readFileSync(join(root, 'src', 'app.py'), 'utf8')).toContain('eval(user_input)');
  });

  it('attaches no fixes when the rule fix does not match the finding line', () => {
    const root = target();
    const rules = join(root, 'fixes.yml');
    writeFileSync(rules, 'rules:\n  - id: arniko.test.eval\n    fix-regex:\n      regex: "never_matches"\n      replacement: x\n');
    const run = runCli(scanArgs(root, ['--format', 'sarif', '--fix-rules', rules]), root, scannerPathEnv(bin));
    expect(run.status, run.output).toBe(0);
    const sarif = JSON.parse(run.stdout) as { runs: Array<{ results: Array<{ fixes?: unknown[] }> }> };
    expect(sarif.runs[0]?.results?.[0]?.fixes).toBeUndefined();
  });
});
