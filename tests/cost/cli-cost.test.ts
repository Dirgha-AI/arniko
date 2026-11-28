/**
 * `arniko cost` is a user-facing promise: it prints what a scan will cost before
 * anything runs. This runs the real CLI, so the command is actually wired into
 * the parser and the help text, not only exported from a module.
 */

import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

function runCli(args: string[]) {
  return spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
}

let target: string;

beforeAll(async () => {
  target = await mkdtemp(join(tmpdir(), 'arniko-cost-cli-'));
  await mkdir(join(target, 'src'), { recursive: true });
  await writeFile(
    join(target, 'src/app.ts'),
    Array.from({ length: 500 }, (_, index) => `const value${index} = ${index};`).join('\n')
  );
});

afterAll(async () => {
  await rm(target, { recursive: true, force: true });
});

describe('arniko cost', () => {
  it('prices the same --all set the scan runs, without the opt-in scanners', () => {
    // One definition of --all for both commands: a preview that included a
    // scanner the scan then skips would quote a figure for a run that does not
    // happen, and CodeQL is the heaviest entry in the table.
    const result = runCli(['cost', '--target', target, '--all', '--format', 'json']);

    expect(result.status).toBe(0);
    const preview = JSON.parse(result.stdout);
    expect(preview.tools).not.toContain('codeql');
    expect(preview.tools).toContain('opengrep');
    expect(preview.tools).toContain('bearer');
    // Said out loud, and on stderr for the machine format so stdout stays one
    // document. A preview that silently omits a scanner is how an operator ends
    // up trusting a number for a run that will not happen.
    expect(result.stdout).not.toContain('Not priced by --all');
    expect(result.stderr).toContain('Not priced by --all: codeql');

    const named = JSON.parse(runCli(['cost', '--target', target, '--all', '--tools', 'codeql', '--format', 'json']).stdout);
    expect(named.tools).toContain('codeql');
  });

  it('prints a machine-readable preview of the default scanner set', () => {
    const result = runCli(['cost', '--target', target, '--format', 'json']);

    expect(result.status).toBe(0);
    const preview = JSON.parse(result.stdout);
    expect(preview.files).toBe(1);
    expect(preview.sourceLines).toBe(500);
    expect(preview.tools.length).toBeGreaterThan(1);
    expect(preview.cpuSeconds.high).toBeGreaterThan(preview.cpuSeconds.low);
    expect(preview.modelTokens.high).toBeGreaterThanOrEqual(preview.modelTokens.low);
    expect(preview.assumptions.length).toBeGreaterThan(0);
  });

  it('predicts zero tokens when only local scanners are priced', () => {
    const result = runCli(['cost', '--target', target, '--tools', 'opengrep,betterleaks', '--format', 'json']);

    expect(result.status).toBe(0);
    const preview = JSON.parse(result.stdout);
    expect(preview.modelTokens).toEqual({ low: 0, high: 0 });
    expect(preview.modelSpendUSD).toBeNull();
  });

  it('prices the model spend when a token price is given', () => {
    const result = runCli([
      'cost',
      '--target',
      target,
      '--tools',
      'garak',
      '--token-price',
      '2',
      '--format',
      'json',
    ]);

    expect(result.status).toBe(0);
    const preview = JSON.parse(result.stdout);
    expect(preview.tools).toEqual(['garak']);
    expect(preview.modelTokens.high).toBeGreaterThan(0);
    expect(preview.modelSpendUSD.low).toBeGreaterThan(0);
  });

  it('prints the range, the scanners and the caveat as text', () => {
    const result = runCli(['cost', '--target', target, '--tools', 'opengrep,betterleaks']);

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Cost preview for');
    expect(result.stdout).toContain('opengrep');
    expect(result.stdout).toContain('wall clock');
    expect(result.stdout).toContain('A range, not a promise.');
  });

  it('prices only the files a diff touched', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'arniko-cost-diff-'));
    await mkdir(join(repo, 'src'), { recursive: true });
    const file = join(repo, 'src/app.ts');
    await writeFile(file, Array.from({ length: 100 }, (_, index) => `const a${index} = ${index};`).join('\n'));
    await mkdir(join(repo, 'docs'), { recursive: true });
    await writeFile(join(repo, 'docs/notes.md'), Array.from({ length: 5000 }, () => 'note').join('\n'));

    spawnSync('git', ['-C', repo, 'init', '-q']);
    spawnSync('git', ['-C', repo, 'add', '.']);
    spawnSync('git', ['-C', repo, '-c', 'user.email=t@example.com', '-c', 'user.name=t', 'commit', '-qm', 'base']);
    await writeFile(file, Array.from({ length: 150 }, (_, index) => `const a${index} = ${index};`).join('\n'));

    const result = runCli(['cost', '--target', repo, '--tools', 'opengrep', '--diff', '--format', 'json']);

    expect(result.status).toBe(0);
    const preview = JSON.parse(result.stdout);
    expect(preview.mode).toBe('diff');
    expect(preview.diffRef).toBe('HEAD');
    expect(preview.files).toBe(1);
    expect(preview.sourceLines).toBe(150);
  });

  it('refuses --diff outside a git repository instead of pricing the whole tree', () => {
    const result = runCli(['cost', '--target', target, '--diff']);

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('cannot measure a diff');
  });

  it('refuses a target with nothing to measure instead of printing zeroes', () => {
    const result = runCli(['cost', '--target', join(target, 'no-such-directory')]);

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('Nothing to measure');
  });
});
