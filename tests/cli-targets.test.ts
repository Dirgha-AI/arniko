/**
 * Target selection through the built CLI: `--include`, `--exclude`,
 * `.semgrepignore`, `--use-git-ignore`/`--no-git-ignore` and `--project-root`.
 *
 * The credential scanner is the native file walker these tests observe: a
 * fixture file holds a credential-shaped pair, so a selected file is named in
 * the report and a skipped file is not. `pnpm build` must run before this file.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const KEY_ID = 'AKIA' + 'Q7XZ2M4PNB6TLK3D';
const SECRET_KEY = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';
const CREDENTIAL = `export const awsKey = '${KEY_ID}';\nexport const awsSecret = '${SECRET_KEY}';\n`;

interface Run { status: number | null; stdout: string; stderr: string; output: string }

function run(args: string[], cwd: string): Run {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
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
  const root = mkdtempSync(join(tmpdir(), 'arniko-targets-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  return root;
}

function git(root: string, args: string[]): void {
  execFileSync('git', args, {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_TERMINAL_PROMPT: '0' },
  });
}

function scan(root: string, extra: string[]): Run {
  return run(
    ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json', ...extra],
    root
  );
}

describe('--exclude skips matching paths and overrides .semgrepignore', () => {
  it('skips a file and a directory, accepts the option repeatedly, and anchors a leading slash', () => {
    const root = fixture({
      'src/keep.ts': CREDENTIAL,
      'src/drop.ts': CREDENTIAL,
      'generated/out.ts': CREDENTIAL,
      'a/skip/me.ts': CREDENTIAL,
      'skip/root.ts': CREDENTIAL,
      '.semgrepignore': '!src/drop.ts\n',
    });
    const result = scan(root, ['--exclude', 'src/drop.ts', '--exclude', 'generated', '--exclude', '/skip']);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('src/keep.ts');
    expect(result.stdout).toContain('a/skip/me.ts');
    expect(result.stdout).not.toContain('src/drop.ts');
    expect(result.stdout).not.toContain('generated/out.ts');
    expect(result.stdout).not.toContain('skip/root.ts');
    expect(result.output).toMatch(/3 exclude/);
  });
});

describe('--include narrows the selected files after the other filters', () => {
  it('keeps only matching files, never re-includes an ignored one, and accepts several patterns', () => {
    const root = fixture({ 'src/a.ts': CREDENTIAL, 'src/b.py': CREDENTIAL, 'tests/c.ts': CREDENTIAL, 'other/d.ts': CREDENTIAL });
    const result = scan(root, ['--include', '*.py', '--include', 'src']);
    expect(result.stdout).toContain('src/a.ts');
    expect(result.stdout).toContain('src/b.py');
    expect(result.stdout).not.toContain('other/d.ts');
    // tests/ is in the default .semgrepignore; --include does not override it.
    expect(result.stdout).not.toContain('tests/c.ts');
  });
});

describe('.semgrepignore uses gitignore-style patterns', () => {
  it('replaces the default template when the project has its own file', () => {
    const root = fixture({
      'tests/keep.ts': CREDENTIAL,
      'src/app.ts': CREDENTIAL,
      'src/skip/me.ts': CREDENTIAL,
      '.semgrepignore': 'src/skip/\n',
    });
    const result = scan(root, []);
    expect(result.stdout).toContain('tests/keep.ts');
    expect(result.stdout).toContain('src/app.ts');
    expect(result.stdout).not.toContain('src/skip/me.ts');
  });
  it('reads :include directives and refuses any other colon directive', () => {
    const root = fixture({
      'src/app.ts': CREDENTIAL,
      'src/skip/me.ts': CREDENTIAL,
      '.gitignore': 'src/skip/\n',
      '.semgrepignore': ':include .gitignore\n',
    });
    const included = scan(root, []);
    expect(included.stdout).toContain('src/app.ts');
    expect(included.stdout).not.toContain('src/skip/me.ts');
    writeFileSync(join(root, '.semgrepignore'), ':bogus thing\n');
    const refused = scan(root, []);
    expect(refused.status).toBe(3);
    expect(refused.output).toMatch(/unsupported directive/);
  });
});

describe('--use-git-ignore and --no-git-ignore', () => {
  it('respects .gitignore by default, exempts tracked files, and scans ignored files with --no-git-ignore', () => {
    const root = fixture({ 'tracked.ts': CREDENTIAL, 'src/app.ts': CREDENTIAL });
    git(root, ['init', '-q', '-b', 'main']);
    git(root, ['config', 'user.name', 'Fixture Author']);
    git(root, ['config', 'user.email', 'fixture@example.test']);
    git(root, ['config', 'commit.gpgsign', 'false']);
    git(root, ['add', 'tracked.ts', 'src/app.ts']);
    git(root, ['commit', '-q', '-m', 'fixture']);
    writeFileSync(join(root, '.gitignore'), 'ignored.ts\ntracked.ts\n');
    writeFileSync(join(root, 'ignored.ts'), CREDENTIAL);
    const respecting = scan(root, []);
    expect(respecting.stdout).toContain('src/app.ts');
    expect(respecting.stdout).toContain('tracked.ts');
    expect(respecting.stdout).not.toContain('ignored.ts');
    const ignoring = scan(root, ['--no-git-ignore']);
    expect(ignoring.stdout).toContain('ignored.ts');
  });
});

describe('default .semgrepignore handling', () => {
  it('skips the default build, vendor, dependency and test paths, and always skips .git', () => {
    const root = fixture({
      'src/app.ts': CREDENTIAL,
      'node_modules/pkg/index.ts': CREDENTIAL,
      'build/out.ts': CREDENTIAL,
      'vendor/lib.ts': CREDENTIAL,
      'tests/t.ts': CREDENTIAL,
      '.git/hook.ts': CREDENTIAL,
    });
    const result = scan(root, ['--include', '*.ts']);
    expect(result.stdout).toContain('src/app.ts');
    expect(result.stdout).not.toContain('node_modules');
    expect(result.stdout).not.toContain('build/out.ts');
    expect(result.stdout).not.toContain('vendor/lib.ts');
    expect(result.stdout).not.toContain('tests/t.ts');
    expect(result.stdout).not.toContain('.git/hook.ts');
  });
  it('keeps .git excluded even when a user .semgrepignore omits it', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL, '.git/hook.ts': CREDENTIAL, '.semgrepignore': '# none\n' });
    const result = scan(root, ['--include', '*.ts']);
    expect(result.stdout).toContain('src/app.ts');
    expect(result.stdout).not.toContain('.git/hook.ts');
  });
});

describe('--project-root sets the directory ignore files are read from', () => {
  it('reads .semgrepignore from the project root when the target is a subdirectory', () => {
    const root = fixture({ 'sub/skip/a.ts': CREDENTIAL, 'sub/keep.ts': CREDENTIAL, '.semgrepignore': 'sub/skip/\n' });
    const result = scan(root, ['--target', join(root, 'sub'), '--project-root', root]);
    expect(result.stdout).toContain('keep.ts');
    expect(result.stdout).not.toContain('skip/a.ts');
  });
  it('assumes no VCS for the explicit project root, so .gitignore is not consulted', () => {
    const root = fixture({ 'sub/keep.ts': CREDENTIAL, '.semgrepignore': '# none\n' });
    git(root, ['init', '-q', '-b', 'main']);
    writeFileSync(join(root, '.gitignore'), 'keep.ts\n');
    const result = scan(root, ['--target', join(root, 'sub'), '--project-root', root]);
    expect(result.stdout).toContain('keep.ts');
  });
  it('refuses a project root that is not a directory ancestor of the target', () => {
    const root = fixture({ 'sub/keep.ts': CREDENTIAL, 'other/x.ts': CREDENTIAL });
    const result = scan(root, ['--target', join(root, 'sub'), '--project-root', join(root, 'other')]);
    expect(result.status).toBe(3);
    expect(result.output).toMatch(/not a directory ancestor/);
  });
});

describe('selectTargets', () => {
  it('reports why each skipped path was skipped', async () => {
    const { selectTargets } = await import('../src/cli/targets.js');
    const root = fixture({ 'src/app.ts': CREDENTIAL, 'tests/t.ts': CREDENTIAL });
    const selection = selectTargets(root, {});
    expect(selection.files.map((file) => file.slice(root.length + 1))).toEqual(['src/app.ts']);
    expect(selection.skipped).toEqual(
      expect.arrayContaining([expect.objectContaining({ path: 'tests/', kind: 'semgrepignore' })])
    );
  });
  it('throws a TargetSelectionError for a project root outside the target', async () => {
    const { selectTargets, TargetSelectionError } = await import('../src/cli/targets.js');
    const root = fixture({ 'a/x.ts': CREDENTIAL, 'b/y.ts': CREDENTIAL });
    expect(() => selectTargets(join(root, 'a'), { projectRoot: join(root, 'b') })).toThrow(TargetSelectionError);
  });
});