/**
 * Target selection through the built CLI: `--include`, `--exclude`, `.semgrepignore`, `--use-git-ignore`/`--no-git-ignore`
 * and `--project-root`. The credential scanner is the native file walker these tests observe; `pnpm build` must run first.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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
  const stdout = result.stdout ?? ''; const stderr = result.stderr ?? '';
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

function initRepo(root: string): void {
  git(root, ['init', '-q', '-b', 'main']);
  git(root, ['config', 'user.name', 'Fixture Author']); git(root, ['config', 'user.email', 'fixture@example.test']);
  git(root, ['config', 'commit.gpgsign', 'false']);
}

function scan(root: string, extra: string[], tools = 'arniko-secrets'): Run {
  return run(['scan', '--target', root, '--tools', tools, '--no-graph', '--fail-on', 'none', '--format', 'json', ...extra], root);
}

describe('--exclude and --include', () => {
  it('--exclude skips a file and a directory, repeats, anchors a leading slash, and overrides .semgrepignore', () => {
    const root = fixture({
      'src/keep.ts': CREDENTIAL, 'src/drop.ts': CREDENTIAL, 'generated/out.ts': CREDENTIAL,
      'a/skip/me.ts': CREDENTIAL, 'skip/root.ts': CREDENTIAL, '.semgrepignore': '!src/drop.ts\n',
    });
    const result = scan(root, ['--exclude', 'src/drop.ts', '--exclude', 'generated', '--exclude', '/skip']);
    expect(result.status, result.output).toBe(0);
    for (const kept of ['src/keep.ts', 'a/skip/me.ts']) expect(result.stdout).toContain(kept);
    for (const dropped of ['src/drop.ts', 'generated/out.ts', 'skip/root.ts']) expect(result.stdout).not.toContain(dropped);
    expect(result.output).toMatch(/3 exclude/);
  });

  it('--include narrows after the other filters and never re-includes an ignored file', () => {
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
  it('replaces the default template, reads :include, honours character classes, and refuses other colon directives', () => {
    const root = fixture({
      'tests/keep.ts': CREDENTIAL, 'src/app.ts': CREDENTIAL, 'src/skip/me.ts': CREDENTIAL, 'src/skip1.ts': CREDENTIAL,
      'src/skipx.ts': CREDENTIAL, '.gitignore': 'src/skip/\n', '.semgrepignore': ':include .gitignore\nsrc/skip[0-9].ts\n',
    });
    const included = scan(root, []);
    for (const kept of ['tests/keep.ts', 'src/app.ts', 'src/skipx.ts']) expect(included.stdout).toContain(kept);
    for (const dropped of ['src/skip/me.ts', 'src/skip1.ts']) expect(included.stdout).not.toContain(dropped);
    writeFileSync(join(root, '.semgrepignore'), ':bogus thing\n');
    const refused = scan(root, []);
    expect(refused.status).toBe(3); expect(refused.output).toMatch(/unsupported directive/);
  });
});

describe('--use-git-ignore and --no-git-ignore', () => {
  it('respects .gitignore by default, exempts tracked files and their directories, and scans ignored files with --no-git-ignore', () => {
    const root = fixture({ 'tracked.ts': CREDENTIAL, 'src/app.ts': CREDENTIAL, 'ignored-dir/keep.ts': CREDENTIAL });
    initRepo(root);
    git(root, ['add', 'tracked.ts', 'src/app.ts']);
    git(root, ['add', '-f', 'ignored-dir/keep.ts']);
    git(root, ['commit', '-q', '-m', 'fixture']);
    writeFileSync(join(root, '.gitignore'), 'ignored.ts\ntracked.ts\nignored-dir/\n');
    writeFileSync(join(root, 'ignored.ts'), CREDENTIAL);
    writeFileSync(join(root, 'ignored-dir', 'other.ts'), CREDENTIAL);
    const respecting = scan(root, []);
    for (const kept of ['src/app.ts', 'tracked.ts', 'ignored-dir/keep.ts']) expect(respecting.stdout).toContain(kept);
    for (const dropped of ['ignored.ts', 'ignored-dir/other.ts']) expect(respecting.stdout).not.toContain(dropped);
    expect(scan(root, ['--no-git-ignore']).stdout).toContain('ignored.ts');
  });

  it('reads .gitignore files from the project root down to a subdirectory target', () => {
    const root = fixture({ 'sub/deep/drop.ts': CREDENTIAL, 'sub/deep/keep.ts': CREDENTIAL, 'sub/.gitignore': 'drop.ts\n' });
    initRepo(root);
    const result = scan(join(root, 'sub', 'deep'), []);
    expect(result.stdout).toContain('keep.ts');
    expect(result.stdout).not.toContain('drop.ts');
  });
});

describe('default .semgrepignore handling', () => {
  it('skips the default build, vendor, dependency and test paths, and always skips .git', () => {
    const root = fixture({
      'src/app.ts': CREDENTIAL, 'node_modules/pkg/index.ts': CREDENTIAL, 'build/out.ts': CREDENTIAL,
      'vendor/lib.ts': CREDENTIAL, 'tests/t.ts': CREDENTIAL, '.git/hook.ts': CREDENTIAL,
    });
    const result = scan(root, ['--include', '*.ts']);
    expect(result.stdout).toContain('src/app.ts');
    for (const skipped of ['node_modules', 'build/out.ts', 'vendor/lib.ts', 'tests/t.ts', '.git/hook.ts']) expect(result.stdout).not.toContain(skipped);
    writeFileSync(join(root, '.semgrepignore'), '# none\n');
    const userFile = scan(root, ['--include', '*.ts']);
    expect(userFile.stdout).toContain('src/app.ts');
    expect(userFile.stdout).not.toContain('.git/hook.ts');
  });
});

describe('the selected files are authoritative for the native scanners', () => {
  it('reads a selected file under a directory the scanner walker would skip on its own', () => {
    const root = fixture({ 'build/selected.ts': CREDENTIAL, '.semgrepignore': '# none\n' });
    const secrets = scan(root, []);
    expect(secrets.status, secrets.output).toBe(0); expect(secrets.stdout).toContain('build/selected.ts');
    const iacRoot = fixture({ 'build/Dockerfile': 'FROM node:20\nUSER root\nRUN echo hi\n', '.semgrepignore': '# none\n' });
    const iac = scan(iacRoot, [], 'arniko-iac');
    expect(iac.status, iac.output).toBe(0); expect(iac.stdout).toContain('ARNIKO_DOCKER_LAST_USER_NOT_ROOT');
  });
});

describe('the coverage census counts only selected files', () => {
  it('filters the ready-graph census by the selection', () => {
    const root = fixture({ 'src/app.ts': CREDENTIAL, 'src/drop.ts': CREDENTIAL });
    const result = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--graph', '--fail-on', 'none', '--format', 'json', '--exclude', 'src/drop.ts'], root);
    const analysis = (JSON.parse(result.stdout) as { coverage: { analysis: { graph: { status: string }; seen: number; indexed: number } } }).coverage.analysis;
    expect(analysis.graph.status).toBe('ready'); expect(analysis.seen).toBe(1); expect(analysis.indexed).toBe(1);
  });

  it('reports a selected file under a graph-skipped directory as excluded, not dropped', () => {
    const root = fixture({ 'build/selected.ts': CREDENTIAL, 'src/app.ts': CREDENTIAL, '.semgrepignore': '# none\n' });
    const result = run(['scan', '--target', root, '--tools', 'arniko-secrets', '--graph', '--fail-on', 'none', '--format', 'json', '--include', 'build/selected.ts'], root);
    const analysis = (JSON.parse(result.stdout) as { coverage: { analysis: { seen: number; indexed: number; notAnalysed: Array<{ reason: string; files: string[] }> } } }).coverage.analysis;
    expect(analysis.seen).toBe(1); expect(analysis.indexed).toBe(0);
    expect(analysis.notAnalysed).toContainEqual({ reason: 'excluded', files: ['build/selected.ts'], count: 1 });
  });
});

describe('--project-root sets the directory ignore files are read from', () => {
  it('reads .semgrepignore from the project root, assumes no VCS, and matches a symlinked target on its resolved path', () => {
    const root = fixture({ 'sub/skip/a.ts': CREDENTIAL, 'sub/keep.ts': CREDENTIAL, '.semgrepignore': 'sub/skip/\n' });
    const sub = scan(root, ['--target', join(root, 'sub'), '--project-root', root]);
    expect(sub.stdout).toContain('keep.ts'); expect(sub.stdout).not.toContain('skip/a.ts');

    const repo = fixture({ 'sub/keep.ts': CREDENTIAL, '.semgrepignore': '# none\n' });
    initRepo(repo);
    writeFileSync(join(repo, '.gitignore'), 'keep.ts\n');
    expect(scan(repo, ['--target', join(repo, 'sub'), '--project-root', repo]).stdout).toContain('keep.ts');

    const linked = fixture({ 'real/src/drop.ts': CREDENTIAL, 'real/src/keep.ts': CREDENTIAL, 'real/Dockerfile': 'FROM node:20\nUSER root\nRUN echo hi\n', '.semgrepignore': 'real/src/drop.ts\n' });
    symlinkSync(join(linked, 'real'), join(linked, 'alias'));
    const viaLink = scan(linked, ['--target', join(linked, 'alias'), '--project-root', linked]);
    expect(viaLink.status, viaLink.output).toBe(0); expect(viaLink.stdout).toContain('keep.ts'); expect(viaLink.stdout).not.toContain('drop.ts');
    const graphScan = run(['scan', '--target', join(linked, 'alias'), '--tools', 'arniko-secrets', '--graph', '--fail-on', 'none', '--format', 'json', '--project-root', linked], linked);
    const analysis = (JSON.parse(graphScan.stdout) as { coverage: { analysis: { seen: number; indexed: number } } }).coverage.analysis;
    expect(analysis.seen).toBe(1); expect(analysis.indexed).toBe(1);
    const iac = scan(linked, ['--target', join(linked, 'alias'), '--project-root', linked], 'arniko-iac');
    expect(iac.stdout).toContain('ARNIKO_DOCKER_LAST_USER_NOT_ROOT');
    const plain = run(['scan', '--target', join(linked, 'alias'), '--tools', 'arniko-secrets', '--graph', '--fail-on', 'none', '--format', 'json'], linked);
    const plainAnalysis = (JSON.parse(plain.stdout) as { coverage: { analysis: { seen: number; indexed: number } } }).coverage.analysis;
    expect(plainAnalysis.seen).toBe(2); expect(plainAnalysis.indexed).toBe(2);
  });

  it('refuses a project root that is not a directory ancestor of the target', () => {
    const root = fixture({ 'sub/keep.ts': CREDENTIAL, 'other/x.ts': CREDENTIAL });
    const result = scan(root, ['--target', join(root, 'sub'), '--project-root', join(root, 'other')]);
    expect(result.status).toBe(3); expect(result.output).toMatch(/not a directory ancestor/);
  });
});

describe('a run that selects nothing exits 2 without starting a scanner', () => {
  it('prints the reason and exits 2, and --history still reads the history', () => {
    const root = fixture({ 'keep.ts': CREDENTIAL, '.semgrepignore': '# none\n' });
    initRepo(root);
    git(root, ['add', 'keep.ts']);
    git(root, ['commit', '-q', '-m', 'fixture']);
    writeFileSync(join(root, 'keep.ts'), 'export const x = 1;\n');
    const empty = scan(root, ['--exclude', '**']);
    expect(empty.status).toBe(2); expect(empty.output).toContain('Scan did not run'); expect(empty.output).not.toMatch(/Coverage:/);
    const history = scan(root, ['--exclude', '**', '--history']);
    expect(history.status, history.output).toBe(0);
    expect((JSON.parse(history.stdout) as { findings: unknown[] }).findings.length).toBeGreaterThan(0);
  });
});
