/**
 * The local ignore and default-exclusion contract through the built CLI
 * (SEM-PLAT-067 path-ignore configuration, SEM-PLAT-068 default target
 * exclusions).
 *
 * The credential scanner is the native file walker these tests observe: a
 * fixture file holds a credential-shaped pair, so a selected file is named in
 * the report and a skipped file is not. A malformed ignore rule or a
 * `:include` that leaves the project root is configuration the operator must
 * see named, not a raw regular-expression crash.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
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
  const root = mkdtempSync(join(tmpdir(), 'arniko-ignore-contract-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  return root;
}

function initRepo(root: string): void {
  execFileSync('git', ['init', '-q', '-b', 'main'], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_TERMINAL_PROMPT: '0' },
  });
}

function scan(root: string, extra: string[] = []): Run {
  const cwd = statSync(root).isDirectory() ? root : dirname(root);
  return run(
    ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json', ...extra],
    cwd
  );
}

describe('malformed ignore configuration is named, never a raw regex error', () => {
  it('names .semgrepignore and the pattern for a rule that does not compile', () => {
    const root = fixture({ 'src/keep.ts': CREDENTIAL, '.semgrepignore': 'ok.ts\n[z-a]\n' });
    const result = scan(root);
    expect(result.status).toBe(3);
    expect(result.output).toContain('.semgrepignore');
    expect(result.output).toContain('[z-a]');
    expect(result.output).not.toMatch(/Invalid regular expression/);
  });

  it('names .gitignore and the pattern for a rule that does not compile', () => {
    const root = fixture({ 'src/keep.ts': CREDENTIAL, '.gitignore': 'ok.ts\n[z-a]\n' });
    initRepo(root);
    const result = scan(root);
    expect(result.status).toBe(3);
    expect(result.output).toContain('.gitignore');
    expect(result.output).toContain('[z-a]');
    expect(result.output).not.toMatch(/Invalid regular expression/);
  });

  it('names the flag and the pattern for a malformed --exclude or --include glob', () => {
    const root = fixture({ 'src/keep.ts': CREDENTIAL });
    for (const flag of ['--exclude', '--include']) {
      const result = scan(root, [flag, '[z-a]']);
      expect(result.status, `${flag}: ${result.output}`).toBe(3);
      expect(result.output).toContain(flag);
      expect(result.output).toContain('[z-a]');
      expect(result.output).not.toMatch(/Invalid regular expression/);
    }
  });

  it('names an included ignore file whose rule does not compile', () => {
    const root = fixture({ 'src/keep.ts': CREDENTIAL, '.semgrepignore': ':include common.ignore\n', 'common.ignore': '[z-a]\n' });
    const result = scan(root);
    expect(result.status).toBe(3);
    expect(result.output).toContain('common.ignore');
    expect(result.output).toContain('[z-a]');
    expect(result.output).not.toMatch(/Invalid regular expression/);
  });

  it('names .semgrepignore when it cannot be read as a file', () => {
    const root = fixture({ 'src/keep.ts': CREDENTIAL, '.semgrepignore/placeholder': '' });
    const result = scan(root);
    expect(result.status).toBe(3);
    expect(result.output).toContain('.semgrepignore');
    expect(result.output).toMatch(/could not be read|not a file|directory/i);
  });
});

describe(':include stays inside the project root', () => {
  it('refuses a relative :include that escapes the project root', () => {
    const outside = fixture({ 'secret.ignore': 'src/keep.ts\n' });
    const root = fixture({
      'src/keep.ts': CREDENTIAL,
      '.semgrepignore': `:include ../${basename(outside)}/secret.ignore\n`,
    });
    const result = scan(root);
    expect(result.status).toBe(3);
    expect(result.output).toContain(':include');
    expect(result.output).toMatch(/project root|outside/i);
  });

  it('refuses an absolute :include outside the project root', () => {
    const outside = fixture({ 'secret.ignore': 'src/keep.ts\n' });
    const root = fixture({
      'src/keep.ts': CREDENTIAL,
      '.semgrepignore': `:include ${join(outside, 'secret.ignore')}\n`,
    });
    const result = scan(root);
    expect(result.status).toBe(3);
    expect(result.output).toContain(':include');
    expect(result.output).toMatch(/project root|outside/i);
  });

  it('reads a nested :include that stays inside the project root', () => {
    const root = fixture({
      'src/keep.ts': CREDENTIAL,
      'src/drop.ts': CREDENTIAL,
      '.semgrepignore': ':include config/extra.ignore\n',
      'config/extra.ignore': 'src/drop.ts\n',
    });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('src/keep.ts');
    expect(result.stdout).not.toContain('src/drop.ts');
  });
});

describe('default target exclusions and their override paths', () => {
  it('excludes the default VCS, build, dependency, test, minified and env paths without spilling into siblings', () => {
    const root = fixture({
      'src/app.ts': CREDENTIAL,
      'tests/t.ts': CREDENTIAL,
      'test/u.ts': CREDENTIAL,
      'tests2/keep.ts': CREDENTIAL,
      'build/out.ts': CREDENTIAL,
      'builder/keep.ts': CREDENTIAL,
      'node_modules/pkg/index.ts': CREDENTIAL,
      'vendor/lib.ts': CREDENTIAL,
      'dist/bundle.ts': CREDENTIAL,
      'src/app.min.js': CREDENTIAL,
      'src/app.js': CREDENTIAL,
      '.env/secret.ts': CREDENTIAL,
      '.git/hook.ts': CREDENTIAL,
    });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    for (const kept of ['src/app.ts', 'tests2/keep.ts', 'builder/keep.ts', 'src/app.js']) {
      expect(result.stdout, kept).toContain(kept);
    }
    for (const dropped of ['tests/t.ts', 'test/u.ts', 'build/out.ts', 'node_modules', 'vendor/lib.ts', 'dist/bundle.ts', 'src/app.min.js', '.env/secret.ts', '.git/hook.ts']) {
      expect(result.stdout, dropped).not.toContain(dropped);
    }
    expect(result.output).toMatch(/skipped \(.*semgrepignore/);
  });

  it('lets a project .semgrepignore replace the defaults while .git stays excluded', () => {
    const root = fixture({
      'build/out.ts': CREDENTIAL,
      'tests/t.ts': CREDENTIAL,
      'src/app.min.js': CREDENTIAL,
      '.git/hook.ts': CREDENTIAL,
      '.semgrepignore': '# the project file replaces the default template\n',
    });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    for (const kept of ['build/out.ts', 'tests/t.ts', 'src/app.min.js']) expect(result.stdout, kept).toContain(kept);
    expect(result.stdout).not.toContain('.git/hook.ts');
  });

  it('scans an explicitly named file under a default-excluded directory, but honours a file-level default pattern', () => {
    const root = fixture({ 'tests/keep.ts': CREDENTIAL, 'src/app.min.js': CREDENTIAL });
    const explicitDirFile = scan(join(root, 'tests', 'keep.ts'));
    expect(explicitDirFile.status, explicitDirFile.output).toBe(0);
    expect(explicitDirFile.stdout).toContain('keep.ts');

    const explicitMinified = scan(join(root, 'src', 'app.min.js'));
    expect(explicitMinified.status).toBe(2);
    expect(explicitMinified.output).toMatch(/Scan did not run: ignored by \.semgrepignore/);
  });

  it('applies the last matching rule in a .semgrepignore, so a later negation re-selects a file', () => {
    const root = fixture({
      'src/keep.ts': CREDENTIAL,
      'src/drop.ts': CREDENTIAL,
      '.semgrepignore': '*.ts\n!src/keep.ts\n',
    });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('src/keep.ts');
    expect(result.stdout).not.toContain('src/drop.ts');
  });

  it('reads only the project-root .semgrepignore; a nested .semgrepignore is not consulted unless included', () => {
    const root = fixture({
      'nested/drop.ts': CREDENTIAL,
      'nested/.semgrepignore': 'nested/drop.ts\n',
      '.semgrepignore': '# only the project-root file and its :include chain apply\n',
    });
    const result = scan(root);
    expect(result.status, result.output).toBe(0);
    expect(result.stdout).toContain('nested/drop.ts');

    writeFileSync(join(root, '.semgrepignore'), ':include nested/.semgrepignore\n');
    const included = scan(root);
    expect(included.status, included.output).toBe(0);
    expect(included.stdout).not.toContain('nested/drop.ts');
  });
});
