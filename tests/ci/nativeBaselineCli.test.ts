import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const projectRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(projectRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs');
let root: string;
let tools: string;
let fork: string;
let baseTip: string;

function git(...args: string[]): string {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', env: process.env }).trim();
}
function commit(name: string, text: string): string {
  writeFileSync(join(root, `${name}.ts`), text);
  git('add', `${name}.ts`);
  git('commit', '--quiet', '-m', name);
  return git('rev-parse', 'HEAD');
}
function ci(args: string[], extra: NodeJS.ProcessEnv = {}) {
  const result = spawnSync(process.execPath, [cli, join(projectRoot, 'src', 'cli.ts'), 'ci',
    '--target', root, '--tools', 'opengrep', '--fail-on', 'none', ...args], {
    encoding: 'utf8', cwd: projectRoot,
    env: { PATH: `${tools}:${process.env.PATH ?? ''}`, HOME: root, TMPDIR: tmpdir(),
      CI: '', GITHUB_EVENT_NAME: '', GITHUB_BASE_REF: '', GITHUB_WORKSPACE: root,
      ARNIKO_GRAPH: 'off', GIT_AUTHOR_NAME: 'CI fixture', GIT_AUTHOR_EMAIL: 'ci@example.invalid',
      GIT_COMMITTER_NAME: 'CI fixture', GIT_COMMITTER_EMAIL: 'ci@example.invalid',
      GIT_AUTHOR_DATE: '2026-01-01T00:00:00Z', GIT_COMMITTER_DATE: '2026-01-01T00:00:00Z', ...extra },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'arniko-baseline-process-'));
  git('init', '--quiet', '--initial-branch=main');
  git('config', 'user.name', 'CI fixture');
  git('config', 'user.email', 'ci@example.invalid');
  fork = commit('fork', 'const fork = 0;\n');
  git('checkout', '--quiet', '-b', 'feature');
  commit('feature', 'const feature = 1;\n');
  git('checkout', '--quiet', 'main');
  baseTip = commit('base-moved', 'const base = 0;\n');
  git('checkout', '--quiet', 'feature');
  tools = join(root, '.bin');
  mkdirSync(tools);
  const program = `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf '2.0.0\\n'
else
cat <<'JSON'
{"results":[],"errors":[],"paths":{"scanned":["fork.ts"]}}
JSON
fi
`;
  writeFileSync(join(tools, 'opengrep'), program);
  chmodSync(join(tools, 'opengrep'), 0o755);
});
afterAll(() => { if (root) rmSync(root, { recursive: true, force: true }); });

describe('native baseline triggers as a real process', () => {
  it('derives the fork point from a ref, and permits an exact commit and opt-out', () => {
    const automatic = ci(['--baseline-ref', 'main', '--head', 'feature']);
    expect(automatic.stderr).toContain(fork);
    expect(automatic.status).toBe(0);
    expect(automatic.stdout).toContain('Files at head:');
    expect(automatic.stdout).not.toContain('head-only discovery');
    expect(fork).not.toBe(baseTip);

    const exact = ci(['--baseline-commit', baseTip, '--head', 'feature']);
    expect(exact.stderr).toContain('Scanning commit baseline');
    expect(exact.status).toBe(0);

    const missing = ci([]);
    expect(missing.status).toBe(3);
    expect(missing.stderr).toContain('no baseline selected');
    expect(missing.stdout).not.toContain('head-only discovery');
    const optOut = ci(['--no-baseline-commit']);
    expect(optOut.status).toBe(0);
    expect(optOut.stderr).toContain('head-only discovery');
    expect(optOut.stdout).not.toContain('<!-- arniko:ci-summary -->');
  });

  it('defaults a pull event to the fork point and distinguishes failure from fail-open discovery', () => {
    const pull = ci(['--base', 'main'], { GITHUB_EVENT_NAME: 'pull_request', GITHUB_BASE_REF: 'main' });
    expect(pull.status).toBe(0);
    expect(pull.stderr).toContain(fork);
    const bad = ci(['--baseline-commit', 'does-not-exist']);
    expect(bad.status).toBe(2);
    expect(bad.stdout).toBe('');
    expect(bad.stderr).toContain('baseline comparison error:');
    const suppressed = ci(['--baseline-commit', 'does-not-exist', '--suppress-errors']);
    expect(suppressed.status).toBe(0);
    expect(suppressed.stdout).toContain('Base and head hold the same content');
    expect(suppressed.stderr).toContain('Suppressed baseline-comparison error');
    expect(suppressed.stdout).not.toContain('<!-- arniko:ci-summary -->');
  });
});
