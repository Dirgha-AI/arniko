/**
 * `arniko install` as a process: help, refusals and the plan's promise.
 *
 * The modules are tested directly elsewhere; this file spawns the real
 * dispatcher, so a command that exists in `src/install/cli.ts` but is not wired
 * into `src/cli.ts` is caught here.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

// Every case spawns the dispatcher through tsx; on a loaded host one run passes
// 30 seconds, and the default timeout would report load as a product failure.
vi.setConfig({ testTimeout: 120_000 });

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function project(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-install-cli-'));
  worked.push(dir);
  return dir;
}

function cli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(
    process.execPath,
    [join(process.cwd(), 'node_modules/tsx/dist/cli.mjs'), 'src/cli.ts', 'install', ...args],
    { encoding: 'utf8', cwd: process.cwd() },
  );
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe('arniko install', () => {
  it('documents the hosts and the opt-in rule', () => {
    const result = cli(['--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('claude-code, codex, cursor, opencode');
    expect(result.stdout).toContain('--hooks');
    expect(result.stdout).toContain('does not overwrite a file it did not create');
  });

  it('refuses to run without a host and names the supported ones', () => {
    const result = cli([]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('--agent <host>');
  });

  it('refuses an unknown host', () => {
    const result = cli(['--agent', 'vscode', '--plan']);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('unknown host');
  });

  it('plans without writing and prints one JSON document', () => {
    const root = project();
    const result = cli(['--agent', 'claude', '--target', root, '--plan', '--format', 'json']);
    expect(result.status).toBe(0);
    const body = JSON.parse(result.stdout);
    expect(body.host).toBe('claude-code');
    expect(body.action).toBe('install');
    expect(body.entries.map((entry: { path: string }) => entry.path)).toContain('.mcp.json');
    expect(existsSync(join(root, '.mcp.json'))).toBe(false);
  });

  it('installs, is idempotent, then uninstalls', () => {
    const root = project();
    expect(cli(['--agent', 'claude', '--target', root]).status).toBe(0);
    expect(existsSync(join(root, '.mcp.json'))).toBe(true);

    const again = cli(['--agent', 'claude', '--target', root]);
    expect(again.status).toBe(0);
    expect(again.stdout).toContain('0 created');
    expect(again.stdout).toContain('unchanged');

    expect(cli(['--agent', 'claude', '--target', root, '--uninstall']).status).toBe(0);
    expect(existsSync(join(root, '.mcp.json'))).toBe(false);
  });

  it('refuses an invalid config and writes nothing', () => {
    const root = project();
    mkdirSync(join(root, '.arniko'), { recursive: true });
    writeFileSync(join(root, '.arniko/config.json'), '{"version":"arniko.config/1","review":{"blockOn":["maybe"]}}');
    const result = cli(['--agent', 'claude', '--target', root]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('review.blockOn');
    expect(existsSync(join(root, '.mcp.json'))).toBe(false);
  });

  it('approves a custom scanner only when asked', () => {
    const root = project();
    mkdirSync(join(root, '.arniko'), { recursive: true });
    writeFileSync(
      join(root, '.arniko/config.json'),
      JSON.stringify({
        version: 'arniko.config/1',
        review: { base: 'origin/main', blockOn: ['blocked'], tools: ['opengrep'] },
        agents: { hosts: ['claude-code'], hooks: { prePush: false, agent: false } },
        scanners: { custom: [{ id: 'acme', command: 'acme-scan', args: [] }] },
      }),
    );

    const planned = cli(['--agent', 'claude', '--target', root, '--plan']);
    expect(planned.stdout).toContain('not trusted');

    const approved = cli(['--trust', 'acme', '--target', root]);
    expect(approved.status).toBe(0);
    expect(approved.stdout).toContain('approved custom scanner acme');

    const after = cli(['--agent', 'claude', '--target', root, '--plan']);
    expect(after.stdout).not.toContain('not trusted');
  });
});
