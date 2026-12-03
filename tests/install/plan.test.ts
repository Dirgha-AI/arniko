/**
 * The plan, the backup and the uninstall.
 *
 * Every case runs against a real temporary directory: the merge rules are about
 * what is on disk, and a fake filesystem would hide the difference between "I
 * wrote this" and "the user wrote this".
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { applyInstall } from '../../src/install/apply.js';
import { planInstall, planUninstall, readLock } from '../../src/install/plan.js';
import { INSTALL_VERSION, type InstallLock, type InstallOptions } from '../../src/install/types.js';

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function project(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-install-'));
  worked.push(dir);
  return dir;
}

function options(overrides: Partial<InstallOptions> = {}): InstallOptions {
  return {
    action: 'install',
    host: 'claude-code',
    hooks: [],
    blockOn: ['blocked'],
    base: '@{upstream}',
    backup: true,
    backupDir: null,
    force: false,
    stamp: '2026-12-04T00-00-00-000Z',
    ...overrides,
  };
}

function emptyLock(): InstallLock {
  return { version: INSTALL_VERSION, hosts: {} };
}

function install(root: string, overrides: Partial<InstallOptions> = {}) {
  const opts = options(overrides);
  const lock = readLock(existsSync(join(root, '.arniko/install.lock.json')) ? readFileSync(join(root, '.arniko/install.lock.json'), 'utf8') : null);
  const plan = planInstall({ root, options: opts, lock });
  return { plan, report: applyInstall({ root, plan, lock, options: opts }) };
}

describe('install plan', () => {
  it('plans the four artifacts and writes nothing', () => {
    const root = project();
    const plan = planInstall({ root, options: options(), lock: emptyLock() });
    const paths = plan.entries.map((entry) => entry.path);

    expect(paths).toContain('.claude/skills/arniko-review/SKILL.md');
    expect(paths).toContain('.claude/rules/arniko.md');
    expect(paths).toContain('.claude/settings.json');
    expect(paths).toContain('.mcp.json');
    expect(paths).toContain('.arniko/config.json');
    expect(plan.entries.every((entry) => entry.action === 'create')).toBe(true);
    expect(readdirSync(root)).toEqual([]);
  });

  it('plans every supported host', () => {
    for (const host of ['claude-code', 'codex', 'cursor', 'opencode'] as const) {
      const root = project();
      const plan = planInstall({ root, options: options({ host }), lock: emptyLock() });
      expect(plan.entries.length).toBeGreaterThan(0);
      expect(plan.host).toBe(host);
    }
  });

  it('does not plan a hook unless one was requested', () => {
    const root = project();
    const plan = planInstall({ root, options: options(), lock: emptyLock() });
    expect(plan.entries.map((entry) => entry.path).some((path) => path.includes('hooks/'))).toBe(false);
    expect(plan.hooks).toEqual({ prePush: null, agent: null });
  });

  it('plans both hooks when they are opted into', () => {
    const root = project();
    mkdirSync(join(root, '.git/hooks'), { recursive: true });
    const plan = planInstall({ root, options: options({ hooks: ['pre-push', 'agent'] }), lock: emptyLock() });

    expect(plan.entries.map((entry) => entry.path)).toEqual(
      expect.arrayContaining(['.git/hooks/pre-push', '.arniko/hooks/pre-push.mjs', '.arniko/hooks/agent-pretool.mjs']),
    );
    expect(plan.hooks.prePush).toBe('.arniko/hooks/pre-push.mjs');
    expect(plan.hooks.agent).toBe('.arniko/hooks/agent-pretool.mjs');
    const settings = plan.entries.find((entry) => entry.path === '.claude/settings.json');
    expect(settings?.document).toMatchObject({
      hooks: { PreToolUse: [{ matcher: 'Edit|Write|MultiEdit' }] },
    });
  });
});

describe('install apply', () => {
  it('creates the files and an ownership lock', () => {
    const root = project();
    const { report } = install(root);
    expect(report.created).toContain('.mcp.json');
    expect(JSON.parse(readFileSync(join(root, '.mcp.json'), 'utf8'))).toEqual({
      mcpServers: { arniko: { command: 'arniko', args: ['mcp'] } },
    });
    const lock = readLock(readFileSync(join(root, '.arniko/install.lock.json'), 'utf8'));
    expect(lock.hosts['claude-code']?.files['.mcp.json']?.kind).toBe('merge');
  });

  it('is idempotent: a second run changes nothing and takes no backup', () => {
    const root = project();
    install(root);
    const before = readFileSync(join(root, '.arniko/install.lock.json'), 'utf8');

    const { plan, report } = install(root);
    expect(plan.entries.every((entry) => entry.action === 'unchanged')).toBe(true);
    expect(report.created).toEqual([]);
    expect(report.updated).toEqual([]);
    expect(report.backups).toEqual([]);
    expect(readFileSync(join(root, '.arniko/install.lock.json'), 'utf8')).toBe(before);
  });

  it('backs up a file before merging into it', () => {
    const root = project();
    const settingsPath = join(root, '.claude/settings.json');
    mkdirSync(join(root, '.claude'), { recursive: true });
    const original = '{"permissions":{"allow":["Bash(git status:*)"]},"model":"opus"}\n';
    writeFileSync(settingsPath, original);

    const { report } = install(root);
    expect(report.backups.map((entry) => entry.path)).toContain('.claude/settings.json');
    const backup = report.backups.find((entry) => entry.path === '.claude/settings.json');
    expect(backup).toBeDefined();
    expect(readFileSync(backup?.backup ?? '', 'utf8')).toBe(original);

    const merged = JSON.parse(readFileSync(settingsPath, 'utf8'));
    expect(merged.model).toBe('opus');
    expect(merged.permissions.allow).toEqual([
      'Bash(git status:*)',
      'Bash(arniko review:*)',
      'Bash(arniko scan:*)',
      'Bash(arniko mcp:*)',
    ]);
  });

  it('never overwrites a value it did not write', () => {
    const root = project();
    const mcpPath = join(root, '.mcp.json');
    const original = '{"mcpServers":{"arniko":{"command":"my-arniko","args":["mcp"]}}}\n';
    writeFileSync(mcpPath, original);

    const { plan, report } = install(root);
    const entry = plan.entries.find((candidate) => candidate.path === '.mcp.json');
    expect(entry?.action).toBe('conflict');
    expect(entry?.reason).toContain('kept the user');
    expect(report.exitCode).toBe(1);
    expect(readFileSync(mcpPath, 'utf8')).toBe(original);
  });

  it('replaces an owned value when --force says a person decided', () => {
    const root = project();
    const mcpPath = join(root, '.mcp.json');
    writeFileSync(mcpPath, '{"mcpServers":{"arniko":{"command":"my-arniko"}}}\n');
    const { report } = install(root, { force: true });
    expect(report.exitCode).toBe(0);
    expect(JSON.parse(readFileSync(mcpPath, 'utf8'))).toMatchObject({
      mcpServers: { arniko: { command: 'arniko' } },
    });
  });
});

describe('uninstall', () => {
  it('removes what it created and leaves the user file it merged into', () => {
    const root = project();
    mkdirSync(join(root, '.git/hooks'), { recursive: true });
    install(root, { hooks: ['pre-push', 'agent'] });
    expect(existsSync(join(root, '.claude/settings.json'))).toBe(true);

    const lock = readLock(readFileSync(join(root, '.arniko/install.lock.json'), 'utf8'));
    const plan = planUninstall({ root, host: 'claude-code', lock, options: options({ action: 'uninstall' }) });
    const report = applyInstall({
      root,
      plan,
      lock,
      options: options({ action: 'uninstall' }),
    });

    expect(report.deleted).toContain('.claude/skills/arniko-review/SKILL.md');
    expect(report.deleted).toContain('.git/hooks/pre-push');
    expect(existsSync(join(root, '.claude/skills/arniko-review/SKILL.md'))).toBe(false);
    expect(existsSync(join(root, '.git/hooks/pre-push'))).toBe(false);
    expect(existsSync(join(root, '.arniko/install.lock.json'))).toBe(false);
  });

  it('takes back only the permission entries it added', () => {
    const root = project();
    mkdirSync(join(root, '.claude'), { recursive: true });
    writeFileSync(
      join(root, '.claude/settings.json'),
      '{"permissions":{"allow":["Bash(git status:*)"]},"model":"opus"}\n',
    );
    install(root);

    const lock = readLock(readFileSync(join(root, '.arniko/install.lock.json'), 'utf8'));
    const plan = planUninstall({ root, host: 'claude-code', lock, options: options({ action: 'uninstall' }) });
    applyInstall({ root, plan, lock, options: options({ action: 'uninstall' }) });

    const settings = JSON.parse(readFileSync(join(root, '.claude/settings.json'), 'utf8'));
    expect(settings.permissions.allow).toEqual(['Bash(git status:*)']);
    expect(settings.model).toBe('opus');
  });

  it('leaves a file a user edited after the install', () => {
    const root = project();
    install(root);
    const skill = join(root, '.claude/skills/arniko-review/SKILL.md');
    writeFileSync(skill, `${readFileSync(skill, 'utf8')}\n- my addition\n`);

    const lock = readLock(readFileSync(join(root, '.arniko/install.lock.json'), 'utf8'));
    const plan = planUninstall({ root, host: 'claude-code', lock, options: options({ action: 'uninstall' }) });
    const report = applyInstall({ root, plan, lock, options: options({ action: 'uninstall' }) });

    expect(report.skipped).toContain('.claude/skills/arniko-review/SKILL.md');
    expect(existsSync(skill)).toBe(true);
  });

  it('reports nothing installed for a host that never was', () => {
    const root = project();
    const plan = planUninstall({ root, host: 'cursor', lock: emptyLock(), options: options({ action: 'uninstall', host: 'cursor' }) });
    expect(plan.entries).toEqual([]);
    expect(plan.warnings[0]).toContain('nothing is installed');
  });
});
