/**
 * Hook generation and the block decision.
 *
 * The runner is generated JavaScript, so it is tested by running it: a stub
 * review exits with a chosen code, and the hook must map that code to the
 * project's verdict and honour the one override a person has.
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { applyInstall } from '../../src/install/apply.js';
import { decideHook, hookRunner, openCodePlugin, prePushShim, verdictForExit } from '../../src/install/hooks.js';
import { planInstall, readLock } from '../../src/install/plan.js';
import { INSTALL_VERSION, type InstallLock, type InstallOptions } from '../../src/install/types.js';

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function project(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-hook-'));
  worked.push(dir);
  return dir;
}

function options(overrides: Partial<InstallOptions> = {}): InstallOptions {
  return {
    action: 'install',
    host: 'claude-code',
    hooks: ['agent'],
    blockOn: ['blocked'],
    base: '@{upstream}',
    backup: true,
    backupDir: null,
    force: false,
    stamp: '2026-12-04T00-00-00-000Z',
    ...overrides,
  };
}

function install(root: string, overrides: Partial<InstallOptions> = {}): void {
  const opts = options(overrides);
  const lockPath = join(root, '.arniko/install.lock.json');
  const lock: InstallLock = existsSync(lockPath)
    ? readLock(readFileSync(lockPath, 'utf8'))
    : { version: INSTALL_VERSION, hosts: {} };
  const plan = planInstall({ root, options: opts, lock });
  applyInstall({ root, plan, lock, options: opts });
}

function runHook(root: string, runner: string, stub: string, exit: number, env: Record<string, string> = {}) {
  const command = `"${process.execPath}" "${stub}"`;
  const result = spawnSync(process.execPath, [join(root, runner)], {
    encoding: 'utf8',
    cwd: root,
    env: { ...process.env, ARNIKO_REVIEW_CMD: command, STUB_EXIT: String(exit), ...env },
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe('hook decision', () => {
  it('maps every review exit code to its verdict', () => {
    expect(verdictForExit(0)).toBe('pass');
    expect(verdictForExit(1)).toBe('blocked');
    expect(verdictForExit(2)).toBe('advisory_unavailable');
    expect(verdictForExit(3)).toBe('incomplete');
    expect(verdictForExit(null)).toBe('error');
  });

  it('blocks a verdict in the configured set and passes the others', () => {
    expect(decideHook({ status: 1, blockOn: ['blocked'], override: false }).decision).toBe('block');
    expect(decideHook({ status: 1, blockOn: ['incomplete'], override: false }).decision).toBe('pass');
    expect(decideHook({ status: 3, blockOn: ['incomplete'], override: false }).decision).toBe('block');
  });

  it('blocks when the review could not run', () => {
    const outcome = decideHook({ status: null, blockOn: [], override: false });
    expect(outcome.decision).toBe('block');
    expect(outcome.verdict).toBe('error');
  });

  it('lets a person override a block, loudly', () => {
    const outcome = decideHook({ status: 1, blockOn: ['blocked'], override: true });
    expect(outcome.decision).toBe('override');
    expect(outcome.exitCode).toBe(0);
    expect(outcome.message).toContain('ARNIKO_HOOK_OVERRIDE');
  });
});

describe('hook generation', () => {
  it('writes the block set and base into the runner', () => {
    const script = hookRunner('pre-push', ['blocked', 'incomplete'], 'origin/main');
    expect(script).toContain('arniko:install hook pre-push v1');
    expect(script).toContain('const BLOCK_ON = ["blocked", "incomplete"]');
    expect(script).toContain('"origin/main"');
    expect(script).toContain('ARNIKO_HOOK_OVERRIDE');
    expect(script).toContain('ARNIKO_REVIEW_CMD');
  });

  it('gives the agent runner a different default base', () => {
    expect(hookRunner('agent', ['blocked'], '@{upstream}')).toContain('"HEAD~1"');
  });

  it('the git shim finds the repository root', () => {
    const shim = prePushShim();
    expect(shim.startsWith('#!/bin/sh')).toBe(true);
    expect(shim).toContain('git rev-parse --show-toplevel');
    expect(shim).toContain('node "$root/.arniko/hooks/pre-push.mjs"');
  });

  it('the OpenCode plugin runs the same runner and throws', () => {
    const plugin = openCodePlugin();
    expect(plugin).toContain('tool.execute.before');
    expect(plugin).toContain('.arniko/hooks/agent-pretool.mjs');
    expect(plugin).toContain('throw new Error');
  });
});

describe('hook execution', () => {
  it('blocks a review verdict of blocked and passes a passing one', () => {
    const root = project();
    install(root);
    const stub = join(root, 'stub.cjs');
    writeFileSync(stub, 'process.exit(Number(process.env.STUB_EXIT ?? 0));');

    const blocked = runHook(root, '.arniko/hooks/agent-pretool.mjs', stub, 1);
    expect(blocked.status).toBe(1);
    expect(blocked.stderr).toContain('review verdict is blocked');
    expect(blocked.stderr).toContain('ARNIKO_HOOK_OVERRIDE=1');

    const passed = runHook(root, '.arniko/hooks/agent-pretool.mjs', stub, 0);
    expect(passed.status).toBe(0);
    expect(passed.stderr).toContain('the hook allows the action');
  });

  it('blocks only the verdicts the project configured', () => {
    const root = project();
    install(root, { blockOn: ['incomplete'] });
    const stub = join(root, 'stub.cjs');
    writeFileSync(stub, 'process.exit(Number(process.env.STUB_EXIT ?? 0));');

    expect(runHook(root, '.arniko/hooks/agent-pretool.mjs', stub, 1).status).toBe(0);
    expect(runHook(root, '.arniko/hooks/agent-pretool.mjs', stub, 3).status).toBe(1);
  });

  it('a person can override a blocked push', () => {
    const root = project();
    install(root);
    const stub = join(root, 'stub.cjs');
    writeFileSync(stub, 'process.exit(Number(process.env.STUB_EXIT ?? 0));');

    const result = runHook(root, '.arniko/hooks/agent-pretool.mjs', stub, 1, { ARNIKO_HOOK_OVERRIDE: '1' });
    expect(result.status).toBe(0);
    expect(result.stderr).toContain('ARNIKO_HOOK_OVERRIDE');
    expect(result.stderr).toContain('The receipt still records');
  });

  it('the override also lets a review that could not run proceed', () => {
    const root = project();
    install(root);
    const stub = join(root, 'stub.cjs');
    writeFileSync(stub, 'process.exit(42);');
    const result = runHook(root, '.arniko/hooks/agent-pretool.mjs', stub, 42, { ARNIKO_HOOK_OVERRIDE: 'true' });
    expect(result.status).toBe(0);
  });
});

describe('hook files on disk', () => {
  it('installs an executable pre-push shim only when opted in', () => {
    const root = project();
    mkdirSync(join(root, '.git/hooks'), { recursive: true });
    install(root, { hooks: ['pre-push'] });
    const shim = join(root, '.git/hooks/pre-push');
    expect(existsSync(shim)).toBe(true);
    expect(readFileSync(shim, 'utf8')).toContain('arniko:install hook pre-push-shim v1');
    const lock = readLock(readFileSync(join(root, '.arniko/install.lock.json'), 'utf8'));
    expect(lock.hosts['claude-code']?.files['.git/hooks/pre-push']?.created).toBe(true);
  });

  it('turning the hooks off removes the files and registration it added', () => {
    const root = project();
    mkdirSync(join(root, '.git/hooks'), { recursive: true });
    install(root, { hooks: ['pre-push', 'agent'] });
    expect(existsSync(join(root, '.git/hooks/pre-push'))).toBe(true);
    expect(existsSync(join(root, '.arniko/hooks/agent-pretool.mjs'))).toBe(true);

    install(root, { hooks: [] });
    expect(existsSync(join(root, '.git/hooks/pre-push'))).toBe(false);
    expect(existsSync(join(root, '.arniko/hooks/agent-pretool.mjs'))).toBe(false);
    const settings = JSON.parse(readFileSync(join(root, '.claude/settings.json'), 'utf8'));
    expect(settings.hooks).toBeUndefined();
    expect(settings.permissions.allow).toContain('Bash(arniko review:*)');
  });

  it('does not write hooks when no hook was requested', () => {
    const root = project();
    install(root, { hooks: [] });
    expect(existsSync(join(root, '.git/hooks/pre-push'))).toBe(false);
    expect(existsSync(join(root, '.arniko/hooks/pre-push.mjs'))).toBe(false);
    expect(existsSync(join(root, '.arniko/hooks/agent-pretool.mjs'))).toBe(false);
  });

  it('the pre-push plan needs a hooks directory', () => {
    const root = project();
    mkdirSync(join(root, '.git/hooks'), { recursive: true });
    install(root, { hooks: ['pre-push'] });
    expect(existsSync(join(root, '.git/hooks/pre-push'))).toBe(true);
  });
});
