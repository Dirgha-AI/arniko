/**
 * The sandbox's contract, without needing a host that can enforce it.
 *
 * The flags are the security decision, so they are asserted here on every
 * platform. The enforcement itself — a write refused, a namespace with no
 * network, a copy removed — is proven by `sandbox.linux.test.ts` behind a real
 * bubblewrap probe.
 */

import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  WORKSPACE_MOUNT,
  bubblewrapArgs,
  disposeWorkspace,
  isSandboxSetupError,
  prepareWorkspace,
  probeSandboxSync,
  sandboxEnv,
} from '../../src/adapters/sandbox.js';

const bases: string[] = [];

function base(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arniko-sandbox-test-'));
  bases.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of bases.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const request = {
  command: 'codex',
  args: ['exec', '--json', '-'],
  workspace: path.join(tmpdir(), 'a-copy'),
  env: { PATH: '/usr/bin:/bin', HOME: '/root', HTTP_PROXY: 'http://user:pass@proxy:8080' },
  network: 'none' as const,
};

describe('the bubblewrap command', () => {
  it('removes the network namespace by default', () => {
    const args = bubblewrapArgs(request);
    expect(args).toContain('--unshare-all');
    expect(args).not.toContain('--share-net');
    expect(args).toContain('--clearenv');
    expect(args).toContain('--die-with-parent');
  });

  it('keeps the network namespace only when egress was asked for', () => {
    const args = bubblewrapArgs({ ...request, network: 'egress' });
    expect(args).toContain('--unshare-all');
    expect(args).toContain('--share-net');
  });

  it('builds a fresh root and makes the copy the only writable bind', () => {
    const args = bubblewrapArgs(request);
    const tmpfs = args.indexOf('--tmpfs');
    expect(args.slice(tmpfs, tmpfs + 2)).toEqual(['--tmpfs', '/']);
    // The host is not mounted wholesale; only the runtime paths are visible.
    expect(args).not.toContain('--ro-bind');
    expect(args.filter((arg) => arg === '--ro-bind-try').length).toBeGreaterThan(5);
    const binds = args.flatMap((arg, index) => (arg === '--bind' ? [index] : []));
    expect(binds).toHaveLength(1);
    const bind = binds[0]!;
    expect(args.slice(bind, bind + 3)).toEqual([
      '--bind',
      path.resolve(request.workspace),
      WORKSPACE_MOUNT,
    ]);
    expect(args.slice(args.indexOf('--chdir'), args.indexOf('--chdir') + 2)).toEqual([
      '--chdir',
      WORKSPACE_MOUNT,
    ]);
  });

  it('gives a probe a throwaway cwd rather than a workspace', () => {
    const args = bubblewrapArgs({ ...request, workspace: null });
    expect(args).not.toContain('--bind');
    expect(args.slice(args.indexOf('--chdir'), args.indexOf('--chdir') + 2)).toEqual(['--chdir', '/tmp']);
  });

  it('passes the caller environment without the proxy variables', () => {
    const args = bubblewrapArgs(request);
    expect(args).toContain('--setenv');
    expect(args).toContain('PATH');
    expect(args).not.toContain('HTTP_PROXY');
    expect(request.env.HTTP_PROXY).toBe('http://user:pass@proxy:8080');
  });

  it('ends with the command and its argv, so no shell sees either', () => {
    const args = bubblewrapArgs(request);
    expect(args.slice(-5)).toEqual(['--', 'codex', 'exec', '--json', '-']);
  });
});

describe('the environment', () => {
  it('drops every proxy spelling and keeps everything else', () => {
    const env = sandboxEnv({
      PATH: '/bin',
      HTTPS_PROXY: 'http://p',
      https_proxy: 'http://p',
      NO_PROXY: 'localhost',
      KEEP: 'yes',
    });
    expect(env).toEqual({ PATH: '/bin', KEEP: 'yes' });
  });
});

describe('a sandbox setup error', () => {
  it('is bubblewrap complaining about itself', () => {
    expect(isSandboxSetupError('bwrap: Can\'t mount /proc: Permission denied')).toBe(true);
    expect(isSandboxSetupError('prlimit: failed to execute bwrap')).toBe(true);
  });

  it('is not a missing agent binary or the agent\'s own error', () => {
    expect(isSandboxSetupError('bwrap: execvp codex: No such file or directory')).toBe(false);
    expect(isSandboxSetupError('codex: model refused the request')).toBe(false);
  });
});

describe('the disposable copy', () => {
  it('copies the tree and reports what it copied', () => {
    const source = path.join(base(), 'source');
    mkdirSync(path.join(source, 'src'), { recursive: true });
    writeFileSync(path.join(source, 'src', 'a.ts'), 'const a = 1;\n');
    const dest = path.join(base(), 'run', 'workspace');

    const copied = prepareWorkspace(source, dest);
    expect(copied.ok).toBe(true);
    if (!copied.ok) throw new Error('unreachable');
    expect(copied.bytes).toBe(13);
    expect(existsSync(path.join(dest, 'src', 'a.ts'))).toBe(true);
  });

  it('refuses a target past the byte cap instead of truncating it', () => {
    const source = path.join(base(), 'source');
    mkdirSync(source, { recursive: true });
    writeFileSync(path.join(source, 'big.bin'), Buffer.alloc(100));
    const dest = path.join(base(), 'copy');

    const copied = prepareWorkspace(source, dest, 50, 1_000);
    expect(copied.ok).toBe(false);
    if (copied.ok) throw new Error('unreachable');
    expect(copied.reason).toContain('larger than');
    expect(existsSync(dest)).toBe(false);
  });

  it('refuses a target past the entry cap', () => {
    const source = path.join(base(), 'source');
    mkdirSync(source, { recursive: true });
    for (const name of ['a', 'b', 'c']) writeFileSync(path.join(source, name), 'x');
    const dest = path.join(base(), 'copy');

    const copied = prepareWorkspace(source, dest, 1_000, 2);
    expect(copied.ok).toBe(false);
    if (copied.ok) throw new Error('unreachable');
    expect(copied.reason).toContain('more than 2 entries');
  });

  it('removes the copy and reports a copy that survived', () => {
    const dest = path.join(base(), 'copy');
    mkdirSync(dest, { recursive: true });
    expect(disposeWorkspace(dest)).toEqual({ ok: true });
    expect(existsSync(dest)).toBe(false);

    // A path that does not exist is already disposed; force makes this a no-op.
    expect(disposeWorkspace(dest)).toEqual({ ok: true });
  });
});

describe('the availability probe', () => {
  it('answers with a backend and a limit set on every platform', () => {
    const answer = probeSandboxSync();
    expect(answer.backend).toBe('bubblewrap');
    expect(typeof answer.ok).toBe('boolean');
    expect(typeof answer.limits.cpu).toBe('boolean');
    expect(typeof answer.limits.memory).toBe('boolean');
    if (!answer.ok) expect(answer.reason?.length ?? 0).toBeGreaterThan(0);
  });
});
