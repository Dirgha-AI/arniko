import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { GitError, materialiseSource } from '../../src/secrets/git.js';

const originalPath = process.env['PATH'];

afterEach(() => {
  process.env['PATH'] = originalPath;
});

describe('git clone argument safety', () => {
  it('refuses a remote URL that starts with a dash before spawning git', () => {
    expect(() => materialiseSource({ kind: 'remote', url: '-u@a:b' })).toThrow(GitError);
    expect(() => materialiseSource({ kind: 'remote', url: '-u@a:b' })).toThrow(/cannot start with a dash/);
  });

  it('inserts -- between the clone options and the remote URL', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-git-stub-'));
    const log = join(dir, 'args.log');
    const stub = join(dir, 'git');
    writeFileSync(stub, `#!/bin/sh\nprintf '%s\\n' "$@" > "${log}"\nexit 0\n`);
    chmodSync(stub, 0o755);
    process.env['PATH'] = `${dir}:${originalPath ?? ''}`;
    try {
      const source = materialiseSource({ kind: 'remote', url: 'https://example.invalid/repo.git' });
      const args = readFileSync(log, 'utf8').trim().split('\n');
      const separator = args.indexOf('--');
      expect(separator).toBeGreaterThan(args.indexOf('clone'));
      expect(separator).toBeLessThan(args.indexOf('https://example.invalid/repo.git'));
      source.cleanup();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
