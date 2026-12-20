/**
 * `arniko bundle` from the command line: keygen, build, verify, install and env
 * as one flow, and a signature from a key nobody pinned refused with exit 1.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanupScratch, scratch } from './fixtures.js';

const REPO_ROOT = join(import.meta.dirname, '..', '..');
const STRANGER = 'ab'.repeat(32);

afterEach(cleanupScratch);

interface Run {
  status: number;
  stdout: string;
  stderr: string;
}

function run(args: string[]): Run {
  try {
    const stdout = execFileSync('npx', ['tsx', 'src/cli.ts', ...args], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 180_000 });
    return { status: 0, stdout, stderr: '' };
  } catch (error) {
    const failure = error as { status?: number; stdout?: string; stderr?: string };
    return { status: failure.status ?? 1, stdout: failure.stdout ?? '', stderr: failure.stderr ?? '' };
  }
}

describe('arniko bundle', () => {
  it('walks keygen, build, verify, install and env, and refuses a stranger key', () => {
    const root = scratch('arniko-bundle-cli-');
    const keys = join(root, 'keys');
    expect(run(['bundle', 'keygen', '--out', keys]).status).toBe(0);
    const publicHex = readFileSync(join(keys, 'bundle-signing-key.pub'), 'utf8').trim();

    const archive = join(root, 'bundle.tar.gz');
    const build = run([
      'bundle', 'build', '--out', archive,
      '--key', join(keys, 'bundle-signing-key.pem'),
      '--rules', join(REPO_ROOT, 'rules/first-party'),
      '--secrets-pack', join(REPO_ROOT, 'rules/secrets/arniko-secrets.yml'),
      '--json',
    ]);
    expect(build.status).toBe(0);
    const output = JSON.parse(build.stdout) as { manifest: { files: Array<{ path: string }>; resources: { secretsPack: string } } };
    expect(output.manifest.files.length).toBeGreaterThan(0);
    expect(output.manifest.resources.secretsPack).toBe('rules/secrets/arniko-secrets.yml');

    const verify = run(['bundle', 'verify', archive, '--trust', publicHex]);
    expect(verify.status).toBe(0);
    expect(verify.stdout).toMatch(/verified .*signed by ed25519:/);

    const stranger = run(['bundle', 'verify', archive, '--trust', STRANGER]);
    expect(stranger.status).toBe(1);
    expect(stranger.stderr).toContain('signature_untrusted');

    const dest = join(root, 'installed');
    expect(run(['bundle', 'install', archive, '--dest', dest, '--trust', publicHex]).status).toBe(0);
    expect(existsSync(join(dest, 'bundle.env'))).toBe(true);

    const env = run(['bundle', 'env', dest]);
    expect(env.status).toBe(0);
    expect(env.stdout).toContain(`export OPENGREP_RULES='${join(dest, 'rules/first-party')}'`);
    expect(env.stdout).toContain(`export ARNIKO_SECRET_PACK='${join(dest, 'rules/secrets/arniko-secrets.yml')}'`);
  }, 180_000);
});
