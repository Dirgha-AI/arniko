/**
 * The restored JavaScript weak-hash rule and its keyed-MAC boundary.
 *
 * `arniko.weak-crypto.hash.javascript` matches the bare hash constructors
 * (`createHash("md5"|"md4"|"sha1")`), which the crypto-role context filter then
 * keeps or excludes by the role the hash serves. It must not match
 * `createHmac("md5"|"sha1")`: HMAC is a keyed MAC, and bare-hash collision
 * attacks do not break it. These cases pin both sides with the real engine.
 */

import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const REPO = process.cwd();
const RULES = join(REPO, 'rules', 'first-party');

const hasOpengrep = ((): boolean => {
  const run = spawnSync('opengrep', ['--version'], { encoding: 'utf8' });
  return run.status === 0;
})();

interface Result {
  check_id: string;
  path: string;
  start: { line: number };
}

function scan(files: Record<string, string>): Result[] {
  const tree = mkdtempSync(join(tmpdir(), 'arniko-weak-crypto-role-'));
  try {
    for (const [name, body] of Object.entries(files)) writeFileSync(join(tree, name), body);
    const run = spawnSync('opengrep', ['scan', '--config', RULES, '--json', '--no-git-ignore', '--quiet', tree], {
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    });
    expect(run.status, run.stderr).toBe(0);
    return (JSON.parse(run.stdout) as { results: Result[] }).results;
  } finally {
    rmSync(tree, { recursive: true, force: true });
  }
}

const hashRule = (results: Result[]): Result[] =>
  results.filter((r) => r.check_id.includes('arniko.weak-crypto.hash.javascript'));

describe.skipIf(!hasOpengrep)('arniko.weak-crypto.hash.javascript', () => {
  it('fires on bare createHash("md5") and createHash("sha1")', () => {
    const results = scan({
      'hash.ts': [
        "import { createHash } from 'node:crypto';",
        "export const a = createHash('md5').update('x').digest('hex');",
        "export const b = createHash('sha1').update('x').digest('hex');",
      ].join('\n'),
    });
    expect(hashRule(results).map((r) => r.start.line)).toEqual([2, 3]);
  });

  it('does not fire on keyed createHmac("sha1") or createHmac("md5")', () => {
    const results = scan({
      'hmac.ts': [
        "import { createHmac } from 'node:crypto';",
        "export const a = createHmac('sha1', 'key').update('x').digest('hex');",
        "export const b = createHmac('md5', 'key').update('x').digest('hex');",
      ].join('\n'),
    });
    expect(hashRule(results)).toEqual([]);
  });

  it('does not fire on createHash("sha256")', () => {
    const results = scan({
      'sha256.ts': ["import { createHash } from 'node:crypto';", "export const a = createHash('sha256').update('x').digest('hex');"].join('\n'),
    });
    expect(hashRule(results)).toEqual([]);
  });

  it('still fires on the legacy cipher rule', () => {
    const results = scan({
      'cipher.ts': [
        "import { createCipheriv } from 'node:crypto';",
        "export const c = createCipheriv('des', Buffer.alloc(8), null);",
      ].join('\n'),
    });
    expect(results.some((r) => r.check_id.includes('arniko.weak-crypto.cipher.javascript'))).toBe(true);
  });
});
