/**
 * `arniko.weak-crypto.ruby` 2.1.0: the raw digest forms are not reported.
 *
 * The 32-repository study found one alert from this rule and it was a hash-ring
 * slot: `Digest::MD5.digest(key).unpack1("L>")` in redis-rb. `digest(...)`
 * returns raw bytes and is the form used for binary identifiers, where the
 * collision weakness does not matter; `hexdigest(...)` and `.new` are the forms
 * weak hashing is written in, and they stay reported. The fixture triple in
 * `benchmark/rules/fixtures/arniko-core-ruby/weak-crypto` pins the rule still
 * fires on its vulnerable file; this test pins the two forms it must not fire
 * on, and the forms it must keep.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const PACK = join(REPO, 'rules', 'first-party', 'ruby.yml');

const hasOpengrep = (): boolean => {
  const probe = spawnSync('opengrep', ['--version'], { encoding: 'utf8' });
  return !probe.error && probe.status === 0;
};
const HAS_OPENGREP = hasOpengrep();

const SOURCE = `require "digest"
require "openssl"

def ring_slot(key)
  Digest::MD5.digest(key).unpack1("L>")
end

def legacy_fingerprint(key)
  Digest::SHA1.digest(key)
end

def weak_hash(value)
  Digest::MD5.hexdigest(value)
end

def weak_digest(value)
  Digest::MD5.new
end

def weak_cipher
  OpenSSL::Cipher.new("RC4")
end
`;

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

describe.skipIf(!HAS_OPENGREP)('arniko.weak-crypto.ruby after the 2.1.0 tightening', () => {
  it('does not report the raw digest forms and keeps the hexdigest, .new and cipher forms', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-ruby-weak-crypto-'));
    dirs.push(dir);
    const file = join(dir, 'sample.rb');
    writeFileSync(file, SOURCE);
    const run = spawnSync('opengrep', ['scan', '--config', PACK, '--json', '--quiet', '--disable-version-check', file], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    });
    if (run.status !== 0 && run.status !== 1) throw new Error(`opengrep exited ${run.status}: ${run.stderr}`);
    const parsed = JSON.parse(run.stdout) as { results?: Array<{ check_id: string; start: { line: number } }> };
    const lines = new Set(
      (parsed.results ?? [])
        .filter((result) => result.check_id.endsWith('arniko.weak-crypto.ruby'))
        .map((result) => result.start.line),
    );
    const lineOf = (needle: string): number => SOURCE.split('\n').findIndex((line) => line.includes(needle)) + 1;
    expect(lines.has(lineOf('Digest::MD5.digest(key)'))).toBe(false);
    expect(lines.has(lineOf('Digest::SHA1.digest(key)'))).toBe(false);
    expect(lines.has(lineOf('Digest::MD5.hexdigest(value)'))).toBe(true);
    expect(lines.has(lineOf('Digest::MD5.new'))).toBe(true);
    expect(lines.has(lineOf('OpenSSL::Cipher.new("RC4")'))).toBe(true);
  });
});
