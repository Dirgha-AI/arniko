/**
 * Release signing: a signature that verifies, and every way a tampered release
 * stops verifying. The key is generated per test, so nothing depends on a key
 * in the environment.
 */

import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CHECKSUMS_FILE,
  PUBLIC_KEY_FILE,
  ReleaseKeyError,
  SIGNATURE_FILE,
  SIGNING_KEY_ENV,
  buildChecksums,
  parseChecksums,
  readSigningKey,
  sha256Hex,
  signChecksums,
  signReleaseDirectory,
  verifyChecksums,
  verifyReleaseDirectory,
} from '../../src/supplychain/index.js';

function keyPair(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

const ARTIFACTS: Record<string, string> = {
  'dirgha-arniko-0.2.1.tgz': 'the release tarball',
  'sbom.cdx.json': '{"bomFormat":"CycloneDX"}',
};

async function releaseDirectory(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'arniko-release-'));
  for (const [name, content] of Object.entries(ARTIFACTS)) await writeFile(join(dir, name), content);
  return dir;
}

describe('Ed25519 release signature', () => {
  it('verifies what it signed', () => {
    const { privatePem, publicPem } = keyPair();
    const checksums = buildChecksums([{ name: 'a.tgz', sha256: sha256Hex('a') }]);
    const signature = signChecksums(checksums, privatePem);
    expect(verifyChecksums(checksums, signature, publicPem)).toBe(true);
  });

  it('rejects a changed checksum, a changed signature and another key', () => {
    const { privatePem, publicPem } = keyPair();
    const other = keyPair();
    const checksums = buildChecksums([{ name: 'a.tgz', sha256: sha256Hex('a') }]);
    const signature = signChecksums(checksums, privatePem);
    expect(verifyChecksums(checksums.replace('a.tgz', 'b.tgz'), signature, publicPem)).toBe(false);
    expect(verifyChecksums(checksums, Buffer.from('tampered').toString('base64'), publicPem)).toBe(false);
    expect(verifyChecksums(checksums, signature, other.publicPem)).toBe(false);
  });

  it('refuses to sign with no key in the environment', () => {
    expect(() => readSigningKey({})).toThrow(ReleaseKeyError);
    expect(() => readSigningKey({})).toThrow(new RegExp(SIGNING_KEY_ENV));
  });

  it('reads the key from the environment when it is there', () => {
    const { privatePem } = keyPair();
    expect(readSigningKey({ [SIGNING_KEY_ENV]: privatePem })).toBe(privatePem);
  });
});

describe('a signed release directory', () => {
  it('writes the checksums, the signature and the public key, and verifies', async () => {
    const dir = await releaseDirectory();
    const { privatePem, publicPem } = keyPair();
    const signed = await signReleaseDirectory(dir, { privateKeyPem: privatePem });
    expect(signed.artifacts).toEqual(Object.keys(ARTIFACTS).sort());
    expect(await readFile(join(dir, CHECKSUMS_FILE), 'utf8')).toBe(signed.checksums);
    expect((await readFile(join(dir, PUBLIC_KEY_FILE), 'utf8')).trim()).toBe(publicPem.trim());

    const report = await verifyReleaseDirectory(dir);
    expect(report.findings).toEqual([]);
    expect(report.ok).toBe(true);
  });

  it('fails when an artifact changes after signing', async () => {
    const dir = await releaseDirectory();
    const { privatePem } = keyPair();
    await signReleaseDirectory(dir, { privateKeyPem: privatePem });
    await writeFile(join(dir, 'dirgha-arniko-0.2.1.tgz'), 'a different tarball');
    const report = await verifyReleaseDirectory(dir);
    expect(report.ok).toBe(false);
    expect(report.findings.map((finding) => finding.rule)).toContain('sign/artifact-hash-mismatch');
  });

  it('fails when the checksums change after signing', async () => {
    const dir = await releaseDirectory();
    const { privatePem } = keyPair();
    await signReleaseDirectory(dir, { privateKeyPem: privatePem });
    await writeFile(join(dir, CHECKSUMS_FILE), `${await readFile(join(dir, CHECKSUMS_FILE), 'utf8')}${'0'.repeat(64)}  injected.tgz\n`);
    const report = await verifyReleaseDirectory(dir);
    expect(report.ok).toBe(false);
    expect(report.findings.map((finding) => finding.rule)).toContain('sign/signature-invalid');
  });

  it('warns about an artifact added after signing instead of calling the release verified', async () => {
    const dir = await releaseDirectory();
    const { privatePem } = keyPair();
    await signReleaseDirectory(dir, { privateKeyPem: privatePem });
    await writeFile(join(dir, 'late.tgz'), 'added later');
    const report = await verifyReleaseDirectory(dir);
    expect(report.ok).toBe(true);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'sign/artifact-unlisted', severity: 'warning' }));
  });

  it('fails when a listed artifact is missing', async () => {
    const dir = await releaseDirectory();
    const { privatePem } = keyPair();
    await signReleaseDirectory(dir, { privateKeyPem: privatePem });
    const { rm } = await import('node:fs/promises');
    await rm(join(dir, 'sbom.cdx.json'));
    const report = await verifyReleaseDirectory(dir);
    expect(report.ok).toBe(false);
    expect(report.findings.map((finding) => finding.rule)).toContain('sign/artifact-missing');
  });

  it('refuses to write an unsigned release when the key is missing', async () => {
    const dir = await releaseDirectory();
    await expect(signReleaseDirectory(dir, { env: {} })).rejects.toThrow(ReleaseKeyError);
    await expect(readFile(join(dir, SIGNATURE_FILE), 'utf8')).rejects.toThrow();
  });
});

describe('checksums', () => {
  it('sorts by name so the same artifacts give the same bytes', () => {
    const a = buildChecksums([
      { name: 'z.tgz', sha256: sha256Hex('z') },
      { name: 'a.tgz', sha256: sha256Hex('a') },
    ]);
    const b = buildChecksums([
      { name: 'a.tgz', sha256: sha256Hex('a') },
      { name: 'z.tgz', sha256: sha256Hex('z') },
    ]);
    expect(a).toBe(b);
    expect(a.split('\n')[0]).toContain('a.tgz');
  });

  it('reports malformed lines and repeated names', () => {
    const parsed = parseChecksums(`${'0'.repeat(64)}  a.tgz\nnot a line\n${'0'.repeat(64)}  a.tgz\n`);
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.errors).toHaveLength(2);
  });

  it('refuses a name that would read outside the release directory', () => {
    const parsed = parseChecksums(`${'0'.repeat(64)}  ../../etc/passwd\n${'0'.repeat(64)}  sub/dir.tgz\n`);
    expect(parsed.entries).toEqual([]);
    expect(parsed.errors).toHaveLength(2);
  });
});
