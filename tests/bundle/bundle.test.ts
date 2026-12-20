/**
 * Building and verifying a bundle, and every way one can be altered.
 *
 * A verifier that accepts a changed file, a changed manifest, a missing file or
 * a signature from a stranger is not a verifier. Each case here alters one thing
 * and asserts the issue code that names it.
 */

import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildBundle, type BuildBundleOptions } from '../../src/bundle/build.js';
import { manifestBytes } from '../../src/bundle/manifest.js';
import { readArchive, writeArchive, type ArchiveEntry } from '../../src/bundle/archive.js';
import { signBytes } from '../../src/bundle/keys.js';
import { verifyBundle } from '../../src/bundle/verify.js';
import { BUNDLE_FORMAT, BundleError, MANIFEST_NAME, SIGNATURE_NAME, type BundleManifest } from '../../src/bundle/types.js';
import { cleanupScratch, makeKeys, scratch, writeFiles, type TestKeys } from './fixtures.js';

afterEach(cleanupScratch);

interface Fixture {
  root: string;
  keys: TestKeys;
  archive: string;
  manifest: BundleManifest;
}

const FILES = {
  'inputs/first-party/java.yml': 'rules:\n  - id: java\n',
  'inputs/secrets/arniko-secrets.yml': '# pack: arniko-secrets\n# version: 9\nrules: []\n',
  'inputs/db/advisories.sqlite': Buffer.from([1, 2, 3, 4]),
  'inputs/feeds/kev.json': '{"vulnerabilities":[]}',
  'inputs/sbom/bom.json': '{"bomFormat":"CycloneDX"}',
  'inputs/bin/probe': '#!/bin/sh\nexit 0\n',
};

function buildFixture(overrides: Partial<BuildBundleOptions> = {}): Fixture {
  const root = scratch();
  writeFiles(root, FILES);
  chmodSync(join(root, 'inputs/bin/probe'), 0o755);
  const keys = makeKeys();
  const archive = join(root, 'out', 'bundle.tar.gz');
  const result = buildBundle({
    out: archive,
    privateKey: keys.privateKey,
    arnikoVersion: '0.2.1',
    rules: [{ source: join(root, 'inputs/first-party') }],
    databases: [{ source: join(root, 'inputs/db/advisories.sqlite') }],
    feeds: { source: join(root, 'inputs/feeds') },
    secretsPack: { source: join(root, 'inputs/secrets/arniko-secrets.yml') },
    sbom: { source: join(root, 'inputs/sbom/bom.json') },
    assets: [{ source: join(root, 'inputs/bin/probe'), path: 'bin/probe' }],
    ...overrides,
  });
  return { root, keys, archive, manifest: result.manifest };
}

function entriesOf(archive: string): ArchiveEntry[] {
  return readArchive(readFileSync(archive)).map(({ path, data, mode }) => ({ path, data, mode }));
}

function rewrite(archive: string, change: (entries: ArchiveEntry[]) => ArchiveEntry[]): void {
  writeFileSync(archive, writeArchive(change(entriesOf(archive))));
}

function verify(archive: string, keys: TestKeys) {
  return verifyBundle(readFileSync(archive), { trustedKeys: [keys.publicHex] });
}

describe('bundle build', () => {
  it('records every file with its size and digest, and the resources by path', () => {
    const fixture = buildFixture();
    const manifest = fixture.manifest;
    expect(manifest.format).toBe(BUNDLE_FORMAT);
    expect(manifest.arnikoVersion).toBe('0.2.1');
    expect(manifest.createdAt).toBeNull();
    expect(manifest.files.map((file) => file.path)).toEqual([...manifest.files.map((file) => file.path)].sort());
    expect(manifest.files.find((file) => file.path === 'bin/probe')?.mode).toBe(0o755);
    expect(manifest.resources.rules).toEqual(['rules/first-party']);
    expect(manifest.resources.databases).toEqual(['databases/advisories.sqlite']);
    expect(manifest.resources.feeds).toBe('feeds');
    expect(manifest.resources.secretsPack).toBe('rules/secrets/arniko-secrets.yml');
    expect(manifest.resources.sbom).toBe('sbom/bom.json');
    for (const file of manifest.files) {
      expect(file.size).toBeGreaterThanOrEqual(0);
      expect(file.sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('is byte-identical when the same inputs are built twice', () => {
    const fixture = buildFixture();
    const second = join(fixture.root, 'out', 'again.tar.gz');
    buildBundle({
      out: second,
      privateKey: fixture.keys.privateKey,
      arnikoVersion: '0.2.1',
      rules: [{ source: join(fixture.root, 'inputs/first-party') }],
      databases: [{ source: join(fixture.root, 'inputs/db/advisories.sqlite') }],
      feeds: { source: join(fixture.root, 'inputs/feeds') },
      secretsPack: { source: join(fixture.root, 'inputs/secrets/arniko-secrets.yml') },
      sbom: { source: join(fixture.root, 'inputs/sbom/bom.json') },
      assets: [{ source: join(fixture.root, 'inputs/bin/probe'), path: 'bin/probe' }],
    });
    expect(readFileSync(second).equals(readFileSync(fixture.archive))).toBe(true);
  });

  it('refuses an empty bundle and a duplicate destination', () => {
    const root = scratch();
    const keys = makeKeys();
    expect(() => buildBundle({ out: join(root, 'a.tgz'), privateKey: keys.privateKey, arnikoVersion: '0.2.1' })).toThrow(BundleError);
    writeFiles(root, { 'a.txt': 'a', 'b.txt': 'b' });
    expect(() =>
      buildBundle({
        out: join(root, 'b.tgz'),
        privateKey: keys.privateKey,
        arnikoVersion: '0.2.1',
        assets: [
          { source: join(root, 'a.txt'), path: 'same' },
          { source: join(root, 'b.txt'), path: 'same' },
        ],
      })
    ).toThrow(/same/);
  });
});

describe('bundle verification', () => {
  it('accepts an untouched bundle against a pinned key', () => {
    const fixture = buildFixture();
    const outcome = verify(fixture.archive, fixture.keys);
    expect(outcome.issues).toEqual([]);
    expect(outcome.ok).toBe(true);
    expect(outcome.signer.pinned).toBe(true);
    expect(outcome.counted).toBe(fixture.manifest.files.length);
  });

  it('refuses a signature from a key nobody pinned, and a bundle with no pin at all', () => {
    const fixture = buildFixture();
    const stranger = makeKeys();
    const untrusted = verify(fixture.archive, stranger);
    expect(untrusted.ok).toBe(false);
    expect(untrusted.issues.map((issue) => issue.code)).toContain('signature_untrusted');

    const unpinned = verifyBundle(readFileSync(fixture.archive), { trustedKeys: [] });
    expect(unpinned.ok).toBe(false);
    expect(unpinned.issues[0]?.code).toBe('signature_untrusted');
    expect(unpinned.issues[0]?.message).toMatch(/no trust key/);
  });

  it('refuses a changed file with the path and both digests', () => {
    const fixture = buildFixture();
    rewrite(fixture.archive, (entries) =>
      entries.map((entry) => (entry.path === 'rules/first-party/java.yml' ? { ...entry, data: Buffer.from('tampered\n') } : entry))
    );
    const outcome = verify(fixture.archive, fixture.keys);
    expect(outcome.ok).toBe(false);
    const issue = outcome.issues.find((candidate) => candidate.code === 'file_hash_mismatch');
    expect(issue?.path).toBe('rules/first-party/java.yml');
    expect(issue?.message).toMatch(/manifest says sha256:[0-9a-f]{64} and the archive holds sha256:[0-9a-f]{64}/);
  });

  it('refuses a manifest whose recorded hash does not match the file, even when re-signed', () => {
    const fixture = buildFixture();
    const entries = entriesOf(fixture.archive);
    const manifestEntry = entries.find((entry) => entry.path === MANIFEST_NAME) as ArchiveEntry;
    const manifest = JSON.parse(manifestEntry.data.toString('utf8')) as BundleManifest;
    (manifest.files[0] as { sha256: string }).sha256 = 'f'.repeat(64);
    const bytes = manifestBytes(manifest);
    const signature = signBytes(bytes, fixture.keys.privateKey);
    rewrite(fixture.archive, (all) =>
      all.map((entry) => {
        if (entry.path === MANIFEST_NAME) return { ...entry, data: bytes };
        if (entry.path === SIGNATURE_NAME) return { ...entry, data: Buffer.from(`${signature.toString('base64')}\n`) };
        return entry;
      })
    );
    const outcome = verify(fixture.archive, fixture.keys);
    expect(outcome.ok).toBe(false);
    expect(outcome.issues.map((issue) => issue.code)).toContain('file_hash_mismatch');
  });

  it('refuses a flipped signature byte', () => {
    const fixture = buildFixture();
    rewrite(fixture.archive, (entries) =>
      entries.map((entry) => {
        if (entry.path !== SIGNATURE_NAME) return entry;
        const signature = Buffer.from(entry.data.toString('utf8').trim(), 'base64');
        signature[0] = (signature[0] ?? 0) ^ 0xff;
        return { ...entry, data: Buffer.from(`${signature.toString('base64')}\n`) };
      })
    );
    const outcome = verify(fixture.archive, fixture.keys);
    expect(outcome.ok).toBe(false);
    expect(outcome.issues[0]?.code).toBe('signature_invalid');
  });

  it('refuses a missing file', () => {
    const fixture = buildFixture();
    rewrite(fixture.archive, (entries) => entries.filter((entry) => entry.path !== 'feeds/kev.json'));
    const outcome = verify(fixture.archive, fixture.keys);
    expect(outcome.ok).toBe(false);
    expect(outcome.issues).toContainEqual(expect.objectContaining({ code: 'file_missing', path: 'feeds/kev.json' }));
  });

  it('refuses an extra file the signed manifest does not list', () => {
    const fixture = buildFixture();
    rewrite(fixture.archive, (entries) => [...entries, { path: 'rules/injected.yml', data: Buffer.from('injected') }]);
    const outcome = verify(fixture.archive, fixture.keys);
    expect(outcome.ok).toBe(false);
    expect(outcome.issues).toContainEqual(expect.objectContaining({ code: 'file_unlisted', path: 'rules/injected.yml' }));
  });

  it('refuses an archive with no manifest, and a format it does not know', () => {
    const fixture = buildFixture();
    rewrite(fixture.archive, (entries) => entries.filter((entry) => entry.path !== MANIFEST_NAME));
    expect(verify(fixture.archive, fixture.keys).issues[0]?.code).toBe('manifest_missing');

    const second = buildFixture();
    const entries = entriesOf(second.archive);
    const manifestEntry = entries.find((entry) => entry.path === MANIFEST_NAME) as ArchiveEntry;
    const manifest = JSON.parse(manifestEntry.data.toString('utf8')) as BundleManifest;
    manifest.format = 'arniko.bundle/2';
    const bytes = manifestBytes(manifest);
    const signature = signBytes(bytes, second.keys.privateKey);
    rewrite(second.archive, (all) =>
      all.map((entry) => {
        if (entry.path === MANIFEST_NAME) return { ...entry, data: bytes };
        if (entry.path === SIGNATURE_NAME) return { ...entry, data: Buffer.from(`${signature.toString('base64')}\n`) };
        return entry;
      })
    );
    expect(verify(second.archive, second.keys).issues[0]?.code).toBe('format_unsupported');
  });

  it('refuses bytes that are not an archive', () => {
    const outcome = verifyBundle(Buffer.from('not an archive'), { trustedKeys: [] });
    expect(outcome.ok).toBe(false);
    expect(outcome.issues[0]?.code).toBe('archive_unreadable');
  });

  it('refuses a link entry as an unsafe archive entry', () => {
    const tar = writeArchive([{ path: 'manifest.json', data: Buffer.from('{}') }], { gzip: false });
    tar[156] = '2'.charCodeAt(0);
    tar.fill(0x20, 148, 156);
    let sum = 0;
    for (let index = 0; index < 512; index += 1) sum += tar[index] ?? 0;
    tar.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
    const outcome = verifyBundle(tar, { trustedKeys: [] });
    expect(outcome.ok).toBe(false);
    expect(outcome.issues[0]?.code).toBe('archive_entry_unsafe');
  });
});
