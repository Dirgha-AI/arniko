/**
 * Install and use: the verified archive becomes a directory, and every later
 * read proves the bytes are still the ones the manifest recorded.
 */

import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildBundle } from '../../src/bundle/build.js';
import { installBundle } from '../../src/bundle/install.js';
import { bundleEnvironment, renderBundleEnvironment, resolveBundleResources } from '../../src/bundle/resources.js';
import { BundleError } from '../../src/bundle/types.js';
import { cleanupScratch, makeKeys, scratch, writeFiles } from './fixtures.js';

afterEach(cleanupScratch);

function archiveOf(): { archive: Buffer; publicHex: string; root: string } {
  const root = scratch();
  writeFiles(root, {
    'rules/first-party/java.yml': 'rules: []\n',
    'rules/secrets/arniko-secrets.yml': '# pack: arniko-secrets\n# version: 9\nrules: []\n',
    'databases/advisories.sqlite': Buffer.from([9, 8, 7]),
    'feeds/kev.json': '{"vulnerabilities":[]}',
  });
  const keys = makeKeys();
  const out = join(root, 'bundle.tar.gz');
  buildBundle({
    out,
    privateKey: keys.privateKey,
    arnikoVersion: '0.2.1',
    rules: [{ source: join(root, 'rules/first-party') }],
    secretsPack: { source: join(root, 'rules/secrets/arniko-secrets.yml') },
    databases: [{ source: join(root, 'databases/advisories.sqlite') }],
    feeds: { source: join(root, 'feeds') },
  });
  return { archive: readFileSync(out), publicHex: keys.publicHex, root };
}

describe('bundle install and use', () => {
  it('installs a verified bundle and resolves each resource under the root', () => {
    const { archive, publicHex, root } = archiveOf();
    const dest = join(root, 'installed');
    const result = installBundle(archive, { dest, trustedKeys: [publicHex] });
    expect(result.dir).toBe(dest);
    expect(existsSync(join(dest, 'rules/first-party/java.yml'))).toBe(true);
    expect(existsSync(join(dest, 'bundle.env'))).toBe(true);
    expect(statSync(join(dest, 'rules/first-party/java.yml')).mode & 0o777).toBe(0o644);

    const resolved = resolveBundleResources(dest);
    expect(resolved.rules).toEqual([join(dest, 'rules/first-party')]);
    expect(resolved.secretsPack).toBe(join(dest, 'rules/secrets/arniko-secrets.yml'));
    expect(resolved.databases).toEqual([join(dest, 'databases/advisories.sqlite')]);
    expect(resolved.feeds).toBe(join(dest, 'feeds'));
    expect(bundleEnvironment(resolved)).toEqual({
      OPENGREP_RULES: join(dest, 'rules/first-party'),
      ARNIKO_SECRET_PACK: join(dest, 'rules/secrets/arniko-secrets.yml'),
      ARNIKO_FEED_CACHE: join(dest, 'feeds'),
      ARNIKO_ADVISORY_DB: join(dest, 'databases/advisories.sqlite'),
    });
    expect(readFileSync(join(dest, 'bundle.env'), 'utf8')).toContain(`export OPENGREP_RULES='${join(dest, 'rules/first-party')}'`);
  });

  it('quotes a path that holds a space or a quote', () => {
    const rendered = renderBundleEnvironment({ A: "/tmp/it's here", B: '/tmp/plain' });
    expect(rendered).toBe("export A='/tmp/it'\\''s here'\nexport B='/tmp/plain'\n");
  });

  it('refuses to overwrite without --force, and replaces with it', () => {
    const { archive, publicHex, root } = archiveOf();
    const dest = join(root, 'installed');
    installBundle(archive, { dest, trustedKeys: [publicHex] });
    expect(() => installBundle(archive, { dest, trustedKeys: [publicHex] })).toThrow(/already exists/);
    expect(() => installBundle(archive, { dest, trustedKeys: [publicHex], force: true })).not.toThrow();
  });

  it('writes nothing when the signature is not trusted', () => {
    const { archive, root } = archiveOf();
    const dest = join(root, 'refused');
    const stranger = makeKeys();
    expect(() => installBundle(archive, { dest, trustedKeys: [stranger.publicHex] })).toThrow(/refused[\s\S]*signature_untrusted/);
    expect(existsSync(dest)).toBe(false);
  });

  it('names a missing resource instead of falling back', () => {
    const { archive, publicHex, root } = archiveOf();
    const dest = join(root, 'installed');
    installBundle(archive, { dest, trustedKeys: [publicHex] });
    rmSync(join(dest, 'rules/first-party/java.yml'));
    let error: unknown;
    try {
      resolveBundleResources(dest);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(BundleError);
    expect((error as BundleError).message).toContain('rules/first-party/java.yml');
    expect((error as BundleError).issues.map((issue) => issue.code)).toContain('resource_missing');
  });

  it('refuses a resource changed after install', () => {
    const { archive, publicHex, root } = archiveOf();
    const dest = join(root, 'installed');
    installBundle(archive, { dest, trustedKeys: [publicHex] });
    writeFileSync(join(dest, 'rules/first-party/java.yml'), 'rules:\n  - id: injected\n');
    expect(() => resolveBundleResources(dest)).toThrow(/file_hash_mismatch[\s\S]*rules\/first-party\/java\.yml/);
  });

  it('refuses a directory that is not an installed bundle', () => {
    const root = scratch();
    expect(() => resolveBundleResources(root)).toThrow(/manifest\.json is not there/);
    expect(() => resolveBundleResources(join(root, 'nowhere'))).toThrow(/is not there/);
  });
});
