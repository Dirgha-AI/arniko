/**
 * Release metadata: an honest release passes, and each cheap way to make it
 * malicious fails with its own rule.
 */

import { describe, expect, it } from 'vitest';
import { arnikoReleaseIdentity, checkReleaseMetadata, foldConfusables, typosquatSuspected } from '../../src/supplychain/index.js';

const INTEGRITY = `sha512-${'A'.repeat(64)}`;

const honest = {
  name: '@dirgha/arniko',
  version: '0.2.1',
  repository: 'https://github.com/Dirgha-AI/arniko',
  dist: {
    tarball: 'https://registry.npmjs.org/@dirgha/arniko/-/dirgha-arniko-0.2.1.tgz',
    integrity: INTEGRITY,
  },
};

const expected = arnikoReleaseIdentity('0.2.1', INTEGRITY);

describe('release metadata', () => {
  it('passes an honest release', () => {
    const report = checkReleaseMetadata(honest, expected);
    expect(report.findings).toEqual([]);
    expect(report.ok).toBe(true);
  });

  it('fails a typosquatted name and says it is one', () => {
    // The second "o" in arniko is Cyrillic.
    const report = checkReleaseMetadata({ ...honest, name: '@dirgha/arnikо' }, expected);
    expect(report.ok).toBe(false);
    expect(report.findings.map((finding) => finding.rule)).toEqual(expect.arrayContaining(['release/name-mismatch', 'release/typosquat-suspected']));
  });

  it('fails an unexpected download URL', () => {
    const report = checkReleaseMetadata({ ...honest, dist: { ...honest.dist, tarball: 'https://arniko-mirror.example/dirgha-arniko-0.2.1.tgz' } }, expected);
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'release/tarball-unexpected' }));
  });

  it('fails a changed hash', () => {
    const report = checkReleaseMetadata({ ...honest, dist: { ...honest.dist, integrity: `sha512-${'B'.repeat(64)}` } }, expected);
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'release/integrity-mismatch' }));
  });

  it('fails a changed version and a changed repository', () => {
    expect(checkReleaseMetadata({ ...honest, version: '0.2.2' }, expected).findings).toContainEqual(expect.objectContaining({ rule: 'release/version-mismatch' }));
    expect(checkReleaseMetadata({ ...honest, repository: 'https://github.com/other/arniko' }, expected).findings).toContainEqual(expect.objectContaining({ rule: 'release/repository-mismatch' }));
  });

  it('fails a missing integrity when one is expected, and warns when none is known', () => {
    const withoutHash = { ...honest, dist: { tarball: honest.dist.tarball } };
    expect(checkReleaseMetadata(withoutHash, expected).ok).toBe(false);
    const unknown = arnikoReleaseIdentity('0.2.1');
    const report = checkReleaseMetadata(withoutHash, unknown);
    expect(report.ok).toBe(true);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'release/integrity-missing', severity: 'warning' }));
  });

  it('fails a non-object', () => {
    expect(checkReleaseMetadata('not metadata', expected).ok).toBe(false);
  });

  it('folds look-alike characters and measures edit distance', () => {
    expect(foldConfusables('@dirgha/arnikо')).toBe('@dirgha/arniko');
    expect(typosquatSuspected('@dirgha/arnikо', '@dirgha/arniko')).toBe(true);
    expect(typosquatSuspected('@dirgha/arniko-js', '@dirgha/arniko')).toBe(true);
    expect(typosquatSuspected('@totally/different', '@dirgha/arniko')).toBe(false);
    expect(typosquatSuspected('@dirgha/arniko', '@dirgha/arniko')).toBe(false);
  });
});
