/**
 * Version drift: one canonical version, every declaration compared with it,
 * and the changelog read by date rather than by position.
 */

import { describe, expect, it } from 'vitest';
import { fileURLToPath } from 'node:url';
import { detectVersionDrift, diskFiles, latestChangelogVersion, memoryFiles, type VersionSourceSpec } from '../../src/supplychain/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

const sourceA: VersionSourceSpec = { id: 'a', file: 'a.txt', kind: 'match', pattern: /version: '([^']+)'/ };
const sourceB: VersionSourceSpec = { id: 'b', file: 'b.txt', kind: 'match', pattern: /version: '([^']+)'/ };
const sourceCargo: VersionSourceSpec = { id: 'cargo', file: 'Cargo.toml', kind: 'independent', pattern: /^version = "([^"]+)"/m, note: 'the Rust crates version separately' };
const sourceLog: VersionSourceSpec = { id: 'log', file: 'CHANGELOG.md', kind: 'changelog' };
const sources: VersionSourceSpec[] = [sourceA, sourceB, sourceCargo, sourceLog];

function tree(files: Record<string, string>) {
  return memoryFiles({ 'package.json': JSON.stringify({ version: '1.2.3' }), ...files });
}

describe('version drift', () => {
  it('passes when every declaration agrees', async () => {
    const report = await detectVersionDrift({
      files: tree({ 'a.txt': "version: '1.2.3'", 'b.txt': "version: '1.2.3'", 'Cargo.toml': 'version = "9.9.9"', 'CHANGELOG.md': '## [1.2.3] — 2026-01-01' }),
      sources,
    });
    expect(report.ok).toBe(true);
    expect(report.canonical).toBe('1.2.3');
    expect(report.findings.filter((finding) => finding.severity === 'info')).toHaveLength(1);
  });

  it('detects one declaration that disagrees', async () => {
    const report = await detectVersionDrift({
      files: tree({ 'a.txt': "version: '1.2.3'", 'b.txt': "version: '1.2.4'", 'Cargo.toml': 'version = "9.9.9"', 'CHANGELOG.md': '## [1.2.3] — 2026-01-01' }),
      sources,
    });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'drift/version-mismatch', file: 'b.txt' }));
  });

  it('fails a missing or unreadable source and says which', async () => {
    const missing = await detectVersionDrift({ files: tree({ 'a.txt': "version: '1.2.3'", 'Cargo.toml': 'version = "9.9.9"', 'CHANGELOG.md': '## [1.2.3] — 2026-01-01' }), sources });
    expect(missing.findings).toContainEqual(expect.objectContaining({ rule: 'drift/missing-source', file: 'b.txt' }));

    const unreadable = await detectVersionDrift({
      files: tree({ 'a.txt': "version: '1.2.3'", 'b.txt': 'no version here', 'Cargo.toml': 'version = "9.9.9"', 'CHANGELOG.md': '## [1.2.3] — 2026-01-01' }),
      sources,
    });
    expect(unreadable.findings).toContainEqual(expect.objectContaining({ rule: 'drift/unreadable-source', file: 'b.txt' }));
  });

  it('does not fail on a missing optional source', async () => {
    const optional: VersionSourceSpec = { id: 'optional', file: 'release.json', kind: 'match', pattern: /"version": "([^"]+)"/, optional: true };
    const report = await detectVersionDrift({
      files: tree({ 'a.txt': "version: '1.2.3'", 'Cargo.toml': 'version = "9.9.9"', 'CHANGELOG.md': '## [1.2.3] — 2026-01-01' }),
      sources: [optional, sourceA, sourceCargo, sourceLog],
    });
    expect(report.ok).toBe(true);
  });

  it('reads the changelog by the newest date, not the first heading or the highest number', () => {
    const text = '## [0.3.0] — 2026-11-24\n\n## [Unreleased]\n\n## [0.2.1] — 2026-11-28\n';
    expect(latestChangelogVersion(text)).toBe('0.2.1');
    expect(latestChangelogVersion('no released headings')).toBeNull();
  });

  it('keeps the first heading when two releases share a date', () => {
    const text = '## [0.4.1] — 2026-12-30\n\n## [0.4.0] — 2026-12-30\n';
    expect(latestChangelogVersion(text)).toBe('0.4.1');
  });

  it('compares a named SBOM root against the canonical version', async () => {
    const files = memoryFiles({
      'package.json': JSON.stringify({ version: '1.2.3' }),
      'sbom.cdx.json': JSON.stringify({ metadata: { component: { name: '@dirgha/arniko', version: '1.2.2' } } }),
    });
    const report = await detectVersionDrift({ files, sources: [], sbomPath: 'sbom.cdx.json' });
    expect(report.ok).toBe(false);
    expect(report.findings).toContainEqual(expect.objectContaining({ rule: 'drift/version-mismatch', file: 'sbom.cdx.json' }));
  });

  it('finds no drift in this repository', async () => {
    const report = await detectVersionDrift({ files: diskFiles(repoRoot) });
    expect(report.findings.filter((finding) => finding.severity === 'error')).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.canonical).not.toBeNull();
  });
});
