/**
 * The file census: how much of a tree a run actually looked at.
 *
 * The number that matters is the one nobody quotes — the files that were not
 * read. These tests hold the buckets apart and hold the scanner table to the
 * registry, so an adapter cannot be added without deciding which files it reads.
 */

import { describe, expect, it } from 'vitest';
import { censusFiles, declaredScanners, familiesOf, familiesForScanner } from '../../src/ci/census.js';
import { scanners } from '../../src/scanners/index.js';

const ALL = new Set(['opengrep', 'betterleaks', 'trivy']);

describe('which scanner reads which kind of file', () => {
  it('has a row for every registered scanner', () => {
    expect(declaredScanners()).toEqual(Object.keys(scanners).sort());
  });

  it('says a static analysis engine reads source and a secret scanner reads everything', () => {
    expect(familiesForScanner('opengrep')).toContain('code');
    expect(familiesForScanner('opengrep')).not.toContain('text');
    expect(familiesForScanner('betterleaks')).toEqual(expect.arrayContaining(['code', 'config', 'text']));
  });

  it('says a model-target scanner reads no file at all', () => {
    expect(familiesForScanner('garak')).toEqual([]);
  });

  it('classifies by name and extension', () => {
    expect(familiesOf('src/app.ts')).toEqual(['code', 'text']);
    expect(familiesOf('k8s/deploy.yaml')).toEqual(['config', 'text']);
    expect(familiesOf('README.md')).toEqual(['text']);
    expect(familiesOf('Dockerfile')).toEqual(['code', 'config']);
    expect(familiesOf('.env.local')).toEqual(['config']);
    expect(familiesOf('logo.png')).toEqual([]);
  });

  it('knows a dependency manifest from prose that happens to share its extension', () => {
    expect(familiesOf('requirements.txt')).toEqual(['manifest', 'text']);
    expect(familiesOf('Pipfile')).toEqual(['manifest', 'text']);
    expect(familiesOf('poetry.lock')).toEqual(['manifest', 'text']);
    expect(familiesOf('notes.txt')).toEqual(['text']);
  });

  it('credits a dependency scanner with the manifests it reads', () => {
    const census = censusFiles({
      paths: ['requirements.txt', 'Pipfile', 'notes.txt'],
      completed: new Set(['trivy']),
    });
    expect(census).toMatchObject({ total: 3, analysed: 2 });
    expect([...census.readers('requirements.txt')]).toEqual(['trivy']);
    expect(census.readers('notes.txt').size).toBe(0);
  });

  it('credits an infrastructure scanner and a pattern matcher with a Dockerfile', () => {
    const census = censusFiles({ paths: ['Dockerfile'], completed: new Set(['trivy']) });
    expect(census.analysed).toBe(1);
    expect([...census.readers('Dockerfile')]).toEqual(['trivy']);
  });
});

describe('counting what was read', () => {
  it('counts a source file as analysed when its scanner completed', () => {
    const census = censusFiles({ paths: ['src/app.ts', 'src/db.ts'], completed: ALL });
    expect(census).toMatchObject({ total: 2, analysed: 2 });
    expect(census.gaps).toEqual([]);
  });

  it('counts a source file as not analysed when no completed scanner reads it', () => {
    const census = censusFiles({ paths: ['src/app.ts'], completed: new Set(['garak']) });
    expect(census.analysed).toBe(0);
    expect(census.gaps).toEqual([
      { reason: 'no_completed_scanner', count: 1, extensions: ['ts'], examples: ['src/app.ts'] },
    ]);
  });

  it('separates a binary from a source type nobody reads', () => {
    const census = censusFiles({ paths: ['logo.png', 'src/main.zz'], completed: ALL });
    const byReason = Object.fromEntries(census.gaps.map((gap) => [gap.reason, gap]));
    expect(byReason.not_text?.extensions).toEqual(['png']);
    expect(byReason.unsupported_type?.extensions).toEqual(['zz']);
  });

  it('counts a vendored path as skipped rather than analysed', () => {
    const census = censusFiles({ paths: ['node_modules/pkg/index.js', 'src/app.ts'], completed: ALL });
    expect(census.analysed).toBe(1);
    expect(census.gaps[0]).toMatchObject({ reason: 'excluded_path', count: 1 });
  });

  it('counts a committed file the archive did not unpack as not read', () => {
    const census = censusFiles({
      paths: ['src/app.ts', 'tests/test_app.py'],
      unpacked: new Set(['src/app.ts']),
      completed: ALL,
    });
    expect(census).toMatchObject({ total: 2, analysed: 1 });
    expect(census.gaps).toEqual([
      { reason: 'not_unpacked', count: 1, extensions: ['py'], examples: ['tests/test_app.py'] },
    ]);
    expect(census.readers('tests/test_app.py').size).toBe(0);
  });

  it('names only completed scanners as readers, so a stopped scanner is not coverage', () => {
    const census = censusFiles({ paths: ['src/app.ts'], completed: new Set(['betterleaks']) });
    expect([...census.readers('src/app.ts')]).toEqual(['betterleaks']);
    expect(census.readers('logo.png').size).toBe(0);
  });
});
