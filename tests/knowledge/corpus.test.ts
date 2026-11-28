/**
 * The graph loader fails closed.
 *
 * Every case here is one the crew has shipped before in another module: a
 * missing input read as an empty result, a malformed record skipped in silence,
 * and a field that claims knowledge it does not have.
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { corpusDigest, loadCorpus, normaliseRepoId, parseRecord } from '../../src/knowledge/corpus.js';
import { makeRecord, writeGraph } from './helpers.js';

describe('normaliseRepoId', () => {
  it('reads https, ssh and bare forms to one id', () => {
    const forms = [
      'https://github.com/PyPSA/PyPSA',
      'https://github.com/PyPSA/PyPSA.git',
      'git@github.com:PyPSA/PyPSA.git',
      'ssh://git@github.com/PyPSA/PyPSA.git',
      'git+https://github.com/PyPSA/PyPSA.git',
      'PyPSA/PyPSA',
      'https://github.com/PyPSA/PyPSA/',
    ];
    for (const form of forms) expect(normaliseRepoId(form)).toBe('pypsa/pypsa');
  });

  it('returns null when there is no owner and repository', () => {
    expect(normaliseRepoId('')).toBeNull();
    expect(normaliseRepoId('   ')).toBeNull();
    expect(normaliseRepoId('https://github.com/onlyowner')).toBeNull();
  });
});

describe('loadCorpus', () => {
  it('reports a missing directory as unloaded, with the reason', () => {
    const result = loadCorpus('/nonexistent/energy-graph');
    expect(result.loaded).toBe(false);
    expect(result.corpus).toBeNull();
    expect(result.reason).toContain('unreadable');
  });

  it('reports an empty directory as unloaded, not as an empty graph', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-empty-'));
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(false);
    expect(result.reason).toContain('no record files');
  });

  it('keeps the good records and names the bad ones', () => {
    const dir = writeGraph(
      [makeRecord(), makeRecord({ id: 'acme/other', url: 'https://github.com/acme/other' })],
      { 'broken.json': '{ not json' },
    );
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(true);
    expect(result.corpus?.records.size).toBe(2);
    expect(result.issues).toHaveLength(1);
    expect(result.issues[0]?.file).toBe('broken.json');
    expect(result.issues[0]?.reason).toContain('unparseable');
  });

  it('does not load when every record fails validation', () => {
    const dir = writeGraph([], { 'bad.json': JSON.stringify({ schema: 'arniko.energy-repo/1' }) });
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(false);
    expect(result.reason).toContain('passed validation');
    expect(result.issues[0]?.reason).toContain('id');
  });

  it('rejects a record whose schema version is not the one this build reads', () => {
    const dir = writeGraph([makeRecord({ schema: 'arniko.energy-repo/2' })]);
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('arniko.energy-repo/1');
  });

  it('rejects a concluded field that claims a basis with no source and no rationale', () => {
    const dir = writeGraph([
      makeRecord({
        trust_boundary: { value: 'inside-ot', basis: 'documented', source: null, rationale: null },
      }),
    ]);
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('neither a source nor a rationale');
  });

  it('rejects a boundary outside the closed set', () => {
    const dir = writeGraph([
      makeRecord({ trust_boundary: { value: 'dmz-ish', basis: 'inferred', source: null, rationale: 'a guess' } }),
    ]);
    const result = loadCorpus(dir);
    expect(result.issues[0]?.reason).toContain('not one of');
  });

  it('rejects a licence marked verified with no spdx identifier and no note', () => {
    const dir = writeGraph([
      makeRecord({ licence: { spdx: null, file: 'LICENSE', sha256: null, fetched_from: null, state: 'verified' } }),
    ]);
    const result = loadCorpus(dir);
    expect(result.issues[0]?.reason).toContain('no spdx identifier and no note');
  });

  it('accepts a licence file that one identifier does not cover, when it says so', () => {
    const dir = writeGraph([
      makeRecord({
        licence: {
          spdx: null,
          file: 'LICENSE',
          sha256: null,
          fetched_from: null,
          state: 'verified',
          note: 'Bespoke licence with no SPDX identifier: Battelle Memorial Institute, Version 5.3',
        },
      }),
    ]);
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(true);
    expect(result.corpus?.records.get('acme/widget')?.licence.note).toContain('Battelle');
  });

  it('keeps a record\'s own id over another record\'s alias, whatever order they load in', () => {
    // acme-copy.json sorts before acme-widget.json, so a loader that registered
    // aliases in file order would hand acme/widget to the copy.
    const dir = writeGraph([
      makeRecord(),
      makeRecord({ id: 'acme/copy', aliases: ['https://github.com/acme/widget'] }),
    ]);
    const result = loadCorpus(dir);
    expect(result.corpus?.byAlias.get('acme/widget')).toBe('acme/widget');
    expect(result.issues.some((i) => i.reason.includes('is the primary id of acme/widget'))).toBe(true);
  });

  it('refuses two records claiming the same alias', () => {
    const dir = writeGraph([
      makeRecord({ id: 'acme/one', aliases: ['git@github.com:acme/shared.git'] }),
      makeRecord({ id: 'acme/two', aliases: ['https://github.com/acme/shared'] }),
    ]);
    const result = loadCorpus(dir);
    expect(result.issues.some((i) => i.reason.includes('already claimed'))).toBe(true);
  });
});

describe('corpusDigest', () => {
  it('changes when a record changes, and is stable across ordering', () => {
    const a = parseRecord(makeRecord(), 'a.json');
    const b = parseRecord(makeRecord({ id: 'acme/other' }), 'b.json');
    const first = corpusDigest([a, b]);
    const second = corpusDigest([b, a]);
    const changed = corpusDigest([a, parseRecord(makeRecord({ id: 'acme/other', role: 'different' }), 'b.json')]);
    expect(first).toBe(second);
    expect(changed).not.toBe(first);
    expect(first.startsWith('sha256:')).toBe(true);
  });
});

describe('parseRecord', () => {
  it('keeps the source of a concluded field', () => {
    const record = parseRecord(makeRecord(), 'record.json');
    expect(record.trust_boundary.source).toBe('docs/a.md:2');
    expect(record.trust_boundary.basis).toBe('documented');
  });

  it('accepts a field that is honestly unknown', () => {
    const record = parseRecord(
      makeRecord({
        operator_deployed: { value: 'unknown', basis: 'unknown', source: null, rationale: 'no deployment claim found' },
      }),
      'record.json',
    );
    expect(record.operator_deployed.value).toBe('unknown');
  });

  it('rejects a dependency count that is not a number', () => {
    const dir = writeGraph([
      makeRecord({ dependencies: { file: 'pnpm-lock.yaml', kind: 'lockfile', count: 'many', sample: [] } }),
    ]);
    const result = loadCorpus(dir);
    expect(result.issues[0]?.reason).toContain('dependencies.count');
  });
});

describe('loadCorpus with a file written by another tool', () => {
  it('does not treat a JSON array as a record', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-array-'));
    writeFileSync(join(dir, 'array.json'), '[]');
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('not a JSON object');
  });
});

describe('a field may not be unknown and name a value at the same time', () => {
  it('rejects basis unknown with a named boundary', () => {
    // Energy boundary claims feed a control mapping downstream. "unknown" with a
    // value is indistinguishable from a measured fact once it is in a document,
    // so the loader refuses to hold one.
    const dir = writeGraph([
      makeRecord({ trust_boundary: { value: 'inside-ot', basis: 'unknown', source: null, rationale: 'no evidence' } }),
    ]);
    const result = loadCorpus(dir);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('basis unknown but names');
  });

  it('accepts the literal unknown', () => {
    const dir = writeGraph([
      makeRecord({ trust_boundary: { value: 'unknown', basis: 'unknown', source: null, rationale: 'nothing found' } }),
    ]);
    expect(loadCorpus(dir).loaded).toBe(true);
  });
});

describe('remotes a real checkout actually has', () => {
  it('reads a remote with a trailing slash and a .git suffix', () => {
    // Stripping `.git` before the trailing slash left `acme/widget.git` as the
    // name, which turned a known repository into an unrecognised one.
    expect(normaliseRepoId('https://github.com/acme/widget.git/')).toBe('acme/widget');
    expect(normaliseRepoId('https://github.com/acme/widget/')).toBe('acme/widget');
  });
});

describe('a deployment claim carries the shape of its basis', () => {
  it('refuses documented with no source', () => {
    const dir = writeGraph([
      makeRecord({ operator_deployed: { value: 'documented', basis: 'documented', source: null, rationale: 'trust me' } }),
    ]);
    expect(loadCorpus(dir).issues[0]?.reason).toContain('documented but names no source');
  });

  it('refuses likely with no reason', () => {
    const dir = writeGraph([
      makeRecord({ operator_deployed: { value: 'likely', basis: 'inferred', source: null, rationale: 'layer' } }),
    ]);
    expect(loadCorpus(dir).issues[0]?.reason).toContain('likely but states no reason');
  });

  it('refuses likely that carries a source, because that is documented', () => {
    const dir = writeGraph([
      makeRecord({
        operator_deployed: { value: 'likely', basis: 'inferred', source: 'README.md:1', rationale: 'the README names utilities' },
      }),
    ]);
    expect(loadCorpus(dir).issues[0]?.reason).toContain('carries a source');
  });
});
