/**
 * Baseline comparison: known vs new, and the two identities kept apart.
 *
 * The key match is the one a scan's suppression uses: a moved line stays known.
 * The id match is reported separately because it says a different thing: this
 * exact finding was accepted before. An expired entry is neither.
 */

import { describe, expect, it } from 'vitest';
import type { Baseline, BaselineEntry } from '../../src/contract/baseline.js';
import { baselineFromFindings, compareBaseline } from '../../src/policy/baseline.js';
import { documentOf, finding } from './helpers.js';

const NOW = new Date('2026-12-19T12:00:00Z');

function entry(overrides: Partial<BaselineEntry> = {}): BaselineEntry {
  return {
    id: 'fnd_0000000000000001',
    scanner: 'test-scanner',
    rule: 'TEST-001',
    file: 'src/app.ts',
    line: 10,
    title: 'a test finding',
    reason: 'accepted for now',
    acceptedBy: null,
    acceptedAt: '2026-12-01T00:00:00Z',
    expires: null,
    ...overrides,
  };
}

function baselineOf(entries: BaselineEntry[]): Baseline {
  return { schema: 'arniko.baseline/1', target: null, createdAt: NOW.toISOString(), entries };
}

describe('comparing against a baseline', () => {
  it('keeps a finding known when its line moved, because the key ignores the line', () => {
    const findingNow = finding({ id: 'fnd_aaaaaaaaaaaaaaaa', file: 'src/app.ts', line: 40 });
    const comparison = compareBaseline(documentOf([findingNow]), baselineOf([entry({ line: 10 })]), 'accepted.json', NOW);
    expect(comparison.known).toEqual([{ findingId: findingNow.id, source: 'accepted.json#0', identity: 'key' }]);
    expect(comparison.new).toEqual([]);
  });

  it('recognises a finding by its stable id when the key no longer matches, and says so', () => {
    const findingNow = finding({ id: 'fnd_bbbbbbbbbbbbbbbb', title: 'the rule was renamed' });
    const comparison = compareBaseline(documentOf([findingNow]), baselineOf([entry({ id: 'fnd_bbbbbbbbbbbbbbbb' })]), 'accepted.json', NOW);
    expect(comparison.known).toEqual([{ findingId: findingNow.id, source: 'accepted.json#0', identity: 'id' }]);
  });

  it('reports an expired entry and calls its finding new again', () => {
    const findingNow = finding({ id: 'fnd_cccccccccccccccc' });
    const comparison = compareBaseline(
      documentOf([findingNow]),
      baselineOf([entry({ id: 'fnd_cccccccccccccccc', expires: '2026-12-01T00:00:00Z' })]),
      'accepted.json',
      NOW
    );
    expect(comparison.known).toEqual([]);
    expect(comparison.expired).toEqual(['accepted.json#0']);
    expect(comparison.new).toEqual([findingNow.id]);
  });

  it('refuses an entry with no reason and keeps its finding new', () => {
    const findingNow = finding({});
    const comparison = compareBaseline(documentOf([findingNow]), baselineOf([entry({ reason: '' })]), 'accepted.json', NOW);
    expect(comparison.known).toEqual([]);
    expect(comparison.refused[0]?.reason).toMatch(/no reason recorded/);
    expect(comparison.new).toEqual([findingNow.id]);
  });

  it('reports an entry that covers nothing, and sorts every list deterministically', () => {
    const one = finding({ id: 'fnd_1111111111111111', file: 'src/a.ts' });
    const two = finding({ id: 'fnd_2222222222222222', file: 'src/b.ts' });
    const comparison = compareBaseline(
      documentOf([two, one]),
      baselineOf([
        entry({ id: one.id, file: 'src/a.ts', title: one.title }),
        entry({ id: 'fnd_ffffffffffffffff', file: 'src/gone.ts', title: 'gone' }),
      ]),
      'accepted.json',
      NOW
    );
    expect(comparison.known.map((known) => known.findingId)).toEqual([one.id]);
    expect(comparison.new).toEqual([two.id]);
    expect(comparison.unmatched).toHaveLength(1);
    expect(comparison.unmatched[0]).toContain('src/gone.ts');
  });
});

describe('saving a baseline', () => {
  it('records the reason and date on every entry, and skips findings already excluded', () => {
    const open = finding({ id: 'fnd_aaaaaaaaaaaaaaaa', state: 'present' });
    const notApplicable = finding({ id: 'fnd_bbbbbbbbbbbbbbbb', state: 'not_applicable' });
    const excluded = finding({
      id: 'fnd_cccccccccccccccc',
      suppression: {
        kind: 'vex',
        source: 'vex.json#0',
        reason: 'refuted',
        acceptedBy: null,
        recordedAt: NOW.toISOString(),
        expires: null,
      },
    });
    const baseline = baselineFromFindings([open, notApplicable, excluded], {
      reason: 'legacy path',
      acceptedBy: 'someone',
      now: NOW,
      expires: new Date('2027-01-01T00:00:00Z'),
    });
    expect(baseline.entries).toHaveLength(1);
    expect(baseline.entries[0]).toMatchObject({
      id: open.id,
      reason: 'legacy path',
      acceptedBy: 'someone',
      acceptedAt: NOW.toISOString(),
      expires: '2027-01-01T00:00:00.000Z',
    });
  });
});
