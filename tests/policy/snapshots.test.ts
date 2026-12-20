/**
 * Snapshot freshness as a policy reads it.
 *
 * The rule under test is the fail-closed one: a stale snapshot nobody required
 * is a warning and still a measurement, and a stale snapshot a policy required
 * is an error. The override window is checked in both directions, because a
 * policy that asks for fresher data than the feed default must get it.
 */

import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readCatalog, writeFeed } from '../../src/feeds/store.js';
import { checkSnapshots } from '../../src/policy/snapshots.js';

const FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'feeds');
const kevBytes = readFileSync(join(FIXTURES, 'kev.json'));
const epssBytes = readFileSync(join(FIXTURES, 'epss.csv.gz'));
const NOW = new Date('2026-12-19T12:00:00Z');

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-snapshots-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function seed(readAt: string): string {
  const dir = scratch();
  writeFeed('kev', kevBytes, { source: 'fixture:kev', publishedAt: '2026-11-23T14:00:00.000Z', rows: 3, readAt }, { dir });
  writeFeed('epss', epssBytes, { source: 'fixture:epss', publishedAt: '2026-11-23T00:00:00+0000', rows: 4, readAt }, { dir });
  return dir;
}

const hoursAgo = (hours: number): string => new Date(NOW.getTime() - hours * 3_600_000).toISOString();

describe('snapshot freshness', () => {
  it('reports all three feeds in a fixed order, current when just read', () => {
    const catalog = readCatalog({ dir: seed(hoursAgo(2)) }, NOW.getTime());
    const outcome = checkSnapshots(catalog, [], {}, NOW);
    expect(outcome.reports.map((report) => report.feed)).toEqual(['kev', 'epss', 'nvd']);
    expect(outcome.reports.filter((report) => report.feed !== 'nvd').every((report) => report.fresh)).toBe(true);
    expect(outcome.problems).toHaveLength(0);
    expect(outcome.warnings.some((warning) => warning.includes('nvd'))).toBe(true);
  });

  it('surfaces a stale snapshot as a warning with an explicit state when nobody required it', () => {
    const catalog = readCatalog({ dir: seed(hoursAgo(100)) }, NOW.getTime());
    const outcome = checkSnapshots(catalog, [], {}, NOW);
    const kev = outcome.reports.find((report) => report.feed === 'kev');
    expect(kev).toMatchObject({ state: 'stale', fresh: false, required: false, ok: true });
    expect(kev?.ageHours).toBeCloseTo(100, 0);
    expect(kev?.staleAfterHours).toBe(48);
    expect(outcome.warnings.some((warning) => warning.startsWith('kev snapshot is 100h old, past the 48h window'))).toBe(true);
    expect(outcome.problems).toHaveLength(0);
  });

  it('fails closed when a required snapshot is stale', () => {
    const catalog = readCatalog({ dir: seed(hoursAgo(100)) }, NOW.getTime());
    const outcome = checkSnapshots(catalog, ['kev'], {}, NOW);
    expect(outcome.problems).toHaveLength(1);
    expect(outcome.problems[0]?.code).toBe('snapshot');
    expect(outcome.problems[0]?.detail).toContain('requires a fresh kev snapshot');
    expect(outcome.problems[0]?.detail).toContain('arniko feeds refresh');
  });

  it('fails closed when a required snapshot is absent, and when there is no catalog at all', () => {
    const empty = readCatalog({ dir: join(scratch(), 'nothing') }, NOW.getTime());
    expect(checkSnapshots(empty, ['epss'], {}, NOW).problems[0]?.detail).toContain('has no readable snapshot');
    expect(checkSnapshots(null, ['kev'], {}, NOW).problems[0]?.detail).toContain('no feed snapshot was read');
    expect(checkSnapshots(null, [], {}, NOW).problems).toHaveLength(0);
  });

  it('applies a stricter override: a default-current snapshot can be stale for the policy', () => {
    const catalog = readCatalog({ dir: seed(hoursAgo(5)) }, NOW.getTime());
    expect(checkSnapshots(catalog, [], {}, NOW).reports.find((report) => report.feed === 'kev')?.fresh).toBe(true);
    const strict = checkSnapshots(catalog, ['kev'], { kev: 1 }, NOW);
    expect(strict.reports.find((report) => report.feed === 'kev')?.fresh).toBe(false);
    expect(strict.problems).toHaveLength(1);
  });

  it('applies a looser override: a default-stale snapshot can be fresh for the policy', () => {
    const catalog = readCatalog({ dir: seed(hoursAgo(100)) }, NOW.getTime());
    expect(checkSnapshots(catalog, [], {}, NOW).reports.find((report) => report.feed === 'kev')?.fresh).toBe(false);
    const relaxed = checkSnapshots(catalog, ['kev'], { kev: 200 }, NOW);
    expect(relaxed.reports.find((report) => report.feed === 'kev')?.fresh).toBe(true);
    expect(relaxed.problems).toHaveLength(0);
  });
});
