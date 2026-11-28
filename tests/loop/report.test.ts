/**
 * The report as an artefact: deterministic, presentable, and honest about its edges.
 *
 * The text goes through the same presentation contract as every other surface, so
 * a loop report cannot print a bare severity, an alarm phrase or an absolute
 * claim. The boundary block is asserted on too: a report that does not say what it
 * did not do is the one failure this whole feature is meant to prevent.
 */

import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import { contractIssues } from '../../src/contract/validate.js';
import { buildLoopReport, renderLoopReport } from '../../src/loop/report.js';
import { documentFrom, type FindingSpec } from './documents.js';

const BASE: FindingSpec[] = [
  { file: 'app/service.ts', line: 4, state: 'reachable' },
  { file: 'app/admin.ts', line: 3, state: 'unreachable' },
  { file: 'app/legacy.rb', line: 2, state: 'unknown' },
];
const HEAD: FindingSpec[] = [
  { file: 'app/service.ts', line: 4, state: 'unreachable' },
  { file: 'app/admin.ts', line: 9, state: 'unreachable' },
  { file: 'app/legacy.rb', line: 2, state: 'unknown' },
  { file: 'app/new.ts', line: 1, state: 'reachable' },
];

async function report() {
  const base = await documentFrom(BASE, { scanId: 'scan-base', completedAt: '2026-11-01T00:00:00.000Z' });
  const head = await documentFrom(HEAD, { scanId: 'scan-head', completedAt: '2026-11-08T00:00:00.000Z' });
  return buildLoopReport({
    base,
    head,
    basePath: 'base.json',
    headPath: 'head.json',
    repository: '/repo',
    baseCommit: 'aaa1111',
    headCommit: 'bbb2222',
    commitsVerified: { base: true, head: true },
    fileAtHead: (file) => file !== 'app/temp.ts',
  });
}

describe('the report', () => {
  it('is the loop schema and carries both document digests', async () => {
    const built = await report();
    expect(built.schema).toBe('arniko.loop/1');
    expect(built.base.digest).toMatch(/^sha256:/);
    expect(built.head.digest).toMatch(/^sha256:/);
    expect(built.base.commit).toEqual({ id: 'aaa1111', verified: true });
  });

  it('computes the same bytes from the same pair', async () => {
    const first = await report();
    const second = await report();
    expect(canonicalJson(first)).toBe(canonicalJson(second));
  });

  it('reads its text through the presentation contract', async () => {
    const built = await report();
    const text = renderLoopReport(built);
    // `renderLoopReport` calls assertPresentable, which throws on a bare severity,
    // an alarm phrase or an absolute claim. Reaching here means it passed.
    expect(text).toContain('arniko loop report');
    expect(text).toContain('narrowed, proven');
    expect(text).toContain('BOUNDARY');
  });

  it('says what it did, what it did not do, and what it could not analyse', async () => {
    const built = await report();
    expect(built.boundary.did.join(' ')).toContain('read two contract documents');
    expect(built.boundary.didNotDo.join(' ')).toContain('changed no file');
    expect(built.boundary.couldNotAnalyse.join(' ')).toContain('unknown on the head document');
  });

  it('names the commit a retirement was checked against', async () => {
    const built = await report();
    expect(built.boundary.did.join(' ')).toContain('bbb2222');
  });

  it('reports a retirement as unverified when no commit was named', async () => {
    const base = await documentFrom(BASE, { scanId: 'scan-base' });
    const head = await documentFrom(HEAD, { scanId: 'scan-head' });
    const built = buildLoopReport({ base, head });
    expect(built.boundary.couldNotAnalyse.join(' ')).toContain('no repository was named');
  });

  it('keeps every count in the movement block, including the zeros', async () => {
    const built = await report();
    expect(Object.keys(built.movement).sort()).toEqual(
      [
        'escalated',
        'evidence_regressed',
        'evidence_strengthened',
        'held',
        'narrowed_excluded',
        'narrowed_proven',
        'retired_deleted_file',
        'retired_observed',
        'retired_unobserved',
        'retired_unverified',
        'widened_new',
      ].sort(),
    );
    expect(built.movement.narrowed_proven).toBe(1);
    expect(built.movement.escalated).toBe(0);
  });

  it('refuses a document the contract does not validate', async () => {
    const built = await report();
    // The report itself only reads valid documents; this asserts the guard the CLI
    // applies is the same one, so a caller cannot smuggle a shape past it.
    const broken = { ...built, schema: undefined };
    expect(contractIssues(broken).length).toBeGreaterThan(0);
  });
});
