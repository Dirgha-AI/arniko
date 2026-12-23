/**
 * What counts as movement, and what it is called.
 *
 * Each case is one row of the transition table: a state that narrowed with an
 * analysis behind it, a state that lost its evidence, a route that appeared, a
 * finding that left while its scanner kept looking, one that left because its
 * file did, and one whose absence proves nothing. The pairing cases matter as
 * much: a moved finding must not be counted as a retirement, and two identical
 * sinks in one file must not be paired by guess.
 */

import { describe, expect, it } from 'vitest';
import { buildLoopReport } from '../../src/loop/report.js';
import type { LoopTransition, TransitionKind } from '../../src/loop/transitions.js';
import type { ScannerReport } from '../../src/types/index.js';
import { documentFrom, type FindingSpec } from './documents.js';

const SINK: FindingSpec = { file: 'app/service.ts', line: 4, state: 'reachable' };

/** A head document that ran the same scanner and found nothing. */
const MONITORED: ScannerReport[] = [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 }];

async function pair(
  baseSpecs: FindingSpec[],
  headSpecs: FindingSpec[],
  options: { fileAtHead?: (path: string) => boolean; headScanners?: ScannerReport[] } = {},
) {
  const base = await documentFrom(baseSpecs, { scanId: 'scan-base', completedAt: '2026-11-01T00:00:00.000Z' });
  const head = await documentFrom(headSpecs, {
    scanId: 'scan-head',
    completedAt: '2026-11-08T00:00:00.000Z',
    ...(options.headScanners ? { scanners: options.headScanners } : {}),
  });
  return buildLoopReport({
    base,
    head,
    ...(options.fileAtHead ? { fileAtHead: options.fileAtHead, repository: 'fixture', headCommit: 'abc1234' } : {}),
  });
}

function kindOf(report: { transitions: LoopTransition[] }, kind: TransitionKind): LoopTransition[] {
  return report.transitions.filter((transition) => transition.kind === kind);
}

function only(report: { transitions: LoopTransition[] }, kind: TransitionKind): LoopTransition {
  const found = kindOf(report, kind);
  expect(found).toHaveLength(1);
  return found[0] as LoopTransition;
}

describe('a state that narrowed', () => {
  it('calls a route that is now proven out of reach narrowed, with the analysis named', async () => {
    const report = await pair([SINK], [{ ...SINK, state: 'unreachable' }]);
    const row = only(report, 'narrowed_proven');

    expect(row.identity).toBe('id');
    expect(row.countsForKpi).toBe(true);
    expect(row.state).toEqual({ base: 'reachable', head: 'unreachable' });
    expect(row.movement).toBe('state');
    expect(row.evidence.head).toBe('analysis-2');
    expect(row.reason).toContain('reach fell from reachable to unreachable');
  });

  it('calls a policy exclusion narrowed but not proven, and keeps it out of the proven count', async () => {
    const report = await pair([{ ...SINK, state: 'exploitable' }], [{ ...SINK, state: 'not_applicable' }]);
    const row = only(report, 'narrowed_excluded');

    expect(row.state).toEqual({ base: 'exploitable', head: 'not_applicable' });
    expect(row.evidence.head).toBe('policy:exclude-test-fixtures');
    expect(kindOf(report, 'narrowed_proven')).toHaveLength(0);
  });

  it('calls an exclusion replaced by an analysis strengthened, not narrowed', async () => {
    const report = await pair([{ ...SINK, state: 'not_applicable' }], [{ ...SINK, state: 'unreachable' }]);
    const row = only(report, 'evidence_strengthened');
    expect(row.reason).toContain('determination rose');
  });
});

describe('a state that lost its evidence', () => {
  it('refuses to call a route that stopped being analysed narrowed', async () => {
    const report = await pair([SINK], [{ ...SINK, state: 'unknown' }]);
    const row = only(report, 'evidence_regressed');
    expect(row.reason).toBe('determination fell from reachable to unknown');
    expect(kindOf(report, 'narrowed_proven')).toHaveLength(0);
  });

  it('refuses to call an unreachable that became unknown narrowed', async () => {
    const report = await pair([{ ...SINK, state: 'unreachable' }], [{ ...SINK, state: 'unknown' }]);
    const row = only(report, 'evidence_regressed');
    expect(row.state).toEqual({ base: 'unreachable', head: 'unknown' });
  });
});

describe('a route that appeared', () => {
  it('records an appearance with no base counterpart', async () => {
    const report = await pair([SINK], [SINK, { file: 'app/legacy.ts', line: 4, state: 'reachable' }]);
    const row = only(report, 'widened_new');
    expect(row.identity).toBeNull();
    expect(row.state).toEqual({ base: null, head: 'reachable' });
    expect(row.location.head).toBe('app/legacy.ts:4');
  });

  it('calls an unreachable that became reachable an escalation', async () => {
    const report = await pair([{ ...SINK, state: 'unreachable' }], [SINK]);
    const row = only(report, 'escalated');
    expect(row.reason).toBe('reach rose from unreachable to reachable');
  });
});

describe('a finding that left', () => {
  it('is observed when its scanner completed and its file is still at the head commit', async () => {
    const report = await pair([SINK], [], { fileAtHead: () => true, headScanners: MONITORED });
    const row = only(report, 'retired_observed');
    expect(row.reason).toContain('app/service.ts still exists at the head commit');
  });

  it('is a deleted file when the commit says the file is gone', async () => {
    const report = await pair([SINK], [], { fileAtHead: () => false, headScanners: MONITORED });
    const row = only(report, 'retired_deleted_file');
    expect(row.reason).toContain('does not exist at the head commit');
  });

  it('proves nothing when no repository was named', async () => {
    const report = await pair([SINK], [], { headScanners: MONITORED });
    const row = only(report, 'retired_unverified');
    expect(row.reason).toContain('no repository was named');
  });

  it('proves nothing when the scanner that reported it did not run', async () => {
    const report = await pair([{ ...SINK, scanner: 'trufflehog' }], [], {
      fileAtHead: () => true,
      headScanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 },
        { tool: 'trufflehog', status: 'skipped', durationMs: 0, findings: 0, reason: 'not found on PATH' },
      ],
    });
    const row = only(report, 'retired_unobserved');
    expect(row.reason).toContain('trufflehog reported skipped in the head document');
  });

  it('proves nothing when the scanner is not in the head document at all', async () => {
    const report = await pair([{ ...SINK, scanner: 'trufflehog' }], [], {
      fileAtHead: () => true,
      headScanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 }],
    });
    const row = only(report, 'retired_unobserved');
    expect(row.reason).toContain('not in the head document');
  });
});

describe('a finding that moved', () => {
  it('keeps its identity when only the line changed, and says the location moved', async () => {
    const report = await pair([{ ...SINK, line: 3 }], [{ ...SINK, line: 19 }]);
    const row = only(report, 'held');
    expect(row.identity).toBe('content');
    expect(row.movement).toBe('location');
    expect(row.location).toEqual({
      base: 'app/service.ts:3',
      head: 'app/service.ts:19',
      moved: true,
      file: 'app/service.ts',
      line: 19,
    });
  });

  it('pairs on the sink when the scanner reworded its message', async () => {
    const report = await pair([SINK], [{ ...SINK, message: 'Reworded by a rule update' }]);
    const row = report.transitions.find((transition) => transition.identity === 'sink');
    expect(row?.kind).toBe('held');
    expect(row?.countsForKpi).toBe(false);
  });

  it('does not guess between two identical sinks in one file', async () => {
    const report = await pair(
      [{ ...SINK, line: 4 }, { ...SINK, line: 9 }],
      [{ ...SINK, line: 14 }, { ...SINK, line: 21 }],
    );
    expect(report.transitions.filter((transition) => transition.identity !== null)).toHaveLength(0);
    expect(kindOf(report, 'widened_new')).toHaveLength(2);
    expect(kindOf(report, 'retired_unverified')).toHaveLength(2);
  });

  it('pairs two scans of the same tree taken from different checkout paths', async () => {
    // A CI matrix gives each run its own directory, and a scanner reports
    // absolute paths. The contract ids then differ; the weakness does not.
    const base = await documentFrom([SINK], { scanId: 'scan-a', root: '/build/run-1' });
    const head = await documentFrom([{ ...SINK, state: 'unreachable' }], { scanId: 'scan-b', root: '/build/run-2' });
    // The contract id is checkout-stable now, so the ids have to be forced apart
    // for this to exercise what it is named for: pairing by content when nothing
    // else matches.
    head.findings[0]!.id = 'fnd_relocated_head_0001';
    const built = buildLoopReport({ base, head });

    expect(base.findings[0]?.id).not.toBe(head.findings[0]?.id);
    const row = only(built, 'narrowed_proven');
    expect(row.identity).toBe('content');
    expect(row.location.head).toBe('app/service.ts:4');
  });

  it('never pairs across files, so a rename reads as a retirement and an appearance', async () => {
    const report = await pair([SINK], [{ ...SINK, file: 'app/renamed.ts' }]);
    expect(kindOf(report, 'widened_new')).toHaveLength(1);
    expect(kindOf(report, 'retired_unverified')).toHaveLength(1);
  });
});
