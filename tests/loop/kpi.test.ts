/**
 * The KPI arithmetic, and the gate that stops a smaller number reading as better.
 *
 * Two things are asserted here that a dashboard would not bother with: every
 * value's numerator and denominator come from the documents, and a value is only
 * comparable when the head document looked at everything the base one did. The
 * second is the defence against the cheapest way to improve a security metric,
 * which is to stop finding things.
 */

import { describe, expect, it } from 'vitest';
import { censusOf } from '../../src/loop/census.js';
import { comparability, loopKpis, median, timeToNarrow } from '../../src/loop/kpi.js';
import { buildLoopReport } from '../../src/loop/report.js';
import { classifyPair, transitionsOf } from '../../src/loop/transitions.js';
import { pairFindings } from '../../src/loop/identity.js';
import type { ScannerReport } from '../../src/types/index.js';
import { documentFrom, type FindingSpec } from './documents.js';

const SINK: FindingSpec = { file: 'app/service.ts', line: 4, state: 'reachable' };

const BOTH_COMPLETED: ScannerReport[] = [
  { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 },
  { tool: 'trivy', status: 'completed', durationMs: 10, findings: 1 },
];

async function report(baseSpecs: FindingSpec[], headSpecs: FindingSpec[], headScanners?: ScannerReport[]) {
  const base = await documentFrom(baseSpecs, { scanId: 'scan-base', completedAt: '2026-11-01T00:00:00.000Z' });
  const head = await documentFrom(headSpecs, {
    scanId: 'scan-head',
    completedAt: '2026-11-05T00:00:00.000Z',
    ...(headScanners ? { scanners: headScanners } : {}),
  });
  return buildLoopReport({ base, head });
}

function kpi(named: ReturnType<typeof loopKpis>, id: string) {
  const found = named.find((entry) => entry.id === id);
  if (!found) throw new Error(`no KPI ${id}`);
  return found;
}

describe('the rates', () => {
  it('counts every movement in the denominator, including the ones it cannot call progress', async () => {
    const built = await report(
      [SINK, { file: 'app/temp.ts', line: 1, state: 'unreachable' }],
      [{ ...SINK, state: 'unreachable' }, { file: 'app/new.ts', line: 2, state: 'reachable' }],
      [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 2 },
      ],
    );
    const narrowing = kpi(built.kpis, 'narrowing_rate');
    // One narrowed, one appeared, one retired: three movements, one of them progress.
    expect(narrowing.numerator).toBe(1);
    expect(narrowing.denominator).toBe(3);
    expect(narrowing.value).toBeCloseTo(1 / 3);
  });

  it('reports no value rather than zero when nothing moved', async () => {
    const built = await report([{ ...SINK, state: 'unreachable' }], [{ ...SINK, state: 'unreachable' }]);
    expect(kpi(built.kpis, 'narrowing_rate').value).toBeNull();
    expect(kpi(built.kpis, 'narrowing_rate').denominator).toBe(0);
  });

  it('divides the analysis rate by all findings, not by the analysed ones', async () => {
    const built = await report(
      [{ ...SINK, state: 'reachable' }],
      [{ ...SINK, state: 'reachable' }, { file: 'app/rb.rb', line: 3, state: 'unknown' }],
    );
    const rate = kpi(built.kpis, 'analysis_rate');
    expect(rate.numerator).toBe(1);
    expect(rate.denominator).toBe(2);
    expect(rate.value).toBeCloseTo(0.5);
  });

  it('prices proof against the routes that were claimed, so dropping a claim lowers it', async () => {
    const built = await report(
      [{ ...SINK, state: 'reachable' }],
      [{ ...SINK, state: 'exploitable' }],
    );
    const rate = kpi(built.kpis, 'proof_rate');
    expect(rate.numerator).toBe(1);
    expect(rate.denominator).toBe(1);
    expect(rate.value).toBe(1);
  });

  it('reports the excluded share beside the rules that carry the exclusions', async () => {
    const built = await report(
      [{ ...SINK, state: 'reachable' }],
      [{ ...SINK, state: 'not_applicable' }],
    );
    const share = kpi(built.kpis, 'exclusion_share');
    expect(share.value).toBe(1);
    expect(share.note).toContain('1 rule(s) carry the exclusions');
  });

  it('measures determination on a 0..1 scale, not as a raw weight', async () => {
    const built = await report([{ ...SINK, state: 'reachable' }], [{ ...SINK, state: 'reachable' }]);
    const rate = kpi(built.kpis, 'determination_rate');
    expect(rate.numerator).toBe(2);
    expect(rate.denominator).toBe(3);
    expect(rate.value).toBeCloseTo(2 / 3);
  });
});

describe('the comparability gate', () => {
  it('holds when nothing was lost', async () => {
    const base = censusOf(await documentFrom([SINK], { scanners: BOTH_COMPLETED }));
    const head = censusOf(await documentFrom([SINK], { scanners: BOTH_COMPLETED }));
    expect(comparability(base, head)).toBeNull();
  });

  it('refuses when a scanner completed once and not twice', async () => {
    const base = censusOf(await documentFrom([SINK], { scanners: BOTH_COMPLETED }));
    const head = censusOf(
      await documentFrom([SINK], {
        scanners: [
          { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 },
          { tool: 'trivy', status: 'failed', durationMs: 10, findings: 0, reason: 'trivy exited with status 2' },
        ],
      }),
    );
    expect(comparability(base, head)).toContain('trivy completed on the base document');
  });

  it('does not refuse when the analysis stopped, because no rate can hide a finding that was never analysed', async () => {
    // Turning the graph off turns a reachable finding into a present one, which
    // the transition table records as evidence_regressed and the analysis rate
    // shows falling. The gate is for what the rates cannot see at all.
    const baseDoc = await documentFrom([{ ...SINK, state: 'reachable' }]);
    const headDoc = await documentFrom([{ ...SINK, state: 'present' }], { judge: false });
    expect(comparability(censusOf(baseDoc), censusOf(headDoc))).toBeNull();
    expect(censusOf(headDoc).analysed).toBe(0);
  });

  it('marks every KPI not comparable, and says why once, when the census moved', async () => {
    const built = await report([SINK], [{ ...SINK, state: 'unknown' }], [
      { tool: 'opengrep', status: 'skipped', durationMs: 0, findings: 0, reason: 'binary missing' },
    ]);
    expect(built.kpis.every((entry) => entry.comparable === false)).toBe(true);
    expect(built.kpis[0]?.note).toContain('not comparable');
  });
});

describe('time to narrowing', () => {
  it('reports median days since the base scan and counts what has not narrowed', async () => {
    const base = await documentFrom(
      [
        { file: 'app/a.ts', line: 1, state: 'reachable' },
        { file: 'app/b.ts', line: 2, state: 'reachable' },
      ],
      { completedAt: '2026-11-01T00:00:00.000Z' },
    );
    const head = await documentFrom(
      [
        { file: 'app/a.ts', line: 1, state: 'unreachable' },
        { file: 'app/b.ts', line: 2, state: 'reachable' },
      ],
      { completedAt: '2026-11-09T00:00:00.000Z' },
    );
    const transitions = transitionsOf(pairFindings(base.findings, head.findings), {
      headScanners: new Map(),
    });
    const timing = timeToNarrow(transitions, censusOf(base), censusOf(head));

    expect(timing.days).toHaveLength(1);
    expect(timing.median).toBe(8);
    expect(timing.censored).toBe(1);

    const built = buildLoopReport({ base, head });
    const row = built.kpis.find((entry) => entry.id === 'time_to_narrow');
    expect(row?.numerator).toBe(1);
    expect(row?.denominator).toBe(2);
  });

  it('takes the middle of an odd list and the mean of the two middle values otherwise', () => {
    expect(median([])).toBeNull();
    expect(median([5])).toBe(5);
    expect(median([3, 1, 2])).toBe(2);
    expect(median([4, 1, 3, 2])).toBe(2.5);
  });
});

describe('a heuristic pairing', () => {
  it('stays in the denominator and never in the numerator', async () => {
    const base = await documentFrom([{ file: 'app/a.ts', line: 1, state: 'reachable' }]);
    const head = await documentFrom([
      { file: 'app/a.ts', line: 1, state: 'reachable', message: 'Reworded by a rule update' },
    ]);
    const pair = pairFindings(base.findings, head.findings)[0];
    expect(pair?.identity).toBe('sink');
    const transition = classifyPair(pair!, { headScanners: new Map() });
    expect(transition.countsForKpi).toBe(false);
  });
});
