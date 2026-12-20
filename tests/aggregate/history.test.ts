/**
 * The history: append-only means a duplicate is refused and a bad line is named,
 * and the diff refuses to call an unobserved disappearance a fix.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { HISTORY_FILE, HistoryError, RunStore, diffRuns, trendOf } from '../../src/aggregate/history.js';
import { makeFinding, makeRun } from './fixtures.js';

let directory: string;
let store: RunStore;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'arniko-aggregate-'));
  store = new RunStore(directory);
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

describe('the store', () => {
  it('appends runs and reads them back in recording order', () => {
    const first = makeRun('run_1', [makeFinding()]);
    const second = makeRun('run_2', [makeFinding()]);
    store.append(first);
    store.append(second);

    expect(store.runs().map((run) => run.id)).toEqual(['run_1', 'run_2']);
    expect(store.get('run_2')?.summary.total).toBe(1);
    expect(store.latest(1).map((run) => run.id)).toEqual(['run_2']);
    expect(store.read().issues).toEqual([]);
  });

  it('is append-only: the same run id twice is refused, and the file is untouched', () => {
    store.append(makeRun('run_1', [makeFinding()]));
    expect(() => store.append(makeRun('run_1', [makeFinding()]))).toThrow(HistoryError);
    expect(store.runs()).toHaveLength(1);
  });

  it('refuses a run whose summary does not match its findings', () => {
    const run = makeRun('run_1', [makeFinding()]);
    const lying = { ...run, summary: { ...run.summary, total: 99 } };
    expect(() => store.append(lying)).toThrow(/summary does not match/);
    expect(store.runs()).toEqual([]);
  });

  it('names an unreadable line instead of dropping it silently', () => {
    store.append(makeRun('run_1', [makeFinding()]));
    writeFileSync(
      store.file,
      `not json\n{"id":"run_2"}\n${JSON.stringify(makeRun('run_1', []))}\n`,
      { flag: 'a' },
    );
    const { runs, issues } = store.read();
    expect(runs.map((run) => run.id)).toEqual(['run_1']);
    expect(issues).toHaveLength(3);
    expect(issues[0]).toMatch(/line 2 is not JSON/);
    expect(issues[1]).toMatch(/line 3 is not a run/);
    expect(issues[2]).toMatch(/line 4 repeats run run_1/);
    expect(store.file.endsWith(HISTORY_FILE)).toBe(true);
  });

  it('refuses a finding whose suppressed flag disagrees with its suppression records', () => {
    const finding = makeFinding({ suppressed: true });
    expect(() => store.append(makeRun('run_1', [finding]))).toThrow(/marked suppressed=true/);
    expect(store.runs()).toEqual([]);
  });

  it('names a stored line whose summary or finding ids disagree', () => {
    const good = makeRun('run_ok', [makeFinding()]);
    store.append(good);
    const lying = { ...good, id: 'run_lie', summary: { ...good.summary, total: 7 } };
    const duplicated = { ...good, id: 'run_dup', findings: [...good.findings, ...good.findings] };
    writeFileSync(store.file, `${JSON.stringify(lying)}\n${JSON.stringify(duplicated)}\n`, { flag: 'a' });

    const { runs, issues } = store.read();
    expect(runs.map((run) => run.id)).toEqual(['run_ok', 'run_lie']);
    expect(issues.join('\n')).toMatch(/run_lie's summary does not match its findings/);
    expect(issues.join('\n')).toMatch(/run_dup reports finding .* twice/);
  });

  it('answers an empty history with an empty list, not an error', () => {
    expect(store.read()).toEqual({ runs: [], issues: [] });
  });
});

describe('the diff', () => {
  it('classifies by identity: added, removed and unchanged', () => {
    const kept = makeFinding({ ruleId: 'kept' });
    const gone = makeFinding({ ruleId: 'gone' });
    const fresh = makeFinding({ ruleId: 'fresh' });
    const from = makeRun('run_1', [kept, gone]);
    const to = makeRun('run_2', [kept, fresh]);

    const diff = diffRuns(from, to);
    expect(diff.comparable).toBe(true);
    expect(diff.reason).toBeNull();
    expect(diff.added.map((finding) => finding.ruleId)).toEqual(['fresh']);
    expect(diff.removed.map((finding) => finding.ruleId)).toEqual(['gone']);
    expect(diff.unchanged.map((finding) => finding.ruleId)).toEqual(['kept']);
    expect(diff.counts).toEqual({
      added: 1,
      removed: 1,
      unchanged: 1,
      newlySuppressed: 0,
      noLongerSuppressed: 0,
    });
  });

  it('tracks suppression changes separately from additions and removals', () => {
    const finding = makeFinding();
    const from = makeRun('run_1', [finding]);
    const to = makeRun('run_2', [
      {
        ...finding,
        suppressed: true,
        suppressions: [
          {
            kind: 'vex',
            source: 'vex:doc/0',
            status: 'not_affected',
            justification: 'code_not_reachable',
            vulnerabilityId: 'CVE-2024-1',
            product: null,
            recordedAt: null,
          },
        ],
      },
    ]);
    const diff = diffRuns(from, to);
    expect(diff.counts.newlySuppressed).toBe(1);
    expect(diff.counts.unchanged).toBe(1);
    expect(diff.noLongerSuppressed).toHaveLength(0);
  });

  it('does not call a removal a fix when a producer that ran before did not run now', () => {
    const from = makeRun('run_1', [makeFinding()], {
      producers: [
        { name: 'sast', version: '1', informationUri: null },
        { name: 'sca', version: '1', informationUri: null },
      ],
    });
    const to = makeRun('run_2', [], { producers: [{ name: 'sast', version: '1', informationUri: null }] });

    const diff = diffRuns(from, to);
    expect(diff.comparable).toBe(false);
    expect(diff.reason).toMatch(/sca ran in run_1 and not in run_2/);
    expect(diff.removed).toHaveLength(1);
  });

  it('does not call a removal a fix when the newer run did not complete', () => {
    const from = makeRun('run_1', [makeFinding()]);
    const to = makeRun('run_2', [], { complete: false });
    const diff = diffRuns(from, to);
    expect(diff.comparable).toBe(false);
    expect(diff.reason).toMatch(/did not complete/);
  });

  it('refuses an unknown run id from the store', () => {
    store.append(makeRun('run_1', []));
    expect(() => store.diff('run_1', 'run_nope')).toThrow(/no run run_nope/);
  });
});

describe('the trend', () => {
  it('counts per rule and per package, suppressed apart, with an explicit zero', () => {
    const ruleA = makeFinding({ ruleId: 'A', package: 'pkg:npm/x@1' });
    const ruleB = makeFinding({ ruleId: 'B', package: 'pkg:npm/y@1' });
    const suppressedA = makeFinding({
      ruleId: 'A',
      package: 'pkg:npm/x@1',
      suppressions: [
        {
          kind: 'vex',
          source: 'vex:doc/0',
          status: 'not_affected',
          justification: null,
          vulnerabilityId: null,
          product: null,
          recordedAt: null,
        },
      ],
    });
    const runs = [
      makeRun('run_1', [ruleA, ruleB]),
      makeRun('run_2', [suppressedA]),
      makeRun('run_3', [ruleA]),
    ];

    const byRule = trendOf(runs, 'rule');
    const a = byRule.find((series) => series.key === 'A')!;
    expect(a.points.map((point) => [point.total, point.suppressed, point.actionable])).toEqual([
      [1, 0, 1],
      [1, 1, 0],
      [1, 0, 1],
    ]);
    // B is absent from run_2 and run_3: the point is a measured zero, not a gap.
    const b = byRule.find((series) => series.key === 'B')!;
    expect(b.points.map((point) => point.total)).toEqual([1, 0, 0]);

    const byPackage = trendOf(runs, 'package');
    expect(byPackage.map((series) => series.key)).toEqual(['pkg:npm/x@1', 'pkg:npm/y@1']);
    expect(store.trend('rule')).toEqual([]);
  });
});
