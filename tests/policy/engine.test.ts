/**
 * The policy engine: the gate matrix, and the rule that an error is never a pass.
 *
 * Each case names one policy field and asserts both halves: what trips and
 * what does not. The fail-closed cases (a new-only gate with no baseline, a
 * required stale snapshot, a broken policy file) assert exit 2 specifically,
 * because 0 would be a green build nobody earned.
 */

import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { writeFeed, readCatalog } from '../../src/feeds/store.js';
import { evaluatePolicy, parsePolicy } from '../../src/policy/engine.js';
import type { Policy } from '../../src/policy/types.js';
import { PolicyFileError } from '../../src/policy/types.js';
import { documentOf, finding } from './helpers.js';

const NOW = new Date('2026-12-19T12:00:00Z');

function policy(overrides: Record<string, unknown> = {}): Policy {
  return parsePolicy(JSON.stringify({ schema: 'arniko.policy/1', ...overrides }), 'policy.json');
}

describe('reading a policy', () => {
  it('fills every default from an empty policy', () => {
    expect(policy()).toEqual({
      schema: 'arniko.policy/1',
      maxSeverity: null,
      failOn: [],
      failOnNew: false,
      requireFreshSnapshots: [],
      snapshotMaxAgeHours: {},
      pathExceptions: [],
      baseline: null,
      ignore: null,
      licenses: null,
    });
  });

  it('refuses an unknown field, a bad severity and a rule with no condition', () => {
    expect(() => policy({ maxSeverty: 'high' })).toThrow(PolicyFileError);
    expect(() => policy({ maxSeverty: 'high' })).toThrow(/maxSeverty: unknown field/);
    expect(() => policy({ maxSeverity: 'urgent' })).toThrow(/maxSeverity: "urgent" is not one of/);
    expect(() => policy({ failOn: [{}] })).toThrow(/needs at least one of state, severity or path/);
    expect(() => policy({ failOn: [{ state: 'sometimes' }] })).toThrow(/is not one of/);
  });

  it('refuses an ignore exception with no reason', () => {
    expect(() => policy({ pathExceptions: [{ path: 'vendor/**', ignore: true }] })).toThrow(/reason: required/);
  });
});

describe('the gate matrix', () => {
  it('trips maxSeverity above the ceiling and passes at it', () => {
    const above = evaluatePolicy({ document: documentOf([finding({ severity: 'critical' })]), policy: policy({ maxSeverity: 'high' }), now: NOW });
    expect(above.exitCode).toBe(1);
    expect(above.outcome).toBe('violation');
    expect(above.violations.map((violation) => violation.code)).toEqual(['max_severity']);

    const at = evaluatePolicy({ document: documentOf([finding({ severity: 'high' })]), policy: policy({ maxSeverity: 'high' }), now: NOW });
    expect(at.exitCode).toBe(0);
  });

  it('does not count a state that carries its own excluding analysis', () => {
    const decision = evaluatePolicy({
      document: documentOf([finding({ severity: 'critical', state: 'unreachable' })]),
      policy: policy({ maxSeverity: 'high' }),
      now: NOW,
    });
    expect(decision.exitCode).toBe(0);
  });

  it('applies a failOn state and its severity floor', () => {
    const tripped = evaluatePolicy({
      document: documentOf([finding({ severity: 'medium', state: 'reachable' })]),
      policy: policy({ failOn: [{ state: 'reachable', severity: 'medium' }] }),
      now: NOW,
    });
    expect(tripped.exitCode).toBe(1);
    expect(tripped.violations[0]?.code).toBe('fail_on');
    expect(tripped.violations[0]?.detail).toContain('reachable:medium');

    const wrongState = evaluatePolicy({
      document: documentOf([finding({ severity: 'medium', state: 'present' })]),
      policy: policy({ failOn: [{ state: 'reachable', severity: 'medium' }] }),
      now: NOW,
    });
    expect(wrongState.exitCode).toBe(0);

    const belowFloor = evaluatePolicy({
      document: documentOf([finding({ severity: 'low', state: 'reachable' })]),
      policy: policy({ failOn: [{ state: 'reachable', severity: 'medium' }] }),
      now: NOW,
    });
    expect(belowFloor.exitCode).toBe(0);
  });

  it('gates on new findings against a baseline, and counts known and new apart', () => {
    const known = finding({ id: 'fnd_known', severity: 'critical' });
    const fresh = finding({ id: 'fnd_new', severity: 'high', title: 'a different finding' });
    const baseline = {
      baseline: {
        schema: 'arniko.baseline/1' as const,
        target: null,
        createdAt: NOW.toISOString(),
        entries: [
          {
            id: known.id,
            scanner: known.scanner,
            rule: known.rule,
            file: known.location?.file ?? null,
            line: known.location?.line ?? null,
            title: known.title,
            reason: 'accepted',
            acceptedBy: null,
            acceptedAt: NOW.toISOString(),
            expires: null,
          },
        ],
      },
      path: 'accepted.json',
    };

    const withNew = evaluatePolicy({ document: documentOf([known, fresh]), policy: policy({ failOnNew: true }), baseline, now: NOW });
    expect(withNew.exitCode).toBe(1);
    expect(withNew.counts).toMatchObject({ known: 1, new: 1 });
    expect(withNew.violations.map((violation) => violation.findingId)).toEqual([fresh.id]);
    expect(withNew.violations[0]?.code).toBe('new_finding');

    const onlyKnown = evaluatePolicy({ document: documentOf([known]), policy: policy({ failOnNew: true }), baseline, now: NOW });
    expect(onlyKnown.exitCode).toBe(0);
    expect(onlyKnown.counts).toMatchObject({ known: 1, new: 0 });
  });

  it('fails closed when the new-only gate has no baseline', () => {
    const decision = evaluatePolicy({ document: documentOf([]), policy: policy({ failOnNew: true }), now: NOW });
    expect(decision.exitCode).toBe(2);
    expect(decision.outcome).toBe('error');
    expect(decision.errors[0]?.code).toBe('baseline');
  });

  it('lets a path exception lower the ceiling, and the last matching exception win', () => {
    const exceptions = [
      { path: 'tests/**', maxSeverity: 'medium' },
      { path: 'tests/fixtures/**', maxSeverity: null },
    ];
    const fixture = evaluatePolicy({
      document: documentOf([finding({ severity: 'critical', file: 'tests/fixtures/key.ts' })]),
      policy: policy({ maxSeverity: 'high', pathExceptions: exceptions }),
      now: NOW,
    });
    expect(fixture.exitCode).toBe(0);

    const test = evaluatePolicy({
      document: documentOf([finding({ severity: 'critical', file: 'tests/unit/a.ts' })]),
      policy: policy({ maxSeverity: 'high', pathExceptions: exceptions }),
      now: NOW,
    });
    expect(test.exitCode).toBe(1);
    expect(test.violations[0]?.detail).toContain('maximum of medium');
  });

  it('counts a path-exception ignore instead of dropping it', () => {
    const decision = evaluatePolicy({
      document: documentOf([finding({ severity: 'critical', file: 'vendor/lib.ts' })]),
      policy: policy({ maxSeverity: 'high', pathExceptions: [{ path: 'vendor/**', ignore: true, reason: 'third-party code' }] }),
      now: NOW,
    });
    expect(decision.exitCode).toBe(0);
    expect(decision.counts).toMatchObject({ ignored: 1, actionable: 0 });
    expect(decision.ignored[0]).toMatchObject({ ruleId: 'policy:pathExceptions#0', reason: 'third-party code' });
  });

  it('re-activates a finding when its ignore rule has expired', () => {
    const ignore = {
      schema: 'arniko.ignore/1' as const,
      rules: [
        {
          id: 'short',
          reason: 'until the fix lands',
          expires: '2026-12-01T00:00:00Z',
          path: null,
          scanner: null,
          rule: null,
          title: null,
          cve: null,
          severity: null,
        },
      ],
    };
    const decision = evaluatePolicy({
      document: documentOf([finding({ severity: 'critical' })]),
      policy: policy({ maxSeverity: 'high' }),
      ignore: { ignore, path: 'ignore.json' },
      now: NOW,
    });
    expect(decision.exitCode).toBe(1);
    expect(decision.counts.ignored).toBe(0);
    expect(decision.expired).toHaveLength(1);
    expect(decision.warnings.some((warning) => warning.includes('expired'))).toBe(true);
  });

  it('never judges a finding the document already excluded', () => {
    const suppressed = finding({
      severity: 'critical',
      suppression: {
        kind: 'baseline',
        source: 'accepted.json#0',
        reason: 'accepted',
        acceptedBy: null,
        recordedAt: NOW.toISOString(),
        expires: null,
      },
    });
    const decision = evaluatePolicy({ document: documentOf([suppressed]), policy: policy({ maxSeverity: 'info' }), now: NOW });
    expect(decision.exitCode).toBe(0);
    expect(decision.counts).toMatchObject({ suppressed: 1, actionable: 0 });
  });
});

describe('snapshots in a decision', () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function staleCatalog(): ReturnType<typeof readCatalog> {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-engine-'));
    dirs.push(dir);
    const FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'feeds');
    writeFeed('kev', readFileSync(join(FIXTURES, 'kev.json')), { source: 'fixture:kev', publishedAt: null, rows: 3, readAt: new Date(NOW.getTime() - 100 * 3_600_000).toISOString() }, { dir });
    return readCatalog({ dir }, NOW.getTime());
  }

  it('surfaces a stale snapshot as a warning when it is not required', () => {
    const decision = evaluatePolicy({ document: documentOf([]), policy: policy(), catalog: staleCatalog(), now: NOW });
    expect(decision.exitCode).toBe(0);
    const kev = decision.snapshots.find((snapshot) => snapshot.feed === 'kev');
    expect(kev).toMatchObject({ state: 'stale', fresh: false, required: false });
    expect(decision.warnings.some((warning) => warning.startsWith('kev snapshot is'))).toBe(true);
  });

  it('fails closed when a required snapshot is stale, even with no findings', () => {
    const decision = evaluatePolicy({
      document: documentOf([]),
      policy: policy({ requireFreshSnapshots: ['kev'] }),
      catalog: staleCatalog(),
      now: NOW,
    });
    expect(decision.exitCode).toBe(2);
    expect(decision.outcome).toBe('error');
    expect(decision.errors[0]?.code).toBe('snapshot');
    expect(decision.snapshots.find((snapshot) => snapshot.feed === 'kev')).toMatchObject({ required: true, ok: false, fresh: false });
  });
});

describe('the decision is a document', () => {
  it('is byte-identical for the same inputs and instant', () => {
    const document = documentOf([
      finding({ id: 'fnd_b', severity: 'medium' }),
      finding({ id: 'fnd_a', severity: 'critical' }),
    ]);
    const options = { document, policy: policy({ maxSeverity: 'high' }), now: NOW };
    expect(JSON.stringify(evaluatePolicy(options))).toBe(JSON.stringify(evaluatePolicy(options)));
  });

  it('counts the actionable findings by severity', () => {
    const decision = evaluatePolicy({
      document: documentOf([finding({ severity: 'high' }), finding({ severity: 'high' }), finding({ severity: 'low' })]),
      now: NOW,
    });
    expect(decision.counts.bySeverity).toMatchObject({ high: 2, low: 1, critical: 0 });
  });
});
