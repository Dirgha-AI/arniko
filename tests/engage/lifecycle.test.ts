/**
 * The engagement lifecycle: what a killed process, a budget and a finish do to it.
 *
 * The four scenarios the brief names - a killed-mid-step resume, a partial
 * completion naming its unfinished steps, a budget breach, and the exit-code
 * mapping - plus the refusals the lifecycle promises: no engagement without a
 * verified mandate, no step written before it completes, no completed step run
 * twice. Store-backed, because a resume that only works in memory proves
 * nothing about the process that died.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  EngagementRefusedError,
  EngagementStateError,
  authorise,
  budgetBreach,
  createEngagement,
  exitCodeFor,
  finish,
  nextStep,
  recordStep,
  resume,
  start,
  stop,
} from '../../src/engage/lifecycle.js';
import { readEngagement, writeEngagement } from '../../src/engage/store.js';
import { ENGAGE_EXIT, type Budget, type Engagement } from '../../src/engage/types.js';
import type { Mandate, MandateVerification } from '../../src/scope/types.js';

const T0 = Date.parse('2026-12-19T00:00:00.000Z');
const at = (offsetMs: number): string => new Date(T0 + offsetMs).toISOString();

const mandate: Mandate = {
  version: 1,
  id: 'mandate-1',
  authorisedBy: { name: 'Salik Shah', keyId: 'key-1' },
  issuedAt: at(0),
  notBefore: at(0),
  notAfter: at(86_400_000),
  selectors: [{ kind: 'host', value: 'api.example.com' }],
  methods: ['GET'],
  paths: [],
  ports: [443],
  allowInsecure: false,
  blastRadius: 'read-only',
  rateLimitPerMinute: 60,
  signature: 'sig',
};

const verified: MandateVerification = { valid: true, failures: [], digest: 'sha256:deadbeef' };

const budget: Budget = {
  maxDurationMs: 60_000,
  maxSteps: 10,
  maxRequests: 100,
  maxSpendMinor: 1_000,
  currency: 'USD',
};

const plan = [
  { id: 's1', class: 'sqli' },
  { id: 's2', class: 'ssrf' },
  { id: 's3', class: 'xss' },
];

let dir: string;

function created(overrides: Partial<Parameters<typeof createEngagement>[0]> = {}): Engagement {
  return createEngagement({
    id: 'eng-1',
    mandate,
    verification: verified,
    budget,
    plan,
    now: at(0),
    ...overrides,
  });
}

/** An engagement already running, with `startedAt` at T0. */
function running(overrides: Partial<Parameters<typeof createEngagement>[0]> = {}): Engagement {
  return start(authorise(created(overrides)), { now: at(0) });
}

function proved(findingId: string) {
  return { kind: 'proved', findingId } as const;
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-engage-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('creation', () => {
  it('refuses an unverified mandate, and a verified one with no digest', () => {
    expect(() =>
      created({ verification: { valid: false, failures: ['mandate-unverified'] } }),
    ).toThrow(EngagementRefusedError);
    expect(() => created({ verification: { valid: false, failures: ['mandate-unverified'] } })).toThrow(
      /does not verify \(mandate-unverified\)/,
    );
    expect(() => created({ verification: { valid: true, failures: [] } })).toThrow(/no digest/);
  });

  it('records the mandate by id and digest, and plans steps with nothing written yet', () => {
    const engagement = created();
    expect(engagement.state).toBe('created');
    expect(engagement.mandateId).toBe('mandate-1');
    expect(engagement.mandateDigest).toBe('sha256:deadbeef');
    expect(engagement.blastRadius).toBe('read-only');
    expect(engagement.unfinished).toEqual([]);
    for (const step of engagement.steps) {
      expect(step.outcome).toBeUndefined();
      expect(step.checkpointAfter).toBeUndefined();
      expect(step.finishedAt).toBeUndefined();
    }
  });
});

describe('a killed mid-step process resumes from the last completed step', () => {
  it('re-runs the interrupted step and never a completed one', () => {
    // s1 completes and is persisted. The process then dies mid-s2: no outcome,
    // no checkpoint, and the file on disk still says `running`.
    let engagement = running();
    engagement = recordStep(engagement, {
      stepId: 's1',
      outcome: proved('finding-1'),
      requests: 3,
      now: at(1_000),
    });
    writeEngagement(dir, engagement);

    const onDisk = readEngagement(dir, 'eng-1');
    expect(onDisk).not.toBeNull();
    const resumed = resume(onDisk as Engagement, { now: at(2_000) });
    expect(resumed.state).toBe('running');
    expect(nextStep(resumed)?.id).toBe('s2');

    // The completed step is not recorded again - not overwritten, not re-run.
    expect(() =>
      recordStep(resumed, { stepId: 's1', outcome: proved('finding-1-again'), now: at(2_500) }),
    ).toThrow(EngagementStateError);
    expect(() =>
      recordStep(resumed, { stepId: 's1', outcome: proved('finding-1-again'), now: at(2_500) }),
    ).toThrow(/never re-run/);

    // s2 (the interrupted step) and s3 run; the checkpoint written for s1 was
    // set when s1 was recorded, and survives the write/read round trip.
    const afterS1 = resumed.steps.find((step) => step.id === 's1');
    expect(afterS1?.outcome).toEqual(proved('finding-1'));
    expect(afterS1?.checkpointAfter).toBeTruthy();
    expect(afterS1?.finishedAt).toBe(at(1_000));

    const finished = finish(
      recordStep(
        recordStep(resumed, { stepId: 's2', outcome: proved('finding-2'), now: at(3_000) }),
        { stepId: 's3', outcome: { kind: 'not-proved', findingId: 'finding-3' }, now: at(4_000) },
      ),
      { now: at(5_000) },
    );
    expect(finished.state).toBe('complete');
    expect(finished.unfinished).toEqual([]);
    expect(finished.steps.map((step) => step.outcome?.kind)).toEqual(['proved', 'proved', 'not-proved']);
    expect(finished.steps.every((step) => step.checkpointAfter)).toBe(true);
  });

  it('refuses to record a step out of order, or before the step ran in `running`', () => {
    const engagement = running();
    expect(() => recordStep(engagement, { stepId: 's2', outcome: proved('f'), now: at(1_000) })).toThrow(
      /not next/,
    );
    const notStarted = authorise(created());
    expect(() =>
      recordStep(notStarted, { stepId: 's1', outcome: proved('f'), now: at(1_000) }),
    ).toThrow(EngagementStateError);
  });
});

describe('a partial completion names each unfinished step', () => {
  it('finish is partial, and unfinished carries the stop reason per step', () => {
    let engagement = running();
    engagement = recordStep(engagement, { stepId: 's1', outcome: proved('finding-1'), now: at(1_000) });
    engagement = stop(engagement, 'operator halt');

    const finished = finish(engagement, { now: at(2_000) });
    expect(finished.state).toBe('partial');
    expect(finished.unfinished).toEqual([
      { stepId: 's2', reason: 'operator halt' },
      { stepId: 's3', reason: 'operator halt' },
    ]);
    // The completed step is not unfinished, and partial is not complete.
    expect(finished.unfinished.map((entry) => entry.stepId)).not.toContain('s1');
  });

  it('finish while running, with no stop, still names every step with no outcome', () => {
    let engagement = running();
    engagement = recordStep(engagement, { stepId: 's1', outcome: proved('finding-1'), now: at(1_000) });
    const finished = finish(engagement, { now: at(2_000) });
    expect(finished.state).toBe('partial');
    expect(finished.unfinished.map((entry) => entry.stepId)).toEqual(['s2', 's3']);
    for (const entry of finished.unfinished) {
      expect(entry.reason).toMatch(/has no outcome recorded/);
    }
  });
});

describe('budgets stop the engagement with a named reason', () => {
  it('a spend breach stops after recording the step that spent it', () => {
    let engagement = running({ budget: { ...budget, maxSpendMinor: 100, maxRequests: 1_000 } });
    engagement = recordStep(engagement, {
      stepId: 's1',
      outcome: proved('finding-1'),
      spendMinor: 60,
      now: at(1_000),
    });
    expect(engagement.state).toBe('running');

    engagement = recordStep(engagement, {
      stepId: 's2',
      outcome: proved('finding-2'),
      spendMinor: 50,
      now: at(2_000),
    });
    expect(engagement.usage.spendMinor).toBe(110);
    expect(engagement.state).toBe('stopped');
    expect(engagement.unfinished).toEqual([
      { stepId: 's3', reason: 'budget exceeded: maxSpendMinor 110 > 100' },
    ]);

    // Stopped is stopped: no further step is recorded, silently or otherwise.
    expect(() =>
      recordStep(engagement, { stepId: 's3', outcome: proved('finding-3'), now: at(3_000) }),
    ).toThrow(EngagementStateError);
    expect(budgetBreach(engagement, { now: at(3_000) })?.field).toBe('maxSpendMinor');
  });

  it('reaching maxSteps with steps remaining stops before another step runs', () => {
    let engagement = running({ budget: { ...budget, maxSteps: 1 } });
    engagement = recordStep(engagement, { stepId: 's1', outcome: proved('finding-1'), now: at(1_000) });
    expect(engagement.state).toBe('stopped');
    expect(engagement.unfinished.map((entry) => entry.stepId)).toEqual(['s2', 's3']);
    expect(engagement.unfinished[0]?.reason).toMatch(/maxSteps 1 of 1 used and steps remain/);
  });

  it('an expired duration budget stops a resume instead of resuming', () => {
    let engagement = running({ budget: { ...budget, maxDurationMs: 5_000 } });
    engagement = recordStep(engagement, { stepId: 's1', outcome: proved('finding-1'), now: at(1_000) });
    engagement = stop(engagement, 'paused');

    const resumed = resume(engagement, { now: at(6_000) });
    expect(resumed.state).toBe('stopped');
    expect(resumed.unfinished.map((entry) => entry.stepId)).toEqual(['s2', 's3']);
    expect(resumed.unfinished[0]?.reason).toMatch(/maxDurationMs 6000 > 5000/);
  });
});

describe('exit codes are exactly the ENGAGE_EXIT contract', () => {
  it('maps complete, partial/failed, fail-on and cancelled to 0/1/2/130 and nothing else', () => {
    const base = running();
    const complete: Engagement = { ...base, state: 'complete', unfinished: [] };
    const partial: Engagement = { ...base, state: 'partial' };
    const failed: Engagement = { ...base, state: 'failed' };
    const stoppedEngagement: Engagement = { ...base, state: 'stopped' };

    const cases: readonly (readonly [Engagement, boolean, number])[] = [
      [complete, false, ENGAGE_EXIT.complete],
      [complete, true, ENGAGE_EXIT.findingMeetsFailOn],
      [partial, false, ENGAGE_EXIT.failedOrPartial],
      [partial, true, ENGAGE_EXIT.findingMeetsFailOn],
      [failed, false, ENGAGE_EXIT.failedOrPartial],
      [failed, true, ENGAGE_EXIT.findingMeetsFailOn],
      [stoppedEngagement, false, ENGAGE_EXIT.cancelled],
      [stoppedEngagement, true, ENGAGE_EXIT.cancelled],
      [base, false, ENGAGE_EXIT.failedOrPartial],
      [base, true, ENGAGE_EXIT.findingMeetsFailOn],
    ];

    const seen = new Set<number>();
    for (const [engagement, hit, expected] of cases) {
      const code = exitCodeFor(engagement, hit);
      expect(code).toBe(expected);
      seen.add(code);
    }
    expect([...seen].sort((a, b) => a - b)).toEqual([0, 1, 2, 130]);
    expect(seen).toEqual(new Set(Object.values(ENGAGE_EXIT)));
  });
});
