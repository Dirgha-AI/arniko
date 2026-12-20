/**
 * The engagement runner: plan -> lifecycle -> scope -> oracle -> evidence.
 *
 * Every network edge is stubbed through the injected collector; the mandate is
 * signed with a real Ed25519 key so the lifecycle's verification gate is
 * exercised rather than bypassed. Covered here: a two-step plan completes with
 * two records, an injected step failure records `errored` and the run goes on,
 * a budget breach ends `partial` with `unfinished` naming the remaining step,
 * resume skips the completed step, and proved evidence passes `verifyEvidence`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createEngagementRunner, runEngagement } from '../../src/engage/run.js';
import {
  EngagementRefusedError,
  authorise,
  createEngagement,
  recordStep,
  start,
} from '../../src/engage/lifecycle.js';
import { readEngagement, writeEngagement } from '../../src/engage/store.js';
import type { EngagementPlan, PlanStep, RunEngagementOptions } from '../../src/engage/plan.js';
import type { Budget, Engagement } from '../../src/engage/types.js';
import { digestBody, verifyEvidence } from '../../src/oracle/evidence.js';
import type {
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  HttpCollector,
} from '../../src/oracle/observation.js';
import type { AttackProbe, Transcript } from '../../src/oracle/types.js';
import {
  signMandate,
  verifyMandate,
  type PublicKeyResolver,
  type UnsignedMandate,
} from '../../src/scope/mandate.js';
import type { Mandate, ScopeVerdict } from '../../src/scope/types.js';

const T0 = Date.parse('2026-12-19T00:00:00.000Z');
const at = (offsetMs: number): string => new Date(T0 + offsetMs).toISOString();

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const resolveKey: PublicKeyResolver = (keyId) => (keyId === 'test-key' ? publicKey : null);

const ALLOW: ScopeVerdict = { decision: 'allow', mandateDigest: `sha256:${'a'.repeat(64)}` };
const CANARY = `arniko-cny-0123abcd-${'f'.repeat(32)}`;

const budget: Budget = {
  maxDurationMs: 60_000,
  maxSteps: 10,
  maxRequests: 100,
  maxSpendMinor: 1_000,
  currency: 'USD',
};

function mandateFor(overrides: Partial<UnsignedMandate> = {}): Mandate {
  const unsigned: UnsignedMandate = {
    version: 1,
    id: 'mandate-w3a',
    authorisedBy: { name: 'Salik Shah', keyId: 'test-key' },
    issuedAt: at(0),
    notBefore: at(0),
    notAfter: at(86_400_000),
    selectors: [{ kind: 'host', value: 'api.example.com' }],
    methods: ['GET', 'POST'],
    paths: [],
    ports: [443],
    allowInsecure: false,
    blastRadius: 'read-only',
    rateLimitPerMinute: 600,
    ...overrides,
  };
  return signMandate(unsigned, privateKey);
}

const mandate = mandateFor();

function canaryProbe(id: string, probePath: string): AttackProbe {
  return {
    id,
    class: 'reflected-xss',
    oracle: 'canary',
    request: {
      method: 'POST',
      path: probePath,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ note: CANARY }),
    },
  };
}

function planFor(steps: readonly PlanStep[]): EngagementPlan {
  return { version: 1, id: 'plan-w3a', mandate, steps };
}

const twoStepPlan = planFor([
  { id: 'step-1', class: 'reflected-xss', probe: canaryProbe('probe-1', '/a') },
  { id: 'step-2', class: 'reflected-xss', probe: canaryProbe('probe-2', '/b') },
]);

function outcomeFor(request: CollectionRequest, body: string): CollectionOutcome {
  const transcript: Transcript = {
    request: {
      method: request.method,
      url: request.url,
      headers: request.headers ?? {},
    },
    response: {
      status: 200,
      headers: { 'content-type': 'text/plain' },
      bodyDigest: digestBody(body),
    },
    evidenceRef: `memory://test${new URL(request.url).pathname}`,
  };
  return {
    request,
    verdict: ALLOW,
    elapsedMs: 5,
    transcript,
    bodyText: body,
  } as CollectionOutcome;
}

function stubCollector(
  respond: (
    request: CollectionRequest,
    options: CollectorOptions,
    index: number,
  ) => CollectionOutcome | Promise<CollectionOutcome>,
): { collector: HttpCollector; calls: CollectionRequest[] } {
  const calls: CollectionRequest[] = [];
  return {
    calls,
    collector: {
      async send(request, options) {
        const index = calls.length;
        calls.push(request);
        return respond(request, options, index);
      },
    },
  };
}

type TestOptions = RunEngagementOptions & { readonly resolveKey: PublicKeyResolver };

let dir: string;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-engage-run-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

function optionsFor(collector: HttpCollector, overrides: Partial<TestOptions> = {}): TestOptions {
  return {
    storeDir: dir,
    inScope: () => ALLOW,
    collector,
    now: () => new Date(T0),
    resolveKey,
    budget,
    ...overrides,
  };
}

describe('run: a two-step plan completes with two records', () => {
  it('ends complete, records both steps, persists checkpoints and verifies proved evidence', async () => {
    const { collector, calls } = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));

    const result = await runEngagement(twoStepPlan, optionsFor(collector));

    expect(result.engagement.state).toBe('complete');
    expect(result.records).toHaveLength(2);
    expect(result.unfinished).toEqual([]);
    expect(result.engagement.steps.map((step) => step.outcome?.kind)).toEqual(['proved', 'proved']);
    expect(result.engagement.steps.every((step) => step.checkpointAfter !== undefined)).toBe(true);
    expect(calls).toHaveLength(2);

    const stored = readEngagement(dir, result.engagement.id);
    expect(stored?.state).toBe('complete');
    expect(stored?.steps.every((step) => step.outcome?.kind === 'proved')).toBe(true);

    for (const record of result.records) {
      expect(record.result.outcome).toBe('proved');
      expect(record.evidence).not.toBeNull();
      if (record.evidence) {
        expect(verifyEvidence(record.evidence)).toMatchObject({ ok: true });
        if (record.result.outcome === 'proved') {
          expect(record.result.evidence).toBe(record.evidence);
        }
      }
    }
  });

  it('is deterministic for the same plan, clock and stubbed answers', async () => {
    const first = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));
    const second = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));

    const firstResult = await runEngagement(twoStepPlan, optionsFor(first.collector));
    const secondResult = await runEngagement(twoStepPlan, optionsFor(second.collector));

    expect(secondResult.records).toEqual(firstResult.records);
    expect(secondResult.records.map((record) => record.evidence?.transcriptDigest)).toEqual(
      firstResult.records.map((record) => record.evidence?.transcriptDigest),
    );
  });

  it('refuses to create an engagement under a mandate that does not verify', async () => {
    const { collector } = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));
    const tampered: EngagementPlan = {
      ...twoStepPlan,
      mandate: { ...mandate, selectors: [{ kind: 'host', value: 'evil.example.com' }] },
    };

    await expect(runEngagement(tampered, optionsFor(collector))).rejects.toThrow(EngagementRefusedError);
    await expect(runEngagement(tampered, optionsFor(collector))).rejects.toThrow(/does not verify/);

    const { resolveKey: _omitted, ...withoutResolver } = optionsFor(collector);
    await expect(runEngagement(twoStepPlan, withoutResolver)).rejects.toThrow(EngagementRefusedError);
  });
});

describe('run: an injected failure records errored and continues', () => {
  it('records a throwing collector as errored with its message, then runs the next step', async () => {
    const { collector, calls } = stubCollector((request) => {
      if (request.url.endsWith('/a')) throw new Error('connection refused');
      return outcomeFor(request, `echoed ${CANARY}`);
    });

    const result = await runEngagement(twoStepPlan, optionsFor(collector));

    expect(result.engagement.state).toBe('complete');
    expect(result.records).toHaveLength(2);
    expect(calls).toHaveLength(2);
    expect(result.records[0]?.result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'step-errored',
    });
    if (result.records[0]?.result.outcome === 'inconclusive') {
      expect(result.records[0].result.detail).toContain('connection refused');
    }
    expect(result.records[0]?.evidence).toBeNull();
    expect(result.engagement.steps[0]?.outcome).toEqual({
      kind: 'errored',
      reason: expect.stringContaining('connection refused'),
    });
    expect(result.engagement.steps[1]?.outcome?.kind).toBe('proved');
  });

  it('records a step whose probe access throws as errored with the thrown message', async () => {
    const { collector, calls } = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));
    const throwingStep: PlanStep = {
      id: 'step-1',
      class: 'reflected-xss',
      get probe(): AttackProbe {
        throw new Error('probe exploded');
      },
    };
    const plan = planFor([throwingStep, twoStepPlan.steps[1] as PlanStep]);

    const result = await runEngagement(plan, optionsFor(collector));

    expect(result.engagement.state).toBe('complete');
    expect(result.records[0]?.result).toEqual({
      outcome: 'inconclusive',
      reason: 'step-errored',
      detail: 'probe exploded',
    });
    expect(result.engagement.steps[0]?.outcome).toEqual({ kind: 'errored', reason: 'probe exploded' });
    expect(result.engagement.steps[1]?.outcome?.kind).toBe('proved');
    expect(calls).toHaveLength(1);
  });
});

describe('run: budgets stop the engagement and end partial', () => {
  it('maxSteps: 1 on a two-step plan ends partial with unfinished naming step 2', async () => {
    const { collector, calls } = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));

    const result = await runEngagement(
      twoStepPlan,
      optionsFor(collector, { budget: { ...budget, maxSteps: 1 } }),
    );

    expect(result.engagement.state).toBe('partial');
    expect(result.records).toHaveLength(1);
    expect(calls).toHaveLength(1);
    expect(result.engagement.steps[0]?.outcome?.kind).toBe('proved');
    expect(result.engagement.steps[1]?.outcome).toBeUndefined();
    expect(result.unfinished).toHaveLength(1);
    expect(result.unfinished[0]?.stepId).toBe('step-2');
    expect(result.unfinished[0]?.reason).toMatch(/maxSteps 1 of 1 used and steps remain/);
    expect(result.engagement.unfinished).toEqual(result.unfinished);
    expect(readEngagement(dir, result.engagement.id)?.state).toBe('partial');
  });

  it('maxRequests stops after the step that exceeded it and never runs the next', async () => {
    const { collector, calls } = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));

    const result = await runEngagement(
      twoStepPlan,
      optionsFor(collector, { budget: { ...budget, maxRequests: 0 } }),
    );

    expect(result.engagement.state).toBe('partial');
    expect(calls).toHaveLength(1);
    expect(result.engagement.usage.requests).toBe(1);
    expect(result.records).toHaveLength(1);
    expect(result.unfinished.map((entry) => entry.stepId)).toEqual(['step-2']);
    expect(result.unfinished[0]?.reason).toMatch(/maxRequests 1 > 0/);
  });
});

describe('resume: continues from the last completed step', () => {
  it('skips the completed step and calls the collector only for the remaining one', async () => {
    const verification = verifyMandate(mandate, { resolveKey });
    expect(verification.valid).toBe(true);

    const stored: Engagement = start(
      authorise(
        createEngagement({
          id: 'eng-resume-1',
          mandate,
          verification,
          budget,
          plan: twoStepPlan.steps.map((step) => ({ id: step.id, class: step.class })),
          now: at(0),
        }),
      ),
      { now: at(0) },
    );
    const afterFirst = recordStep(stored, {
      stepId: 'step-1',
      outcome: { kind: 'proved', findingId: 'probe-1' },
      requests: 1,
      now: at(1_000),
    });
    writeEngagement(dir, afterFirst);

    const { collector, calls } = stubCollector((request) => outcomeFor(request, `echoed ${CANARY}`));
    const runner = createEngagementRunner();
    const result = await runner.resume(twoStepPlan, 'eng-resume-1', optionsFor(collector));

    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toMatch(/\/b$/);
    expect(result.records).toHaveLength(1);
    expect(result.records[0]?.stepId).toBe('step-2');
    expect(result.engagement.state).toBe('complete');
    expect(result.engagement.steps.map((step) => step.outcome?.kind)).toEqual(['proved', 'proved']);
    expect(result.engagement.steps[0]?.outcome).toEqual({ kind: 'proved', findingId: 'probe-1' });
    expect(result.engagement.usage.requests).toBe(2);
    expect(readEngagement(dir, 'eng-resume-1')?.state).toBe('complete');
  });
});
