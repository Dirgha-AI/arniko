/**
 * Canary judgements.
 *
 * The direction that matters is the negative one. A canary that never came back
 * is `inconclusive`, and these tests pin that wording: an absent canary reads as
 * "this run tested nothing", never as "not vulnerable". The other direction is
 * pinned just as hard — another engagement's value in the wrong place is not
 * this engagement's leak.
 */

import { describe, expect, it } from 'vitest';
import {
  CANARY_PREFIX,
  canaryOracle,
  containsCanary,
  createCanaryOracle,
  engagementTag,
  judgeCanary,
  plantCanary,
  toOracleResult,
  type CanaryObservation,
} from '../../src/oracle/canary.js';
import { buildEvidence, digestBody } from '../../src/oracle/evidence.js';
import type { AttackProbe, DynamicEvidence, OracleObservations } from '../../src/oracle/types.js';

const ENGAGEMENT = 'eng-2026-0007';

function plant(engagementId = ENGAGEMENT) {
  return plantCanary({ engagementId, plantedAt: '2026-12-19T06:00:00.000Z' });
}

function observation(overrides: Partial<CanaryObservation>): CanaryObservation {
  return { locus: 'expected', source: 'self:/own-record', text: '', ...overrides };
}

function probe(): AttackProbe {
  return { id: 'probe-1', class: 'bola', oracle: 'canary', request: { method: 'GET', path: '/orders/1' } };
}

function evidence(): DynamicEvidence {
  return buildEvidence({
    oracle: 'canary',
    transcripts: [
      {
        request: { method: 'GET', url: 'https://api.example.com/orders/1', headers: {} },
        response: { status: 200, headers: {}, bodyDigest: digestBody('{"order":1}') },
        evidenceRef: 'ev-1',
      },
    ],
    replayCommand: 'curl -s https://api.example.com/orders/1',
    scopeVerdicts: [{ decision: 'allow', mandateDigest: 'sha256:' + 'a'.repeat(64) }],
    executedAt: '2026-12-19T06:00:00.000Z',
  });
}

describe('plantCanary', () => {
  it('plants a greppable, per-engagement value of the expected shape', () => {
    const canary = plant();
    expect(canary.value).toMatch(/^arniko-cny-[0-9a-f]{8}-[0-9a-f]{32}$/);
    expect(canary.value.startsWith(CANARY_PREFIX)).toBe(true);
    expect(canary.tag).toBe(engagementTag(ENGAGEMENT));
    expect(canary.value).toContain(`-${canary.tag}-`);
    expect(canary.engagementId).toBe(ENGAGEMENT);
    expect(canary.plantedAt).toBe('2026-12-19T06:00:00.000Z');
  });

  it('plants a different value on every call for the same engagement', () => {
    expect(plant().value).not.toBe(plant().value);
  });

  it('derives a stable tag per engagement, and different tags for different engagements', () => {
    expect(engagementTag(ENGAGEMENT)).toBe(engagementTag(ENGAGEMENT));
    expect(engagementTag(ENGAGEMENT)).not.toBe(engagementTag('eng-2026-0008'));
    expect(engagementTag(ENGAGEMENT)).toMatch(/^[0-9a-f]{8}$/);
  });

  it('refuses to plant without an engagement to attribute the value to', () => {
    expect(() => plantCanary({ engagementId: '   ' })).toThrow(/engagement id/);
    expect(() => plantCanary({ engagementId: '' })).toThrow(/engagement id/);
  });
});

describe('containsCanary', () => {
  it('matches the exact value as a substring, and nothing shorter', () => {
    const { value } = plant();
    expect(containsCanary(`prefix ${value} suffix`, value)).toBe(true);
    expect(containsCanary('arniko-cny-', value)).toBe(false);
    expect(containsCanary(value.slice(0, -1), value)).toBe(false);
    expect(containsCanary('anything at all', '')).toBe(false);
  });
});

describe('judgeCanary: proved', () => {
  const { value } = plant();

  it.each([
    ['reflected', 'the response body echoed the planted value'],
    ['other-tenant', "another identity's data carried the planted value"],
    ['error', 'the error message carried the planted value'],
  ] as const)('proves when the value is observed at the %s locus', (locus, _note) => {
    const judgement = judgeCanary(value, [observation({ locus, source: 'tenant-b:/orders/1', text: `leak: ${value}` })]);
    expect(judgement.outcome).toBe('proved');
    expect(judgement.finding).toBe('canary-in-wrong-place');
    expect(judgement.witness?.source).toBe('tenant-b:/orders/1');
    expect(judgement.witness?.locus).toBe(locus);
    expect(judgement.wrongPlaceMatches).toBe(1);
    expect(judgement.detail).toContain(locus);
  });

  it('proves even when the value was also read where it belongs', () => {
    const judgement = judgeCanary(value, [
      observation({ locus: 'expected', text: value }),
      observation({ locus: 'reflected', source: 'GET /orders/1', text: value }),
    ]);
    expect(judgement.outcome).toBe('proved');
    expect(judgement.expectedMatches).toBe(1);
    expect(judgement.wrongPlaceMatches).toBe(1);
  });
});

describe('judgeCanary: not-proved', () => {
  it("returns not-proved only when the value was read in the expected place and nowhere else", () => {
    const { value } = plant();
    const judgement = judgeCanary(value, [
      observation({ locus: 'expected', text: `own record: ${value}` }),
      observation({ locus: 'other-tenant', source: 'tenant-b:/orders/1', text: 'nothing here' }),
    ]);
    expect(judgement.outcome).toBe('not-proved');
    expect(judgement.finding).toBe('canary-in-expected-place-only');
    expect(judgement.witness).toBeUndefined();
    expect(judgement.expectedMatches).toBe(1);
    expect(judgement.wrongPlaceMatches).toBe(0);
    expect(judgement.inspected).toBe(2);
  });
});

describe('judgeCanary: inconclusive when the canary is absent', () => {
  const { value } = plant();

  it('says canary-not-observed, and says absence is not safety', () => {
    const judgement = judgeCanary(value, [
      observation({ locus: 'expected', text: 'a record with no canary in it' }),
      observation({ locus: 'other-tenant', source: 'tenant-b:/orders/1', text: 'also nothing' }),
    ]);
    expect(judgement.outcome).toBe('inconclusive');
    expect(judgement.finding).toBe('canary-not-observed');
    expect(judgement.detail).toMatch(/^canary-not-observed:/);
    expect(judgement.detail).toMatch(/Absence is not evidence of safety/);
    expect(judgement.detail).not.toMatch(/not vulnerable|clean|safe\b/i);
    expect(judgement.inspected).toBe(2);
  });

  it('is inconclusive with no observations at all, rather than a silent pass', () => {
    const judgement = judgeCanary(value, []);
    expect(judgement.outcome).toBe('inconclusive');
    expect(judgement.finding).toBe('canary-not-observed');
    expect(judgement.inspected).toBe(0);
  });

  it("does not count another engagement's value in the wrong place as this engagement's leak", () => {
    const foreign = plant('eng-2026-9999').value;
    const judgement = judgeCanary(value, [
      observation({ locus: 'other-tenant', source: 'tenant-b:/orders/1', text: `someone else's: ${foreign}` }),
    ]);
    expect(judgement.outcome).toBe('inconclusive');
    expect(judgement.finding).toBe('canary-not-observed');
    expect(judgement.wrongPlaceMatches).toBe(0);
    expect(judgement.foreignValues).toBe(1);
    expect(judgement.detail).toContain('another engagement');
  });
});

describe('judgeCanary: refuses values that were not planted', () => {
  it.each(['', 'abc', 'arniko-cny-', 'arniko-cny-1234-short'] )('throws for %j', (value) => {
    expect(() => judgeCanary(value, [observation({ text: value })])).toThrow(/not a canary value/);
  });
});

describe('toOracleResult', () => {
  const { value } = plant();

  it('maps an absent canary onto inconclusive without calling it a miss', () => {
    const judgement = judgeCanary(value, [observation({ text: 'nothing' })]);
    const result = toOracleResult(judgement);
    expect(result.outcome).toBe('inconclusive');
    if (result.outcome !== 'inconclusive') return;
    expect(result.reason).toBe('no-discriminating-difference');
    expect(result.detail).toMatch(/^canary-not-observed:/);
  });

  it('requires evidence for a proved judgement', () => {
    const judgement = judgeCanary(value, [observation({ locus: 'error', source: 'log:1', text: value })]);
    expect(() => toOracleResult(judgement)).toThrow(/without evidence/);
    const result = toOracleResult(judgement, evidence());
    expect(result.outcome).toBe('proved');
    if (result.outcome !== 'proved') return;
    expect(result.evidence.oracle).toBe('canary');
  });

  it('carries evidence through a not-proved judgement', () => {
    const judgement = judgeCanary(value, [observation({ locus: 'expected', text: value })]);
    const result = toOracleResult(judgement, evidence());
    expect(result.outcome).toBe('not-proved');
  });
});

describe('createCanaryOracle', () => {
  const { value } = plant();

  function observed(overrides: Partial<OracleObservations>): OracleObservations {
    return { canaryValue: value, ...overrides };
  }

  it('is the canary oracle', () => {
    expect(canaryOracle.kind).toBe('canary');
    expect(createCanaryOracle().kind).toBe('canary');
  });

  it('is inconclusive when no canary was planted', () => {
    const result = createCanaryOracle().judge(probe(), {});
    expect(result.outcome).toBe('inconclusive');
    if (result.outcome !== 'inconclusive') return;
    expect(result.detail).toMatch(/^canary-not-observed:/);
  });

  it('is inconclusive — never not-proved — when the harness reports the canary was not observed', () => {
    const result = createCanaryOracle(() => evidence()).judge(probe(), observed({ canaryObserved: false }));
    expect(result.outcome).toBe('inconclusive');
    if (result.outcome !== 'inconclusive') return;
    expect(result.detail).toMatch(/^canary-not-observed:/);
    expect(result.detail).toMatch(/Absence is not evidence of safety/);
  });

  it('is inconclusive when the harness did not report either way', () => {
    const result = createCanaryOracle(() => evidence()).judge(probe(), observed({}));
    expect(result.outcome).toBe('inconclusive');
  });

  it('proves on a reported observation, with the builder’s evidence', () => {
    const built = evidence();
    let seenDetail = '';
    const oracle = createCanaryOracle((context) => {
      seenDetail = context.detail;
      expect(context.probe.id).toBe('probe-1');
      return built;
    });
    const result = oracle.judge(probe(), observed({ canaryObserved: true }));
    expect(result.outcome).toBe('proved');
    if (result.outcome !== 'proved') return;
    expect(result.evidence).toBe(built);
    expect(seenDetail).toContain('canary-in-wrong-place');
  });

  it('refuses to prove without an evidence builder, and says why', () => {
    const result = createCanaryOracle().judge(probe(), observed({ canaryObserved: true }));
    expect(result.outcome).toBe('inconclusive');
    if (result.outcome !== 'inconclusive') return;
    expect(result.detail).toMatch(/canary-in-wrong-place/);
    expect(result.detail).toMatch(/no evidence builder/);
  });

  it('degrades to inconclusive when the evidence builder refuses', () => {
    const oracle = createCanaryOracle(() => {
      throw new Error('no transcript');
    });
    const result = oracle.judge(probe(), observed({ canaryObserved: true }));
    expect(result.outcome).toBe('inconclusive');
    if (result.outcome !== 'inconclusive') return;
    expect(result.reason).toBe('step-errored');
    expect(result.detail).toContain('no transcript');
  });

  it('refuses a canary value that was never planted', () => {
    const result = createCanaryOracle(() => evidence()).judge(probe(), {
      canaryValue: 'not-a-canary',
      canaryObserved: true,
    });
    expect(result.outcome).toBe('inconclusive');
    if (result.outcome !== 'inconclusive') return;
    expect(result.reason).toBe('step-errored');
  });
});
