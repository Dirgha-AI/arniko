/**
 * Canaries: a value planted where it belongs, and looked for where it cannot be.
 *
 * A canary answers a narrow question — did a value we wrote arrive somewhere we
 * did not write it to? — and it answers it in one direction only. That
 * asymmetry is the whole design, so it is stated once here rather than repeated
 * at each call site:
 *
 *   proved        The value came back in a place it is not reachable: a response
 *                 that must not echo it, another identity's data, an error
 *                 message. This is an observation, and it is a claim about
 *                 something that happened.
 *   not-proved    The value appeared only where it was planted, and nowhere
 *                 else. Something was read, and it was in the right place.
 *   inconclusive  The value appeared nowhere at all. This is **not** proof of
 *                 safety. A canary that never left its column and a canary that
 *                 was never delivered to the code under test look identical from
 *                 the outside, and only one of them is a clean result. Reporting
 *                 "not vulnerable" from an absent canary would be the confident
 *                 lie this module exists to prevent.
 *
 * The value itself is per-engagement and cryptographically random. That is not
 * decoration: a shared or guessable marker would let a neighbouring test's value
 * read as this engagement's leak, and would let the target recognise the marker
 * and special-case it.
 */

import { createHash, randomBytes } from 'node:crypto';
import type {
  AttackProbe,
  DynamicEvidence,
  Oracle,
  OracleObservations,
  OracleResult,
} from './types.js';

/** Greppable because an operator has to be able to find it in a log or a database. */
export const CANARY_PREFIX = 'arniko-cny-';

/** 16 bytes = 128 bits of entropy. Guessing it is not a plan. */
const RANDOM_BYTES = 16;

/** The exact shape a planted value has. Used to stop a bad argument proving something. */
const CANARY_SHAPE = /^arniko-cny-[0-9a-f]{8}-[0-9a-f]{32}$/;

/** A value planted for one engagement, and the facts needed to attribute a leak to it. */
export interface PlantedCanary {
  readonly engagementId: string;
  /** The full value to plant. Matches `CANARY_SHAPE`. */
  readonly value: string;
  /** A short tag derived from the engagement id, so a leaked value names its engagement. */
  readonly tag: string;
  readonly plantedAt: string;
}

export interface PlantCanaryOptions {
  /** Required. A canary that cannot be attributed to an engagement proves nothing about one. */
  readonly engagementId: string;
  /** Defaults to now. Passed in so a caller recording a step gets the same instant twice. */
  readonly plantedAt?: string;
}

/**
 * A short, stable tag for the engagement, so a value found in the wild names the
 * engagement it came from without carrying the id itself into logs.
 *
 * Eight hex characters is 32 bits: enough to recognise an engagement in a list,
 * not enough to be the thing that makes the value unique. The 128 random bits do
 * that, and they are the part an attacker cannot enumerate.
 */
export function engagementTag(engagementId: string): string {
  return createHash('sha256').update(engagementId, 'utf8').digest('hex').slice(0, 8);
}

/** Plant a fresh value. Two calls for the same engagement return two different values. */
export function plantCanary(options: PlantCanaryOptions): PlantedCanary {
  const engagementId = options.engagementId.trim();
  if (engagementId.length === 0) {
    throw new Error('a canary needs an engagement id: a value nobody can attribute is not evidence');
  }
  const tag = engagementTag(engagementId);
  return {
    engagementId,
    value: `${CANARY_PREFIX}${tag}-${randomBytes(RANDOM_BYTES).toString('hex')}`,
    tag,
    plantedAt: options.plantedAt ?? new Date().toISOString(),
  };
}

/**
 * A fresh regular expression matching any planted value.
 *
 * Returned rather than exported as a constant so a caller counting matches cannot
 * inherit a `lastIndex` from someone else's loop.
 */
export function canaryPattern(): RegExp {
  return /arniko-cny-[0-9a-f]{8}-[0-9a-f]{32}/g;
}

/** True when the text carries this exact value. Substring, not prefix: values share a prefix by design. */
export function containsCanary(text: string, value: string): boolean {
  return value.length > 0 && text.includes(value);
}

/**
 * Where the text was read from. The three `wrong` loci are the only ones a
 * canary can prove anything from.
 */
export type CanaryLocus = 'expected' | 'reflected' | 'other-tenant' | 'error';

export interface CanaryObservation {
  readonly locus: CanaryLocus;
  /**
   * Where a reviewer can go and look: a transcript id, `tenant-b:/orders`,
   * a log line reference. Never empty, because an observation nobody can find
   * again is a rumour.
   */
  readonly source: string;
  readonly text: string;
}

/** What the run established, named rather than inferred from the detail string. */
export type CanaryFinding = 'canary-in-wrong-place' | 'canary-in-expected-place-only' | 'canary-not-observed';

export interface CanaryJudgement {
  readonly outcome: 'proved' | 'not-proved' | 'inconclusive';
  readonly finding: CanaryFinding;
  readonly detail: string;
  /** The observation that proved it. Present only when `outcome` is `proved`. */
  readonly witness?: CanaryObservation;
  /** Observations read, so a reader can tell "nothing leaked" from "nothing was looked at". */
  readonly inspected: number;
  readonly expectedMatches: number;
  readonly wrongPlaceMatches: number;
  /**
   * Values belonging to a *different* engagement that appeared in the same text.
   * Counted and never treated as this engagement's leak: that is exactly the
   * confusion a per-engagement value exists to prevent.
   */
  readonly foreignValues: number;
}

const LOCUS_SENTENCE: Record<Exclude<CanaryLocus, 'expected'>, string> = {
  reflected: 'came back in a response that must not carry it',
  'other-tenant': "appeared in another identity's data",
  error: 'was echoed in an error message',
};

/**
 * Judge one planted value against every place it was looked for.
 *
 * `value` must be a planted canary. A caller passing a short or empty string
 * would match everything — every response would "contain" it — so anything that
 * is not the planted shape is refused rather than judged.
 */
export function judgeCanary(value: string, observations: readonly CanaryObservation[]): CanaryJudgement {
  if (!CANARY_SHAPE.test(value)) {
    throw new Error(`not a canary value: ${JSON.stringify(value)} does not match ${CANARY_SHAPE.source}`);
  }

  let expectedMatches = 0;
  let foreignValues = 0;
  let witness: CanaryObservation | undefined;
  let wrongPlaceMatches = 0;

  for (const observation of observations) {
    if (containsCanary(observation.text, value)) {
      if (observation.locus === 'expected') {
        expectedMatches += 1;
      } else {
        wrongPlaceMatches += 1;
        if (!witness) witness = observation;
      }
    }
    for (const match of observation.text.matchAll(canaryPattern())) {
      if (match[0] !== value) foreignValues += 1;
    }
  }

  const inspected = observations.length;
  const foreignNote =
    foreignValues > 0
      ? ` ${foreignValues} value(s) belonging to another engagement also appeared and were not counted; each engagement plants its own.`
      : '';

  if (witness) {
    const locus = witness.locus as Exclude<CanaryLocus, 'expected'>;
    return {
      outcome: 'proved',
      finding: 'canary-in-wrong-place',
      detail: `the planted value ${LOCUS_SENTENCE[locus]} (${locus}: ${witness.source}); ${wrongPlaceMatches} wrong-place occurrence(s) across ${inspected} observation(s)`,
      witness,
      inspected,
      expectedMatches,
      wrongPlaceMatches,
      foreignValues,
    };
  }

  if (expectedMatches > 0) {
    return {
      outcome: 'not-proved',
      finding: 'canary-in-expected-place-only',
      detail: `the planted value was read in ${expectedMatches} place(s) where it belongs and in none where it should not be, across ${inspected} observation(s)${foreignNote}`,
      inspected,
      expectedMatches,
      wrongPlaceMatches,
      foreignValues,
    };
  }

  // The common case, and the one most easily misread. Say the negative plainly:
  // the run established nothing, and no absence is a clean bill of health.
  return {
    outcome: 'inconclusive',
    finding: 'canary-not-observed',
    detail: `canary-not-observed: ${value} appeared in none of the ${inspected} observation(s), so this run tested nothing. Absence is not evidence of safety: a value that was never delivered and a value that stayed inside its column look the same from here.${foreignNote}`,
    inspected,
    expectedMatches,
    wrongPlaceMatches,
    foreignValues,
  };
}

/**
 * Map a judgement onto the frozen `OracleResult`.
 *
 * The contract's `OracleReason` has no `canary-not-observed` member, so an
 * absent canary is reported as `no-discriminating-difference` — which is what it
 * is — with the exact words `canary-not-observed` kept at the front of `detail`.
 * The contract needs that member; until it has one, dropping the phrase would
 * make the most common outcome read like an ordinary miss.
 */
export function toOracleResult(judgement: CanaryJudgement, evidence?: DynamicEvidence): OracleResult {
  if (judgement.outcome === 'inconclusive') {
    return { outcome: 'inconclusive', reason: 'no-discriminating-difference', detail: judgement.detail };
  }
  if (!evidence) {
    throw new Error(`a ${judgement.outcome} canary judgement without evidence is not a result: build the evidence first`);
  }
  return { outcome: judgement.outcome, evidence };
}

/** What an evidence builder receives when the harness reports the canary was seen where it should not be. */
export interface CanaryOracleContext {
  readonly probe: AttackProbe;
  readonly observed: OracleObservations;
  readonly detail: string;
}

/**
 * Builds the `DynamicEvidence` a `proved` outcome requires, from the probe and
 * the observations. The oracle cannot build it itself: it does not hold the
 * transcripts or the scope verdicts, and a proved result without them is not a
 * result.
 */
export type CanaryEvidenceBuilder = (context: CanaryOracleContext) => DynamicEvidence;

/**
 * The canary oracle, against the frozen `Oracle` contract.
 *
 * The harness reports a boolean (`canaryObserved`) and the value it planted —
 * transcripts carry digests, not bodies, so the text search itself happens
 * where the bytes are, in `judgeCanary` above; this adapter is the part that
 * answers the contract's `judge(probe, observed)` signature.
 *
 * The boolean can discriminate only one way, and the adapter says so rather
 * than inventing the other arm:
 *
 * - observed `true` → `proved`, with the evidence the builder assembles;
 * - observed `false` or unreported → `inconclusive`. Absence is not
 *   `not-proved`: a boolean that says "not seen" cannot tell "read where it
 *   belongs" from "never delivered", and only `judgeCanary`, which sees where
 *   the value *was* read, may return `not-proved`;
 * - observed `true` with no builder bound → `inconclusive`, because the
 *   contract requires evidence for `proved` and this oracle refuses to
 *   assemble a proof object it cannot populate honestly.
 */
export function createCanaryOracle(buildEvidence?: CanaryEvidenceBuilder): Oracle {
  return {
    kind: 'canary',
    judge(probe: AttackProbe, observed: OracleObservations): OracleResult {
      const value = observed.canaryValue;
      if (!value) {
        return {
          outcome: 'inconclusive',
          reason: 'baseline-missing',
          detail:
            'canary-not-observed: no canary value was planted for this probe, so there is nothing to look for and this step tested nothing.',
        };
      }
      if (!CANARY_SHAPE.test(value)) {
        return {
          outcome: 'inconclusive',
          reason: 'step-errored',
          detail: `canary-not-observed: ${JSON.stringify(value)} is not a planted canary value, so an observation of it would prove nothing.`,
        };
      }
      if (observed.canaryObserved !== true) {
        return {
          outcome: 'inconclusive',
          reason: 'no-discriminating-difference',
          detail: `canary-not-observed: ${value} was not reported anywhere it should not be reachable. Absence is not evidence of safety: the harness boolean cannot distinguish a value that stayed where it belongs from one that was never delivered, so this run tested nothing either way.`,
        };
      }
      if (!buildEvidence) {
        return {
          outcome: 'inconclusive',
          reason: 'step-errored',
          detail: `canary-in-wrong-place: ${value} was reported in a place it should not be reachable, but no evidence builder is bound to this oracle, and proved requires evidence.`,
        };
      }
      try {
        const evidence = buildEvidence({
          probe,
          observed,
          detail: `canary-in-wrong-place: ${value} was reported in a place it should not be reachable (${probe.id}).`,
        });
        return { outcome: 'proved', evidence };
      } catch (error) {
        return {
          outcome: 'inconclusive',
          reason: 'step-errored',
          detail: `canary-in-wrong-place: ${value} was reported, but the evidence could not be assembled: ${error instanceof Error ? error.message : String(error)}`,
        };
      }
    },
  };
}

/** The canary oracle with no evidence builder bound: it can refuse honestly, and proves nothing. */
export const canaryOracle: Oracle = createCanaryOracle();
