/**
 * The dynamic promotion rule, enforced in one place.
 *
 * This module extends the white-box prover in `../state.ts`; it does not
 * replace it. `state.ts` stays the chokepoint for a `ProofRecord` the
 * sandbox produced. This file is the chokepoint for the other direction:
 * an oracle's answer about a live target, tied to a static finding by
 * `link.ts`.
 *
 * The rule, and nothing else:
 *
 * - `exploitable` requires a **linked** dynamic result whose outcome is
 *   `proved`, carrying its `DynamicEvidence`. No evidence, no promotion.
 * - a linked `not-proved` yields `present`: the check ran against this
 *   defect and did not prove it. That is not a negative claim about the
 *   target ("not vulnerable" is a sentence this product does not say on
 *   this evidence) — it is simply no dynamic proof, so the finding stands
 *   as the scanner reported it.
 * - a linked `inconclusive` yields `unknown`, carrying the oracle's reason
 *   verbatim. Inconclusive is not a soft negative.
 * - anything **not linked** — above all `ambiguous`, a class match with no
 *   route or location match — promotes nothing. `state` is `null`, meaning
 *   the caller keeps whatever state the finding already had.
 *
 * Every promotion returns the evidence that justified it, so a reviewer
 * never has to take the state word on trust.
 */

import type { DynamicEvidence, OracleReason } from '../../oracle/types.js';
import { linkFinding, type DynamicResultsByClass, type LinkResult, type StaticFinding } from './link.js';

/** The contract states a dynamic proof can grant. `present` is not a refutation. */
export type DynamicPromotionState = 'exploitable' | 'present' | 'unknown';

export type DynamicOutcome = 'proved' | 'not-proved' | 'inconclusive';

export interface DynamicPromotion {
  /**
   * The new state, or `null` when nothing was promoted and the finding
   * keeps its prior state. `ambiguous` always lands here.
   */
  readonly state: DynamicPromotionState | null;
  readonly linked: boolean;
  /** The linked oracle outcome, or null when there was no link to read. */
  readonly outcome: DynamicOutcome | null;
  /** The evidence that justified the state. Null unless an oracle carried some. */
  readonly evidence: DynamicEvidence | null;
  /** The oracle's reason code, on an `inconclusive` outcome. */
  readonly oracleReason: OracleReason | null;
  /** Why this state — one sentence a reviewer can read without the code. */
  readonly reason: string;
  /** The link decision this promotion rests on, kept for the record. */
  readonly link: LinkResult;
}

/**
 * Apply the promotion rule to a link decision. This is the one function a
 * caller uses to turn dynamic evidence into a state; there is no other
 * path from an oracle answer to `exploitable` in this module.
 */
export function promoteFromLink(link: LinkResult): DynamicPromotion {
  if (!link.linked) {
    return {
      state: null,
      linked: false,
      outcome: null,
      evidence: null,
      oracleReason: null,
      reason: `no promotion: the dynamic result is not linked to this finding (${link.reason}: ${link.detail})`,
      link,
    };
  }

  const { result } = link.dynamic;
  if (result.outcome === 'proved') {
    // The type guarantees evidence here; the runtime check keeps a malformed
    // result (cast through a boundary) from promoting on words alone.
    const evidence: DynamicEvidence | undefined = result.evidence;
    if (!evidence) {
      return {
        state: 'unknown',
        linked: true,
        outcome: 'proved',
        evidence: null,
        oracleReason: null,
        reason: 'the linked oracle reported proved but carried no dynamic evidence, so nothing is promoted beyond unknown',
        link,
      };
    }
    return {
      state: 'exploitable',
      linked: true,
      outcome: 'proved',
      evidence,
      oracleReason: null,
      reason: `a linked dynamic check proved this defect (oracle '${evidence.oracle}', digest ${evidence.transcriptDigest})`,
      link,
    };
  }

  if (result.outcome === 'not-proved') {
    return {
      state: 'present',
      linked: true,
      outcome: 'not-proved',
      evidence: result.evidence,
      oracleReason: null,
      reason: 'a linked dynamic check ran against this defect and did not prove it; that is no dynamic proof, not a claim about the target',
      link,
    };
  }

  return {
    state: 'unknown',
    linked: true,
    outcome: 'inconclusive',
    evidence: null,
    oracleReason: result.reason,
    reason: result.detail,
    link,
  };
}

/** Link a finding to its dynamic results, then apply the promotion rule. */
export function promoteFinding(finding: StaticFinding, dynamics: DynamicResultsByClass): DynamicPromotion {
  return promoteFromLink(linkFinding(finding, dynamics));
}
