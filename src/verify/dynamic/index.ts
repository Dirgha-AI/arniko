/**
 * The verify/dynamic bridge: a static finding, a list of oracle answers,
 * and the one rule that turns a linked `proved` into `exploitable`.
 *
 * `link.ts` decides whether a dynamic result is about the same defect as a
 * finding. `promote.ts` decides what a linked result does to the finding's
 * state. Neither replaces the white-box prover in `../state.ts`, which
 * remains the chokepoint for proof records its own sandbox produced.
 */

export {
  CLASS_FOR_CWE,
  attackClassForFinding,
  linkFinding,
  type DynamicProvenance,
  type DynamicResultLike,
  type DynamicResultsByClass,
  type GraphPathHopLike,
  type LinkFailureReason,
  type LinkResult,
  type LinkVia,
  type StaticFinding,
} from './link.js';
export {
  promoteFinding,
  promoteFromLink,
  type DynamicOutcome,
  type DynamicPromotion,
  type DynamicPromotionState,
} from './promote.js';
