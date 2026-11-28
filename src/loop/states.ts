/**
 * What a finding's state says, on the two axes a loop measures.
 *
 * The six states are not one scale. They vary along two independent ones, and a
 * loop that collapses them into "better" or "worse" produces a number a reader
 * cannot re-derive — the exact failure this product exists to avoid.
 *
 * - **determination**: how much of the question is settled. `unknown` settles
 *   nothing, `present` settles that a scanner saw it, `unreachable` and
 *   `reachable` settle the route question by analysis, and `exploitable` settles
 *   it by demonstration. `not_applicable` settles it by policy, which is a
 *   decision rather than an analysis, so it ranks with `present` and is flagged
 *   as not analysed.
 * - **reach**: what is claimed about an attacker getting there. `unreachable`
 *   and `not_applicable` claim nothing arrives, `present` and `unknown` make no
 *   claim either way, `reachable` claims a path, `exploitable` proves one.
 *
 * A state transition is then a move on both axes at once, and reading them
 * separately is what stops "we stopped looking" from counting as "we fixed it".
 */

import type { ContractFinding, FindingState } from '../contract/types.js';

/** How settled the finding's question is: 0 nothing, 1 reported or ruled on, 2 analysed, 3 demonstrated. */
export const DETERMINATION: Record<FindingState, number> = {
  unknown: 0,
  present: 1,
  not_applicable: 1,
  unreachable: 2,
  reachable: 2,
  exploitable: 3,
};

/** What the state claims about attacker reach: 0 none, 1 undetermined, 2 claimed, 3 proven. */
export const REACH: Record<FindingState, number> = {
  unreachable: 0,
  not_applicable: 0,
  unknown: 1,
  present: 1,
  reachable: 2,
  exploitable: 3,
};

/** The states an analysis of the code produced, as opposed to a scanner or a rule. */
export function isAnalysed(state: FindingState): boolean {
  return state === 'unreachable' || state === 'reachable' || state === 'exploitable';
}

export interface StateFacts {
  determination: number;
  reach: number;
  /** True when the code graph settled it, rather than a scanner report or a policy rule. */
  analysed: boolean;
  /** The exclusion rule that produced `not_applicable`, when that is the state. */
  excludedBy: string | null;
}

export function stateFacts(finding: Pick<ContractFinding, 'state' | 'stateSupport'>): StateFacts {
  return {
    determination: DETERMINATION[finding.state],
    reach: REACH[finding.state],
    analysed: isAnalysed(finding.state),
    excludedBy: finding.state === 'not_applicable' ? finding.stateSupport.ref : null,
  };
}
