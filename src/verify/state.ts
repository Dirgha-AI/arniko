/**
 * The one state transition the contract allows.
 *
 * `exploitable` requires executable proof, and model consensus never grants
 * it. This module is small on purpose: it is the chokepoint, so an audit can
 * read twenty lines and know that nothing else promotes a finding.
 */

import type { FindingVerificationState, ProofRecord, Verdict } from './types.js';

export class ExploitabilityRequiresProof extends Error {
  constructor(verdict: Verdict, reason: string) {
    super(`a finding cannot become exploitable on '${verdict}': ${reason}`);
    this.name = 'ExploitabilityRequiresProof';
  }
}

export function stateForVerdict(verdict: Verdict): FindingVerificationState {
  if (verdict === 'proven') return 'exploitable';
  if (verdict === 'not-reproducible') return 'not-reproducible';
  return 'inconclusive';
}

/**
 * The state a record grants. Throws when the record is not a proof, so a
 * caller that confuses "no effect observed" with "not exploitable" fails
 * loudly instead of downgrading a finding on a broken check.
 */
export function stateForRecord(record: ProofRecord): FindingVerificationState {
  if (record.verdict === 'proven' && !record.assertion) {
    throw new ExploitabilityRequiresProof('proven', 'the record names no failing assertion');
  }
  if (record.verdict === 'proven' && !record.execution) {
    throw new ExploitabilityRequiresProof('proven', 'the record has no execution');
  }
  return stateForVerdict(record.verdict);
}
