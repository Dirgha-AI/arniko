/**
 * The state mapping. This is the invariant the review loop exists to protect.
 *
 * | Producer                         | Highest state | Requires                              |
 * | -------------------------------- | ------------- | ------------------------------------- |
 * | Scanner adapter                  | `present`     | its report parsed and located         |
 * | Scanner/model + graph path       | `reachable`   | a recorded path, hop by hop           |
 * | Anything + proof container       | `exploitable` | a proof record that ran and proved    |
 * | Model reviewer, unverified       | `unknown`     | the reason it was not settled         |
 *
 * A model finding is `present` at most. `reachable` is not "the model said so";
 * it is a path the graph recorded, and an empty path is no path. `exploitable`
 * goes through `stateForRecord`, the one chokepoint in `src/verify` that refuses
 * a proof with no execution or no failing assertion.
 */

import { stateForRecord } from '../verify/state.js';
import type { ProofRecord } from '../verify/types.js';
import type { Candidate, CandidateState, GraphAnswer, ReviewedFinding, VerifierRecord } from './types.js';

export interface OutcomeInput {
  candidate: Candidate;
  record: VerifierRecord;
  /** An executed proof, when the pipeline attached one. Null for a review-only run. */
  proof?: ProofRecord | null;
}

export interface Outcome {
  state: CandidateState;
  reason: string;
  /** `proof:<runId>` when the state rests on a proof, else null. */
  proof: string | null;
}

/** The graph path a `reachable` claim needs: an analysed route with at least one hop. */
export function recordedPath(graph: GraphAnswer | null): GraphAnswer['path'] | null {
  if (!graph) return null;
  if (graph.status !== 'analysed') return null;
  if (!graph.reachable) return null;
  if (graph.path.length === 0) return null;
  return graph.path;
}

/**
 * Map one verified candidate to the state it may carry.
 *
 * The function is total over the two decisions the caller may pass. A `refute`
 * is not a finding and is handled by the caller, which is why this throws:
 * turning a refutation into `unknown` would file a claim the verifier disproved.
 */
export function outcomeFor(input: OutcomeInput): Outcome {
  const { candidate, record, proof } = input;
  if (record.decision === 'refute') {
    throw new Error(`outcomeFor received a refuted candidate (${candidate.id}); a refutation is not a finding`);
  }
  if (record.decision === 'unknown') {
    return {
      state: 'unknown',
      reason: `${candidate.origin} proposed this and the verifier could not settle it: ${record.reason}`,
      proof: null,
    };
  }

  if (proof) {
    // `stateForRecord` throws for a `proven` record with no execution or no
    // failing assertion. Letting it throw is the point: a malformed proof is a
    // bug in the caller, not a lower state.
    const verified = stateForRecord(proof);
    if (verified === 'exploitable') {
      return {
        state: 'exploitable',
        reason: `a check ran and produced the effect; proof ${proof.runId} carries assertion ${proof.assertion?.id ?? '(unnamed)'}`,
        proof: `proof:${proof.runId}`,
      };
    }
    return {
      state: 'present',
      reason: `a check ran and did not prove the effect (${proof.verdict}: ${proof.reason}); the finding stays present`,
      proof: `proof:${proof.runId}`,
    };
  }

  const path = recordedPath(record.graph);
  if (path) {
    return {
      state: 'reachable',
      reason: `the graph recorded a path of ${path.length} hop(s) from an entry point to ${candidate.file}:${candidate.line}`,
      proof: null,
    };
  }

  const graphNote = record.graph
    ? record.graph.status === 'analysed'
      ? 'the graph recorded no path'
      : `the graph answered ${record.graph.status}`
    : 'no graph was asked';
  return {
    state: 'present',
    reason: `the quote is verified at ${candidate.file}:${candidate.line}; ${graphNote}, so no code-path claim is made`,
    proof: null,
  };
}

/** The accepted finding a record produces, or null when the verifier refuted it. */
export function reviewedFinding(
  candidate: Candidate,
  record: VerifierRecord,
  proof: ProofRecord | null = null,
): ReviewedFinding | null {
  if (record.decision === 'refute') return null;
  const outcome = outcomeFor({ candidate, record, proof });
  return {
    candidateId: candidate.id,
    producer: candidate.producer,
    origin: candidate.origin,
    title: candidate.title,
    severity: candidate.severity,
    cwe: candidate.cwe,
    file: candidate.file,
    line: candidate.line,
    state: outcome.state,
    decision: record.decision,
    reason: outcome.reason,
    evidence: {
      quote: record.quote,
      graph: record.graph,
      proof: outcome.proof,
    },
  };
}
