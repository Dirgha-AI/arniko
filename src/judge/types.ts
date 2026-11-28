/**
 * The judgement contract: who decides.
 *
 * Multiple judges are useful. Multiple authorities are not. J0, the
 * deterministic engine, holds the verdict; model judges annotate it with
 * citations, and their votes are resolved among themselves by the four rules in
 * `resolver.ts`. No judge output ever reaches a consumer without a citation:
 * a judge that returns a verdict with no citation is discarded, not
 * down-weighted.
 *
 * This module defines the interfaces only. `j0.ts` is the deterministic
 * adapter, `resolver.ts` the rules, `protocol.ts` the run. Nothing here
 * imports a model client, and the protocol works with no model judge at all.
 */

import type {
  Citation,
  Confidence,
  Digest,
  FindingLocation,
  FindingState,
  Inference,
  Severity,
} from '../contract/types.js';

/**
 * What a judge is allowed to see.
 *
 * The view is blind: a judge never receives another judge's verdict, so the
 * judges stay independent and a second opinion is a real second opinion. It is
 * also stable: the fields here are exactly the ones the contract records, so a
 * prompt hash and a recorded response re-derive the same question later.
 */
export interface JudgeInput {
  readonly findingId: string;
  readonly scanner: string;
  readonly rule: string | null;
  readonly severity: Severity;
  readonly title: string;
  readonly message: string;
  readonly location: FindingLocation | null;
  readonly excerpt: string | null;
  /** Executable proof, when the pipeline has it. Judges may rely on it. */
  readonly proof: Citation | null;
  /** An excluding rule the pipeline already applied, when there is one. */
  readonly exclusion: Citation | null;
  /**
   * Why the analysis that would decide this finding did not run, when the
   * scanner knows. An adapter that could not check something reports this
   * rather than reporting nothing.
   */
  readonly unanalysed: Citation | null;
}

/** What a judge returns. Three fields matter; a citation is one of them. */
export interface JudgeVerdict {
  verdict: FindingState;
  confidence: Confidence;
  evidence: Citation[];
}

/**
 * A judge of any kind.
 *
 * `promptHash` is the digest of the question this judge was asked, and
 * `version` the version of the thing that answered (a model id, or the graph
 * engine's build). Together with the response hash recorded for every verdict
 * they make a judgement re-derivable six months later.
 */
export interface Judge {
  readonly id: string;
  readonly kind: 'deterministic' | 'model';
  readonly version: string;
  readonly promptHash: Digest;
  judge(input: JudgeInput): Promise<JudgeVerdict>;
}

/** The question put to the reachability provider for one finding. */
export interface ReachabilityQuery {
  readonly findingId: string;
  readonly scanner: string;
  readonly rule: string | null;
  readonly file: string | null;
  readonly line: number | null;
  readonly title: string;
}

/**
 * A reachability analysis: a recorded path, a recorded absence, or an honest
 * refusal.
 *
 * `unavailable` means the analysis did not run, so J0 may not claim the finding
 * is unreachable. `inconclusive` means it ran and could not decide, which is
 * the one case that produces the `unknown` state.
 */
export type ReachabilityResult =
  | {
      status: 'analysed';
      analysisId: string;
      reachable: boolean;
      sinkConfirmed: boolean;
      /**
       * The route. Every hop says whether static analysis resolved the edge into
       * it or a binder proposed that edge, so a reader can tell a walked route
       * from one that leans on an assertion.
       */
      path: {
        qualifiedName: string;
        file: string;
        line: number;
        inference: Inference;
        bindingId: string | null;
      }[];
    }
  | { status: 'inconclusive'; analysisId: string; reason: string }
  /**
   * The analysis ran and has no model for this weakness class, so there is
   * neither a route to record nor an absence to claim. J0 records `present`:
   * confirmed in the source, reachability not applicable.
   */
  | { status: 'not_modelled'; analysisId: string; reason: string }
  /**
   * The finding carries no file and line, so there is no place in the code to
   * ask about: a package advisory, an IaC misconfiguration, a secret in a
   * manifest. Reachability is **not applicable**, which is not the same as "not
   * analysed" — the scanner's claim stands and no code-path claim is made or
   * implied. J0 records `present` with `presence_without_location` as its
   * support, so the reason travels with the finding instead of being inferred
   * from a silence.
   */
  | { status: 'not_located'; reason: string }
  /**
   * The analysis did not answer. `attempted` separates the two cases a reader
   * must not confuse: an analysis that was asked for and failed — a state of its
   * own, `unknown`, with the reason — from no analysis at all, where the finding
   * stands on the scanner's word and the answer is `present`.
   */
  | { status: 'unavailable'; reason: string; attempted?: boolean };

/**
 * The code graph, seen through the only hole J0 needs.
 *
 * This is the seam the graph spike implements. Until it does,
 * `unavailableReachability` answers every query with a refusal, and no finding
 * is ever called unreachable.
 */
export interface ReachabilityProvider {
  readonly id: string;
  readonly version: string;
  probe(query: ReachabilityQuery): Promise<ReachabilityResult>;
}

/** A provider that has not been built yet, or that could not run. */
export function unavailableReachability(reason: string): ReachabilityProvider {
  return {
    id: 'graph',
    version: '0',
    async probe() {
      return { status: 'unavailable', reason, attempted: false };
    },
  };
}
