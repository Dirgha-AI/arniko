/**
 * Oracles: the only thing in this product allowed to promote a finding.
 *
 * A model may propose what to try. An oracle answers whether it worked, with
 * machine-checkable evidence. If no oracle can discriminate, the answer is
 * `unknown` with a reason - never "not vulnerable".
 *
 * FROZEN CONTRACT (2026-12-19). Implementations live in `src/oracle/*`.
 */

import type { ScopeVerdict } from '../scope/types.js';

/**
 * What produced the evidence.
 * - `differential`: the same request against two known-different states.
 * - `timing`: a measured delay the baseline does not show.
 * - `out-of-band`: a callback arrived that only server-side execution could cause.
 * - `canary`: a value we planted came back where it should not be reachable.
 * - `state-diff`: a stored fact changed, observed through a second identity.
 * There is deliberately no `model` member. An LLM is not an evidence source.
 */
export type OracleKind = 'differential' | 'timing' | 'out-of-band' | 'canary' | 'state-diff';

/** Exactly one request/response pair, recorded so it can be replayed and hashed. */
export interface Transcript {
  readonly request: {
    readonly method: string;
    readonly url: string;
    readonly headers: Readonly<Record<string, string>>;
    /** Omitted or redacted when the body carries a credential. */
    readonly bodyDigest?: string;
  };
  readonly response: {
    readonly status: number;
    readonly headers: Readonly<Record<string, string>>;
    readonly bodyDigest: string;
  };
  /** Redacted, replayable evidence blob id; the bytes live in the evidence store. */
  readonly evidenceRef: string;
}

/** The proof object that `exploitable` requires. */
export interface DynamicEvidence {
  readonly oracle: OracleKind;
  readonly transcripts: readonly Transcript[];
  /** sha256 over canonical(transcripts + oracle parameters). */
  readonly transcriptDigest: string;
  /** A command a reviewer can run to reproduce it, with credentials redacted. */
  readonly replayCommand: string;
  /** The scope verdicts that allowed every request in this evidence. */
  readonly scopeVerdicts: readonly ScopeVerdict[];
  readonly executedAt: string;
}

/**
 * An oracle's answer. Note the third arm: `inconclusive` is not a negative.
 */
export type OracleResult =
  | { readonly outcome: 'proved'; readonly evidence: DynamicEvidence }
  | { readonly outcome: 'not-proved'; readonly evidence: DynamicEvidence }
  | { readonly outcome: 'inconclusive'; readonly reason: OracleReason; readonly detail: string };

export type OracleReason =
  | 'baseline-missing'
  | 'no-discriminating-difference'
  | 'callback-not-received'
  | 'timing-below-threshold'
  | 'second-identity-unavailable'
  | 'request-blocked-by-scope'
  | 'step-errored'
  | 'step-timed-out'
  | 'pack-without-oracle';

/** A declared attack step: what will be tried, and which oracle decides it. */
export interface AttackProbe {
  readonly id: string;
  /** Class id, e.g. `bola`, `ssrf`, `path-traversal`. */
  readonly class: string;
  readonly oracle: OracleKind;
  /**
   * The difference a differential probe must show to count as proof
   * (decision 0039). `structural`: the response structure differs from the
   * baseline. `content`: a 2xx body differs beyond volatile fields.
   * `contains`: the body contains `expectedLiteral` where the baseline does
   * not. Default `structural`. A candidate status of 401/403/404/429 is never
   * proof, whatever is declared.
   */
  readonly expectedDifference?: 'structural' | 'content' | 'contains';
  /** The literal `contains` looks for; required when `expectedDifference` is `contains`. */
  readonly expectedLiteral?: string;
  readonly request: {
    readonly method: string;
    readonly path: string;
    readonly headers?: Readonly<Record<string, string>>;
    readonly body?: string;
  };
  /** Second request for differential oracles, or the other identity for state-diff. */
  readonly comparison?: {
    readonly method: string;
    readonly path: string;
    readonly headers?: Readonly<Record<string, string>>;
    readonly body?: string;
  };
  /** Threshold in ms for `timing`; ignored by other oracles. */
  readonly timingThresholdMs?: number;
}

export interface Oracle {
  readonly kind: OracleKind;
  /** Returns `inconclusive` rather than guessing when it cannot discriminate. */
  judge(probe: AttackProbe, observed: OracleObservations): OracleResult;
}

export interface OracleObservations {
  readonly baseline?: Transcript;
  readonly candidate?: Transcript;
  readonly secondActor?: Transcript;
  readonly callbackReceived?: { readonly correlationId: string; readonly at: string; readonly source: string };
  readonly elapsedMs?: number;
  readonly baselineElapsedMs?: number;
  readonly canaryValue?: string;
  readonly canaryObserved?: boolean;
}
