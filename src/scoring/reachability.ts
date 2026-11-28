/**
 * The reachability provider boundary.
 *
 * Reachability is a property of a code graph: does attacker-controlled input
 * reach the sink this finding names. The graph engine is a separate piece of
 * work, so scoring talks to this interface instead of to a graph. Today the
 * shipping provider is `UNKNOWN_REACHABILITY`, which reports `unknown` for every
 * finding — the honest answer while no graph has run, and the 0.5 factor it
 * produces keeps an unanalysed finding from reading as either safe or proved.
 *
 * The graph (`src/graph`) answers asynchronously, so a scan probes it once
 * before scoring and hands scoring `capturedReachability`
 * (`reachabilityCapture.ts`): a provider over answers already in hand. A
 * provider is synchronous on purpose — scoring runs over a finished finding set
 * and must not walk the repository mid-pass.
 */

import type { RiskState } from './factors.js';

export interface ReachabilityInput {
  tool: string;
  title: string;
  file?: string;
  line?: number;
  ruleId?: string;
  /** The scanner's rule name, when the finding carries it instead of a rule id. */
  rule?: string;
  cwe?: string;
}

export interface ReachabilityVerdict {
  state: RiskState;
  /** What established the state: a graph path, a proof, or why nothing is known. */
  evidence?: string;
}

export interface ReachabilityProvider {
  /** Short name, recorded on the factor's evidence so a reader knows who answered. */
  readonly name: string;
  resolve(input: ReachabilityInput): ReachabilityVerdict;
}

/** The only provider that ships today: no graph has analysed the finding. */
export const UNKNOWN_REACHABILITY: ReachabilityProvider = {
  name: 'none',
  resolve: () => ({
    state: 'unknown',
    evidence: 'no reachability provider is configured; the code graph has not analysed this finding',
  }),
};

/** Wraps a fixed verdict, for tests and for a provider that already knows. */
export function fixedReachability(verdict: ReachabilityVerdict): ReachabilityProvider {
  return { name: 'fixed', resolve: () => verdict };
}
