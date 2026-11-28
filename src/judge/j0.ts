/**
 * J0 — the deterministic judge.
 *
 * It answers one question: does attacker-controlled input reach the sink this
 * finding names? The answer comes from the code graph through a
 * `ReachabilityProvider`, so it can be re-run and inspected, and so it holds a
 * veto: an analysis that completed and found no path makes the finding
 * `unreachable` whatever any model says.
 *
 * What it may not do is claim an absence it did not establish. A provider that
 * did not run yields "a scanner reported this, reachability undetermined"
 * (`present`); a provider that ran and could not decide yields `unknown` with
 * the reason. `unreachable` is only ever produced from a completed analysis.
 */

import { digest } from '../contract/canonical.js';
import type { Citation, FindingPath } from '../contract/types.js';
import type { Judge, JudgeInput, JudgeVerdict, ReachabilityProvider } from './types.js';

export const J0_ID = 'J0';

/** The question J0 answers, hashed once so every verdict can point at it. */
export const J0_PROMPT_HASH = digest({
  judge: J0_ID,
  question:
    'Does attacker-controlled input reach the sink named by this finding, and is the last hop the sink itself?',
  answers: ['reachable_and_confirmed', 'reachable_unconfirmed', 'no_path', 'inconclusive', 'not_analysed'],
});

/** Turns a provider's answer into J0's verdict. Pure, so it is testable alone. */
export function j0Verdict(probe: Awaited<ReturnType<ReachabilityProvider['probe']>>): JudgeVerdict {
  switch (probe.status) {
    case 'unavailable':
      if (probe.attempted) {
        // The analysis ran and failed. That is not "the scanner reported it and
        // reachability was not determined" — it is a broken analysis, and a
        // broken analysis must not read as a completed one.
        return {
          verdict: 'unknown',
          confidence: 'low',
          evidence: [{ kind: 'unanalysed', ref: `graph_failed:${probe.reason}` }],
        };
      }
      return {
        verdict: 'present',
        confidence: 'low',
        evidence: [{ kind: 'unanalysed', ref: `graph_unavailable:${probe.reason}` }],
      };
    case 'inconclusive':
      return {
        verdict: 'unknown',
        confidence: 'low',
        evidence: [
          { kind: 'graph_analysis', ref: probe.analysisId },
          { kind: 'unanalysed', ref: `inconclusive:${probe.reason}` },
        ],
      };
    case 'not_located':
      // No code location, so no code path claim is made or implied. The state is
      // `present` and the support names why: the vulnerable thing is present in
      // the manifest, and reachability was never the question.
      return {
        verdict: 'present',
        confidence: 'low',
        evidence: [{ kind: 'presence_without_location', ref: probe.reason }],
      };
    case 'not_modelled':
      // Nothing about reachability is claimed: the analysis has no sink kind for
      // this weakness. The finding stands on the scanner's word.
      return {
        verdict: 'present',
        confidence: 'low',
        evidence: [
          { kind: 'graph_analysis', ref: probe.analysisId },
          { kind: 'unanalysed', ref: `not_modelled:${probe.reason}` },
        ],
      };
    case 'analysed': {
      const analysis: Citation = { kind: 'graph_analysis', ref: probe.analysisId };
      if (!probe.reachable) {
        return { verdict: 'unreachable', confidence: 'high', evidence: [analysis] };
      }
      const hops: Citation[] = probe.path.map((hop) => ({
        kind: 'file_line',
        ref: `${hop.file}:${hop.line}`,
      }));
      return {
        verdict: probe.sinkConfirmed ? 'reachable' : 'present',
        confidence: probe.sinkConfirmed ? 'medium' : 'low',
        evidence: [analysis, ...hops],
      };
    }
  }
}

/** The path a completed analysis recorded, in contract form. */
export function j0Path(probe: Awaited<ReturnType<ReachabilityProvider['probe']>>): FindingPath | null {
  if (probe.status !== 'analysed' || !probe.reachable || !probe.sinkConfirmed) return null;
  const hops = probe.path.map((hop) => ({ ...hop }));
  return {
    hops,
    sinkConfirmed: true,
    inferredEdges: hops.filter((hop) => hop.inference === 'inferred').length,
  };
}

/** How many hops of a real route depend on a binder's proposal. */
export function inferredHops(probe: Awaited<ReturnType<ReachabilityProvider['probe']>>): number {
  return probe.status === 'analysed' ? probe.path.filter((hop) => hop.inference === 'inferred').length : 0;
}

/** J0 as a `Judge`, for callers that only want the interface. */
export class DeterministicJudge implements Judge {
  readonly id = J0_ID;
  readonly kind = 'deterministic' as const;
  readonly promptHash = J0_PROMPT_HASH;
  readonly version: string;
  readonly providerId: string;

  constructor(private readonly provider: ReachabilityProvider) {
    this.version = provider.version;
    this.providerId = provider.id;
  }

  async judge(input: JudgeInput): Promise<JudgeVerdict> {
    return j0Verdict(
      await this.provider.probe({
        findingId: input.findingId,
        scanner: input.scanner,
        rule: input.rule,
        file: input.location?.file ?? null,
        line: input.location?.line ?? null,
        title: input.title,
      }),
    );
  }
}
