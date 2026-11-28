/**
 * Resolution: how votes become one verdict.
 *
 * The four rules from the contract, in the order they fire:
 *
 * 1. J0 vetoes. An analysis that completed and found no path makes the finding
 *    `unreachable`, and no model vote overrides a graph run. A scanner that
 *    reports an `unanalysed` reason is decided after this rule and before the
 *    `present` default, so an admission of not-checking never overrides an
 *    analysis that ran.
 * 2. `exploitable` requires executable proof. A model consensus never grants
 *    it, and a judge that claims it without proof is discarded.
 * 3. Disagreement lowers, never raises. When the model layer settles below what
 *    the evidence supports, the lower verdict is what the layer reports.
 * 4. A tie is `unknown`, with the disagreement recorded, not a coin flip.
 *
 * Two things this file deliberately does *not* do:
 *
 * - A model vote never moves `state`. Rules 3 and 4 govern the model layer's
 *   recorded verdict (`judgement.model`), because letting a vote move `state`
 *   would mean a verdict depends on which model ran — the one thing this
 *   contract exists to prevent. `docs/contract.md` records that reading and
 *   what it costs.
 * - A judge that cites nothing is dropped, not down-weighted. A verdict without
 *   evidence is not a weaker opinion; it is not an opinion.
 */

import { digest } from '../contract/canonical.js';
import type {
  Citation,
  Confidence,
  FindingPath,
  FindingState,
  JudgeRecord,
  Judgement,
  JudgementRule,
  ModelOpinion,
} from '../contract/types.js';
import { J0_ID, J0_PROMPT_HASH, inferredHops, j0Path, j0Verdict } from './j0.js';
import type { JudgeInput, JudgeVerdict, ReachabilityProvider } from './types.js';

/**
 * How assertive each state is. Used only to compare a model vote with the
 * deterministic verdict: a vote above it is capped, below it lowers, equal
 * agrees. `unreachable` and `not_applicable` rank lowest because both claim
 * absence rather than presence.
 */
const ASSERTIVENESS: Record<FindingState, number> = {
  exploitable: 5,
  reachable: 4,
  present: 3,
  unknown: 2,
  unreachable: 1,
  not_applicable: 1,
};

/** One model judge's turn. `verdict` is null when the judge failed. */
export interface ModelRun {
  readonly judge: { readonly id: string; readonly version: string; readonly promptHash: string };
  readonly verdict: JudgeVerdict | null;
  /** What went wrong, when `verdict` is null. */
  readonly failure?: string;
}

export interface Resolution {
  readonly judgement: Judgement;
  /** The evidence the state requires, written onto the finding. */
  readonly support: Citation;
  /** The recorded path, when the analysis found one. */
  readonly path: FindingPath | null;
}

type Probe = Awaited<ReturnType<ReachabilityProvider['probe']>>;

interface DeterministicVerdict {
  state: FindingState;
  confidence: Confidence;
  rule: JudgementRule;
  evidence: Citation[];
  support: Citation;
}

/**
 * Rules 1 and 2, plus the cases in between: what the evidence supports before
 * any model is consulted.
 */
export function deterministicVerdict(input: JudgeInput, probe: Probe): DeterministicVerdict {
  if (input.proof) {
    return {
      state: 'exploitable',
      confidence: 'high',
      rule: 'executable_proof',
      evidence: [input.proof],
      support: input.proof,
    };
  }

  if (input.exclusion) {
    return {
      state: 'not_applicable',
      confidence: 'high',
      rule: 'exclusion_rule',
      evidence: [input.exclusion],
      support: input.exclusion,
    };
  }

  if (probe.status === 'analysed' && !probe.reachable) {
    const analysis: Citation = { kind: 'graph_analysis', ref: probe.analysisId };
    return {
      state: 'unreachable',
      confidence: 'high',
      rule: 'j0_veto',
      evidence: [analysis],
      support: analysis,
    };
  }

  if (probe.status === 'analysed' && probe.reachable && probe.sinkConfirmed) {
    const analysis: Citation = { kind: 'graph_analysis', ref: probe.analysisId };
    const hops: Citation[] = probe.path.map((hop) => ({ kind: 'file_line', ref: `${hop.file}:${hop.line}` }));
    // A route that leans on a proposed edge is still a route, because the graph
    // walked it — but it is a route with an assertion in it, so the confidence
    // says so and the rule names it. Only executable proof may be called
    // exploitable; this branch cannot reach that state.
    const inferred = inferredHops(probe);
    return {
      state: 'reachable',
      confidence: inferred > 0 ? 'low' : 'medium',
      rule: inferred > 0 ? 'graph_reachable_inferred' : 'graph_reachable',
      evidence: [analysis, ...hops],
      support: { kind: 'graph_path', ref: probe.analysisId },
    };
  }

  if (probe.status === 'inconclusive') {
    const analysis: Citation = { kind: 'graph_analysis', ref: probe.analysisId };
    return {
      state: 'unknown',
      confidence: 'low',
      rule: 'unanalysed',
      evidence: [analysis, { kind: 'unanalysed', ref: `inconclusive:${probe.reason}` }],
      support: { kind: 'unanalysed', ref: `inconclusive:${probe.reason}` },
    };
  }

  if (probe.status === 'unavailable' && probe.attempted) {
    // The graph was asked for and could not answer. No reachability state is
    // derivable from it, so the finding is `unknown` with the failure named —
    // the alternative, `present`, is a complete-looking answer to a question
    // that was never answered.
    const failure: Citation = { kind: 'unanalysed', ref: `graph_failed:${probe.reason}` };
    return {
      state: 'unknown',
      confidence: 'low',
      rule: 'unanalysed',
      evidence: [failure],
      support: failure,
    };
  }

  // A scanner that knows it could not check something says so, and that is the
  // verdict. It sits after rule 1 deliberately: an analysis that ran — whether it
  // found no path or failed to run at all — asked the question the scanner could
  // not, so its answer stands. Only when no analysis was asked for does the
  // scanner's own admission decide. It comes before `not_located` for the same
  // reason: a finding with no code location is `present` because there is no code
  // path to ask about, and a scanner that admits it did not read the input has not
  // earned even that.
  if (input.unanalysed) {
    return {
      state: 'unknown',
      confidence: 'low',
      rule: 'unanalysed',
      evidence: [input.unanalysed],
      support: input.unanalysed,
    };
  }

  if (probe.status === 'not_located') {
    // No place in the code to ask about, so no code-path claim is made or
    // implied. The support says that instead of leaving a reader to infer it from
    // a silence, which is what `unknown` used to do.
    return {
      state: 'present',
      confidence: 'low',
      rule: 'scanner_reported',
      evidence: [{ kind: 'presence_without_location', ref: probe.reason }],
      support: { kind: 'presence_without_location', ref: probe.reason },
    };
  }

  if (probe.status === 'not_modelled') {
    // The finding is real and reachability does not apply to it: there is no
    // call path to a hard-coded credential. `present` says exactly that, and the
    // graph's sentence travels beside the scanner's so a reader can see why no
    // path was analysed.
    return {
      state: 'present',
      confidence: 'low',
      rule: 'scanner_reported',
      evidence: [
        { kind: 'scanner_output', ref: input.scanner },
        { kind: 'graph_analysis', ref: probe.analysisId },
        { kind: 'unanalysed', ref: `not_modelled:${probe.reason}` },
      ],
      support: { kind: 'scanner_output', ref: input.scanner },
    };
  }

  // Analysed with an unconfirmed sink, or not analysed at all: the scanner saw
  // something and reachability is not determined. That is `present`, and it is
  // not a claim that the finding is harmless.
  const evidence: Citation[] = [{ kind: 'scanner_output', ref: input.scanner }];
  if (probe.status === 'analysed') {
    evidence.unshift({ kind: 'graph_analysis', ref: probe.analysisId });
  }
  return {
    state: 'present',
    confidence: 'low',
    rule: 'scanner_reported',
    evidence,
    support: { kind: 'scanner_output', ref: input.scanner },
  };
}

/** J0's record for one finding. */
function j0Record(probe: Probe, engineVersion: string): JudgeRecord {
  const verdict = j0Verdict(probe);
  return {
    id: J0_ID,
    kind: 'deterministic',
    version: engineVersion,
    promptHash: J0_PROMPT_HASH,
    responseHash: digest(verdict),
    verdict: verdict.verdict,
    confidence: verdict.confidence,
    evidence: verdict.evidence,
    discarded: false,
    discardedReason: null,
  };
}

/** Model judge runs as records, with rule 2's discards applied. */
function modelRecords(input: JudgeInput, runs: ModelRun[]): JudgeRecord[] {
  return [...runs]
    .sort((a, b) => (a.judge.id < b.judge.id ? -1 : a.judge.id > b.judge.id ? 1 : 0))
    .map((run): JudgeRecord => {
      const verdict: JudgeVerdict = run.verdict ?? {
        verdict: 'unknown',
        confidence: 'low',
        evidence: [],
      };
      const discardedReason: JudgeRecord['discardedReason'] = run.verdict
        ? verdict.verdict === 'exploitable' && !input.proof
          ? 'exploitable_without_proof'
          : verdict.evidence.length === 0
            ? 'no_citation'
            : null
        : 'judge_failed';
      return {
        id: run.judge.id,
        kind: 'model',
        version: run.judge.version,
        promptHash: run.judge.promptHash,
        responseHash: digest(run.verdict ?? { error: run.failure ?? 'judge failed' }),
        verdict: verdict.verdict,
        confidence: verdict.confidence,
        evidence: verdict.evidence,
        discarded: discardedReason !== null,
        discardedReason,
      };
    });
}

/**
 * Rules 3 and 4 over the votes that survived rule 2.
 *
 * `lowered` and `capped` are the two directions of disagreement: a plurality
 * below the deterministic verdict is taken as the layer's answer (rule 3), and
 * one above it is capped at what the evidence supports (rule 2). A split with
 * no plurality is `unknown` (rule 4), never a coin flip.
 */
export function resolveModelLayer(records: JudgeRecord[], state: FindingState): ModelOpinion {
  const votes = records.filter((record) => !record.discarded);
  if (votes.length === 0) return { agreement: 'none', verdict: null, dissent: [] };

  const counts = new Map<FindingState, number>();
  for (const vote of votes) counts.set(vote.verdict, (counts.get(vote.verdict) ?? 0) + 1);

  const highest = Math.max(...counts.values());
  const leaders = [...counts.entries()].filter(([, count]) => count === highest).map(([verdict]) => verdict);
  // Dissent is measured against the verdict the layer publishes, not against the
  // plurality that lost its edge in resolution: a capped layer publishes the
  // deterministic verdict, so the judges that wanted to go higher are the ones
  // dissenting from it.
  const dissent = (published: FindingState) =>
    votes.filter((vote) => vote.verdict !== published).map((vote) => vote.id).sort();

  if (leaders.length > 1) {
    return {
      agreement: 'tie',
      verdict: 'unknown',
      dissent: dissent('unknown'),
    };
  }

  const winner = leaders[0] as FindingState;
  if (ASSERTIVENESS[winner] > ASSERTIVENESS[state]) {
    return { agreement: 'capped', verdict: state, dissent: dissent(state) };
  }
  if (winner === state) {
    const agreement = votes.length === counts.get(winner) ? 'unanimous' : 'majority';
    return { agreement, verdict: winner, dissent: dissent(winner) };
  }
  return { agreement: 'lowered', verdict: winner, dissent: dissent(winner) };
}

/** The whole resolution for one finding. */
export function resolveJudgement(
  input: JudgeInput,
  probe: Probe,
  models: ModelRun[],
  options: { j0Version?: string } = {},
): Resolution {
  const deterministic = deterministicVerdict(input, probe);
  const records = [j0Record(probe, options.j0Version ?? '0'), ...modelRecords(input, models)];
  const model = resolveModelLayer(records.slice(1), deterministic.state);

  const dissenters = records.filter((record) => record.verdict !== deterministic.state);
  const firstDissenter = dissenters[0];
  let disagreement: Judgement['disagreement'] = null;
  if (firstDissenter) {
    disagreement = {
      verdict:
        model.verdict !== null && model.verdict !== deterministic.state ? model.verdict : firstDissenter.verdict,
      judges: dissenters.map((record) => record.id).sort(),
    };
  }

  return {
    judgement: {
      verdict: deterministic.state,
      confidence: deterministic.confidence,
      rule: deterministic.rule,
      evidence: deterministic.evidence,
      model,
      disagreement,
      judges: records,
    },
    support: deterministic.support,
    path: j0Path(probe),
  };
}
