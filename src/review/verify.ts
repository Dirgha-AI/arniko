/**
 * The verifier session: every candidate gets a decision and a sentence.
 *
 * There are three decisions and no fourth. `confirm` means the citation was
 * found and the candidate stands as a candidate; `refute` means the citation was
 * checked and is not what the producer said; `unknown` means it could not be
 * checked, and the reason names what was missing. A candidate is never dropped
 * quietly: a refuted one is in the receipt's `refuted` list, and an unknown one
 * is a finding whose state is `unknown`.
 *
 * The verifier asks the graph once per candidate, here, and records the answer
 * with the decision. That is why `outcome.ts` can require a path rather than
 * re-asking a provider that may have moved since.
 */

import type { ReachabilityProvider, ReachabilityQuery, ReachabilityResult } from '../judge/types.js';
import { checkQuote } from './evidence.js';
import type { Candidate, GraphAnswer, QuoteEvidence, VerifierRecord } from './types.js';
import type { Snapshot } from './snapshot.js';

function fromProbe(
  probe: { id: string; version: string },
  result: ReachabilityResult,
): GraphAnswer {
  const base = { provider: probe.id, version: probe.version };
  if (result.status === 'analysed') {
    return {
      ...base,
      status: 'analysed',
      analysisId: result.analysisId,
      reachable: result.reachable,
      sinkConfirmed: result.sinkConfirmed,
      path: result.path.map((hop) => ({ ...hop })),
      reason: null,
    };
  }
  if (result.status === 'inconclusive') {
    return {
      ...base,
      status: 'inconclusive',
      analysisId: result.analysisId,
      reachable: false,
      sinkConfirmed: false,
      path: [],
      reason: result.reason,
    };
  }
  if (result.status === 'unavailable') {
    return {
      ...base,
      status: 'unavailable',
      analysisId: null,
      reachable: false,
      sinkConfirmed: false,
      path: [],
      reason: result.reason,
    };
  }
  if (result.status === 'not_modelled') {
    return {
      ...base,
      status: 'not_modelled',
      analysisId: result.analysisId,
      reachable: false,
      sinkConfirmed: false,
      path: [],
      reason: result.reason,
    };
  }
  return {
    ...base,
    status: 'not_located',
    analysisId: null,
    reachable: false,
    sinkConfirmed: false,
    path: [],
    reason: result.reason,
  };
}

/**
 * Ask the graph about one candidate.
 *
 * A probe that throws is `unavailable` with the thrown message. It is not a
 * reason to fail the review: a graph that did not run leaves a candidate at
 * `present`, which is the same posture `src/judge` takes.
 */
export async function askGraph(
  probe: ReachabilityProvider | null,
  candidate: Candidate,
): Promise<GraphAnswer | null> {
  if (!probe) return null;
  try {
    const query: ReachabilityQuery = {
      findingId: candidate.id,
      scanner: candidate.origin,
      rule: candidate.cwe,
      file: candidate.file,
      line: candidate.line,
      title: candidate.title,
    };
    const result = await probe.probe(query);
    return fromProbe(probe, result);
  } catch (error) {
    return {
      provider: probe.id,
      version: probe.version,
      status: 'unavailable',
      analysisId: null,
      reachable: false,
      sinkConfirmed: false,
      path: [],
      reason: `the graph probe threw: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

function confirmReason(candidate: Candidate, quote: QuoteEvidence, graph: GraphAnswer | null): string {
  const cited = `${candidate.file}:${candidate.line}`;
  const found = quote.match === 'exact' ? 'verbatim' : 'once indentation is ignored';
  if (!graph) return `the quote is ${found} at ${cited}; no reachability claim is made`;
  if (graph.status !== 'analysed') {
    return `the quote is ${found} at ${cited}; the graph answered ${graph.status}${
      graph.reason ? ` (${graph.reason})` : ''
    }, so no path is claimed`;
  }
  if (graph.reachable && graph.path.length > 0) {
    return `the quote is ${found} at ${cited}; the graph recorded a path of ${graph.path.length} hop(s) from an entry point`;
  }
  return `the quote is ${found} at ${cited}; the graph recorded no path, so the candidate stays present`;
}

/** One candidate, one record. The quote is checked first: a claim with no source is over. */
export async function verifyCandidate(
  snapshot: Snapshot,
  candidate: Candidate,
  graph: GraphAnswer | null,
): Promise<VerifierRecord> {
  const quote = await checkQuote(snapshot, {
    file: candidate.file,
    line: candidate.line,
    quote: candidate.quote,
  });

  if (quote.status === 'refuted') {
    return {
      candidateId: candidate.id,
      decision: 'refute',
      reason: quote.reason,
      quote,
      graph,
    };
  }
  if (quote.status === 'unknown') {
    return {
      candidateId: candidate.id,
      decision: 'unknown',
      reason: quote.reason,
      quote,
      graph,
    };
  }
  return {
    candidateId: candidate.id,
    decision: 'confirm',
    reason: confirmReason(candidate, quote, graph),
    quote,
    graph,
  };
}

export interface VerifierSessionInput {
  snapshot: Snapshot;
  candidates: readonly Candidate[];
  /** The graph's answer, already asked once per candidate. */
  graphFor: (candidate: Candidate) => GraphAnswer | null;
}

/**
 * Run every candidate through the verifier in a stable order.
 *
 * A session is a plain async function rather than an object with a lifecycle:
 * there is no model and no budget here, so there is nothing to start or close.
 */
export async function runVerifierSession(input: VerifierSessionInput): Promise<VerifierRecord[]> {
  const records: VerifierRecord[] = [];
  for (const candidate of input.candidates) {
    records.push(await verifyCandidate(input.snapshot, candidate, input.graphFor(candidate)));
  }
  return records;
}
