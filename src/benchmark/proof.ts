/**
 * Proof attempts over a suite's reachable findings.
 *
 * The plan's fourth step, and the only column in the report no competitor
 * prints: take every finding Arniko called `reachable`, hand it to the
 * verification harness, and count what came back in four buckets rather than
 * three.
 *
 * Three rules are the whole of it:
 *
 * - **An attempt is counted only if the harness ran.** `attempted` is the number
 *   of findings the verifier was asked about, and every one of them lands in
 *   `proven`, `refuted` or `inconclusive`. Nothing is dropped for being
 *   uninteresting.
 * - **`inconclusive` is never a pass.** A check that did not run proves nothing,
 *   and folding it into `proven` would turn "the harness could not start" into a
 *   claim about the code.
 * - **A capped attempt set says so.** A suite can have hundreds of reachable
 *   findings and each request-level attempt is one request — cheap, but not
 *   free, and the run takes a deterministic prefix and publishes `capped` beside
 *   the rate instead of extrapolating from it quietly.
 *
 * Two mechanisms are available and each attempt records which one produced it. A
 * finding in a Python web handler is attempted by *making the request* — the
 * target is started once per tree and the route the graph recorded is driven
 * with a payload. Everything else falls back to the function-level template,
 * which calls the enclosing function with a tainted argument. The split is
 * published because the two answer different questions and reach different code.
 */

import { CANARIES, CHANNEL_ORDER, canaryRefusal, proveByRequest, type RequestCwe } from '../verify/index.js';
import { verifyFinding, type Verdict } from '../verify/index.js';
import type { ProofCounts } from './suiteScore.js';

/** One finding the tracer called reachable, in the shape the verifier takes. */
export interface ProofCandidate {
  case: string;
  file: string;
  line: number | null;
  cwe: string | null;
  scanner: string;
  rule: string | null;
}

/** Which mechanism produced an attempt. */
export type ProofMechanism = 'function_call' | 'http_request';

export interface ProofOutcome extends ProofCounts {
  /** Reachable findings the suite produced, before any cap. */
  reachableFindings: number;
  /** True when the attempt set is a prefix of the reachable set. */
  capped: boolean;
  /** The same four counts, per mechanism. */
  mechanism: Record<ProofMechanism, ProofCounts>;
  /** Of the proven attempts, which input channel carried the payload. */
  channel: Record<string, number>;
  /** What the server did, once for the tree. */
  boot: { started: boolean; seconds: number; reason?: string } | null;
  /** How a payload is put in a request, so the numbers can be read without the code. */
  channelOrder: string[];
  /** Per verdict, how many, and the reason the first one of each gave. */
  verdicts: Array<{ verdict: Verdict; count: number; example: { case: string; file: string; line: number | null; cwe: string | null; reason: string; mechanism: ProofMechanism } }>;
  /** For every inconclusive attempt, the reason, grouped and counted. */
  inconclusiveReasons: Array<{ reason: string; count: number }>;
}

function buckets(): ProofCounts {
  return { attempted: 0, proven: 0, refuted: 0, inconclusive: 0 };
}

function count(into: ProofCounts, verdict: Verdict): void {
  into.attempted += 1;
  if (verdict === 'proven') into.proven += 1;
  else if (verdict === 'not-reproducible') into.refuted += 1;
  else into.inconclusive += 1;
}

/** Does this candidate go to the request driver, or to a function-level template? */
function requestCwe(candidate: ProofCandidate): RequestCwe | null {
  if (!candidate.file.endsWith('.py')) return null;
  const digits = /(\d+)/.exec(candidate.cwe ?? '')?.[1];
  if (!digits) return null;
  const cwe = `CWE-${digits}` as RequestCwe;
  if (!(cwe in CANARIES)) return null;
  if (canaryRefusal(cwe)) return null;
  return cwe;
}

/**
 * Attempts a proof for each candidate, in order, up to `limit`.
 *
 * The order is the candidates as given, which the caller sorts, so two runs over
 * the same suite attempt the same findings — a proof rate that depended on
 * scheduling would not be comparable to anything. Findings that share a tree
 * share one server: the request attempts for the whole prefix cost one boot.
 */
export async function attemptProofs(options: { root: string; candidates: ProofCandidate[]; limit: number; verifyLimit?: number }): Promise<ProofOutcome> {
  const limit = Math.max(0, options.limit);
  const chosen = options.candidates.slice(0, limit);
  const tally: Record<Verdict, { count: number; example: ProofOutcome['verdicts'][number]['example'] }> = {
    proven: { count: 0, example: { case: '', file: '', line: null, cwe: null, reason: '', mechanism: 'function_call' } },
    'not-reproducible': { count: 0, example: { case: '', file: '', line: null, cwe: null, reason: '', mechanism: 'function_call' } },
    inconclusive: { count: 0, example: { case: '', file: '', line: null, cwe: null, reason: '', mechanism: 'function_call' } },
  };
  const mechanism: Record<ProofMechanism, ProofCounts> = { function_call: buckets(), http_request: buckets() };
  const channel: Record<string, number> = {};
  const inconclusiveReasons = new Map<string, number>();
  let boot: ProofOutcome['boot'] = null;

  const record = (candidate: ProofCandidate, verdict: Verdict, reason: string, via: ProofMechanism, firedChannel?: string): void => {
    const bucket = tally[verdict];
    bucket.count += 1;
    if (bucket.count === 1) bucket.example = { ...candidate, reason, mechanism: via };
    count(mechanism[via], verdict);
    if (verdict === 'inconclusive') inconclusiveReasons.set(reason, (inconclusiveReasons.get(reason) ?? 0) + 1);
    if (verdict === 'proven' && firedChannel) channel[firedChannel] = (channel[firedChannel] ?? 0) + 1;
  };

  const requestable: ProofCandidate[] = [];
  const fallback: ProofCandidate[] = [];
  for (const candidate of chosen) {
    if (requestCwe(candidate) && candidate.line !== null) requestable.push(candidate);
    else fallback.push(candidate);
  }

  if (requestable.length > 0) {
    const keyOf = (candidate: ProofCandidate): string => `${candidate.file}:${candidate.line ?? 0}`;
    // Several rules can report the same sink. The request is the same request,
    // so it is made once and its verdict answers every finding at that line.
    const unique = new Map<string, ProofCandidate>();
    for (const candidate of requestable) if (!unique.has(keyOf(candidate))) unique.set(keyOf(candidate), candidate);
    const run = await proveByRequest({
      projectRoot: options.root,
      candidates: [...unique.entries()].map(([key, candidate]) => ({ case: candidate.case, file: candidate.file, line: candidate.line, cwe: candidate.cwe, key })),
    });
    boot = run.boot;
    // A finding the request driver could not target falls through to the
    // function-level template rather than being reported as unattempted: it is
    // still an attempt, and the template may reach it.
    for (const entry of run.attempts) {
      for (const candidate of requestable.filter((item) => keyOf(item) === entry.key)) {
        record(candidate, entry.verdict, entry.reason, 'http_request', entry.record.request?.witness?.channel);
      }
    }
    const done = new Set(run.attempts.map((entry) => entry.key));
    fallback.push(...requestable.filter((candidate) => !done.has(keyOf(candidate))));
  }

  for (const candidate of fallback) {
    if (candidate.line === null) {
      // A finding with no line is not something a template can drive; it is
      // still an attempt that produced nothing, so it is counted as such.
      record(candidate, 'inconclusive', 'the finding carries no line, so no sink can be located', 'function_call');
      continue;
    }
    let verdict: Verdict;
    let reason: string;
    try {
      const result = await verifyFinding({
        finding: {
          file: candidate.file,
          line: candidate.line,
          ...(candidate.cwe ? { cwe: candidate.cwe } : {}),
          scanner: candidate.scanner,
          ...(candidate.rule ? { rule: candidate.rule } : {}),
        },
        projectRoot: options.root,
      });
      verdict = result.verdict;
      reason = result.reason;
    } catch (error) {
      verdict = 'inconclusive';
      reason = `the verifier threw: ${error instanceof Error ? error.message : String(error)}`;
    }
    record(candidate, verdict, reason, 'function_call');
  }

  const total: ProofCounts = buckets();
  for (const verdict of ['proven', 'not-reproducible', 'inconclusive'] as const) {
    total.attempted += tally[verdict].count;
    if (verdict === 'proven') total.proven = tally.proven.count;
    else if (verdict === 'not-reproducible') total.refuted = tally['not-reproducible'].count;
    else total.inconclusive = tally.inconclusive.count;
  }

  return {
    attempted: total.attempted,
    proven: total.proven,
    refuted: total.refuted,
    inconclusive: total.inconclusive,
    reachableFindings: options.candidates.length,
    capped: options.candidates.length > chosen.length,
    mechanism,
    channel,
    boot,
    channelOrder: [...CHANNEL_ORDER],
    verdicts: (['proven', 'not-reproducible', 'inconclusive'] as const)
      .filter((verdict) => tally[verdict].count > 0)
      .map((verdict) => ({ verdict, count: tally[verdict].count, example: tally[verdict].example })),
    inconclusiveReasons: [...inconclusiveReasons.entries()]
      .map(([reason, count]) => ({ reason, count }))
      .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason)),
  };
}
