/**
 * Reachability from the code graph, captured once per scan.
 *
 * The graph answers asynchronously — it is `src/judge`'s `ReachabilityProvider`,
 * the same instance the contract layer asks, so a finding's risk and its
 * judgement state can never disagree about where it sits. Scoring is a
 * synchronous pass over a finished finding set, so this module is the bridge:
 * every distinct location is probed before scoring starts, the answers travel
 * with the scan record, and scoring reads them back without waiting.
 *
 * The four graph states become the reachability factor like this:
 *
 *   exploitable   a value path from an entry point to the sink was proven  → 1.0
 *   reachable     an entry point reaches the function holding the finding   → 0.8
 *   unreachable   the analysis walked the code and found no entry point     → 0.1
 *   unknown       the graph did not run, or could not decide                → 0.5
 *
 * The last line is the one that matters: a graph that was never opened, errored
 * or came back inconclusive is `unknown`, never `unreachable`. Absence of an
 * analysis is not evidence of unreachability.
 */

import type { ReachabilityResult } from '../judge/types.js';
import type { FindingState } from '../contract/types.js';
import { mapPool } from '../performance/parallel.js';
import type { RiskState } from './factors.js';
import type { ReachabilityInput, ReachabilityProvider } from './reachability.js';

/** One location's answer, in the shape a scan record stores it. */
export interface StoredReachability {
  state: RiskState;
  evidence?: string;
  /**
   * What the graph did, kept beside the factor the scan scored with. The factor
   * folds a missing analysis and a weakness class with no path into the same
   * `unknown`; a reader asking for a finding's state needs the difference,
   * because the contract answers `present` for the second and `unknown` for the
   * first. Absent on records written before this field existed.
   */
  status?: GraphAnswerStatus;
}

export type GraphAnswerStatus = ReachabilityResult['status'];

/** Every analysed question of one scan, keyed by `file:line:rule`. */
export type ReachabilitySnapshot = Record<string, StoredReachability>;

/** The query the graph answers, as `src/judge` poses it. */
export interface ReachabilityQuestion {
  findingId: string;
  scanner: string;
  rule: string | null;
  file: string | null;
  line: number | null;
  title: string;
}

/** The graph as this module needs it: one question, one answer. */
export interface ReachabilitySource {
  probe(query: ReachabilityQuestion): Promise<ReachabilityResult>;
}

/** A finding's position and weakness, as the capture needs them. */
export interface LocatedFinding {
  tool: string;
  title: string;
  file?: string;
  line?: number;
  rule?: string;
  ruleId?: string;
  cwe?: string;
}

/**
 * Where a finding sits and what it was flagged as, as one key.
 *
 * The rule is part of the key because it is part of the question: the graph
 * ranks the sinks it looks for by the weakness the finding names (it reads the
 * rule), so two findings on one line — a command injection and a SQL injection
 * at the same call — are two questions with potentially two answers. Keying on
 * the location alone would hand the second finding the first one's analysis, and
 * which one arrived first depends on the order the scanners finished in.
 *
 * `null` when the finding carries no file and line: there is nothing to locate,
 * and the graph is not asked about a place that was not named.
 */
export function reachabilityKey(file: string | undefined, line: number | undefined, rule?: string): string | null {
  if (typeof file !== 'string' || file.length === 0) return null;
  if (typeof line !== 'number' || !Number.isFinite(line)) return null;
  return `${file}:${line}:${rule ?? ''}`;
}

/** The graph's answer, as the reachability factor reads it. */
export function fromGraphAnswer(result: ReachabilityResult): StoredReachability {
  switch (result.status) {
    case 'analysed':
      if (!result.reachable) {
        return {
          state: 'unreachable',
          status: 'analysed',
          evidence: 'graph: no entry point reaches the function holding this finding',
        };
      }
      return {
        state: result.sinkConfirmed ? 'exploitable' : 'reachable',
        status: 'analysed',
        evidence: result.sinkConfirmed
          ? `graph: a value path from an entry point to the sink was proven${routeSuffix(result.path)}`
          : `graph: an entry point reaches the function holding this finding${routeSuffix(result.path)}`,
      };
    case 'not_modelled':
      // There is no path to walk for this class of weakness, so the factor stays
      // neutral rather than reading a missing path as an exclusion.
      return { state: 'unknown', status: 'not_modelled', evidence: `graph: not modelled, ${result.reason}` };
    case 'inconclusive':
      return { state: 'unknown', status: 'inconclusive', evidence: `graph: inconclusive, ${result.reason}` };
    case 'not_located':
      // No place to ask about, so the factor stays neutral: not analysed is a
      // statement about the analysis, and this is a statement about the finding.
      return { state: 'unknown', status: 'not_located', evidence: `graph: not applicable, ${result.reason}` };
    case 'unavailable':
      return { state: 'unknown', status: 'unavailable', evidence: `graph: not analysed, ${result.reason}` };
  }
}

/**
 * The state an API consumer reads for one finding, from what the scan recorded.
 *
 * This is the analysis's own verdict in the contract's vocabulary, and it is the
 * same answer `src/judge/resolver.ts` gives for the graph cases: a completed
 * analysis decides between `reachable` and `unreachable`, a place the graph could
 * not decide is `unknown`, a weakness class with no path to walk is `present`,
 * and a location that was never asked about is `present` because there is no code
 * path to claim or deny. `exploitable` is not reachable here: it requires
 * executable proof, which a scan record does not hold — a finding with proof is
 * `reachable` in this field and `exploitable` in the contract document.
 *
 * Returns `unknown` for a finding with a location and no recorded answer. That is
 * a scan whose graph never ran or never answered this place, and `present` there
 * would imply the analysis was never applicable when in fact it never happened.
 */
export function stateFromStoredReachability(
  answer: StoredReachability | undefined,
  options: { located: boolean; analysed: boolean }
): FindingState {
  // A finding with no place in the code was never a question, so nothing is
  // claimed about a code path. A located finding with no recorded answer is
  // `unknown` whether or not the graph ran: the answer this place needed was
  // never given, and `present` would say the analysis did not apply to it.
  if (!options.located) return 'present';
  if (!answer) return 'unknown';
  switch (answer.status) {
    case 'analysed':
      return answer.state === 'unreachable' ? 'unreachable' : 'reachable';
    case 'not_modelled':
    case 'not_located':
      return 'present';
    case 'inconclusive':
    case 'unavailable':
      return 'unknown';
    case undefined:
      // A record written before the status was kept. Its state is still the
      // analysis's answer, so it is read the same way, without the two cases the
      // status was added to separate.
      if (answer.state === 'unreachable') return 'unreachable';
      // `exploitable` needs executable proof, which a scan record does not
      // hold: a proven path reads as `reachable` in this field.
      if (answer.state === 'exploitable' || answer.state === 'reachable') return 'reachable';
      return 'unknown';
  }
}

/**
 * Probes every distinct location once and returns the answers.
 *
 * Findings that share a file and line share an answer, so each place is asked
 * about once. A probe that throws becomes `unknown` with the error as its
 * evidence: a broken analysis must not read as "nothing reaches this".
 */
export async function captureReachability(
  provider: ReachabilitySource,
  findings: readonly LocatedFinding[],
  options: { concurrency?: number } = {}
): Promise<ReachabilitySnapshot> {
  const questions = new Map<string, { findingId: string; query: ReachabilityQuestion }>();
  for (const finding of findings) {
    const file = finding.file;
    const line = finding.line;
    const rule = finding.ruleId ?? finding.rule;
    const key = reachabilityKey(file, line, rule);
    if (!key || questions.has(key) || file === undefined || line === undefined) continue;
    questions.set(key, {
      findingId: key,
      query: { findingId: key, scanner: finding.tool, rule: rule ?? null, file, line, title: finding.title },
    });
  }

  const snapshot: ReachabilitySnapshot = {};
  const pending = [...questions.entries()];

  // The pool is bounded and the snapshot is keyed, so the answer does not
  // depend on which probe finished first. Eight stays the default here: a probe
  // waits on the graph more than it computes, so more in flight than cores can
  // pay off, unlike the CPU-bound file work the pool's own default is sized for.
  await mapPool(
    pending,
    async ([key, { query }]) => {
      try {
        snapshot[key] = fromGraphAnswer(await provider.probe(query));
      } catch (error) {
        snapshot[key] = {
          state: 'unknown',
          evidence: `graph: the analysis failed, ${error instanceof Error ? error.message : String(error)}`,
        };
      }
    },
    { concurrency: options.concurrency ?? 8 }
  );
  return snapshot;
}

/**
 * A provider over a captured snapshot, for the synchronous scoring pass.
 *
 * A location the capture never saw is `unknown`. That happens when a finding was
 * added after the capture ran, and it is the only honest answer: this scan did
 * not analyse it.
 */
export function capturedReachability(snapshot: ReachabilitySnapshot | undefined): ReachabilityProvider {
  return {
    name: 'graph',
    resolve(input: ReachabilityInput) {
      const key = reachabilityKey(input.file, input.line, input.ruleId ?? input.rule);
      const answer = key ? snapshot?.[key] : undefined;
      if (!answer) {
        return {
          state: 'unknown',
          evidence: 'graph: this location was not analysed by the scan that reported it',
        };
      }
      return { state: answer.state, ...(answer.evidence ? { evidence: answer.evidence } : {}) };
    },
  };
}

const GRAPH_ANSWERS: readonly GraphAnswerStatus[] = [
  'analysed',
  'not_modelled',
  'inconclusive',
  'not_located',
  'unavailable',
];

const STATES: readonly RiskState[] = [
  'exploitable',
  'reachable',
  'present',
  'unreachable',
  'not_applicable',
  'unknown',
];

/**
 * A stored snapshot back in the shape scoring reads, or `undefined` when the
 * record has none. Anything malformed inside it is dropped rather than trusted:
 * a factor that decides a P-level has to come from a state this build knows.
 */
export function parseReachabilitySnapshot(value: unknown): ReachabilitySnapshot | undefined {
  if (!value || typeof value !== 'object') return undefined;
  const snapshot: ReachabilitySnapshot = {};
  let entries = 0;
  for (const [key, raw] of Object.entries(value as Record<string, unknown>)) {
    if (!raw || typeof raw !== 'object') continue;
    const record = raw as Record<string, unknown>;
    const state = record['state'];
    if (typeof state !== 'string' || !STATES.includes(state as RiskState)) continue;
    const evidence = typeof record['evidence'] === 'string' ? record['evidence'] : undefined;
    const status = GRAPH_ANSWERS.includes(record['status'] as GraphAnswerStatus)
      ? (record['status'] as GraphAnswerStatus)
      : undefined;
    snapshot[key] = {
      state: state as RiskState,
      ...(evidence ? { evidence } : {}),
      ...(status ? { status } : {}),
    };
    entries += 1;
  }
  return entries > 0 ? snapshot : undefined;
}

/** `; path: a (f:1) → b (f:9)`, or nothing when the analysis found no route. */
function routeSuffix(path: readonly { qualifiedName: string; file: string; line: number }[]): string {
  if (path.length === 0) return '';
  return `; path: ${path.map((hop) => `${hop.qualifiedName} (${hop.file}:${hop.line})`).join(' → ')}`;
}
