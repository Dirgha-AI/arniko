/**
 * Differential collector: sends the baseline and the candidate in order and
 * hands back both outcomes without turning a failed send into a fake response.
 *
 * The differential oracle in `./differential.ts` is pure: it judges the two
 * transcripts it is handed. This module is the seam that makes the two requests
 * under the caller's scope predicate and options, baseline first and candidate
 * second, strictly sequentially so the candidate cannot race the control.
 *
 * A send that was denied by scope or failed in transport stays a `CollectionOutcome`
 * with no transcript. `differentialObservations` omits an absent transcript arm
 * rather than inventing one, so the oracle returns `inconclusive` instead of a
 * verdict built on a request that never produced a response.
 */

import type {
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  DifferentialCollector,
  DifferentialPair,
  HttpCollector,
} from './observation.js';
import type { OracleObservations, Transcript } from './types.js';

/**
 * Canonical form of a collection URL used to decide whether two requests are
 * the same request: lowercase host, default port omitted, trailing `?` stripped.
 * The path, query and non-default port are preserved.
 */
export function normaliseCollectionUrl(url: string): string {
  let normalised: string;
  try {
    const parsed = new URL(url);
    // WHATWG URL serialisation already lowercases scheme/host and drops the
    // default port for the scheme (443 for https, 80 for http).
    normalised = parsed.href;
  } catch {
    // Not a parseable URL: leave it comparable by its trimmed spelling rather
    // than throwing in a sameness check.
    return url.trim();
  }
  return normalised.endsWith('?') ? normalised.slice(0, -1) : normalised;
}

function normalisedHeaders(headers: Readonly<Record<string, string>> | undefined): string {
  const byName = new Map<string, string>();
  for (const [name, value] of Object.entries(headers ?? {})) {
    byName.set(name.toLowerCase(), value.trim());
  }
  return JSON.stringify(
    [...byName.entries()].sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
  );
}

/**
 * Whether two collection requests carry the same method, URL, headers and body.
 * URL comparison uses `normaliseCollectionUrl`; header names compare
 * case-insensitively and independent of insertion order.
 */
export function isSameCollectionRequest(left: CollectionRequest, right: CollectionRequest): boolean {
  if (left.method.trim().toUpperCase() !== right.method.trim().toUpperCase()) return false;
  if (normaliseCollectionUrl(left.url) !== normaliseCollectionUrl(right.url)) return false;
  if (normalisedHeaders(left.headers) !== normalisedHeaders(right.headers)) return false;
  return (left.body ?? '') === (right.body ?? '');
}

function failedOutcome(request: CollectionRequest, error: unknown): CollectionOutcome {
  const message = error instanceof Error ? error.message : String(error);
  return {
    request,
    // Fail closed when the executor throws before returning a scope verdict.
    // A deny verdict cannot be used to build evidence, and the outcome has no
    // transcript, so this stays a missing observation rather than a proof.
    verdict: {
      decision: 'deny',
      reason: 'mandate-unverified',
      detail: `the HTTP collector threw before returning a scope verdict (fail-closed sentinel): ${message}`,
    },
    error: `collector threw: ${message}`,
  };
}

async function sendOutcome(
  collector: HttpCollector,
  request: CollectionRequest,
  options: CollectorOptions,
): Promise<CollectionOutcome> {
  try {
    return await collector.send(request, options);
  } catch (error) {
    return failedOutcome(request, error);
  }
}

/**
 * Build a differential collector over an `HttpCollector`. The baseline is sent
 * to completion first, then the candidate; both receive the exact same options
 * object so each passes through the collector's `inScope` check. A failure in
 * either arm is returned as that arm's outcome and never thrown out of
 * `compare`.
 */
export function createDifferentialCollector(collector: HttpCollector): DifferentialCollector {
  return {
    async compare(
      baseline: CollectionRequest,
      candidate: CollectionRequest,
      options: CollectorOptions,
    ): Promise<DifferentialPair> {
      // Strictly sequential: await the baseline outcome before starting the
      // candidate, so the candidate cannot race or interleave with the control.
      const baselineOutcome = await sendOutcome(collector, baseline, options);
      const candidateOutcome = await sendOutcome(collector, candidate, options);
      return { baseline: baselineOutcome, candidate: candidateOutcome };
    },
  };
}

export interface CaptureDifferentialOptions extends CollectorOptions {
  /** The HTTP executor the differential collector drives. */
  readonly collector: HttpCollector;
}

/**
 * Convenience wrapper: build the differential collector from the HTTP collector
 * carried in `options` and compare `baseline` then `candidate`.
 */
export function captureDifferential(
  baseline: CollectionRequest,
  candidate: CollectionRequest,
  options: CaptureDifferentialOptions,
): Promise<DifferentialPair> {
  return createDifferentialCollector(options.collector).compare(baseline, candidate, options);
}

/**
 * The observations shape `DifferentialOracle.judge` expects. An absent
 * transcript omits its arm entirely, so a missing baseline becomes
 * `inconclusive/baseline-missing` and a missing candidate becomes
 * `inconclusive/step-errored` instead of a false verdict.
 */
export function differentialObservations(pair: DifferentialPair): OracleObservations {
  const observed: { baseline?: Transcript; candidate?: Transcript } = {};
  if (pair.baseline.transcript !== undefined) observed.baseline = pair.baseline.transcript;
  if (pair.candidate.transcript !== undefined) observed.candidate = pair.candidate.transcript;
  return observed;
}
