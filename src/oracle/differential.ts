/**
 * Differential oracle: the same request against two known-different states.
 *
 * It judges whether the candidate response differs from the baseline in a way
 * that indicates the injected behaviour, rather than by noise. A byte
 * difference is never enough: servers embed the date, a request id and an
 * ETag in every response, so two responses to the same request differ in
 * bytes almost always. What discriminates is a structural difference —
 * the status class, or the set of response fields — after the volatile
 * fields have been normalised away.
 *
 * The verdicts follow the contract in `types.ts` (decision 0035):
 *
 * - A candidate status of 401, 403, 404 or 429 is `not-proved` whatever the
 *   probe declares: a refusal is never proof that the attack succeeded.
 * - `proved` requires the declared difference to hold. `structural` (the
 *   default) needs a structural difference; `content` needs both responses to
 *   be 2xx and the body digest to differ or a structural difference; `contains`
 *   needs the candidate body text to contain `expectedLiteral` where the
 *   baseline does not.
 * - `not-proved`: the comparison was performed, the declared difference did
 *   not hold, and the candidate matches the baseline after normalisation.
 * - `inconclusive`: the comparison could not discriminate. `baseline-missing`
 *   when no baseline was observed, `step-errored` when the candidate produced
 *   no transcript (or a `contains` probe declared no literal), and
 *   `no-discriminating-difference` when the responses differ only at byte
 *   level with no declared difference, when `content` is asked of a non-2xx
 *   response, or when a digest-only transcript cannot answer `contains`. A
 *   transcript carries a body digest and not the body, so a body-only
 *   difference cannot be normalised: the bytes may hold nothing but a
 *   timestamp. That is `unknown`, never a negative, and never a proof.
 *
 * This oracle never returns `not-proved` for a comparison it could not
 * perform. Evidence is built with the repository's canonical digest helper,
 * so `transcriptDigest` is reproducible by a reviewer.
 */

import { digest } from '../contract/canonical.js';
import type { ScopeVerdict } from '../scope/types.js';
import type {
  AttackProbe,
  DynamicEvidence,
  Oracle,
  OracleObservations,
  OracleResult,
  Transcript,
} from './types.js';

/**
 * Observations plus the scope verdicts the harness collected, when it can
 * supply them. The frozen contract carries no verdict channel, so a caller
 * using plain `OracleObservations` gets an empty verdict list in the
 * evidence rather than invented ones.
 */
export interface DifferentialObservations extends OracleObservations {
  readonly scopeVerdicts?: readonly ScopeVerdict[];
}

export interface DifferentialOracleOptions {
  /** Additional response header names to treat as volatile, case-insensitive. */
  readonly volatileHeaders?: readonly string[];
}

/**
 * Response headers whose presence or value carries no signal about the
 * injected behaviour: dates, derived lengths, entity tags and per-request
 * identifiers change between two honest responses to the same request.
 * `set-cookie` is here because its value is a session token; a cookie being
 * set is not, by itself, the effect being probed.
 */
export const DEFAULT_VOLATILE_HEADERS: readonly string[] = [
  'age',
  'content-length',
  'date',
  'etag',
  'expires',
  'last-modified',
  'set-cookie',
];

/** Header names that carry a per-request identifier or a token value. */
const VOLATILE_NAME_PATTERN = /request-id|correlation-id|trace-id|token|nonce|csrf|session|secret|api-key/;

function isVolatileHeader(lowerName: string, extra: ReadonlySet<string>): boolean {
  return extra.has(lowerName) || VOLATILE_NAME_PATTERN.test(lowerName);
}

function statusClass(status: number): number {
  return Math.floor(status / 100);
}

function isSuccess(status: number): boolean {
  return statusClass(status) === 2;
}

const DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 429]);

type TranscriptWithBody = Transcript & {
  readonly bodyText?: unknown;
  readonly response?: { readonly bodyText?: unknown };
  readonly collected?: { readonly bodyText?: unknown };
  readonly collectedResponse?: { readonly bodyText?: unknown };
};

/**
 * The frozen `Transcript` carries a body digest, not the response body text a
 * `contains` check needs. Accept body text wherever a collector attaches it
 * (the same defensive lookup the runner uses for canary scans); absence keeps
 * containment inconclusive, never a negative.
 */
function responseBodyText(transcript: Transcript): string | undefined {
  const carrier = transcript as TranscriptWithBody;
  if (typeof carrier.bodyText === 'string') return carrier.bodyText;
  for (const nested of [carrier.response, carrier.collected, carrier.collectedResponse]) {
    if (nested && typeof nested.bodyText === 'string') return nested.bodyText;
  }
  return undefined;
}

function normalisedValue(value: string): string {
  return value.trim().replace(/\s+/g, ' ');
}

/** Response headers with volatile fields removed and names lowercased. */
export function normalisedResponseHeaders(
  headers: Readonly<Record<string, string>>,
  volatile: ReadonlySet<string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (isVolatileHeader(lower, volatile)) continue;
    out[lower] = normalisedValue(value);
  }
  return out;
}

/** The structural differences between two responses, after normalisation. */
function structuralDifferences(
  baseline: Transcript,
  candidate: Transcript,
  volatile: ReadonlySet<string>,
): string[] {
  const differences: string[] = [];
  const beforeClass = statusClass(baseline.response.status);
  const afterClass = statusClass(candidate.response.status);
  if (beforeClass !== afterClass) {
    differences.push(
      `status class changed ${beforeClass}xx (${baseline.response.status}) -> ${afterClass}xx (${candidate.response.status})`,
    );
  }

  const before = normalisedResponseHeaders(baseline.response.headers, volatile);
  const after = normalisedResponseHeaders(candidate.response.headers, volatile);
  for (const name of Object.keys(after).sort()) {
    if (!(name in before)) differences.push(`response header added: ${name}`);
  }
  for (const name of Object.keys(before).sort()) {
    if (!(name in after)) differences.push(`response header removed: ${name}`);
  }
  for (const name of Object.keys(before).sort()) {
    if (name in after && before[name] !== after[name]) {
      differences.push(`response header value changed: ${name}`);
    }
  }
  return differences;
}

const CREDENTIAL_HEADER = /authorization|cookie|api-key|token|secret/i;

function shellQuoted(text: string): string {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

/** A curl command a reviewer can run, with credential values redacted. */
function replayCommandFor(transcript: Transcript): string {
  const { request } = transcript;
  const parts = ['curl', '-sS', '-i', '-X', request.method.toUpperCase()];
  for (const name of Object.keys(request.headers).sort()) {
    const value = CREDENTIAL_HEADER.test(name) ? '<redacted>' : request.headers[name] ?? '';
    parts.push('-H', shellQuoted(`${name}: ${value}`));
  }
  parts.push(shellQuoted(request.url));
  return parts.join(' ');
}

export class DifferentialOracle implements Oracle {
  readonly kind = 'differential' as const;

  private readonly volatile: ReadonlySet<string>;

  constructor(options: DifferentialOracleOptions = {}) {
    this.volatile = new Set([
      ...DEFAULT_VOLATILE_HEADERS,
      ...(options.volatileHeaders ?? []).map((name) => name.toLowerCase()),
    ]);
  }

  judge(probe: AttackProbe, observed: DifferentialObservations): OracleResult {
    if (probe.oracle !== this.kind) {
      return {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: `probe ${probe.id} declares a ${probe.oracle} oracle; this is the differential oracle`,
      };
    }
    if (!observed.baseline) {
      return {
        outcome: 'inconclusive',
        reason: 'baseline-missing',
        detail: 'no baseline transcript was observed; a differential oracle cannot compare a candidate against an absent control',
      };
    }
    if (!observed.candidate) {
      return {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: 'the candidate request produced no transcript, so the comparison could not be performed',
      };
    }

    const { baseline, candidate } = observed;
    const differences = structuralDifferences(baseline, candidate, this.volatile);
    const evidence = (outcome: 'proved' | 'not-proved'): DynamicEvidence => ({
      oracle: this.kind,
      transcripts: [baseline, candidate],
      transcriptDigest: digest({
        oracle: this.kind,
        probe: { id: probe.id, class: probe.class },
        transcripts: [baseline, candidate],
        parameters: {
          volatileHeaders: [...this.volatile].sort(),
          structuralDifferences: differences,
        },
      }),
      replayCommand: replayCommandFor(candidate),
      scopeVerdicts: observed.scopeVerdicts ?? [],
      executedAt: new Date().toISOString(),
    });
    type NotProvedWithDetail = Extract<OracleResult, { outcome: 'not-proved' }> & {
      readonly detail: string;
    };
    const notProved = (detail: string): NotProvedWithDetail => ({
      outcome: 'not-proved',
      evidence: evidence('not-proved'),
      detail,
    });

    // Rule 1: a refusal is never proof that the attack succeeded, whatever
    // difference the probe declared.
    if (DENIAL_STATUSES.has(candidate.response.status)) {
      return notProved(
        `candidate status ${candidate.response.status} is a refusal (401/403/404/429); a refusal is not proof that the attack succeeded`,
      );
    }

    const mode = probe.expectedDifference ?? 'structural';

    if (mode === 'structural') {
      if (differences.length > 0) {
        return { outcome: 'proved', evidence: evidence('proved') };
      }
    } else if (mode === 'content') {
      if (!isSuccess(baseline.response.status) || !isSuccess(candidate.response.status)) {
        return {
          outcome: 'inconclusive',
          reason: 'no-discriminating-difference',
          detail:
            `a content comparison requires both responses to be 2xx (baseline ${baseline.response.status}, candidate ${candidate.response.status}); ` +
            'a non-2xx body is not content',
        };
      }
      const sameBody = baseline.response.bodyDigest.trim() === candidate.response.bodyDigest.trim();
      if (!sameBody || differences.length > 0) {
        return { outcome: 'proved', evidence: evidence('proved') };
      }
    } else if (mode === 'contains') {
      const literal = probe.expectedLiteral;
      if (!literal) {
        return {
          outcome: 'inconclusive',
          reason: 'step-errored',
          detail: 'the probe declares expectedDifference "contains" without an expectedLiteral',
        };
      }
      const baselineText = responseBodyText(baseline);
      const candidateText = responseBodyText(candidate);
      if (baselineText === undefined || candidateText === undefined) {
        return {
          outcome: 'inconclusive',
          reason: 'no-discriminating-difference',
          detail:
            'the transcript carries only a body digest, so a digest-only transcript cannot answer containment for expectedDifference "contains"',
        };
      }
      if (candidateText.includes(literal) && !baselineText.includes(literal)) {
        return { outcome: 'proved', evidence: evidence('proved') };
      }
    }

    const sameBody = baseline.response.bodyDigest.trim() === candidate.response.bodyDigest.trim();
    const sameStatus = baseline.response.status === candidate.response.status;
    if (sameBody && sameStatus) {
      // None of the declared differences held and both responses are
      // byte-identical after normalisation: the check ran, and the injected
      // behaviour did not occur.
      return notProved(
        `the normalised responses match and the declared "${mode}" difference did not hold`,
      );
    }

    return {
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
      detail:
        'the responses differ only at byte level (body digest or exact status within one class) with no structural difference after volatile fields are normalised; ' +
        'a digest-only transcript cannot normalise volatile body fields such as timestamps or request ids inside the body',
    };
  }
}

export function createDifferentialOracle(options: DifferentialOracleOptions = {}): Oracle {
  return new DifferentialOracle(options);
}

/** The differential oracle with the default volatile-field list. */
export const differentialOracle: Oracle = createDifferentialOracle();
