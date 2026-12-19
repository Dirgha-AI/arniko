/**
 * The optional Lokahi scope adapter.
 *
 * `inScope` is the whole answer in a standalone run: a signed mandate,
 * checked locally. A deployment that also runs a Lokahi policy service wants
 * that service's decision too, and this module is the one place that
 * translates between the two vocabularies. It is opt-in by construction --
 * `scope.ts` and `index.ts` do not import it -- so a caller that supplies no
 * policy-consult function keeps exactly the standalone behaviour.
 *
 * The translation is fail-closed, like the predicate it sits beside:
 *
 * - no consult function, a function that throws, or an answer that is not a
 *   decision all deny with `mandate-unverified` (the degrade table);
 * - an `ALLOW` needs the mandate digest it rests on, or it is denied;
 * - `NOT_APPLICABLE` is a denial: no policy decision is not permission;
 * - quorum, rate and unavailable-service reasons map onto the closed
 *   `ScopeReason` list, and a reason outside it is denied rather than
 *   guessed.
 */

import type { ScopeReason, ScopeRequest, ScopeVerdict } from './types.js';

/**
 * The resource types Lokahi judges, mirroring its scope vocabulary:
 * `target` (the destination), `request` (the call itself) and `rate` (the
 * engagement's allowance).
 */
export const LOKAHI_RESOURCE_TYPES = ['target', 'request', 'rate'] as const;
export type LokahiResourceType = (typeof LOKAHI_RESOURCE_TYPES)[number];

/**
 * What the caller intends to do. `destructive` requires quorum in Lokahi;
 * the adapter never grants it on its own.
 */
export const LOKAHI_ACTION_CLASSES = ['recon', 'exploit', 'destructive'] as const;
export type LokahiActionClass = (typeof LOKAHI_ACTION_CLASSES)[number];

/** Lokahi's four-valued outcome. Only `ALLOW` is permission. */
export const LOKAHI_OUTCOMES = ['ALLOW', 'FORBIDDEN', 'REFUSED', 'NOT_APPLICABLE'] as const;
export type LokahiOutcome = (typeof LOKAHI_OUTCOMES)[number];

/** One answer from the Lokahi policy service. */
export interface LokahiScopeDecision {
  readonly outcome: LokahiOutcome;
  /** Required on `ALLOW`: the mandate whose authority the answer rests on. */
  readonly mandateDigest?: string;
  /** Lokahi's reason code (snake_case), e.g. `destructive_without_quorum`. */
  readonly reason?: string;
  readonly detail?: string;
}

/** The question the adapter asks. */
export interface LokahiScopeQuery {
  readonly request: ScopeRequest;
  readonly actionClass: LokahiActionClass;
  readonly resourceType: LokahiResourceType;
}

/**
 * The policy-consult function: the caller's bridge to the Lokahi service.
 * It may answer synchronously or asynchronously; both are awaited.
 */
export type LokahiPolicyConsult = (
  query: LokahiScopeQuery,
) => LokahiScopeDecision | Promise<LokahiScopeDecision>;

export interface LokahiScopeOptions {
  /** What the request is judged against. Defaults to `request` (an HTTP call). */
  readonly resourceType?: LokahiResourceType;
}

/** The closed reason list from `types.ts`, as a runtime set. */
const CLOSED_SCOPE_REASONS: ReadonlySet<ScopeReason> = new Set<ScopeReason>([
  'host-not-listed',
  'suffix-mismatch',
  'cidr-miss',
  'method-not-permitted',
  'path-not-permitted',
  'port-not-permitted',
  'insecure-forbidden',
  'window-expired',
  'window-not-started',
  'mandate-unverified',
  'mandate-revoked',
  'rate-exceeded',
  'destructive-without-quorum',
]);

/** Lokahi reasons that mean the humans did not authorise the action. */
const QUORUM_REASONS: ReadonlySet<string> = new Set([
  'destructive_without_quorum',
  'insufficient_disjoint_consent',
  'non_response',
  'quorum_not_met',
]);

/** Lokahi reasons that mean the allowance is spent. */
const RATE_REASONS: ReadonlySet<string> = new Set([
  'rate_exceeded',
  'rate_limit_exceeded',
  'sequence_cap_exceeded',
]);

/** Lokahi reasons that mean the service could not answer, not that it said no. */
const UNAVAILABLE_REASONS: ReadonlySet<string> = new Set([
  'scope_service_absent',
  'scope_service_unavailable',
  'mandate_unverified',
  'unavailable',
  'error',
  'timeout',
]);

function deny(reason: ScopeReason, detail: string): ScopeVerdict {
  return { decision: 'deny', reason, detail };
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normaliseReason(reason: string | undefined): string {
  return (reason ?? '').trim().toLowerCase();
}

/**
 * Map one Lokahi reason onto the closed `ScopeReason` list.
 *
 * The three named translations are the brief's: quorum, rate, and an
 * unavailable service. A snake_case spelling of any other closed reason is
 * accepted as its kebab-case member; anything else is `mandate-unverified`,
 * because a reason this code does not understand cannot be read as safe.
 */
function scopeReasonFor(
  answer: LokahiScopeDecision,
  resourceType: LokahiResourceType,
): ScopeReason {
  const reason = normaliseReason(answer.reason);
  if (reason.length > 0) {
    if (QUORUM_REASONS.has(reason)) return 'destructive-without-quorum';
    if (RATE_REASONS.has(reason)) return 'rate-exceeded';
    if (UNAVAILABLE_REASONS.has(reason)) return 'mandate-unverified';
    const kebab = reason.replaceAll('_', '-');
    if (CLOSED_SCOPE_REASONS.has(kebab as ScopeReason)) return kebab as ScopeReason;
  }
  if (answer.outcome === 'NOT_APPLICABLE') return 'mandate-unverified';
  if (resourceType === 'rate') return 'rate-exceeded';
  return 'mandate-unverified';
}

function detailFor(answer: LokahiScopeDecision): string {
  const detail = typeof answer.detail === 'string' ? answer.detail.trim() : '';
  if (detail.length > 0) return detail;
  const reason = normaliseReason(answer.reason);
  return `Lokahi answered ${answer.outcome}${reason.length > 0 ? ` (${reason})` : ''}`;
}

/** Translate one service answer; an unreadable answer is a denial. */
function verdictFor(answer: unknown, resourceType: LokahiResourceType): ScopeVerdict {
  if (!isRecord(answer)) {
    return deny('mandate-unverified', 'the Lokahi scope service returned no readable decision');
  }
  const outcome = answer['outcome'];
  if (
    typeof outcome !== 'string' ||
    !(LOKAHI_OUTCOMES as readonly string[]).includes(outcome)
  ) {
    return deny(
      'mandate-unverified',
      `the Lokahi scope service returned an outcome outside ${LOKAHI_OUTCOMES.join('/')}: ${JSON.stringify(outcome)}`,
    );
  }
  const reason = answer['reason'];
  const detail = answer['detail'];
  const mandateDigest = answer['mandateDigest'];
  if (
    (reason !== undefined && typeof reason !== 'string') ||
    (detail !== undefined && typeof detail !== 'string') ||
    (mandateDigest !== undefined && typeof mandateDigest !== 'string')
  ) {
    return deny('mandate-unverified', 'the Lokahi scope service returned a decision with a non-string field');
  }

  const decision: LokahiScopeDecision = {
    outcome: outcome as LokahiOutcome,
    reason,
    detail,
    mandateDigest,
  };

  if (decision.outcome === 'ALLOW') {
    // Reasons refine only toward restrictiveness: an allow-shaped answer
    // carrying a refusal reason is not an allow.
    const normalised = normaliseReason(decision.reason);
    if (
      normalised.length > 0 &&
      (QUORUM_REASONS.has(normalised) ||
        RATE_REASONS.has(normalised) ||
        UNAVAILABLE_REASONS.has(normalised))
    ) {
      return deny(scopeReasonFor(decision, resourceType), detailFor(decision));
    }
    const digest = typeof decision.mandateDigest === 'string' ? decision.mandateDigest.trim() : '';
    if (digest.length === 0) {
      return deny('mandate-unverified', 'Lokahi allowed the request without naming a mandate digest');
    }
    return { decision: 'allow', mandateDigest: digest };
  }

  return deny(scopeReasonFor(decision, resourceType), detailFor(decision));
}

/**
 * Judge one request through the optional Lokahi policy service.
 *
 * With no `consult`, this is the degrade table: a denial. With one, the
 * service's answer is translated into the same `ScopeVerdict` `inScope`
 * returns, and every unreadable, unavailable or under-specified answer is a
 * denial. It never throws and never widens what `inScope` alone would allow.
 */
export async function consultLokahiScope(
  request: ScopeRequest,
  actionClass: LokahiActionClass,
  consult?: LokahiPolicyConsult,
  options: LokahiScopeOptions = {},
): Promise<ScopeVerdict> {
  if (!(LOKAHI_ACTION_CLASSES as readonly string[]).includes(actionClass)) {
    return deny(
      'mandate-unverified',
      `action class ${JSON.stringify(actionClass)} is not one of ${LOKAHI_ACTION_CLASSES.join(', ')}`,
    );
  }
  const resourceType = options.resourceType ?? 'request';
  if (!(LOKAHI_RESOURCE_TYPES as readonly string[]).includes(resourceType)) {
    return deny(
      'mandate-unverified',
      `resource type ${JSON.stringify(resourceType)} is not one of ${LOKAHI_RESOURCE_TYPES.join(', ')}`,
    );
  }

  // The degrade table: an absent or unknown scope service is a denial,
  // never a pass.
  if (typeof consult !== 'function') {
    return deny(
      'mandate-unverified',
      'the Lokahi scope service is absent; the degrade table answers deny',
    );
  }

  let answer: LokahiScopeDecision;
  try {
    answer = await consult({ request, actionClass, resourceType });
  } catch (error) {
    return deny(
      'mandate-unverified',
      `the Lokahi scope service is unavailable: ${messageOf(error)}`,
    );
  }
  return verdictFor(answer, resourceType);
}
