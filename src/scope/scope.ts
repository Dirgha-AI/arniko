/**
 * The scope predicate: the only place that answers "may this request go out".
 *
 * Every `deny` carries one of the contract's `ScopeReason` codes and nothing
 * else. Checks run cheapest-trust first — signature, revocation, window,
 * quorum, host, method, port, path, scheme — and the rate limiter is consulted
 * last, so a request refused for any other reason does not spend the
 * engagement's allowance. A request that passes everything spends exactly one
 * unit of that allowance.
 *
 * Host matching is on label boundaries: `*.example.com` matches
 * `api.example.com` and never `api.example.com.evil.tld`, because the suffix
 * must land at the end of the hostname preceded by a dot. CIDRs are compared
 * numerically (`10.0.0.255` is inside `10.0.0.0/24`; `11.0.0.1` is not).
 */

import { mandateDigest, verifyMandate, type PublicKeyResolver, type UnsignedMandate } from './mandate.js';
import {
  isHostname,
  isUnsafeRequestPath,
  ipv4InCidr,
  parseIPv4,
  pathMatchesRule,
  suffixMatchesHost,
} from './net.js';
import type {
  Mandate,
  MandateVerification,
  ScopeReason,
  ScopeRequest,
  ScopeSelector,
  ScopeVerdict,
} from './types.js';

/**
 * A per-minute request allowance.
 *
 * `acquire` returns true and records the request when it may proceed, and
 * false — recording nothing — when the allowance is spent.
 */
export interface ScopeRateCounter {
  acquire(key: string, limitPerMinute: number, now: Date): boolean;
}

const WINDOW_MS = 60_000;

/**
 * The default counter: in-memory sliding window, one bucket per key.
 *
 * Process-local and lossy across restarts by design; a deployment that needs a
 * shared allowance across workers injects its own {@link ScopeRateCounter}.
 */
export class InMemoryRateCounter implements ScopeRateCounter {
  readonly #buckets = new Map<string, number[]>();

  acquire(key: string, limitPerMinute: number, now: Date): boolean {
    if (!Number.isFinite(limitPerMinute) || limitPerMinute < 1) return false;
    const at = now.getTime();
    if (!Number.isFinite(at)) return false;
    const cutoff = at - WINDOW_MS;
    const kept = (this.#buckets.get(key) ?? []).filter((t) => t > cutoff);
    if (kept.length >= limitPerMinute) {
      if (kept.length === 0) this.#buckets.delete(key);
      else this.#buckets.set(key, kept);
      return false;
    }
    kept.push(at);
    this.#buckets.set(key, kept);
    return true;
  }
}

/** Creates a fresh in-memory rate counter (see {@link InMemoryRateCounter}). */
export function createInMemoryRateCounter(): ScopeRateCounter {
  return new InMemoryRateCounter();
}

/** The shared default counter used when the caller injects none. */
export const defaultRateCounter: ScopeRateCounter = new InMemoryRateCounter();

export interface InScopeOptions {
  /** Trusted-key lookup for signature verification. Fail-closed by default. */
  readonly resolveKey?: PublicKeyResolver;
  /**
   * A verification already performed by the caller. It is only honoured when
   * its digest equals this mandate's computed digest — a verdict about some
   * other mandate never authorises this one.
   */
  readonly mandateVerification?: MandateVerification;
  /** The instant the request would go out. Defaults to the current time. */
  readonly now?: Date;
  /** Mandate ids (or digests) that have been revoked. */
  readonly revokedMandateIds?: Iterable<string>;
  /**
   * Distinct approver ids attached to an availability-affecting request.
   * Such a mandate requires quorum (default: 2 distinct approvers) before
   * anything goes out under it.
   */
  readonly quorumApprovals?: Iterable<string>;
  /** Distinct approvers required for an availability-affecting mandate. */
  readonly quorumRequired?: number;
  /** Pluggable rate counter. Defaults to the shared in-memory counter. */
  readonly rateCounter?: ScopeRateCounter;
  /** Rate bucket key. Defaults to the mandate id. */
  readonly rateKey?: string;
}

function deny(reason: ScopeReason, detail: string): ScopeVerdict {
  return { decision: 'deny', reason, detail };
}

function unsignedOf(mandate: Mandate): UnsignedMandate {
  const { signature: _signature, ...unsigned } = mandate;
  return unsigned;
}

/** Normalises a request host, or returns null when it is not a usable host. */
function normaliseRequestHost(host: unknown): string | null {
  if (typeof host !== 'string' || host.length === 0) return null;
  let normalised = host.toLowerCase();
  if (normalised.endsWith('.') && !normalised.endsWith('..')) normalised = normalised.slice(0, -1);
  if (!isHostname(normalised)) return null;
  if (/^[0-9.]+$/.test(normalised) && parseIPv4(normalised) === null) return null;
  return normalised;
}

function selectorMatches(selector: ScopeSelector, host: string): boolean {
  switch (selector.kind) {
    case 'host':
      return selector.value === host;
    case 'suffix':
      return suffixMatchesHost(host, selector.value);
    case 'cidr':
      return ipv4InCidr(host, selector.value);
    default:
      return false;
  }
}

function hostRefusal(mandate: Mandate, host: string): ScopeVerdict {
  const hasHost = mandate.selectors.some((s) => s.kind === 'host');
  const hasSuffix = mandate.selectors.some((s) => s.kind === 'suffix');
  const hasCidr = mandate.selectors.some((s) => s.kind === 'cidr');
  const listed = mandate.selectors.map((s) => s.value).join(', ');
  if (hasSuffix && !hasHost && !hasCidr) {
    return deny('suffix-mismatch', `${host} is not under any suffix selector (${listed})`);
  }
  if (hasCidr && !hasHost && !hasSuffix) {
    return deny('cidr-miss', `${host} is outside every CIDR selector (${listed})`);
  }
  return deny('host-not-listed', `${host} matches no selector (${listed})`);
}

/**
 * Judges one outbound request against a signed mandate.
 *
 * The mandate is assumed parsed (`parseMandate`); a hand-built mandate is
 * still judged defensively — every comparison fails closed on shapes it does
 * not recognise. Signature verification runs here unless the caller supplies
 * a matching prior verification, so no caller can accidentally skip it by
 * forgetting a step.
 */
export function inScope(request: ScopeRequest, mandate: Mandate, opts: InScopeOptions = {}): ScopeVerdict {
  // 1. The signature, first: nothing else about an unverified mandate matters.
  let digest: string;
  try {
    digest = mandateDigest(unsignedOf(mandate));
  } catch {
    return deny('mandate-unverified', 'the mandate cannot be canonicalised, so it cannot be verified');
  }
  const verification =
    opts.mandateVerification ?? verifyMandate(mandate, { resolveKey: opts.resolveKey });
  if (!verification.valid || verification.digest !== digest) {
    const detail =
      verification.failures.length > 0
        ? `mandate ${mandate.id} did not verify (${verification.failures.join(', ')})`
        : `mandate ${mandate.id} did not verify`;
    return deny('mandate-unverified', detail);
  }

  // 2. Revocation.
  if (opts.revokedMandateIds !== undefined) {
    const revoked = new Set(opts.revokedMandateIds);
    if (revoked.has(mandate.id) || revoked.has(digest)) {
      return deny('mandate-revoked', `mandate ${mandate.id} has been revoked`);
    }
  }

  // 3. The validity window. [notBefore, notAfter): the closing instant is out.
  const now = opts.now ?? new Date();
  const nowMs = now.getTime();
  const notBeforeMs = Date.parse(mandate.notBefore);
  const notAfterMs = Date.parse(mandate.notAfter);
  if (!Number.isFinite(nowMs) || !Number.isFinite(notBeforeMs) || !Number.isFinite(notAfterMs)) {
    return deny('mandate-unverified', `mandate ${mandate.id} has an unparseable validity window`);
  }
  if (nowMs < notBeforeMs) {
    return deny('window-not-started', `mandate ${mandate.id} is not valid before ${mandate.notBefore}`);
  }
  if (nowMs >= notAfterMs) {
    return deny('window-expired', `mandate ${mandate.id} expired at ${mandate.notAfter}`);
  }

  // 4. Quorum for availability-affecting mandates.
  if (mandate.blastRadius === 'availability-affecting') {
    const required = opts.quorumRequired ?? 2;
    const approvals = new Set(opts.quorumApprovals ?? []).size;
    if (approvals < required) {
      return deny(
        'destructive-without-quorum',
        `mandate ${mandate.id} is availability-affecting and needs ${required} distinct approver(s); ${approvals} supplied`,
      );
    }
  }

  // 5. Host.
  const host = normaliseRequestHost(request.host);
  if (host === null) {
    return deny('host-not-listed', `${JSON.stringify(request.host)} is not a valid request host`);
  }
  if (!mandate.selectors.some((selector) => selectorMatches(selector, host))) {
    return hostRefusal(mandate, host);
  }

  // 6. Method.
  const method = typeof request.method === 'string' ? request.method.trim().toUpperCase() : '';
  const permittedMethods = mandate.methods.map((m) => m.toUpperCase());
  if (method.length === 0 || !permittedMethods.includes(method)) {
    return deny(
      'method-not-permitted',
      `${method || '(empty)'} is not among the mandated methods (${permittedMethods.join(', ')})`,
    );
  }

  // 7. Port.
  if (
    typeof request.port !== 'number' ||
    !Number.isInteger(request.port) ||
    request.port < 1 ||
    request.port > 65535 ||
    !mandate.ports.includes(request.port)
  ) {
    return deny(
      'port-not-permitted',
      `port ${JSON.stringify(request.port)} is not among the mandated ports (${mandate.ports.join(', ')})`,
    );
  }

  // 8. Path. An empty rule list permits every path except one that resolves
  //    somewhere other than where it is written.
  if (typeof request.path !== 'string' || isUnsafeRequestPath(request.path)) {
    return deny('path-not-permitted', `${JSON.stringify(request.path)} is not a safe request path`);
  }
  if (mandate.paths.length > 0 && !mandate.paths.some((rule) => pathMatchesRule(rule, request.path))) {
    return deny(
      'path-not-permitted',
      `${request.path} matches none of the mandated path rules (${mandate.paths.join(', ')})`,
    );
  }

  // 9. Scheme.
  if (request.insecure && !mandate.allowInsecure) {
    return deny('insecure-forbidden', `mandate ${mandate.id} forbids plain-HTTP requests`);
  }

  // 10. Rate. Only a request that survived every other check spends allowance.
  const counter = opts.rateCounter ?? defaultRateCounter;
  const key = opts.rateKey ?? mandate.id;
  let allowed: boolean;
  try {
    allowed = counter.acquire(key, mandate.rateLimitPerMinute, now);
  } catch {
    return deny('rate-exceeded', 'the rate counter refused the request');
  }
  if (!allowed) {
    return deny(
      'rate-exceeded',
      `mandate ${mandate.id} allows ${mandate.rateLimitPerMinute} request(s) per minute and the allowance is spent`,
    );
  }

  return { decision: 'allow', mandateDigest: digest };
}
