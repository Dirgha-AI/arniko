/**
 * The target and the mandate.
 *
 * A target is a thing that may be tested. A mandate is the signed statement of
 * who authorised that, for which hosts, in which window, and with what blast
 * radius. Nothing in this product runs without a mandate that verifies, and the
 * scope predicate below is the only place that answers "may this request go out".
 *
 * FROZEN CONTRACT (2026-12-19). Implementations live in `src/target/*`. Do not
 * edit this file to make an implementation compile; report the needed change.
 */

/** A host, CIDR, or host-suffix pattern, e.g. `api.example.com`, `10.0.0.0/24`, `*.example.com`. */
export interface ScopeSelector {
  readonly kind: 'host' | 'suffix' | 'cidr';
  readonly value: string;
}

/** A request the harness wants to make. This is what the predicate judges. */
export interface ScopeRequest {
  readonly method: string;
  /** Lowercase host, no port. */
  readonly host: string;
  readonly path: string;
  readonly port: number;
  /** True when the scheme is plain HTTP; a mandate may forbid it. */
  readonly insecure: boolean;
}

export type ScopeReason =
  | 'host-not-listed'
  | 'suffix-mismatch'
  | 'cidr-miss'
  | 'method-not-permitted'
  | 'path-not-permitted'
  | 'port-not-permitted'
  | 'insecure-forbidden'
  | 'window-expired'
  | 'window-not-started'
  | 'mandate-unverified'
  | 'mandate-revoked'
  | 'rate-exceeded'
  | 'destructive-without-quorum';

/** The only two answers. `allow` carries the mandate digest so a receipt can name it. */
export type ScopeVerdict =
  | { readonly decision: 'allow'; readonly mandateDigest: string }
  | { readonly decision: 'deny'; readonly reason: ScopeReason; readonly detail: string };

/** Blast radius, declared by the human who signed. Escalates the quorum requirement. */
export type BlastRadius = 'read-only' | 'mutating' | 'availability-affecting';

export interface Mandate {
  readonly version: 1;
  readonly id: string;
  /** Who signed: a name plus a key id, never a bare string. */
  readonly authorisedBy: { readonly name: string; readonly keyId: string };
  readonly issuedAt: string;
  readonly notBefore: string;
  readonly notAfter: string;
  readonly selectors: readonly ScopeSelector[];
  readonly methods: readonly string[];
  /** Empty means all paths. */
  readonly paths: readonly string[];
  readonly ports: readonly number[];
  readonly allowInsecure: boolean;
  readonly blastRadius: BlastRadius;
  /** Requests per minute the engagement may issue in total. */
  readonly rateLimitPerMinute: number;
  /** Ed25519 signature over the RFC 8785 canonical form of every field above except this one. */
  readonly signature: string;
}

export interface MandateVerification {
  readonly valid: boolean;
  /** Reasons when invalid; empty when valid. */
  readonly failures: readonly ScopeReason[];
  /** sha256 over the canonical form, used as the receipt's mandate id. */
  readonly digest?: string;
}
