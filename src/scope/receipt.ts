/**
 * Signed, chained scope receipts.
 *
 * Every scope decision — allow or deny — is appended to a hash chain so a later
 * reader can tell whether a request was authorised, by which mandate, and
 * whether the record was edited afterwards. Each receipt's `hash` is SHA-256
 * over the canonical JSON of every other field except `hash` and `signature`;
 * `prevHash` links to the previous receipt's hash (`'0'` * 64 for the first),
 * so tampering with one entry breaks its own hash and every later link unless
 * the whole chain is rewritten.
 *
 * Signing is optional. When a signer is supplied, the same canonical bytes are
 * signed and the signature is stored as hex; verification fails closed when a
 * signature is present and no verifier — or a verifier that says no — is given.
 */

import { createHash } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';
import type { ScopeReason, ScopeRequest, ScopeVerdict } from './types.js';

/** One scope decision in the chain. */
export interface ScopeReceipt {
  readonly index: number;
  /** ISO-8601 instant the verdict was recorded. */
  readonly at: string;
  /** The mandate digest named by an allow verdict; empty string on deny. */
  readonly mandateDigest: string;
  /** SHA-256 hex of the canonical request the verdict judged. */
  readonly requestDigest: string;
  readonly decision: 'allow' | 'deny';
  readonly reason?: ScopeReason;
  /** SHA-256 hex of the deny detail, or of the empty string on allow. */
  readonly detailDigest: string;
  /** The previous receipt's hash, or 64 zeros for the first receipt. */
  readonly prevHash: string;
  /** SHA-256 hex of the canonical receipt without `hash` and `signature`. */
  readonly hash: string;
  /** Hex signature over the same canonical bytes, when a signer was supplied. */
  readonly signature?: string;
}

export type ScopeReceiptSigner = (bytes: Uint8Array) => Uint8Array;
export type ScopeReceiptVerifier = (bytes: Uint8Array, signature: Uint8Array) => boolean;

export interface ScopeReceiptLogOptions {
  /** Signs the canonical receipt bytes (without `hash`/`signature`). */
  readonly sign?: ScopeReceiptSigner;
  /** Clock for the receipt's `at`; defaults to the current time. */
  readonly now?: () => Date;
}

export interface ScopeReceiptLog {
  /** Chains one verdict over the request it judged and returns the new record. */
  append(verdict: ScopeVerdict, request: ScopeRequest): ScopeReceipt;
  /** A copy of the receipts appended so far. */
  records(): readonly ScopeReceipt[];
}

export type ScopeReceiptFailure = 'tamper' | 'reorder' | 'gap' | 'bad-signature';

export type ScopeReceiptVerification =
  | { readonly ok: true }
  | { readonly ok: false; readonly index: number; readonly reason: ScopeReceiptFailure };

export interface VerifyScopeReceiptOptions {
  /** Verifies the signature over the canonical bytes and decoded signature bytes. */
  readonly verify?: ScopeReceiptVerifier;
}

const ZERO_HASH = '0'.repeat(64);

function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function bodyBytes(body: Record<string, unknown>): Uint8Array {
  return Buffer.from(canonicalJson(body), 'utf8');
}

function receiptBody(record: ScopeReceipt): Record<string, unknown> {
  const { hash: _hash, signature: _signature, ...body } = record;
  return body as Record<string, unknown>;
}

/**
 * Creates an append-only receipt log.
 *
 * `append` takes an `inScope` verdict and the request it judged, computes the
 * request and detail digests, links to the previous hash, hashes the canonical
 * body, signs it when a signer was supplied, and stores the completed record.
 */
export function createScopeReceiptLog(options: ScopeReceiptLogOptions = {}): ScopeReceiptLog {
  const now = options.now ?? (() => new Date());
  const records: ScopeReceipt[] = [];

  return {
    append(verdict, request) {
      if (verdict === null || typeof verdict !== 'object') {
        throw new TypeError('scope receipt: verdict must be an object');
      }
      let mandateDigest: string;
      let reason: ScopeReason | undefined;
      let detail: string;
      if (verdict.decision === 'allow') {
        if (typeof verdict.mandateDigest !== 'string') {
          throw new TypeError('scope receipt: an allow verdict must name a mandate digest');
        }
        mandateDigest = verdict.mandateDigest;
        detail = '';
      } else if (verdict.decision === 'deny') {
        if (typeof verdict.reason !== 'string' || typeof verdict.detail !== 'string') {
          throw new TypeError('scope receipt: a deny verdict must carry a reason and detail');
        }
        mandateDigest = '';
        reason = verdict.reason;
        detail = verdict.detail;
      } else {
        throw new TypeError('scope receipt: verdict decision must be allow or deny');
      }

      let at: string;
      try {
        at = now().toISOString();
      } catch {
        throw new TypeError('scope receipt: now() did not return a valid Date');
      }

      const index = records.length;
      const prevHash = index === 0 ? ZERO_HASH : records[index - 1]!.hash;
      const base: Record<string, unknown> = {
        index,
        at,
        mandateDigest,
        requestDigest: sha256Hex(canonicalJson(request)),
        decision: verdict.decision,
        ...(reason !== undefined ? { reason } : {}),
        detailDigest: sha256Hex(detail),
        prevHash,
      };
      const bytes = bodyBytes(base);
      const hash = sha256Hex(bytes);
      const signature = options.sign !== undefined ? Buffer.from(options.sign(bytes)).toString('hex') : undefined;

      const record: ScopeReceipt = {
        index,
        at,
        mandateDigest,
        requestDigest: base.requestDigest as string,
        decision: verdict.decision,
        ...(reason !== undefined ? { reason } : {}),
        detailDigest: base.detailDigest as string,
        prevHash,
        hash,
        ...(signature !== undefined ? { signature } : {}),
      };
      records.push(record);
      return record;
    },
    records() {
      return [...records];
    },
  };
}

/**
 * Verifies a receipt chain, naming the first broken record.
 *
 * Checks, per record: the recomputed hash (tamper), the index sequence
 * (reorder/gap), the `prevHash` link (reorder), and the signature when one is
 * present (bad-signature; missing verifier fails closed). `index` in a failure
 * is the array position of the first broken record.
 */
export function verifyScopeReceiptLog(
  records: readonly ScopeReceipt[],
  options: VerifyScopeReceiptOptions = {},
): ScopeReceiptVerification {
  if (!Array.isArray(records)) {
    return { ok: false, index: 0, reason: 'tamper' };
  }

  for (let index = 0; index < records.length; index += 1) {
    const record = records[index] as ScopeReceipt | undefined;
    if (record === null || typeof record !== 'object') {
      return { ok: false, index, reason: 'tamper' };
    }

    let body: Record<string, unknown>;
    let bytes: Uint8Array;
    try {
      body = receiptBody(record);
      bytes = bodyBytes(body);
    } catch {
      return { ok: false, index, reason: 'tamper' };
    }

    const recomputed = sha256Hex(bytes);
    if (typeof record.hash !== 'string' || record.hash !== recomputed) {
      return { ok: false, index, reason: 'tamper' };
    }

    if (record.index !== index) {
      if (!Number.isInteger(record.index)) {
        return { ok: false, index, reason: 'tamper' };
      }
      if (record.index < index) {
        return { ok: false, index, reason: 'reorder' };
      }
      // The expected index appearing later means the records were moved, not
      // that an entry is missing from the middle of the chain.
      const moved = records.slice(index + 1).some((later) => later?.index === index);
      return { ok: false, index, reason: moved ? 'reorder' : 'gap' };
    }

    const expectedPrev = index === 0 ? ZERO_HASH : (records[index - 1] as ScopeReceipt).hash;
    if (record.prevHash !== expectedPrev) {
      return { ok: false, index, reason: 'reorder' };
    }

    if (record.signature !== undefined) {
      if (typeof record.signature !== 'string' || !/^[0-9a-fA-F]*$/.test(record.signature) || record.signature.length % 2 !== 0) {
        return { ok: false, index, reason: 'bad-signature' };
      }
      if (options.verify === undefined) {
        return { ok: false, index, reason: 'bad-signature' };
      }
      let ok = false;
      try {
        ok = options.verify(bytes, new Uint8Array(Buffer.from(record.signature, 'hex')));
      } catch {
        ok = false;
      }
      if (!ok) {
        return { ok: false, index, reason: 'bad-signature' };
      }
    }
  }

  return { ok: true };
}
