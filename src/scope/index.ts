/**
 * The scope kernel: parse a mandate, verify it, judge requests against it.
 *
 * `parseMandate` is the admission gate for documents, `verifyMandate` the
 * signature check, and `inScope` the only predicate the harness asks before a
 * request goes out. See `mandate.ts` and `scope.ts` for the rules each one
 * enforces.
 */

export {
  MandateParseError,
  failClosedKeyResolver,
  mandateBytes,
  mandateDigest,
  parseMandate,
  signMandate,
  toPublicKey,
  verifyMandate,
} from './mandate.js';
export type {
  PublicKeyMaterial,
  PublicKeyResolver,
  UnsignedMandate,
  VerifyMandateOptions,
} from './mandate.js';

export {
  InMemoryRateCounter,
  createInMemoryRateCounter,
  defaultRateCounter,
  inScope,
} from './scope.js';
export type { InScopeOptions, ScopeRateCounter } from './scope.js';

export { isHostname, ipv4InCidr, parseCidr, parseIPv4, suffixMatchesHost } from './net.js';

export { createScopeReceiptLog, verifyScopeReceiptLog, type ScopeReceipt, type ScopeReceiptFailure, type ScopeReceiptLog, type ScopeReceiptLogOptions, type ScopeReceiptSigner, type ScopeReceiptVerification, type ScopeReceiptVerifier, type VerifyScopeReceiptOptions } from './receipt.js';

export type {
  BlastRadius,
  Mandate,
  MandateVerification,
  ScopeReason,
  ScopeRequest,
  ScopeSelector,
  ScopeVerdict,
} from './types.js';
