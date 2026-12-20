/**
 * Parsing and verifying a mandate.
 *
 * A mandate arrives as JSON from somebody else's machine, so `parseMandate`
 * assumes nothing about it: every field is named in the refusal, unknown fields
 * are refused rather than ignored (a field the signer did not see must not be
 * able to ride along), and the shapes that admit two readings — a bare `*`, a
 * CIDR with host bits set, a path with a `..` in it — are refused instead of
 * guessed.
 *
 * Verification covers every field except `signature`, serialised with the
 * repository's canonical JSON (`src/contract/canonical.ts`): keys sorted by
 * code unit, no insignificant whitespace. For the value types a mandate can
 * carry (strings, integers, booleans, arrays, objects) that is the RFC 8785
 * (JCS) canonical form — JCS itself is defined as ECMAScript serialisation
 * with code-unit key ordering — so the digest and the signature cover exactly
 * the bytes RFC 8785 specifies, with no new dependency. The signature is
 * Ed25519 over those bytes, encoded as 128 lowercase hex characters (the same
 * encoding `src/pool/seal.ts` uses). The digest is `sha256:` plus the hex
 * SHA-256 of the same bytes, matching `digest()` in the contract module.
 *
 * Keys are resolved by `keyId` through a pluggable resolver. The default
 * resolver knows no keys and therefore fails closed: a mandate whose keyId is
 * unknown is unverified, never "probably fine".
 */

import { createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson, digest as contractDigest } from '../contract/canonical.js';
import { isHostname, isPathRule, parseCidr, parseIPv4, suffixBase } from './net.js';
import type { BlastRadius, Mandate, MandateVerification, ScopeSelector } from './types.js';

/** The public-key material a resolver may return for a `keyId`. */
export type PublicKeyMaterial = string | Uint8Array | KeyObject;

/** Looks up the trusted Ed25519 public key for a mandate's `keyId`. */
export type PublicKeyResolver = (keyId: string) => PublicKeyMaterial | null | undefined;

/**
 * The default resolver: it trusts nothing.
 *
 * A deployment wires its own resolver (pinned keys, a key directory); a caller
 * who forgets gets refusal, not acceptance.
 */
export const failClosedKeyResolver: PublicKeyResolver = () => null;

export interface VerifyMandateOptions {
  /** Trusted-key lookup. Defaults to {@link failClosedKeyResolver}. */
  readonly resolveKey?: PublicKeyResolver;
}

/** Every reason a document was refused, named by field. */
export class MandateParseError extends Error {
  readonly issues: readonly string[];

  constructor(issues: readonly string[]) {
    super(`mandate refused: ${issues.join('; ')}`);
    this.name = 'MandateParseError';
    this.issues = issues;
  }
}

// --- canonical bytes, digest, signing ---------------------------------------

/** The mandate without its signature: everything the signature covers. */
export type UnsignedMandate = Omit<Mandate, 'signature'>;

/** The exact bytes that are signed and hashed: canonical form, no signature. */
export function mandateBytes(unsigned: UnsignedMandate): Buffer {
  return Buffer.from(canonicalJson(unsigned), 'utf8');
}

/** `sha256:` plus the hex digest of the canonical unsigned mandate. */
export function mandateDigest(unsigned: UnsignedMandate): string {
  return contractDigest(unsigned);
}

/**
 * Signs an unsigned mandate, producing the complete document.
 *
 * The issuer side of the pair to {@link verifyMandate}; tests and signing tools
 * use it so there is exactly one definition of the signed bytes.
 */
export function signMandate(unsigned: UnsignedMandate, privateKey: KeyObject): Mandate {
  let signature: Buffer;
  try {
    signature = sign(null, mandateBytes(unsigned), privateKey);
  } catch (error) {
    throw new TypeError(
      `signMandate: the key did not sign as Ed25519 (${error instanceof Error ? error.message : String(error)})`,
    );
  }
  return { ...unsigned, signature: signature.toString('hex') };
}

// --- key handling ------------------------------------------------------------

const ED25519_SPKI_PREFIX = '302a300506032b6570032100';

/** Normalises resolver output to a KeyObject, or null when it is unusable. */
export function toPublicKey(material: PublicKeyMaterial): KeyObject | null {
  try {
    if (typeof material === 'string') {
      const trimmed = material.trim();
      if (trimmed.includes('BEGIN')) return createPublicKey(trimmed);
      if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) return null;
      const der = Buffer.concat([Buffer.from(ED25519_SPKI_PREFIX, 'hex'), Buffer.from(trimmed, 'hex')]);
      return createPublicKey({ key: der, format: 'der', type: 'spki' });
    }
    if (material instanceof Uint8Array) {
      if (material.length !== 32) return null;
      const der = Buffer.concat([Buffer.from(ED25519_SPKI_PREFIX, 'hex'), Buffer.from(material)]);
      return createPublicKey({ key: der, format: 'der', type: 'spki' });
    }
    return material;
  } catch {
    return null;
  }
}

// --- verification ------------------------------------------------------------

/**
 * Verifies a mandate's Ed25519 signature over its canonical unsigned form.
 *
 * Structural validation is `parseMandate`'s job; this answers the narrower
 * question "does the holder of the key named by `keyId` sign these exact
 * bytes?". Anything malformed, unsigned-by-a-trusted-key, or signed over
 * different bytes is `mandate-unverified`. The validity window is not judged
 * here — that is `inScope`'s, with its own reason codes.
 */
export function verifyMandate(
  mandate: Mandate,
  options?: VerifyMandateOptions | PublicKeyResolver,
): MandateVerification {
  const unverified: MandateVerification = { valid: false, failures: ['mandate-unverified'] };
  try {
    if (mandate === null || typeof mandate !== 'object') return unverified;
    const { signature, ...unsigned } = mandate;
    if (typeof signature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(signature)) return unverified;
    const keyId = mandate.authorisedBy?.keyId;
    if (typeof keyId !== 'string' || keyId.length === 0) return unverified;

    const resolveKey =
      typeof options === 'function' ? options : (options?.resolveKey ?? failClosedKeyResolver);
    let material: PublicKeyMaterial | null | undefined;
    try {
      material = resolveKey(keyId);
    } catch {
      return unverified;
    }
    if (material === null || material === undefined) return unverified;
    const publicKey = toPublicKey(material);
    if (publicKey === null) return unverified;

    const bytes = mandateBytes(unsigned as UnsignedMandate);
    const signatureBytes = Buffer.from(signature, 'hex');
    if (signatureBytes.length !== 64) return unverified;
    let ok = false;
    try {
      ok = verify(null, bytes, publicKey, signatureBytes);
    } catch {
      return unverified;
    }
    if (!ok) return unverified;
    return { valid: true, failures: [], digest: mandateDigest(unsigned as UnsignedMandate) };
  } catch {
    return unverified;
  }
}

// --- parsing -----------------------------------------------------------------

const TOP_LEVEL_FIELDS = [
  'version',
  'id',
  'authorisedBy',
  'issuedAt',
  'notBefore',
  'notAfter',
  'selectors',
  'methods',
  'paths',
  'ports',
  'allowInsecure',
  'blastRadius',
  'rateLimitPerMinute',
  'signature',
] as const;

const BLAST_RADII: readonly BlastRadius[] = ['read-only', 'mutating', 'availability-affecting'];
const CONTROL = /[\u0000-\u001f\u007f]/;
const ISO_TIMESTAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function typeName(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'an array';
  return `a ${typeof value}`;
}

function checkKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  where: string,
  issues: string[],
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) issues.push(`${where}/${key}: unknown field`);
  }
  for (const key of allowed) {
    if (!(key in record)) issues.push(`${where}/${key}: required field is missing`);
  }
}

function asNonEmptyString(
  value: unknown,
  where: string,
  issues: string[],
  maxLength = 256,
): string | null {
  if (typeof value !== 'string') {
    issues.push(`${where}: expected a string, got ${typeName(value)}`);
    return null;
  }
  if (value.length === 0 || value.length > maxLength) {
    issues.push(`${where}: expected 1-${maxLength} characters, got ${value.length}`);
    return null;
  }
  if (CONTROL.test(value)) {
    issues.push(`${where}: contains a control character`);
    return null;
  }
  return value;
}

/** Parses an ISO-8601 timestamp to epoch milliseconds, or null when invalid. */
function parseTimestamp(value: unknown, where: string, issues: string[]): number | null {
  if (typeof value !== 'string') {
    issues.push(`${where}: expected an ISO-8601 timestamp string, got ${typeName(value)}`);
    return null;
  }
  const match = ISO_TIMESTAMP.exec(value);
  if (match === null) {
    issues.push(`${where}: ${JSON.stringify(value)} is not an ISO-8601 timestamp with a time and zone`);
    return null;
  }
  const [, year, month, day, hour, minute, second] = match as unknown as string[];
  const y = Number(year);
  const mo = Number(month);
  const d = Number(day);
  const h = Number(hour);
  const mi = Number(minute);
  const s = Number(second);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (
    mo < 1 || mo > 12 || daysInMonth === undefined || d < 1 || d > daysInMonth ||
    h > 23 || mi > 59 || s > 59
  ) {
    issues.push(`${where}: ${JSON.stringify(value)} is not a real calendar time`);
    return null;
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    issues.push(`${where}: ${JSON.stringify(value)} does not parse as a timestamp`);
    return null;
  }
  return parsed;
}

function parseSelector(value: unknown, where: string, issues: string[]): ScopeSelector | null {
  if (!isRecord(value)) {
    issues.push(`${where}: expected an object, got ${typeName(value)}`);
    return null;
  }
  checkKeys(value, ['kind', 'value'], where, issues);
  const { kind, value: raw } = value;
  if (kind !== 'host' && kind !== 'suffix' && kind !== 'cidr') {
    issues.push(`${where}/kind: expected 'host', 'suffix' or 'cidr', got ${JSON.stringify(kind)}`);
    return null;
  }
  if (typeof raw !== 'string' || raw.length === 0) {
    issues.push(`${where}/value: expected a non-empty string, got ${typeName(raw)}`);
    return null;
  }
  if (CONTROL.test(raw)) {
    issues.push(`${where}/value: contains a control character`);
    return null;
  }
  if (raw === '*') {
    issues.push(`${where}/value: a bare '*' matches every host and is refused as wildcard overreach`);
    return null;
  }
  if (kind === 'host') {
    if (raw.includes('*')) {
      issues.push(`${where}/value: a host selector must not contain '*'; use kind 'suffix' for a subdomain pattern`);
      return null;
    }
    if (/^[0-9.]+$/.test(raw) && parseIPv4(raw) === null) {
      issues.push(`${where}/value: ${JSON.stringify(raw)} is not a valid IPv4 address`);
      return null;
    }
    if (!isHostname(raw)) {
      issues.push(`${where}/value: ${JSON.stringify(raw)} is not a lowercase hostname`);
      return null;
    }
    return { kind, value: raw };
  }
  if (kind === 'suffix') {
    if (!raw.startsWith('*.')) {
      issues.push(`${where}/value: a suffix selector must look like '*.example.com', got ${JSON.stringify(raw)}`);
      return null;
    }
    const base = suffixBase(raw);
    if (base.includes('*')) {
      issues.push(`${where}/value: only the leading '*.' may be a wildcard in ${JSON.stringify(raw)}`);
      return null;
    }
    if (parseIPv4(base) !== null) {
      issues.push(`${where}/value: ${JSON.stringify(raw)} is an address pattern, not a hostname suffix`);
      return null;
    }
    if (!isHostname(base, 2)) {
      issues.push(
        `${where}/value: ${JSON.stringify(raw)} needs a base of at least two labels; a one-label suffix matches a whole namespace`,
      );
      return null;
    }
    return { kind, value: raw };
  }
  // cidr
  if (raw.includes(':')) {
    issues.push(`${where}/value: ${JSON.stringify(raw)} is IPv6; only IPv4 CIDRs are supported`);
    return null;
  }
  const cidr = parseCidr(raw);
  if (cidr === null) {
    issues.push(
      `${where}/value: ${JSON.stringify(raw)} is not a canonical IPv4 CIDR (host bits must be zero, e.g. '10.0.0.0/24')`,
    );
    return null;
  }
  if (cidr.prefix === 0) {
    issues.push(`${where}/value: ${JSON.stringify(raw)} matches every IPv4 address and is refused as wildcard overreach`);
    return null;
  }
  return { kind, value: raw };
}

function decodeSegment(segment: string): string | null {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

/**
 * Strictly validates a mandate document.
 *
 * Accepts either an already-parsed JSON value or a JSON string. Throws
 * {@link MandateParseError} naming every offending field. Methods are
 * normalised to uppercase and the signature to lowercase hex, so the returned
 * mandate is the form verification expects; an issuer signs that same form
 * (see {@link signMandate}).
 */
export function parseMandate(input: unknown): Mandate {
  let document: unknown = input;
  if (typeof input === 'string') {
    try {
      document = JSON.parse(input) as unknown;
    } catch (error) {
      throw new MandateParseError([
        `(root): not JSON (${error instanceof Error ? error.message : String(error)})`,
      ]);
    }
  }
  if (!isRecord(document)) {
    throw new MandateParseError([`(root): expected a mandate object, got ${typeName(document)}`]);
  }

  const issues: string[] = [];
  checkKeys(document, TOP_LEVEL_FIELDS, '', issues);
  const at = (field: string): string => `/${field}`;

  if (document.version !== 1) {
    issues.push(`/version: expected 1, got ${JSON.stringify(document.version)}`);
  }

  const id = asNonEmptyString(document.id, at('id'), issues, 128);
  if (id !== null && id.trim() !== id) issues.push('/id: must not have leading or trailing whitespace');

  let authorisedBy: Mandate['authorisedBy'] | null = null;
  if (!isRecord(document.authorisedBy)) {
    issues.push(`/authorisedBy: expected an object with name and keyId, got ${typeName(document.authorisedBy)}`);
  } else {
    checkKeys(document.authorisedBy, ['name', 'keyId'], '/authorisedBy', issues);
    const name = asNonEmptyString(document.authorisedBy.name, '/authorisedBy/name', issues, 128);
    const keyId = asNonEmptyString(document.authorisedBy.keyId, '/authorisedBy/keyId', issues, 128);
    if (name !== null && name.trim() !== name) {
      issues.push('/authorisedBy/name: must not have leading or trailing whitespace');
    }
    if (keyId !== null && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(keyId)) {
      issues.push(`/authorisedBy/keyId: ${JSON.stringify(keyId)} is not a key id (letters, digits, '.', '_' or '-')`);
    }
    if (name !== null && keyId !== null) authorisedBy = { name, keyId };
  }

  const issuedAtMs = parseTimestamp(document.issuedAt, at('issuedAt'), issues);
  const notBeforeMs = parseTimestamp(document.notBefore, at('notBefore'), issues);
  const notAfterMs = parseTimestamp(document.notAfter, at('notAfter'), issues);
  if (notBeforeMs !== null && notAfterMs !== null && notBeforeMs >= notAfterMs) {
    issues.push('/notBefore: the window is empty or inverted (notBefore must be before notAfter)');
  }
  if (issuedAtMs !== null && notAfterMs !== null && issuedAtMs > notAfterMs) {
    issues.push('/issuedAt: the mandate was issued after its window closes');
  }

  const selectors: ScopeSelector[] = [];
  if (!Array.isArray(document.selectors)) {
    issues.push(`/selectors: expected a non-empty array, got ${typeName(document.selectors)}`);
  } else if (document.selectors.length === 0) {
    issues.push('/selectors: at least one selector is required; an empty list authorises nothing and says so nowhere');
  } else if (document.selectors.length > 256) {
    issues.push(`/selectors: ${document.selectors.length} selectors exceed the 256 cap`);
  } else {
    const seen = new Set<string>();
    document.selectors.forEach((entry, index) => {
      const parsed = parseSelector(entry, `/selectors/${index}`, issues);
      if (parsed === null) return;
      const key = `${parsed.kind}:${parsed.value}`;
      if (seen.has(key)) {
        issues.push(`/selectors/${index}: duplicate selector ${JSON.stringify(parsed.value)}`);
        return;
      }
      seen.add(key);
      selectors.push(parsed);
    });
  }

  const methods: string[] = [];
  if (!Array.isArray(document.methods)) {
    issues.push(`/methods: expected a non-empty array, got ${typeName(document.methods)}`);
  } else if (document.methods.length === 0) {
    issues.push('/methods: at least one method is required');
  } else if (document.methods.length > 64) {
    issues.push(`/methods: ${document.methods.length} methods exceed the 64 cap`);
  } else {
    const seen = new Set<string>();
    document.methods.forEach((entry, index) => {
      const where = `/methods/${index}`;
      if (typeof entry !== 'string') {
        issues.push(`${where}: expected a method string, got ${typeName(entry)}`);
        return;
      }
      if (entry === '*') {
        issues.push(`${where}: a bare '*' permits every method and is refused as wildcard overreach`);
        return;
      }
      if (!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(entry)) {
        issues.push(`${where}: ${JSON.stringify(entry)} is not an HTTP method token`);
        return;
      }
      const method = entry.toUpperCase();
      if (seen.has(method)) {
        issues.push(`${where}: duplicate method ${JSON.stringify(method)}`);
        return;
      }
      seen.add(method);
      methods.push(method);
    });
  }

  const paths: string[] = [];
  if (!Array.isArray(document.paths)) {
    issues.push(`/paths: expected an array (empty means all paths), got ${typeName(document.paths)}`);
  } else if (document.paths.length > 512) {
    issues.push(`/paths: ${document.paths.length} path rules exceed the 512 cap`);
  } else {
    const seen = new Set<string>();
    document.paths.forEach((entry, index) => {
      const where = `/paths/${index}`;
      if (typeof entry !== 'string') {
        issues.push(`${where}: expected a path string, got ${typeName(entry)}`);
        return;
      }
      if (entry === '*') {
        issues.push(`${where}: a bare '*' is refused; write '/*' or leave paths empty for all paths`);
        return;
      }
      if (!isPathRule(entry)) {
        issues.push(
          `${where}: ${JSON.stringify(entry)} is not an absolute path rule ('/api/*', '/health'); '*', if present, must be the final character after a '/'`,
        );
        return;
      }
      const traverses = entry
        .split('/')
        .some((segment) => segment === '.' || segment === '..' || decodeSegment(segment) === '.' || decodeSegment(segment) === '..');
      if (traverses) {
        issues.push(`${where}: ${JSON.stringify(entry)} contains a '.' or '..' segment, literal or encoded`);
        return;
      }
      if (seen.has(entry)) {
        issues.push(`${where}: duplicate path rule ${JSON.stringify(entry)}`);
        return;
      }
      seen.add(entry);
      paths.push(entry);
    });
  }

  const ports: number[] = [];
  if (!Array.isArray(document.ports)) {
    issues.push(`/ports: expected a non-empty array, got ${typeName(document.ports)}`);
  } else if (document.ports.length === 0) {
    issues.push('/ports: at least one port is required');
  } else if (document.ports.length > 256) {
    issues.push(`/ports: ${document.ports.length} ports exceed the 256 cap`);
  } else {
    const seen = new Set<number>();
    document.ports.forEach((entry, index) => {
      const where = `/ports/${index}`;
      if (typeof entry !== 'number' || !Number.isInteger(entry) || entry < 1 || entry > 65535) {
        issues.push(`${where}: expected an integer port 1-65535, got ${JSON.stringify(entry)}`);
        return;
      }
      if (seen.has(entry)) {
        issues.push(`${where}: duplicate port ${entry}`);
        return;
      }
      seen.add(entry);
      ports.push(entry);
    });
  }

  if (typeof document.allowInsecure !== 'boolean') {
    issues.push(`/allowInsecure: expected a boolean, got ${typeName(document.allowInsecure)}`);
  }

  if (!BLAST_RADII.includes(document.blastRadius as BlastRadius)) {
    issues.push(
      `/blastRadius: expected one of ${BLAST_RADII.join(', ')}, got ${JSON.stringify(document.blastRadius)}`,
    );
  }

  const rate = document.rateLimitPerMinute;
  if (typeof rate !== 'number' || !Number.isInteger(rate) || rate < 1 || rate > 1_000_000) {
    issues.push(`/rateLimitPerMinute: expected an integer 1-1000000, got ${JSON.stringify(rate)}`);
  }

  let signature: string | null = null;
  if (typeof document.signature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(document.signature)) {
    issues.push('/signature: expected a 128-character hex Ed25519 signature');
  } else {
    signature = document.signature.toLowerCase();
  }

  if (issues.length > 0) throw new MandateParseError(issues);

  return {
    version: 1,
    id: id as string,
    authorisedBy: authorisedBy as Mandate['authorisedBy'],
    issuedAt: document.issuedAt as string,
    notBefore: document.notBefore as string,
    notAfter: document.notAfter as string,
    selectors,
    methods,
    paths,
    ports,
    allowInsecure: document.allowInsecure as boolean,
    blastRadius: document.blastRadius as BlastRadius,
    rateLimitPerMinute: rate as number,
    signature: signature as string,
  };
}
