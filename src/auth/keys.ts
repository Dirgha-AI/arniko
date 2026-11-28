import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/** Prefix every issued key carries, so a leaked one is recognisable. */
export const API_KEY_PREFIX = 'arniko_sk_';

const DIGEST_PATTERN = /^[0-9a-f]{64}$/;

/** Generate a bearer token. Returned once at issuance; only its digest is stored. */
export function generateApiKey(): string {
  return `${API_KEY_PREFIX}${randomBytes(32).toString('base64url')}`;
}

/** The value stored at rest: SHA-256 of the token, hex. */
export function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

/** The non-secret part of a token, for logs and for telling keys apart in a list. */
export function tokenPrefix(token: string): string {
  const prefix = API_KEY_PREFIX;
  if (!token.startsWith(prefix)) return token.slice(0, 8);
  return token.slice(0, prefix.length + 4);
}

/**
 * Compare two digests without leaking, through timing, how many leading bytes
 * matched. Both sides are fixed-length hex, so a length mismatch means a
 * malformed row and is treated as a failed comparison.
 */
export function digestsEqual(a: string, b: string): boolean {
  if (!DIGEST_PATTERN.test(a) || !DIGEST_PATTERN.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

/**
 * The shortest token the service will look at.
 *
 * A configured key below this length can never authenticate, which is why boot
 * refuses one outright: a key that silently never works is worse than a key the
 * process declines to start with.
 */
export const MIN_API_KEY_LENGTH = 16;

/** The longest token worth hashing; anything past this is not a key we issued. */
export const MAX_API_KEY_LENGTH = 512;

/** Whether a string presented by a client could be a token this service issued. */
export function looksLikeApiKey(token: string): boolean {
  return token.length >= MIN_API_KEY_LENGTH && token.length <= MAX_API_KEY_LENGTH;
}
