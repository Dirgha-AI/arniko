/**
 * Everything a third party's text passes through before it is stored.
 *
 * R5 (invisible ranges), R9 (redaction) and R4 (caps) are applied here, in one
 * place, on the way in. Applying them on the way out would leave the payload in
 * the store, where the next consumer, export or projection would find it again.
 *
 * The stored form is NFKC-normalised so two spellings of the same advisory
 * produce the same bytes and therefore the same content id, then stripped of the
 * ranges that exist to make a machine read text a person does not. The digest of
 * what arrived is recorded by the caller, so an audit can compare input with
 * output and see exactly what was removed.
 */

import { redactExcerpt } from '../contract/normalise.js';

/** Caps from the design, enforced at ingest so a hostile feed cannot store a payload. */
export const CAPS = {
  note: 2000,
  assertion: 4096,
  ref: 512,
  itemBytes: 64 * 1024,
  checkFileBytes: 64 * 1024,
  queryItems: 256,
  queryBytes: 2 * 1024 * 1024,
} as const;

// C0 and C1 except tab and newline, the bidi overrides and isolates, the
// zero-width set, and the tag characters. Written as one class so a reader can
// check it against the ranges the design names.
const INVISIBLE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

/** NFKC, then the invisible ranges removed, then credentials redacted, then capped. */
export function cleanText(value: string, limit: number): string {
  const normalised = value.normalize('NFKC').replace(INVISIBLE, '');
  const redacted = redactExcerpt(normalised);
  return redacted.length > limit ? redacted.slice(0, limit) : redacted;
}

/** A path inside a check bundle: no traversal, no absolute paths, no separators that escape. */
export function cleanPath(value: string): string {
  const normalised = value.replace(/\\/g, '/');
  if (normalised.startsWith('/') || normalised.split('/').includes('..')) {
    throw new Error(`check file path ${JSON.stringify(value)} escapes the check directory`);
  }
  return normalised;
}

/** An identifier-shaped string: trimmed, NFKC, invisible ranges gone, capped. */
export function cleanIdentifier(value: string, limit = CAPS.ref): string {
  return cleanText(value, limit).trim();
}
