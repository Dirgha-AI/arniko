/**
 * Unwrapping an encoded value so a rule can read it.
 *
 * A credential is often committed twice over: once as the value, once as the
 * value inside a base64 blob in a Kubernetes `Secret`, a `DATA` line in a
 * Dockerfile, or a percent-encoded pipeline variable. A scan that only reads the
 * literal text sees none of those.
 *
 * Three guarantees hold here, and each one exists because the alternative is the
 * false-positive class this pack already refuses:
 *
 * 1. **A decode must round-trip.** A candidate is decoded only when re-encoding
 *    the bytes reproduces the candidate exactly. A run of characters that is
 *    merely base64-shaped is not a base64 value, and decoding its stray bits
 *    would invent a payload.
 * 2. **A decoded payload must be text.** Control bytes mean the candidate was a
 *    compressed file, an image or a hash, and a rule tried against that noise
 *    fires on nothing real.
 * 3. **A decode that matches nothing reports nothing.** There is no "suspicious
 *    encoded blob" finding. A candidate is a way to find a credential, not a
 *    finding on its own, so a decode with no match is silence.
 *
 * The chain is recorded rather than collapsed: a finding says which encodings
 * were unwrapped, in order, so a reader can reproduce the value from the file by
 * hand instead of trusting the tool.
 */

import type { DecodePolicy, DecodeStep, SecretEncoding } from './types.js';

/** Longest encoded run worth decoding: past this it is a file, not a value. */
const MAX_ENCODED_LENGTH = 96 * 1024;

/** Longest decoded payload a rule is tried against. */
const MAX_DECODED_LENGTH = 64 * 1024;

/** Candidates one piece of text may yield before the pass stops. */
const MAX_CANDIDATES = 256;

/** A candidate found in some text. */
interface Candidate {
  raw: string;
  encoding: SecretEncoding;
  index: number;
}

export interface DecodedCandidate {
  /** The fully decoded text. */
  text: string;
  /** Encodings unwrapped, outermost first. */
  steps: DecodeStep[];
  /** Offset in the scanned text where the outermost encoded form begins. */
  offset: number;
}

export interface DecodeOptions extends Partial<DecodePolicy> {
  /** Candidates one text may yield. Defaults to 256. */
  maxCandidates?: number;
}

const BASE64_RUN = /[A-Za-z0-9+/]{16,}={0,2}/g;
const BASE64URL_RUN = /[A-Za-z0-9_-]{16,}={0,2}/g;
const HEX_RUN = /[0-9a-fA-F]{32,}/g;
const PERCENT_RUN = /[A-Za-z0-9%.~!$&'()*+,;=:@/?_-]{8,}/g;
const PERCENT_ESCAPE = /%[0-9A-Fa-f]{2}/g;

/** True when a decoded payload is text a person could have typed. */
export function isText(buffer: Buffer): boolean {
  if (buffer.length === 0) return false;
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    return false;
  }
  for (const character of text) {
    const code = character.codePointAt(0) ?? 0;
    if (code === 0x09 || code === 0x0a || code === 0x0d) continue;
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

/**
 * Base64, decoded strictly.
 *
 * The round-trip check is the whole point: `Buffer.from` ignores characters it
 * does not recognise and pads what it is given, so without it any 16-character
 * run of letters and digits would "decode" to bytes that mean nothing.
 */
function fromBase64(raw: string, urlSafe: boolean): Buffer | null {
  const unpadded = raw.replace(/=+$/, '');
  if (unpadded.length < 16 || unpadded.length % 4 === 1) return null;
  if (urlSafe ? !/^[A-Za-z0-9_-]+$/.test(unpadded) : !/^[A-Za-z0-9+/]+$/.test(unpadded)) return null;
  const canonical = urlSafe ? unpadded.replace(/-/g, '+').replace(/_/g, '/') : unpadded;
  const buffer = Buffer.from(canonical, 'base64');
  if (buffer.length === 0) return null;
  const reencoded = (urlSafe ? buffer.toString('base64url') : buffer.toString('base64')).replace(/=+$/, '');
  return reencoded === unpadded ? buffer : null;
}

function fromHex(raw: string): Buffer | null {
  if (raw.length % 2 !== 0) return null;
  if (!/^[0-9a-fA-F]+$/.test(raw)) return null;
  const buffer = Buffer.from(raw, 'hex');
  if (buffer.length === 0) return null;
  return buffer.toString('hex') === raw.toLowerCase() ? buffer : null;
}

/**
 * Percent-decoding, strictly.
 *
 * An invalid escape rejects the whole candidate rather than leaving `%4` in the
 * payload, because a half-decoded string would be matched as if it were the
 * value the file holds.
 */
function fromPercent(raw: string): Buffer | null {
  const bytes: number[] = [];
  const characters = Array.from(raw);
  for (let index = 0; index < characters.length; index += 1) {
    const character = characters[index] as string;
    if (character !== '%') {
      bytes.push(...Buffer.from(character, 'utf8'));
      continue;
    }
    const escape = characters.slice(index + 1, index + 3).join('');
    if (!/^[0-9A-Fa-f]{2}$/.test(escape)) return null;
    bytes.push(Number.parseInt(escape, 16));
    index += 2;
  }
  return bytes.length === 0 ? null : Buffer.from(bytes);
}

function decodeBytes(candidate: Candidate): Buffer | null {
  switch (candidate.encoding) {
    case 'base64':
      return fromBase64(candidate.raw, false);
    case 'base64url':
      return fromBase64(candidate.raw, true);
    case 'hex':
      return fromHex(candidate.raw);
    case 'url':
      return fromPercent(candidate.raw);
  }
}

function candidatesIn(text: string, encodings: readonly SecretEncoding[]): Candidate[] {
  const found: Candidate[] = [];
  const add = (
    encoding: SecretEncoding,
    pattern: RegExp,
    accepts: (raw: string) => boolean,
    present: (text: string) => boolean = () => true
  ): void => {
    if (!encodings.includes(encoding)) return;
    // A cheap test first: percent escapes need a '%' and base64url needs one of
    // its two distinguishing characters, so a file without them costs one
    // substring search rather than a sweep. Neither test can exclude a value the
    // pattern would have matched, because both characters are in the pattern.
    if (!present(text)) return;
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(text)) !== null) {
      if (match[0].length === 0) {
        pattern.lastIndex += 1;
        continue;
      }
      if (match[0].length > MAX_ENCODED_LENGTH) continue;
      if (!accepts(match[0])) continue;
      found.push({ raw: match[0], encoding, index: match.index });
    }
  };

  add('hex', HEX_RUN, (raw) => raw.length % 2 === 0);
  add('url', PERCENT_RUN, (raw) => (raw.match(PERCENT_ESCAPE) ?? []).length >= 4, (body) => body.includes('%'));
  add('base64url', BASE64URL_RUN, (raw) => /[_-]/.test(raw), (body) => body.includes('-') || body.includes('_'));
  add('base64', BASE64_RUN, (raw) => raw.length >= 20 || /[+/=]/.test(raw));

  // One run can match several alphabets: a hex digest is also a valid base64
  // string. All of them are tried rather than one guessed at, because a wrong
  // guess either loses the value or misnames the encoding in the finding. The
  // sort puts the most specific alphabet first, so the chain a finding reports
  // is the name a person would give it.
  const priority: Record<SecretEncoding, number> = { hex: 0, url: 1, base64url: 2, base64: 3 };
  return found.sort(
    (a, b) =>
      a.index - b.index || a.raw.length - b.raw.length || priority[a.encoding] - priority[b.encoding]
  );
}

function length(candidate: Candidate): number {
  return candidate.raw.length;
}

/**
 * Every distinct value this text decodes to, with the chain that produced it.
 *
 * `maxDepth` of two reads a value wrapped twice; a third wrap is not attempted,
 * because each level multiplies the candidates and a payload wrapped three times
 * is a file rather than a credential.
 */
export function decodeCandidates(text: string, options: DecodeOptions = {}): DecodedCandidate[] {
  const encodings = options.encodings ?? (['base64', 'base64url', 'hex', 'url'] as SecretEncoding[]);
  const maxDepth = Math.max(1, options.maxDepth ?? 2);
  const budget = { remaining: options.maxCandidates ?? MAX_CANDIDATES };
  const found: DecodedCandidate[] = [];
  const seen = new Set<string>();

  const walk = (current: string, steps: DecodeStep[], offset: number, depth: number): void => {
    if (depth >= maxDepth) return;
    for (const candidate of candidatesIn(current, encodings)) {
      if (budget.remaining <= 0) return;
      budget.remaining -= 1;
      const bytes = decodeBytes(candidate);
      if (bytes === null || bytes.length > MAX_DECODED_LENGTH) continue;
      if (!isText(bytes)) continue;
      const decoded = bytes.toString('utf8');
      // A payload that decodes to itself, or to nothing a rule could read, is
      // not worth another level of unwrapping.
      if (decoded === current) continue;
      const chain = [...steps, { encoding: candidate.encoding, length: length(candidate) }];
      const at = depth === 0 ? offset + candidate.index : offset;
      if (!seen.has(decoded)) {
        seen.add(decoded);
        found.push({ text: decoded, steps: chain, offset: at });
      }
      walk(decoded, chain, at, depth + 1);
    }
  };

  walk(text, [], 0, 0);
  return found;
}

/** How a finding says it was encoded, in words a reader can check. */
export function describeDecode(steps: readonly DecodeStep[]): string {
  if (steps.length === 0) return '';
  const names = steps.map((step) => step.encoding);
  if (names.length === 1) return `${names[0]}-encoded`;
  return `encoded as ${names.slice(0, -1).join(' then ')} then ${names[names.length - 1]}`;
}
