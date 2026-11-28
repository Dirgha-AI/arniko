/**
 * Canonical serialisation.
 *
 * Two runs over the same input must produce byte-identical output, so a
 * customer can prove nothing changed between them. `JSON.stringify` alone does
 * not give that: key order follows insertion order, which follows whatever
 * order scanners happened to finish in. This sorts every object's keys by code
 * unit, keeps array order as the writer set it, and emits no insignificant
 * whitespace.
 *
 * The normaliser emits findings and scanners in a defined order (see
 * `normalise.ts`); this module is the last step that removes the remaining
 * accident, which is key insertion order.
 */

import { createHash } from 'node:crypto';
import type { Digest } from './types.js';

/** Sorts object keys recursively and serialises with no insignificant space. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalise(value));
}

/** The same ordering, indented for a human reading a redirected file. */
export function canonicalJsonPretty(value: unknown): string {
  return JSON.stringify(canonicalise(value), null, 2);
}

/** The canonical form as a value, for callers that need to inspect it. */
export function canonicalise(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalise);
  if (value === null || typeof value !== 'object') return value;

  const source = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(source).sort(compareCodeUnits)) {
    const entry = source[key];
    if (entry === undefined) continue;
    out[key] = canonicalise(entry);
  }
  return out;
}

/** `sha256:` plus the hex digest of the canonical form. */
export function digest(value: unknown): Digest {
  return `sha256:${createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex')}`;
}

/** Plain code-unit ordering: stable across platforms, locales and Node versions. */
export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
