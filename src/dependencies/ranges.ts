/**
 * OSV affected ranges: does this version fall inside one?
 *
 * An OSV range is a list of events that partition a version line into intervals.
 * The affected set is the union of `[introduced, fixed)` intervals plus
 * `[introduced, last_affected]` when a range closes inclusively. The
 * implementation below computes interval membership directly, because folding a
 * running flag over the event list gets a version between two advisory windows
 * wrong — and being wrong in that direction is the defect this project exists to
 * prevent.
 */

import type { Ecosystem } from './ecosystems.js';
import { compareVersions, formatFor } from './versions/index.js';
import { compareParsedSemver, parseSemver } from './versions/semver.js';

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type: string;
  repo?: string;
  events: OsvEvent[];
}

export type RangeTypeName = 'SEMVER' | 'ECOSYSTEM';

export interface MatchedWindow {
  type: RangeTypeName;
  range: string | null;
  /** The lower bound that admitted the version. `0` means "from the beginning". */
  introduced: string | null;
  /** Every `fixed` event at or above the version in this range. */
  fixed: string[];
  lastAffected: string | null;
}

export type RangeEvaluation =
  | { kind: 'affected'; window: MatchedWindow }
  | { kind: 'outside' }
  | { kind: 'unsupported'; rangeType: string }
  | { kind: 'unparseable'; detail: string };

/** OSV range types that order versions Arniko can compare. */
const ORDERED_TYPES: Record<string, RangeTypeName> = { SEMVER: 'SEMVER', ECOSYSTEM: 'ECOSYSTEM' };

function compare(type: RangeTypeName, ecosystem: Ecosystem, left: string, right: string): number {
  if (type === 'SEMVER') {
    const a = parseSemver(left);
    const b = parseSemver(right);
    if (a && b) return compareParsedSemver(a, b);
    return compareVersions(ecosystem, left, right);
  }
  return compareVersions(ecosystem, left, right);
}

/** True when a looked-up range type is one this matcher can evaluate. */
export function isOrderedRangeType(rangeType: string | undefined): boolean {
  return rangeType !== undefined && Object.hasOwn(ORDERED_TYPES, rangeType);
}

/**
 * One range against one version.
 *
 * A `0` lower bound matches everything, which is how the feed spells "affected
 * from the first release". The OSV schema requires an event list to open with
 * `introduced`, so a range that opens with `fixed`, `last_affected` or `limit`,
 * or that closes before it opens, is reported as unreadable rather than being
 * guessed at: "no window matched" would call the package clean on a range we
 * never understood.
 */
export function evaluateRange(ecosystem: Ecosystem, range: OsvRange, version: string): RangeEvaluation {
  const type = ORDERED_TYPES[range.type];
  if (!type) return { kind: 'unsupported', rangeType: range.type };

  let lower: string | null = null;
  let open = false;
  let fixed: string[] = [];
  let openedAtLeastOnce = false;

  /**
   * Whether the version falls inside the open interval closed by `upper`.
   *
   * Both bounds are checked. Checking only the upper one turns a window that
   * opens above the installed version — the second window of a multi-window
   * advisory — into a match, which is how a fixed package gets reported as
   * affected.
   */
  const close = (upper: string, inclusive: boolean): boolean => {
    if (!open) return false;
    if (lower !== null && lower !== '0' && compare(type, ecosystem, version, lower) < 0) return false;
    const belowUpper = compare(type, ecosystem, version, upper);
    return inclusive ? belowUpper <= 0 : belowUpper < 0;
  };

  try {
    for (const event of range.events ?? []) {
      if (event.introduced !== undefined) {
        lower = event.introduced;
        open = true;
        openedAtLeastOnce = true;
        continue;
      }
      if (event.fixed !== undefined) {
        if (!open && !openedAtLeastOnce) {
          return { kind: 'unparseable', detail: 'the range closes before any introduced event opens it' };
        }
        if (open && close(event.fixed, false)) {
          fixed = [event.fixed];
          return {
            kind: 'affected',
            window: { type, range: null, introduced: lower, fixed, lastAffected: null },
          };
        }
        open = false;
        lower = null;
        continue;
      }
      if (event.last_affected !== undefined) {
        if (!open && !openedAtLeastOnce) {
          return { kind: 'unparseable', detail: 'the range closes before any introduced event opens it' };
        }
        if (open && close(event.last_affected, true)) {
          return {
            kind: 'affected',
            window: { type, range: null, introduced: lower, fixed: [], lastAffected: event.last_affected },
          };
        }
        open = false;
        lower = null;
        continue;
      }
      if (event.limit !== undefined) {
        if (!open && !openedAtLeastOnce) {
          return { kind: 'unparseable', detail: 'the range closes before any introduced event opens it' };
        }
        if (open && close(event.limit, false)) {
          return {
            kind: 'affected',
            window: { type, range: null, introduced: lower, fixed: [], lastAffected: null },
          };
        }
        open = false;
        lower = null;
      }
    }

    // An unterminated interval runs to the end of the version line.
    if (open && (lower === null || lower === '0' || compare(type, ecosystem, version, lower) >= 0)) {
      return {
        kind: 'affected',
        window: { type, range: null, introduced: lower, fixed: [], lastAffected: null },
      };
    }
    return { kind: 'outside' };
  } catch (error) {
    return {
      kind: 'unparseable',
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Every fix version a range records at or above the installed version, so a
 * remediation line can say what to upgrade to.
 */
export function fixVersionsFrom(
  ecosystem: Ecosystem,
  range: OsvRange,
  version: string,
): string[] {
  const type = ORDERED_TYPES[range.type];
  if (!type) return [];
  const fixes = new Set<string>();
  for (const event of range.events ?? []) {
    if (event.fixed === undefined) continue;
    try {
      if (compare(type, ecosystem, event.fixed, version) > 0) fixes.add(event.fixed);
    } catch {
      // A fix string this matcher cannot order is left out rather than guessed at.
    }
  }
  return [...fixes];
}

/** The format a range type orders in, for a caller that needs to name it. */
export function formatForRange(type: RangeTypeName, ecosystem: Ecosystem): string {
  return type === 'SEMVER' ? 'semver' : formatFor(ecosystem);
}
