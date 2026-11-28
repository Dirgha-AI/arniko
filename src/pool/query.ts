/**
 * Reading the pool.
 *
 * A query returns states that were established for the scope the caller asked
 * about, and nothing else. Two rules shape it:
 *
 * 1. **Silence never leaks downward.** A consumer that does not verify seals
 *    receives `not_applicable` and `unreachable` as `present` with the original in
 *    `withheld`, because the only direction of error that causes harm is telling
 *    someone they are not affected. The projection is marked, so a caller can tell
 *    it happened.
 * 2. **A result is bounded.** 256 items and 2 MB, because a model's attention is
 *    the resource an injection attack spends.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CAPS } from './sanitise.js';
import { canonicalJson } from '../contract/canonical.js';
import { leafDigest, rootFromPath, verifyHeader } from './seal.js';
import type { BundleManifest, PoolItem, PoolState } from './types.js';

export interface QuerySelector {
  /** A CVE, GHSA or other vulnerability id. Case-insensitive. */
  vulnerability?: string;
  /** A purl or a prefix of one (`pkg:npm/lodash`). */
  purl?: string;
  /** Only these states. */
  state?: PoolState[];
  /** Whether the caller verified seals. Defaults to false, which is the strictest projection. */
  verified?: boolean;
  /**
   * The issuer keys this reader trusts. A silence is only passed through when the
   * item's path reaches a root signed by one of them: a path to an unpinned root
   * proves the bundle is internally consistent, not that the issuer wrote it.
   */
  trustedKeys?: string[];
  limit?: number;
}

export interface ProjectedItem {
  id: string;
  vulnerability: string;
  state: PoolState;
  /** The state as stored, present only when the projection changed it. */
  withheld?: PoolState;
  scope: PoolItem['scope'];
  evidence: Array<{ kind: string; ref: string; digest: string; issuer?: { name: string } }>;
  trust: PoolItem['trust'];
  licence: PoolItem['licence'];
  /** Whether this item's seal was walked to the signed root during this read. */
  sealed: boolean;
  withdrawn: PoolItem['withdrawn'];
}

export interface QueryResult {
  bundle: string | null;
  issuer: string | null;
  items: ProjectedItem[];
  /** True when the caps stopped the result short, so a caller knows it saw a prefix. */
  truncated: boolean;
  bytes: number;
  /** Why a strict-looking query returned nothing, when that is the reason. */
  note?: string;
}

function loadManifest(dir: string): BundleManifest | null {
  const path = join(dir, 'manifest.json');
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as BundleManifest;
  } catch {
    return null;
  }
}

/**
 * Whether one item's seal reaches the root the header signed.
 *
 * This is the arithmetic half only: it says the item is in the tree the header's
 * root describes. Whether that root belongs to somebody the reader trusts is
 * `queryBundle`'s question, because it needs the reader's keys.
 */
export function itemSealed(item: PoolItem, manifest: BundleManifest): boolean {
  const seal = item.provenance.seal;
  if (!seal) return false;
  if (seal.bundle !== manifest.bundle) return false;
  if (seal.leaf !== leafDigest(item)) return false;
  return rootFromPath(seal.leaf, seal.path) === manifest.root;
}

/**
 * Runs one query against a bundle directory.
 *
 * With `verified: true` an item whose seal does not reach the root is projected
 * down to `present` like an unverified silence, rather than being dropped: dropping
 * it would answer "nothing known", which is the failure this whole design exists to
 * prevent.
 */
export function queryBundle(dir: string, selector: QuerySelector = {}): QueryResult {
  const manifest = loadManifest(dir);
  if (!manifest) {
    return { bundle: null, issuer: null, items: [], truncated: false, bytes: 0, note: `${dir} holds no readable bundle manifest` };
  }

  const signature = verifyHeader(manifest);
  const trusted = (selector.trustedKeys ?? []).map((key) => key.trim().toLowerCase()).filter(Boolean);
  const rootIsTrusted = signature.valid && trusted.includes(manifest.signature.key.toLowerCase());
  const itemDir = join(dir, 'items');
  const names = existsSync(itemDir) ? readdirSync(itemDir).filter((name) => name.endsWith('.json')).sort() : [];
  const wanted = selector.vulnerability?.toUpperCase();
  const limit = Math.min(selector.limit ?? CAPS.queryItems, CAPS.queryItems);

  const items: ProjectedItem[] = [];
  let bytes = 0;
  let truncated = false;
  let unreadable = 0;

  for (const name of names) {
    let item: PoolItem;
    try {
      item = JSON.parse(readFileSync(join(itemDir, name), 'utf8')) as PoolItem;
    } catch {
      // A file that will not parse is counted and reported, never skipped
      // silently: a missing answer and a corrupt answer both have to reach the
      // reader, and only one of them is a bundle problem.
      unreadable += 1;
      continue;
    }
    if (wanted && item.claim.vulnerability.id.toUpperCase() !== wanted) continue;
    if (selector.purl && !(item.scope.purl ?? '').startsWith(selector.purl)) continue;
    if (selector.state && !selector.state.includes(item.claim.state)) continue;

    const sealed = itemSealed(item, manifest) && rootIsTrusted;
    const mayAssertSilence = selector.verified === true && sealed;
    const state: PoolState =
      !mayAssertSilence && (item.claim.state === 'not_applicable' || item.claim.state === 'unreachable')
        ? 'present'
        : item.claim.state;

    const projected: ProjectedItem = {
      id: item.id,
      vulnerability: item.claim.vulnerability.id,
      state,
      ...(state === item.claim.state ? {} : { withheld: item.claim.state }),
      scope: item.scope,
      evidence: item.evidence.map((entry) => ({
        kind: entry.kind,
        ref: entry.ref,
        digest: entry.digest,
        ...(entry.issuer ? { issuer: { name: entry.issuer.name } } : {}),
      })),
      trust: item.trust,
      licence: item.licence,
      sealed,
      withdrawn: item.withdrawn,
    };

    const size = canonicalJson(projected).length;
    if (items.length >= limit || bytes + size > CAPS.queryBytes) {
      truncated = true;
      break;
    }
    items.push(projected);
    bytes += size;
  }

  const notes = [
    ...(unreadable > 0 ? [`${unreadable} item file(s) in ${itemDir} could not be parsed`] : []),
    ...(signature.valid ? [] : [`this bundle's header signature does not verify: ${signature.reason}`]),
    ...(signature.valid && !rootIsTrusted
      ? [
          `signed by ${manifest.signature.key.slice(0, 16)}…, which this reader does not trust${
            trusted.length === 0 ? ' (no issuer key was pinned)' : ''
          }: every silence is projected to present`,
        ]
      : []),
  ];
  return {
    bundle: manifest.bundle,
    issuer: manifest.issuer,
    items,
    truncated,
    bytes,
    ...(notes.length > 0 ? { note: notes.join('; ') } : {}),
  };
}
