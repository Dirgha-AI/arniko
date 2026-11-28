/**
 * Publishing: candidates in, one signed bundle out.
 *
 * A bundle is the unit of publication, not a record. That is what lets the
 * signature live in one header instead of one key custody per item, and it is why
 * the cost accounting below can be measured rather than modelled: the header
 * records the CPU this run actually spent on admission, and the human review cost
 * travels beside it, labelled as the assumption it is.
 *
 * Nothing is published that cannot be re-run. The gate refuses a candidate with no
 * proof, with a proof that never ran, with a run that did not prove, with a licence
 * that does not permit redistribution, and with a state that claims silence it
 * cannot support.
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalJson } from '../contract/canonical.js';
import { bundleName, inclusionPath, leafDigest, merkleRoot, publicKeyHex, signHeader, signingKey } from './seal.js';
import { sanitiseItem, containsInvisible } from './normalise.js';
import type { BundleCost, BundleManifest, PoolItem } from './types.js';
import { assertPoolItem, contentId, publicationIssues } from './validate.js';

/** € per vCPU-hour on shared spot capacity, from the funding plan's measured rate. */
export const EUR_PER_VCPU_HOUR = 0.01775;

/** A senior reviewer's loaded rate, and the twelve minutes the plan measured. */
export const REVIEW_EUR_PER_HOUR = 46.15;
export const REVIEW_MINUTES = 12;

export interface PublishOptions {
  /** A directory of `*.json` candidates, or one candidate file. */
  from: string;
  /** The directory the bundle is written to. Created when absent. */
  out: string;
  /** The issuer id this bundle is signed for. */
  issuer: string;
  /** The signing seed. Never logged, never written into the bundle. */
  seed: string;
  sequence?: number;
  now?: number;
  eurPerVcpuHour?: number;
  reviewMinutes?: number;
  reviewEurPerHour?: number;
}

export interface Refused {
  source: string;
  id: string | null;
  issues: string[];
}

export interface PublishOutcome {
  bundle: string;
  dir: string;
  published: PoolItem[];
  refused: Refused[];
  manifest: BundleManifest;
  cost: BundleCost;
}

function candidateFiles(from: string): string[] {
  if (!existsSync(from)) throw new Error(`${from} is not there`);
  if (statSync(from).isFile()) return [from];
  return readdirSync(from)
    .filter((name) => name.endsWith('.json'))
    .sort()
    .map((name) => join(from, name));
}

function costOf(options: PublishOptions, records: number, wallMs: number, cpuMs: number): BundleCost {
  const eurPerVcpuHour = options.eurPerVcpuHour ?? EUR_PER_VCPU_HOUR;
  const reviewMinutes = options.reviewMinutes ?? REVIEW_MINUTES;
  const reviewEurPerHour = options.reviewEurPerHour ?? REVIEW_EUR_PER_HOUR;
  return {
    records,
    wallMs: Math.round(wallMs * 1000) / 1000,
    cpuMs: Math.round(cpuMs * 1000) / 1000,
    // Compute is measured: the CPU this run used, at the declared hourly rate.
    eurPerRecordCompute: records === 0 ? 0 : (cpuMs / 1000 / 3600) * eurPerVcpuHour / records,
    // Review is assumed, and reported as its own field so nobody adds a measured
    // number to an assumed one and calls the result a cost per record.
    eurPerRecordReview: (reviewMinutes / 60) * reviewEurPerHour,
    basis: {
      eurPerVcpuHour,
      reviewMinutes,
      reviewEurPerHour,
      source: 'EUR_PER_VCPU_HOUR derives from the plan\'s measured spot rate; the review figure is an assumption about a loaded hour and is never measured here',
    },
  };
}

/**
 * Publishes every admissible candidate into one bundle.
 *
 * Refusals are collected rather than thrown: a batch is how records arrive, and a
 * caller needs to know which ones were kept as much as why one was not.
 */
export function publish(options: PublishOptions): PublishOutcome {
  const started = process.hrtime.bigint();
  const cpuStarted = process.cpuUsage();
  const now = options.now ?? Date.now();
  const createdAt = new Date(now).toISOString();

  // A bundle is immutable once published, which is the property a mirror relies on.
  // Writing a second one into the same directory would leave the first one's item
  // files beside the new header, and a reader would then find records the header
  // does not name.
  // Any content counts, not just a manifest: a publish that died before writing its
  // header leaves item files behind, and a second bundle in that directory would
  // then fail verification for records its header does not name.
  if (existsSync(options.out) && readdirSync(options.out).length > 0) {
    throw new Error(
      `${options.out} is not empty; a bundle is immutable, so publish into a fresh directory`
    );
  }

  const accepted: PoolItem[] = [];
  const refused: Refused[] = [];
  const seen = new Set<string>();

  for (const file of candidateFiles(options.from)) {
    let raw: string;
    try {
      raw = readFileSync(file, 'utf8');
    } catch (error) {
      refused.push({ source: file, id: null, issues: [`cannot be read: ${error instanceof Error ? error.message : String(error)}`] });
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      refused.push({ source: file, id: null, issues: [`not JSON: ${error instanceof Error ? error.message : String(error)}`] });
      continue;
    }

    // R5: text that arrived with invisible ranges is refused rather than silently
    // rewritten, because rewriting it would change an item whose id and proof were
    // computed over the original bytes. `sanitiseItem` is the producer-side function
    // that builds a clean item in the first place.
    const invisible = containsInvisible(parsed);
    if (invisible) {
      refused.push({
        source: file,
        id: (parsed as { id?: string }).id ?? null,
        issues: [`/ (invisible characters at ${invisible}): the item was not built over a cleaned form`],
      });
      continue;
    }

    let item: PoolItem;
    try {
      item = assertPoolItem(parsed);
    } catch (error) {
      const issues = (error as { issues?: string[] }).issues ?? [String(error)];
      refused.push({ source: file, id: (parsed as { id?: string }).id ?? null, issues });
      continue;
    }

    const gate = publicationIssues(item);
    if (gate.length > 0) {
      refused.push({ source: file, id: item.id, issues: gate });
      continue;
    }

    if (seen.has(item.id)) {
      refused.push({ source: file, id: item.id, issues: ['/id: a duplicate of another candidate in this batch'] });
      continue;
    }
    seen.add(item.id);
    accepted.push(sanitiseItem(item));
  }

  // Admission is what makes an item attested, so it is stamped *before* the leaves
  // are computed. Stamping it after would put a field inside the stored item that
  // the leaf does not cover, and the bundle would fail its own verification.
  const adopted: PoolItem[] = accepted.map((item) => ({
    ...item,
    provenance: { ...item.provenance, attestation: 'verified' },
  }));

  // Leaf order is the item id, so two publishes of the same set produce the same
  // root and a consumer can prove a record is absent from a bundle, not only present.
  adopted.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  const leaves = adopted.map((item) => leafDigest(item));
  const root = merkleRoot(leaves);
  const bundle = bundleName(options.issuer, createdAt, options.sequence ?? 1);
  const cpu = process.cpuUsage(cpuStarted);
  const cpuMs = (cpu.user + cpu.system) / 1000;
  const wallMs = Number(process.hrtime.bigint() - started) / 1_000_000;
  const cost = costOf(options, adopted.length, wallMs, cpuMs);

  // The cost is inside the signed bytes: what a bundle cost to produce is a fact
  // about the bundle, and a figure that could be edited without breaking the
  // signature would be worth nothing.
  const header: Omit<BundleManifest, 'signature'> = {
    schema: 'arniko.pool.bundle/1',
    bundle,
    createdAt,
    issuer: options.issuer,
    root,
    leaves: leaves.length,
    items: adopted.map((item) => item.id),
    withdrawn: adopted.filter((item) => item.withdrawn !== null).map((item) => item.id),
    cost,
  };

  const sealed: PoolItem[] = adopted.map((item, index) => ({
    ...item,
    provenance: {
      ...item.provenance,
      seal: { bundle, leaf: leaves[index] as string, path: inclusionPath(leaves, index) },
    },
  }));

  mkdirSync(join(options.out, 'items'), { recursive: true });
  for (const item of sealed) {
    writeFileSync(join(options.out, 'items', `${item.id}.json`), `${canonicalJson(item)}\n`, 'utf8');
  }

  const key = signingKey(options.seed);
  const manifest: BundleManifest = {
    ...header,
    signature: { alg: 'ed25519', key: publicKeyHex(key), sig: signHeader(header, key) },
  };
  writeFileSync(join(options.out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  return { bundle, dir: options.out, published: sealed, refused, manifest, cost };
}

/** Every way a candidate would be refused, without writing anything. */
export function dryRun(options: Pick<PublishOptions, 'from'>): Refused[] {
  const refused: Refused[] = [];
  for (const file of candidateFiles(options.from)) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(file, 'utf8'));
    } catch (error) {
      refused.push({ source: file, id: null, issues: [`not JSON: ${error instanceof Error ? error.message : String(error)}`] });
      continue;
    }
    const issues = [...(() => {
      try {
        assertPoolItem(parsed);
        return [] as string[];
      } catch (error) {
        return (error as { issues?: string[] }).issues ?? [String(error)];
      }
    })(), ...publicationIssues(parsed as PoolItem)];
    if (issues.length > 0) refused.push({ source: file, id: (parsed as { id?: string }).id ?? null, issues });
  }
  return refused;
}

export { contentId };
