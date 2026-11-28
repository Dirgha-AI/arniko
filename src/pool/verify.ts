/**
 * Verifying a bundle offline.
 *
 * Everything a consumer needs is in the bundle: the header signature, the root, and
 * each item's path to it. The check is arithmetic plus one ed25519 verification per
 * bundle, so it runs on an air-gapped machine with nothing but this code, which is
 * the property that makes the public tier worth publishing.
 *
 * Two failures are kept apart on purpose. A signature that does not verify means the
 * bundle is not ours to trust at all. An item whose path does not reach the root
 * means that item was altered — the rest of the bundle may still be sound, and a
 * resolver has to answer *about that item* rather than about the bundle.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { leafDigest, rootFromPath, verifyHeader } from './seal.js';
import type { BundleManifest, PoolItem } from './types.js';
import { poolIssues } from './validate.js';

export interface ItemVerification {
  id: string;
  ok: boolean;
  issues: string[];
}

export interface VerifyOptions {
  /**
   * The issuer keys this consumer already trusts, as 32-byte hex.
   *
   * A signature only proves authorship against a key the reader decided to trust
   * before the bundle arrived. Without one, `verifyHeader` proves the bytes match
   * *some* key — which is self-consistency, not provenance, and a stranger's bundle
   * has that too. So a bundle whose key is not pinned is not `ok`, however sound its
   * arithmetic.
   */
  trustedKeys?: string[];
}

export interface VerifyOutcome {
  dir: string;
  bundle: string | null;
  ok: boolean;
  issues: string[];
  signature: {
    ok: boolean;
    key: string | null;
    /** Whether the signing key is one of `trustedKeys`. */
    pinned: boolean;
    reason?: string;
  };
  root: string | null;
  counted: number;
  items: ItemVerification[];
}

function readManifest(dir: string): { manifest?: BundleManifest; issues: string[] } {
  const path = join(dir, 'manifest.json');
  if (!existsSync(path)) return { issues: [`${path} is not there, so this directory is not a bundle`] };
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as BundleManifest;
    if (parsed.schema !== 'arniko.pool.bundle/1') {
      return { issues: [`${path} says schema ${String(parsed.schema)} rather than arniko.pool.bundle/1`] };
    }
    return { manifest: parsed, issues: [] };
  } catch (error) {
    return { issues: [`${path} is not JSON: ${error instanceof Error ? error.message : String(error)}`] };
  }
}

/** The full check: header, every named item, and nothing the header did not name. */
export function verifyBundle(dir: string, options: VerifyOptions = {}): VerifyOutcome {
  const issues: string[] = [];
  const { manifest, issues: manifestIssues } = readManifest(dir);
  if (!manifest) {
    return {
      dir,
      bundle: null,
      ok: false,
      issues: manifestIssues,
      signature: { ok: false, key: null, pinned: false },
      root: null,
      counted: 0,
      items: [],
    };
  }

  const signature = verifyHeader(manifest);
  if (!signature.valid) issues.push(`manifest.json: ${signature.reason}`);
  const trusted = (options.trustedKeys ?? []).map((key) => key.trim().toLowerCase()).filter(Boolean);
  const pinned = trusted.includes(manifest.signature.key.toLowerCase());
  if (!pinned) {
    issues.push(
      trusted.length === 0
        ? 'manifest.json/signature: no issuer key was pinned, so this signature proves the bytes match their signature and not who wrote them; pass the issuer key you already trust'
        : `manifest.json/signature: signed by ${manifest.signature.key.slice(0, 16)}…, which is not one of the ${trusted.length} key(s) this reader trusts`
    );
  }

  const itemDir = join(dir, 'items');
  const present = existsSync(itemDir) ? new Set(readdirSync(itemDir).filter((name) => name.endsWith('.json'))) : new Set<string>();
  const named = new Set(manifest.items.map((id) => `${id}.json`));

  for (const extra of present) {
    if (!named.has(extra)) issues.push(`items/${extra}: this directory holds an item the header does not name`);
  }

  const items: ItemVerification[] = [];
  for (const id of manifest.items) {
    const path = join(itemDir, `${id}.json`);
    if (!existsSync(path)) {
      items.push({ id, ok: false, issues: [`items/${id}.json: named by the header but not there`] });
      continue;
    }
    let item: PoolItem;
    try {
      item = JSON.parse(readFileSync(path, 'utf8')) as PoolItem;
    } catch (error) {
      items.push({ id, ok: false, issues: [`items/${id}.json: not JSON (${error instanceof Error ? error.message : String(error)})`] });
      continue;
    }

    // The stored stage: a bundle's items are sealed, so an unattested one here is
    // a document somebody edited into the directory rather than one we published.
    const itemIssues = poolIssues(item, 'stored');
    if (item.id !== id) itemIssues.push(`/id: the file is named ${id} but the item says ${item.id}`);

    const seal = item.provenance.seal;
    if (!seal) {
      itemIssues.push('/provenance/seal: the item carries no seal');
    } else {
      const leaf = leafDigest(item);
      if (seal.leaf !== leaf) itemIssues.push(`/provenance/seal/leaf: the leaf is ${seal.leaf}, not ${leaf}`);
      const reached = rootFromPath(leaf, seal.path);
      if (reached !== manifest.root) {
        itemIssues.push(`/provenance/seal/path: this path reaches ${reached}, not the header's root ${manifest.root}`);
      }
      if (seal.bundle !== manifest.bundle) {
        itemIssues.push(`/provenance/seal/bundle: ${seal.bundle} is not this bundle (${manifest.bundle})`);
      }
    }

    items.push({ id, ok: itemIssues.length === 0, issues: itemIssues });
  }

  if (manifest.leaves !== manifest.items.length) {
    issues.push(`manifest.json/leaves: ${manifest.leaves} leaves declared for ${manifest.items.length} items`);
  }

  const ok = signature.valid && pinned && issues.length === 0 && items.every((entry) => entry.ok);
  return {
    dir,
    bundle: manifest.bundle,
    ok,
    issues,
    signature: {
      ok: signature.valid,
      key: manifest.signature.key,
      pinned,
      ...(signature.valid ? {} : { reason: signature.reason }),
    },
    root: manifest.root,
    counted: items.length,
    items,
  };
}

