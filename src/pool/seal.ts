/**
 * The seal: one ed25519 signature per bundle, and a Merkle path from each item to
 * that bundle's root.
 *
 * A per-item signature would mean one online key signing every admitted record,
 * which is a revocation blast radius nobody wants and, at the volume this is
 * designed for, a custody problem rather than a throughput one. So the signature
 * moves up one level: the bundle header is signed once, the leaves are the item
 * digests, and each item carries the path that reaches the root. Retracting an
 * issuer becomes a sweep over headers instead of a rewrite of records.
 *
 * The leaf is defined over the item *without* its own `provenance.seal`, because a
 * leaf that contains its inclusion path is its own preimage and no tree could be
 * built from it. Leaf and node hashes are domain-separated so a leaf can never be
 * replayed as an internal node.
 */

import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';
import type { BundleManifest, PoolItem, PoolSealStep } from './types.js';

const LEAF_PREFIX = 'arniko-pool-leaf\0';
const NODE_PREFIX = 'arniko-pool-node\0';

function sha256(text: string): string {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

/** The item with its own seal removed, which is what the leaf is defined over. */
export function unsealed(item: PoolItem): PoolItem {
  return { ...item, provenance: { ...item.provenance, seal: null } };
}

/** The leaf digest of one item. */
export function leafDigest(item: PoolItem): string {
  return sha256(LEAF_PREFIX + canonicalJson(unsealed(item)));
}

function nodeDigest(left: string, right: string): string {
  return sha256(NODE_PREFIX + left + right);
}

/** The root over an ordered list of leaves, duplicating the last node at an odd level. */
export function merkleRoot(leaves: string[]): string {
  if (leaves.length === 0) return sha256(NODE_PREFIX);
  let level = [...leaves];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      const right = (level[i + 1] ?? left) as string;
      next.push(nodeDigest(left, right));
    }
    level = next;
  }
  return level[0] as string;
}

/** The inclusion path for the leaf at `index`. */
export function inclusionPath(leaves: string[], index: number): PoolSealStep[] {
  if (index < 0 || index >= leaves.length) throw new Error(`leaf ${index} is not in a tree of ${leaves.length}`);
  const path: PoolSealStep[] = [];
  let position = index;
  let level = [...leaves];
  while (level.length > 1) {
    const sibling = position % 2 === 0 ? position + 1 : position - 1;
    const digest = level[sibling] ?? (level[position] as string);
    path.push({ side: position % 2 === 0 ? 'right' : 'left', digest });
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      const right = (level[i + 1] ?? left) as string;
      next.push(nodeDigest(left, right));
    }
    level = next;
    position = Math.floor(position / 2);
  }
  return path;
}

/** Recomputes a root from one leaf and its path. */
export function rootFromPath(leaf: string, path: PoolSealStep[]): string {
  let current = leaf;
  for (const step of path) {
    current = step.side === 'right' ? nodeDigest(current, step.digest) : nodeDigest(step.digest, current);
  }
  return current;
}

/**
 * An ed25519 signing key from a seed string.
 *
 * A seed rather than a key file so the pool's test fixtures, an air-gapped
 * install and a server all use the same construction; a real deployment keeps the
 * seed in KMS and the pool never logs it. The PKCS#8 prefix is the fixed one for
 * ed25519 — RFC 8410 — with the 32-byte private key appended.
 */
export function signingKey(seed: string): KeyObject {
  const raw = createHash('sha256').update(seed, 'utf8').digest();
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), raw]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

/** The public half of a signing key, as hex, which is what a consumer checks against. */
export function publicKeyHex(privateKey: KeyObject): string {
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

/** The bytes the header signature covers: every header field except the signature. */
export function headerBytes(manifest: Omit<BundleManifest, 'signature'>): Buffer {
  return Buffer.from(canonicalJson(manifest), 'utf8');
}

export function signHeader(manifest: Omit<BundleManifest, 'signature'>, privateKey: KeyObject): string {
  return sign(null, headerBytes(manifest), privateKey).toString('hex');
}

/** Verifies the header's signature over its own bytes against a public key given as hex. */
export function verifyHeader(manifest: BundleManifest): { valid: true } | { valid: false; reason: string } {
  const { signature, ...rest } = manifest;
  let publicKey: KeyObject;
  try {
    const raw = Buffer.from(signature.key, 'hex');
    if (raw.length !== 32) return { valid: false, reason: 'the header key is not a 32-byte ed25519 key' };
    const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]);
    publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch (error) {
    return { valid: false, reason: `the header key does not parse: ${error instanceof Error ? error.message : String(error)}` };
  }
  let ok = false;
  try {
    ok = verify(null, headerBytes(rest), publicKey, Buffer.from(signature.sig, 'hex'));
  } catch (error) {
    return { valid: false, reason: `the signature did not verify: ${error instanceof Error ? error.message : String(error)}` };
  }
  return ok ? { valid: true } : { valid: false, reason: 'the header signature does not match its bytes' };
}

/** The identity a bundle carries: readable, ordered, and stable for one issuer and moment. */
export function bundleName(issuer: string, createdAt: string, sequence: number): string {
  return `${issuer}/${createdAt.slice(0, 10).replace(/-/g, '')}/${sequence}`;
}
