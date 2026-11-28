/**
 * Building an item that is clean by construction.
 *
 * `publish` refuses text that arrived with invisible characters rather than
 * rewriting it, because rewriting would change an item whose content id and proof
 * digest were computed over the original bytes. The producer's side of that rule
 * is here: `sanitiseItem` cleans every free-text field *before* the id and the
 * proof digest are recomputed over it, so a hostile advisory cannot be stored and
 * the record it produces still verifies.
 */

import { canonicalJson } from '../contract/canonical.js';
import { cleanPath, cleanText, CAPS } from './sanitise.js';
import type { PoolItem } from './types.js';
import { contentId, proofDigest } from './validate.js';

const INVISIBLE_PROBE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;

/** The field path of the first invisible character in an item, or null. */
export function containsInvisible(value: unknown): string | null {
  const walk = (node: unknown, path: string): string | null => {
    if (typeof node === 'string') return INVISIBLE_PROBE.test(node) ? path : null;
    if (Array.isArray(node)) {
      for (const [index, entry] of node.entries()) {
        const found = walk(entry, `${path}/${index}`);
        if (found) return found;
      }
      return null;
    }
    if (typeof node === 'object' && node !== null) {
      for (const [key, entry] of Object.entries(node)) {
        const found = walk(entry, `${path}/${key}`);
        if (found) return found;
      }
    }
    return null;
  };
  return walk(value, '');
}

/**
 * Cleans every free-text field, then recomputes the proof digest, the support ref
 * and the id over the cleaned form.
 *
 * The order matters: cleaning first and hashing afterwards is what makes the
 * stored bytes the bytes the seal is over. Code inside a check file is never
 * rewritten — it is the proof — so its digest is checked and the file is left
 * alone; a producer that generated it from untrusted text cleans it there.
 */
export function sanitiseItem(item: PoolItem): PoolItem {
  const evidence = item.evidence.map((entry) => ({
    ...entry,
    ref: cleanText(entry.ref, CAPS.ref).trim(),
    ...(entry.note === undefined ? {} : { note: cleanText(entry.note, CAPS.note) }),
    ...(entry.issuer
      ? {
          issuer: {
            ...entry.issuer,
            name: cleanText(entry.issuer.name, 256),
            ...(entry.issuer.key ? { key: cleanText(entry.issuer.key, 256) } : {}),
            ...(entry.issuer.identity ? { identity: cleanText(entry.issuer.identity, CAPS.ref) } : {}),
          },
        }
      : {}),
  }));

  const proof = {
    ...item.proof,
    template: cleanText(item.proof.template, 32).trim(),
    assertion: cleanText(item.proof.assertion, CAPS.assertion),
    harness: {
      ...item.proof.harness,
      image: cleanText(item.proof.harness.image, 256).trim(),
    },
    check: {
      ...item.proof.check,
      files: item.proof.check.files.map((file) => ({ ...file, path: cleanPath(file.path) })),
    },
  };

  const cleaned: PoolItem = {
    ...item,
    claim: {
      ...item.claim,
      stateSupport: {
        ...item.claim.stateSupport,
        ref: cleanText(item.claim.stateSupport.ref, CAPS.ref).trim(),
      },
      ...(item.claim.vulnerability.aliases
        ? { vulnerability: { ...item.claim.vulnerability, aliases: item.claim.vulnerability.aliases.map((a) => cleanText(a, 64).trim()) } }
        : {}),
    },
    evidence,
    proof: { ...proof, digest: proofDigest(proof) },
    provenance: {
      ...item.provenance,
      // A seal is not carried into a fresh bundle: the publisher builds its own
      // over this item's cleaned bytes.
      seal: null,
    },
  };

  // The support ref for an executable proof names the proof digest, and cleaning
  // the assertion above can change that digest. Keep the pair consistent.
  if (cleaned.claim.state === 'exploitable' && cleaned.claim.stateSupport.kind === 'executable_proof') {
    cleaned.claim.stateSupport = { ...cleaned.claim.stateSupport, ref: cleaned.proof.digest };
  }

  return { ...cleaned, id: contentId(cleaned) };
}

/** The canonical bytes to store, so a writer and a reader hash the same thing. */
export function storedBytes(item: PoolItem): string {
  return `${canonicalJson(item)}\n`;
}
