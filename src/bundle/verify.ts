/**
 * Verifying a bundle before anything in it is used.
 *
 * The order is the point. The manifest's signature is checked first, against a
 * key the caller pinned; only a manifest that verifies can say what the archive
 * should contain. Then every listed file is checked for presence, size and
 * digest, and every unlisted file is reported. A bundle with any issue is
 * refused whole: installing the files that happened to verify would produce an
 * install whose manifest is a lie about part of itself.
 *
 * The signer key inside the bundle answers one question only: whether the
 * signature is corrupt or the signer is simply not trusted. It never answers
 * whether to trust the bundle.
 */

import { readFileSync } from 'node:fs';
import { readArchive, BundleArchiveError } from './archive.js';
import { keyId, parsePublicKey, publicKeyHex, verifyBytes } from './keys.js';
import { parseManifest, sha256Hex } from './manifest.js';
import {
  MANIFEST_NAME,
  SIGNATURE_NAME,
  SIGNER_KEY_NAME,
  BundleError,
  type BundleIssue,
  type BundleManifest,
} from './types.js';

export interface VerifyBundleOptions {
  /**
   * The keys this consumer accepts, as KeyObjects, hex, or PEM.
   *
   * An empty list is not "trust anything": it is a bundle nobody vouched for,
   * and it fails.
   */
  trustedKeys: import('node:crypto').KeyObject[] | string[];
}

export interface SignerVerdict {
  /** The key that signed, hex, or null when the bundle names none. */
  key: string | null;
  /** A short stable name for that key. */
  id: string | null;
  /** Whether that key is one the caller pinned. */
  pinned: boolean;
  /** Why the signature is not accepted, when it is not. */
  reason?: string;
}

export interface BundleVerification {
  ok: boolean;
  issues: BundleIssue[];
  manifest: BundleManifest | null;
  signer: SignerVerdict;
  /** Files whose digest was checked and matched. */
  counted: number;
  /** Every regular file in the archive, for an installer that has already verified. */
  entries: Map<string, Buffer>;
}

function malformedSignature(text: string): boolean {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return true;
  const decoded = Buffer.from(text, 'base64');
  if (decoded.length !== 64) return true;
  return decoded.toString('base64') !== text;
}

/**
 * Verify one archive.
 *
 * Every failure is collected rather than thrown, so an operator sees the
 * changed file, the missing file and the bad signature in one run instead of
 * one per attempt.
 */
export function verifyBundle(archive: Buffer, options: VerifyBundleOptions): BundleVerification {
  const issues: BundleIssue[] = [];
  const signer: SignerVerdict = { key: null, id: null, pinned: false };
  const entries = new Map<string, Buffer>();
  let manifest: BundleManifest | null = null;

  let read: ReturnType<typeof readArchive>;
  try {
    read = readArchive(archive);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const code =
      error instanceof BundleArchiveError && (error.code === 'unsafe_path' || error.code === 'unsupported_entry')
        ? 'archive_entry_unsafe'
        : 'archive_unreadable';
    return { ok: false, issues: [{ code, message }], manifest: null, signer, counted: 0, entries };
  }
  for (const entry of read) entries.set(entry.path, entry.data);

  const manifestRaw = entries.get(MANIFEST_NAME);
  if (manifestRaw === undefined) {
    issues.push({ code: 'manifest_missing', path: MANIFEST_NAME, message: 'the archive has no manifest.json, so it is not a bundle' });
    return { ok: false, issues, manifest: null, signer, counted: 0, entries };
  }
  try {
    manifest = parseManifest(manifestRaw);
  } catch (error) {
    if (error instanceof BundleError) issues.push(...error.issues);
    else issues.push({ code: 'manifest_invalid', message: error instanceof Error ? error.message : String(error) });
    return { ok: false, issues, manifest: null, signer, counted: 0, entries };
  }

  const signatureRaw = entries.get(SIGNATURE_NAME);
  const keyRaw = entries.get(SIGNER_KEY_NAME);
  if (signatureRaw === undefined) {
    issues.push({ code: 'signature_missing', path: SIGNATURE_NAME, message: 'there is no detached signature beside the manifest' });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }
  if (keyRaw === undefined) {
    issues.push({ code: 'signer_key_missing', path: SIGNER_KEY_NAME, message: 'the bundle does not name the key that signed it' });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }

  const signatureText = signatureRaw.toString('utf8').trim();
  const keyText = keyRaw.toString('utf8').trim();
  if (malformedSignature(signatureText)) {
    issues.push({ code: 'signature_malformed', path: SIGNATURE_NAME, message: 'the signature is not base64 of exactly 64 bytes' });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }
  if (!/^[0-9a-fA-F]{64}$/.test(keyText)) {
    issues.push({ code: 'signer_key_missing', path: SIGNER_KEY_NAME, message: 'the signer key is not 32 bytes of hex' });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }

  let signerKey: import('node:crypto').KeyObject;
  try {
    signerKey = parsePublicKey(keyText);
  } catch (error) {
    issues.push({ code: 'signer_key_missing', path: SIGNER_KEY_NAME, message: error instanceof Error ? error.message : String(error) });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }
  signer.key = publicKeyHex(signerKey);
  signer.id = keyId(signerKey);

  if (!verifyBytes(manifestRaw, Buffer.from(signatureText, 'base64'), signerKey)) {
    signer.reason = 'the signature does not match the manifest bytes and the key beside it';
    issues.push({ code: 'signature_invalid', path: SIGNATURE_NAME, message: signer.reason });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }

  const trusted = new Set<string>();
  for (const spec of options.trustedKeys) {
    try {
      trusted.add(publicKeyHex(typeof spec === 'string' ? parsePublicKey(spec) : spec));
    } catch (error) {
      issues.push({
        code: 'signature_untrusted',
        message: `a trust key could not be read: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }
  signer.pinned = trusted.has(signer.key);
  if (!signer.pinned) {
    signer.reason =
      trusted.size === 0
        ? `the bundle is signed by ${signer.id}, and no trust key was given`
        : `the bundle is signed by ${signer.id}, which is not one of the ${trusted.size} pinned key(s)`;
    issues.push({ code: 'signature_untrusted', message: signer.reason });
    return { ok: false, issues, manifest, signer, counted: 0, entries };
  }

  const listed = new Set<string>();
  let counted = 0;
  for (const file of manifest.files) {
    listed.add(file.path);
    const data = entries.get(file.path);
    if (data === undefined) {
      issues.push({ code: 'file_missing', path: file.path, message: 'the manifest lists it and the archive does not hold it' });
      continue;
    }
    const digest = sha256Hex(data);
    if (digest !== file.sha256) {
      issues.push({
        code: 'file_hash_mismatch',
        path: file.path,
        message: `the manifest says sha256:${file.sha256} and the archive holds sha256:${digest}`,
      });
      continue;
    }
    if (data.length !== file.size) {
      issues.push({ code: 'file_size_mismatch', path: file.path, message: `the manifest says ${file.size} bytes and the archive holds ${data.length}` });
      continue;
    }
    counted += 1;
  }

  for (const path of entries.keys()) {
    if (path === MANIFEST_NAME || path === SIGNATURE_NAME || path === SIGNER_KEY_NAME) continue;
    if (!listed.has(path)) {
      issues.push({ code: 'file_unlisted', path, message: 'the archive holds it and the signed manifest does not list it' });
    }
  }

  return { ok: issues.length === 0, issues, manifest, signer, counted, entries };
}

/** The same check, reading the archive from disk. */
export function verifyBundleFile(path: string, options: VerifyBundleOptions): BundleVerification {
  return verifyBundle(readFileSync(path), options);
}
