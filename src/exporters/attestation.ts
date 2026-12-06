/**
 * The bundle's attestation: what produced it, and a digest over what it holds.
 *
 * A manifest says what a bundle contains. It does not say that the bytes on
 * disk are the bytes the manifest describes, because a manifest cannot contain
 * its own digest. This module closes that gap with one deterministic digest over
 * the manifest and every payload entry, and an `attestation.json` that records
 * the digest, the tool and scanner versions, the adapters that actually ran, and
 * the finding and claim counts.
 *
 * The digest is independent of entry order and of platform line endings: the
 * entry names are sorted, and JSON text is hashed with CRLF and bare CR folded
 * to LF. It excludes the attestation and its signature, which cannot cover
 * themselves. There is no clock in the document, and no path, hostname or
 * secret: two exports of one scan are byte-identical, signed or not.
 *
 * The signature is detached and optional. Ed25519 comes from `node:crypto`, so
 * verification needs no dependency and no network. A bundle with no signature
 * verifies as `unsigned`; it is never reported as `valid`.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { canonicalJsonPretty } from '../contract/canonical.js';
import type { CanonicalSummary } from '../contract/canonicalFinding.js';
import type { ContractDocument } from '../contract/types.js';

/** The attestation document's own schema. */
export const ATTESTATION_SCHEMA = 'arniko.attestation/1';
/** The detached signature document's schema. */
export const ATTESTATION_SIGNATURE_SCHEMA = 'arniko.attestation-signature/1';
/** The attestation entry inside the archive. */
export const ATTESTATION_ENTRY = 'attestation.json';
/** The detached signature entry, present only when the bundle is signed. */
export const SIGNATURE_ENTRY = 'attestation.sig.json';
/** The digest domain, so this digest cannot be confused with another hash. */
export const DIGEST_DOMAIN = 'arniko.bundle-digest/1';
export const DIGEST_ALGORITHM = 'sha256';
/** The environment variable holding a PEM Ed25519 private key. */
export const ATTESTATION_KEY_ENV = 'ARNIKO_ATTESTATION_KEY';
/** The environment variable naming a PEM Ed25519 private-key file. */
export const ATTESTATION_KEY_FILE_ENV = 'ARNIKO_ATTESTATION_KEY_FILE';

export interface AttestedEntry {
  name: string;
  bytes: number;
  sha256: string;
}

export interface AttestedScanner {
  /** The adapter registry id, for example `opengrep` or `trivy`. */
  id: string;
  version: string | null;
  status: 'completed' | 'skipped' | 'failed';
}

export interface BundleAttestation {
  schema: typeof ATTESTATION_SCHEMA;
  bundle: {
    digestAlgorithm: typeof DIGEST_ALGORITHM;
    /** `sha256:<hex>` over the sorted manifest and payload entries. */
    digest: string;
    entries: AttestedEntry[];
  };
  tool: { name: 'arniko'; version: string };
  scan: {
    id: string;
    status: ContractDocument['scan']['status'];
    completeness: 'complete' | 'partial';
  };
  /** Every scanner the document names, sorted by id. */
  scanners: AttestedScanner[];
  /**
   * The adapter ids whose status is `completed`: the ones that ran. A skipped
   * or failed adapter is in `scanners` with its own status and is not here.
   */
  adapters: string[];
  counts: { findings: number; claims: number };
  /**
   * `detached` says a signature file must be present; `unsigned` says it must
   * not be. A verifier branches on the archive, not on this field alone.
   */
  signature: 'unsigned' | 'detached';
}

export interface AttestationSignature {
  schema: typeof ATTESTATION_SIGNATURE_SCHEMA;
  algorithm: 'ed25519';
  /** `sha256:<hex>` of the public key's DER encoding. */
  keyId: string;
  /** The SPKI public key in PEM, so the bundle can be checked offline. */
  publicKey: string;
  /** Base64 Ed25519 signature over the exact `attestation.json` bytes. */
  signature: string;
}

export interface AttestationKey {
  privateKey: KeyObject;
  publicKey: KeyObject;
  keyId: string;
}

export class AttestationKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestationKeyError';
  }
}

type JsonRecord = Record<string, unknown>;

interface EntryInput {
  name: string;
  data: Buffer;
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** `sha256:<hex>` over the bytes as stored. */
export function sha256Digest(data: Buffer): string {
  return `${DIGEST_ALGORITHM}:${createHash('sha256').update(data).digest('hex')}`;
}

/**
 * The bytes a digest reads for one entry.
 *
 * JSON text is folded to LF before hashing. The writer emits LF, but a bundle
 * rebuilt on a platform that wrote CRLF must still carry the same digest. This
 * is the only equivalence the digest grants; a change inside a value is still a
 * different digest.
 */
function digestBytes(name: string, data: Buffer): Buffer {
  if (!name.endsWith('.json')) return data;
  const text = data.toString('utf8');
  if (!text.includes('\r')) return data;
  return Buffer.from(text.replace(/\r\n/g, '\n').replace(/\r/g, '\n'), 'utf8');
}

/**
 * One digest over every entry that can be covered.
 *
 * Names are sorted, so the caller's entry order never reaches the hash. The
 * attestation and its signature are excluded: a document cannot contain its own
 * digest. Each entry contributes its name, byte length and content digest, which
 * makes the concatenation unambiguous.
 */
export function bundleDigest(entries: readonly EntryInput[]): string {
  const covered = entries
    .filter((entry) => entry.name !== ATTESTATION_ENTRY && entry.name !== SIGNATURE_ENTRY)
    .slice()
    .sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));

  const hash = createHash('sha256');
  hash.update(`${DIGEST_DOMAIN}\n`);
  for (const entry of covered) {
    const body = digestBytes(entry.name, entry.data);
    hash.update(`${entry.name}\n${body.length}\n${sha256Digest(body)}\n`);
  }
  return `${DIGEST_ALGORITHM}:${hash.digest('hex')}`;
}

/** The entries an attestation records: every entry except itself and its signature. */
export function attestedEntries(entries: readonly EntryInput[]): AttestedEntry[] {
  return entries
    .filter((entry) => entry.name !== ATTESTATION_ENTRY && entry.name !== SIGNATURE_ENTRY)
    .map((entry) => ({ name: entry.name, bytes: entry.data.length, sha256: sha256Digest(entry.data) }))
    .sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
}

/**
 * Builds the attestation for one document and the entries around it.
 *
 * There is no timestamp: a clock would make two exports of one scan differ. The
 * scan's own times already live in the manifest, which the digest covers.
 */
export function buildAttestation(input: {
  document: ContractDocument;
  completeness: 'complete' | 'partial';
  counts: Pick<CanonicalSummary, 'findings' | 'claims'>;
  entries: readonly EntryInput[];
  signed: boolean;
}): BundleAttestation {
  const { document } = input;
  const scanners: AttestedScanner[] = document.scanners
    .map((scanner) => ({ id: scanner.id, version: scanner.version, status: scanner.status }))
    .sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));

  return {
    schema: ATTESTATION_SCHEMA,
    bundle: {
      digestAlgorithm: DIGEST_ALGORITHM,
      digest: bundleDigest(input.entries),
      entries: attestedEntries(input.entries),
    },
    tool: { name: 'arniko', version: document.engine.version },
    scan: {
      id: document.scan.id,
      status: document.scan.status,
      completeness: input.completeness,
    },
    scanners,
    adapters: scanners.filter((scanner) => scanner.status === 'completed').map((scanner) => scanner.id),
    counts: { findings: input.counts.findings, claims: input.counts.claims },
    signature: input.signed ? 'detached' : 'unsigned',
  };
}

/** The canonical JSON bytes of an attestation. */
export function attestationBytes(attestation: BundleAttestation): Buffer {
  return Buffer.from(`${canonicalJsonPretty(attestation)}\n`, 'utf8');
}

/** The key id for a public key: a digest of its DER encoding. */
export function keyIdOf(publicKey: KeyObject): string {
  return sha256Digest(publicKey.export({ type: 'spki', format: 'der' }) as Buffer);
}

function asEd25519Private(key: KeyObject, source: string): KeyObject {
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new AttestationKeyError(
      `${source} is a ${key.asymmetricKeyType ?? 'non-asymmetric'} key; the attestation key must be Ed25519`,
    );
  }
  return key;
}

/** Parses one PEM Ed25519 private key. */
export function attestationKeyFromPem(pem: string | Buffer, source = 'the attestation key'): AttestationKey {
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey(pem);
  } catch (error) {
    throw new AttestationKeyError(
      `${source} is not a readable private key: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  asEd25519Private(privateKey, source);
  const publicKey = createPublicKey(privateKey);
  return { privateKey, publicKey, keyId: keyIdOf(publicKey) };
}

/**
 * The configured signing key, or null when none is configured.
 *
 * A key that cannot be read or is the wrong type throws: a configured key that
 * silently produced an unsigned bundle would be the failure this module exists
 * to prevent. The key is never logged and never written into the bundle beyond
 * its public half.
 */
export function loadAttestationKey(
  env: NodeJS.ProcessEnv = process.env,
): AttestationKey | null {
  const inline = env[ATTESTATION_KEY_ENV];
  const file = env[ATTESTATION_KEY_FILE_ENV];
  if (inline && file) {
    throw new AttestationKeyError(
      `set ${ATTESTATION_KEY_ENV} or ${ATTESTATION_KEY_FILE_ENV}, not both`,
    );
  }
  if (inline) return attestationKeyFromPem(inline, ATTESTATION_KEY_ENV);
  if (!file) return null;

  let pem: string;
  try {
    pem = readFileSync(file, 'utf8');
  } catch (error) {
    throw new AttestationKeyError(
      `${ATTESTATION_KEY_FILE_ENV} names ${file}, which cannot be read: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  return attestationKeyFromPem(pem, ATTESTATION_KEY_FILE_ENV);
}

/** Signs the exact attestation bytes. Ed25519 signatures are deterministic. */
export function signAttestation(data: Buffer, key: AttestationKey): AttestationSignature {
  const signature = sign(null, data, key.privateKey);
  return {
    schema: ATTESTATION_SIGNATURE_SCHEMA,
    algorithm: 'ed25519',
    keyId: key.keyId,
    publicKey: key.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    signature: signature.toString('base64'),
  };
}

/** Parses and checks a PEM Ed25519 public key. */
export function parseAttestationPublicKey(pem: string | Buffer, source = 'the public key'): KeyObject {
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey(pem);
  } catch (error) {
    throw new AttestationKeyError(
      `${source} is not a readable public key: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new AttestationKeyError(`${source} is not an Ed25519 public key`);
  }
  return publicKey;
}

export type AttestationStatus = 'valid' | 'unsigned' | 'failed';

export interface AttestationProblem {
  code: string;
  detail: string;
}

export interface AttestationVerification {
  /** True only for a `valid` signed bundle, or an intact `unsigned` one. */
  ok: boolean;
  status: AttestationStatus;
  problems: AttestationProblem[];
  attestation?: BundleAttestation;
  signature?: 'valid' | 'unsigned' | 'missing' | 'invalid';
  keySource?: 'embedded' | 'pinned';
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

const SCANNER_STATUSES = new Set(['completed', 'skipped', 'failed']);
const SCAN_STATUSES = new Set(['pending', 'running', 'completed', 'failed']);

/** The attestation's shape, checked before any field is read. */
function parseAttestation(value: unknown): { attestation?: BundleAttestation; problems: AttestationProblem[] } {
  const problems: AttestationProblem[] = [];
  const add = (detail: string): void => {
    problems.push({ code: 'attestation_malformed', detail });
  };
  if (!isRecord(value)) return { problems: [{ code: 'attestation_malformed', detail: 'attestation.json is not an object' }] };
  if (value['schema'] !== ATTESTATION_SCHEMA) {
    add(`schema is ${JSON.stringify(value['schema'])}, not ${JSON.stringify(ATTESTATION_SCHEMA)}`);
  }
  const bundle = value['bundle'];
  if (!isRecord(bundle)) {
    add('bundle is not an object');
  } else {
    if (bundle['digestAlgorithm'] !== DIGEST_ALGORITHM) add('bundle.digestAlgorithm is not sha256');
    if (typeof bundle['digest'] !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(bundle['digest'])) {
      add('bundle.digest is not a sha256 digest');
    }
    const entries = bundle['entries'];
    if (!Array.isArray(entries)) {
      add('bundle.entries is not an array');
    } else {
      for (const entry of entries) {
        if (!isRecord(entry) || typeof entry['name'] !== 'string' || !isCount(entry['bytes']) || typeof entry['sha256'] !== 'string') {
          add('bundle.entries holds an entry with no name, byte count or digest');
        }
      }
    }
  }
  const tool = value['tool'];
  if (!isRecord(tool) || tool['name'] !== 'arniko' || typeof tool['version'] !== 'string') {
    add('tool is not { name: "arniko", version }');
  }
  const scan = value['scan'];
  if (!isRecord(scan) || typeof scan['id'] !== 'string' || !SCAN_STATUSES.has(String(scan['status']))) {
    add('scan is not { id, status, completeness }');
  } else if (scan['completeness'] !== 'complete' && scan['completeness'] !== 'partial') {
    add('scan.completeness is not complete or partial');
  }
  const scanners = value['scanners'];
  if (!Array.isArray(scanners)) {
    add('scanners is not an array');
  } else {
    for (const scanner of scanners) {
      if (
        !isRecord(scanner) ||
        typeof scanner['id'] !== 'string' ||
        !(scanner['version'] === null || typeof scanner['version'] === 'string') ||
        !SCANNER_STATUSES.has(String(scanner['status']))
      ) {
        add('scanners holds an entry without id, version and status');
      }
    }
  }
  const adapters = value['adapters'];
  if (!Array.isArray(adapters) || adapters.some((id) => typeof id !== 'string')) {
    add('adapters is not a string array');
  }
  const counts = value['counts'];
  if (!isRecord(counts) || !isCount(counts['findings']) || !isCount(counts['claims'])) {
    add('counts is not { findings, claims }');
  }
  if (value['signature'] !== 'unsigned' && value['signature'] !== 'detached') {
    add('signature is not unsigned or detached');
  }
  if (problems.length > 0) return { problems };
  return { attestation: value as unknown as BundleAttestation, problems };
}

function parseSignature(value: unknown): { signature?: AttestationSignature; problems: AttestationProblem[] } {
  if (!isRecord(value)) return { problems: [{ code: 'signature_malformed', detail: 'attestation.sig.json is not an object' }] };
  const problems: AttestationProblem[] = [];
  const add = (detail: string): void => {
    problems.push({ code: 'signature_malformed', detail });
  };
  if (value['schema'] !== ATTESTATION_SIGNATURE_SCHEMA) add('schema is not arniko.attestation-signature/1');
  if (value['algorithm'] !== 'ed25519') add('algorithm is not ed25519');
  if (typeof value['keyId'] !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(value['keyId'])) add('keyId is not a sha256 digest');
  if (typeof value['publicKey'] !== 'string') add('publicKey is not a PEM string');
  if (typeof value['signature'] !== 'string') add('signature is not base64 text');
  if (problems.length > 0) return { problems };
  return { signature: value as unknown as AttestationSignature, problems };
}

/**
 * Verifies one archive's attestation.
 *
 * `entries` is the archive as read. The digest is recomputed from the stored
 * bytes, every declared entry is compared with the file it names, the
 * attestation's figures are compared with the manifest, and a signature is
 * checked when the attestation says one is there. An unsigned bundle is
 * `unsigned`: intact, but not attested.
 *
 * `publicKey` pins the signer. With it, the bundle's embedded key must be the
 * same key; without it a valid signature proves the bundle has not changed
 * since it was signed, not who signed it.
 */
export function verifyAttestation(
  entries: ReadonlyMap<string, Buffer>,
  options: { publicKey?: KeyObject } = {},
): AttestationVerification {
  const problems: AttestationProblem[] = [];
  const add = (code: string, detail: string): void => {
    problems.push({ code, detail });
  };

  const raw = entries.get(ATTESTATION_ENTRY);
  if (raw === undefined) {
    return {
      ok: false,
      status: 'failed',
      problems: [{ code: 'attestation_missing', detail: `the archive holds no ${ATTESTATION_ENTRY}` }],
      signature: 'missing',
    };
  }

  let parsedAttestation: unknown;
  try {
    parsedAttestation = JSON.parse(raw.toString('utf8')) as unknown;
  } catch (error) {
    return {
      ok: false,
      status: 'failed',
      problems: [{ code: 'attestation_malformed', detail: `attestation.json is not JSON: ${error instanceof Error ? error.message : String(error)}` }],
      signature: 'missing',
    };
  }

  const shape = parseAttestation(parsedAttestation);
  if (!shape.attestation) {
    return { ok: false, status: 'failed', problems: shape.problems, signature: 'missing' };
  }
  const attestation = shape.attestation;

  const covered: EntryInput[] = [...entries.entries()]
    .filter(([name]) => name !== ATTESTATION_ENTRY && name !== SIGNATURE_ENTRY)
    .map(([name, data]) => ({ name, data }));
  const actual = bundleDigest(covered);
  if (attestation.bundle.digest !== actual) {
    add('digest_mismatch', `attestation.bundle.digest is ${attestation.bundle.digest}; the stored entries digest ${actual}`);
  }

  const declared = attestation.bundle.entries;
  const declaredNames = declared.map((entry) => entry.name).sort();
  const actualNames = covered.map((entry) => entry.name).sort();
  if (declaredNames.join('\n') !== actualNames.join('\n')) {
    add(
      'entry_list_mismatch',
      `attestation names ${declaredNames.join(', ') || 'nothing'}; the archive holds ${actualNames.join(', ') || 'nothing'}`,
    );
  }
  for (const entry of declared) {
    const body = entries.get(entry.name);
    if (body === undefined) {
      add('entry_missing', `attestation names '${entry.name}' but the archive does not hold it`);
      continue;
    }
    if (entry.bytes !== body.length) {
      add('size_mismatch', `attestation.bundle.entries['${entry.name}'].bytes: ${entry.bytes} is not the ${body.length} bytes stored`);
    }
    if (entry.sha256 !== sha256Digest(body)) {
      add('digest_mismatch', `attestation.bundle.entries['${entry.name}'].sha256 does not digest the stored bytes`);
    }
  }

  const manifestRaw = entries.get('manifest.json');
  if (manifestRaw === undefined) {
    add('manifest_missing', 'the archive holds no manifest.json to compare with the attestation');
  } else {
    let manifest: unknown;
    try {
      manifest = JSON.parse(manifestRaw.toString('utf8')) as unknown;
    } catch (error) {
      add('manifest_malformed', `manifest.json is not JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (manifest !== undefined) {
      if (!isRecord(manifest)) {
        add('manifest_malformed', 'manifest.json is not an object');
      } else {
        const scan = manifest['scan'];
        const counts = manifest['counts'];
        const product = manifest['product'];
        if (!isRecord(scan) || scan['id'] !== attestation.scan.id) {
          add('scan_id_mismatch', 'attestation.scan.id and manifest.scan.id differ');
        } else if (scan['status'] !== attestation.scan.status) {
          add('status_mismatch', 'attestation.scan.status and manifest.scan.status differ');
        }
        if (!isRecord(product) || product['version'] !== attestation.tool.version) {
          add('version_mismatch', 'attestation.tool.version and manifest.product.version differ');
        }
        if (!isRecord(counts)) {
          add('count_mismatch', 'manifest.counts is not an object');
        } else {
          if (counts['findings'] !== attestation.counts.findings) {
            add('count_mismatch', `attestation.counts.findings: ${attestation.counts.findings} is not manifest.counts.findings: ${String(counts['findings'])}`);
          }
          if (counts['claims'] !== attestation.counts.claims) {
            add('count_mismatch', `attestation.counts.claims: ${attestation.counts.claims} is not manifest.counts.claims: ${String(counts['claims'])}`);
          }
        }
        if (manifest['completeness'] !== attestation.scan.completeness) {
          add('completeness_mismatch', 'attestation.scan.completeness and manifest.completeness differ');
        }
      }
    }
  }

  const signatureRaw = entries.get(SIGNATURE_ENTRY);
  let signatureState: AttestationVerification['signature'] = 'missing';
  if (attestation.signature === 'unsigned') {
    signatureState = 'unsigned';
    if (signatureRaw !== undefined) {
      add('signature_unexpected', `${SIGNATURE_ENTRY} is present but attestation.json says unsigned`);
    }
    if (options.publicKey !== undefined) {
      add('unsigned_bundle', 'a public key was given, but the bundle carries no signature to check');
    }
  } else {
    if (signatureRaw === undefined) {
      add('signature_missing', `attestation.json says detached but ${SIGNATURE_ENTRY} is absent`);
    } else {
      let rawSignature: unknown;
      try {
        rawSignature = JSON.parse(signatureRaw.toString('utf8')) as unknown;
      } catch (error) {
        add('signature_malformed', `${SIGNATURE_ENTRY} is not JSON: ${error instanceof Error ? error.message : String(error)}`);
      }
      if (rawSignature !== undefined) {
        const parsedSignature = parseSignature(rawSignature);
        problems.push(...parsedSignature.problems);
        if (parsedSignature.signature) {
          const sig = parsedSignature.signature;
          let embedded: KeyObject | null = null;
          try {
            embedded = parseAttestationPublicKey(sig.publicKey, `${SIGNATURE_ENTRY}.publicKey`);
          } catch (error) {
            add('signature_malformed', error instanceof Error ? error.message : String(error));
          }
          const expectedKeyId = options.publicKey ? keyIdOf(options.publicKey) : embedded ? keyIdOf(embedded) : null;
          if (expectedKeyId !== null && sig.keyId !== expectedKeyId) {
            add('key_mismatch', `signature.keyId is ${sig.keyId}; the key being checked is ${expectedKeyId}`);
          }

          const key = options.publicKey ?? embedded;
          if (key !== null) {
            let valid = false;
            try {
              valid = verify(null, raw, key, Buffer.from(sig.signature, 'base64'));
            } catch (error) {
              add('signature_malformed', `the signature could not be checked: ${error instanceof Error ? error.message : String(error)}`);
            }
            if (valid) {
              signatureState = 'valid';
            } else {
              signatureState = 'invalid';
              add('signature_invalid', `the Ed25519 signature does not verify the stored ${ATTESTATION_ENTRY} bytes`);
            }
          }
        }
      }
    }
  }

  const status: AttestationStatus =
    problems.length > 0 ? 'failed' : attestation.signature === 'detached' ? 'valid' : 'unsigned';
  return {
    ok: problems.length === 0,
    status,
    problems,
    attestation,
    signature: signatureState,
    keySource: options.publicKey ? 'pinned' : attestation.signature === 'detached' ? 'embedded' : undefined,
  };
}
