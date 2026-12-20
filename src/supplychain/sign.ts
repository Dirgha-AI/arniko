/**
 * Release signing: Ed25519 over a checksums file.
 *
 * The release directory holds the artifacts, a `SHA256SUMS` file in the
 * `sha256sum` format, a detached signature over that file, and the public key
 * that verifies it. Signing the checksums rather than every artifact keeps one
 * signature to check and still covers every byte: an artifact that changes no
 * longer matches its line, and a line that changes no longer matches the
 * signature.
 *
 * The private key is never read from the repository. It comes from
 * `ARNIKO_RELEASE_SIGNING_KEY` (PEM) or `ARNIKO_RELEASE_SIGNING_KEY_FILE`, and a
 * release with no key is an error rather than an unsigned release that looks
 * finished.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { makeReport, type CheckFinding, type CheckReport } from './types.js';

export const SIGNING_KEY_ENV = 'ARNIKO_RELEASE_SIGNING_KEY';
export const SIGNING_KEY_FILE_ENV = 'ARNIKO_RELEASE_SIGNING_KEY_FILE';
export const PUBLIC_KEY_ENV = 'ARNIKO_RELEASE_PUBLIC_KEY';
export const PUBLIC_KEY_FILE_ENV = 'ARNIKO_RELEASE_PUBLIC_KEY_FILE';
export const CHECKSUMS_FILE = 'SHA256SUMS';
export const SIGNATURE_FILE = 'SHA256SUMS.sig';
export const PUBLIC_KEY_FILE = 'SHA256SUMS.pub';

/** A missing or unusable key. Distinct from a bad signature, which is a finding. */
export class ReleaseKeyError extends Error {
  override name = 'ReleaseKeyError';
}

export interface ChecksumEntry {
  name: string;
  sha256: string;
}

export interface SignedRelease {
  artifacts: string[];
  checksums: string;
  signature: string;
  publicKey: string;
}

export function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

/** One `sha256sum` line. The file name is a basename, never a path. */
export function checksumLine(entry: ChecksumEntry): string {
  if (!/^[0-9a-f]{64}$/.test(entry.sha256)) {
    throw new Error(`${entry.name}: "${entry.sha256}" is not a sha256 digest`);
  }
  if (!/^[A-Za-z0-9._+-]+$/.test(entry.name) || entry.name === '.' || entry.name === '..') {
    throw new Error(`"${entry.name}" is not a release artifact name`);
  }
  return `${entry.sha256}  ${entry.name}\n`;
}

/** Sorted by name, so the same artifacts always produce the same bytes. */
export function buildChecksums(entries: ChecksumEntry[]): string {
  return [...entries].sort((a, b) => a.name.localeCompare(b.name)).map(checksumLine).join('');
}

export interface ParsedChecksums {
  entries: ChecksumEntry[];
  errors: string[];
}

export function parseChecksums(text: string): ParsedChecksums {
  const entries: ChecksumEntry[] = [];
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const [index, raw] of text.split('\n').entries()) {
    const line = raw.trimEnd();
    if (line === '') continue;
    const match = /^([0-9a-f]{64}) [ *](.+)$/.exec(line);
    if (!match) {
      errors.push(`line ${index + 1} is not a sha256sum line: ${JSON.stringify(raw)}`);
      continue;
    }
    const [, sha256, name] = match;
    if (sha256 === undefined || name === undefined) continue;
    if (!/^[A-Za-z0-9._+-]+$/.test(name) || name === '.' || name === '..') {
      errors.push(`line ${index + 1} names ${JSON.stringify(name)}, which is not a release artifact name`);
      continue;
    }
    if (seen.has(name)) {
      errors.push(`line ${index + 1} repeats ${name}`);
      continue;
    }
    seen.add(name);
    entries.push({ name, sha256 });
  }
  return { entries, errors };
}

function privateKeyObject(pem: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch (error) {
    throw new ReleaseKeyError(`the release signing key is not a readable private key: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new ReleaseKeyError(`the release signing key is ${key.asymmetricKeyType ?? 'unknown'}, not ed25519`);
  }
  return key;
}

function publicKeyObject(pem: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPublicKey(pem);
  } catch (error) {
    throw new ReleaseKeyError(`the release public key is not readable: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new ReleaseKeyError(`the release public key is ${key.asymmetricKeyType ?? 'unknown'}, not ed25519`);
  }
  return key;
}

/**
 * The private key from the environment, or a refusal.
 *
 * `env` is a parameter so a test can prove the refusal without touching the
 * process environment.
 */
export function readSigningKey(env: NodeJS.ProcessEnv = process.env): string {
  const inline = env[SIGNING_KEY_ENV];
  if (inline?.trim()) return inline;
  const file = env[SIGNING_KEY_FILE_ENV]?.trim();
  if (file) {
    try {
      return readFileSync(file, 'utf8');
    } catch (error) {
      throw new ReleaseKeyError(`could not read ${SIGNING_KEY_FILE_ENV} at ${file}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  throw new ReleaseKeyError(
    `${SIGNING_KEY_ENV} (or ${SIGNING_KEY_FILE_ENV}) is not set: an Ed25519 release key is required and an unsigned release is not written`,
  );
}

export function readPublicKey(env: NodeJS.ProcessEnv = process.env): string | null {
  const inline = env[PUBLIC_KEY_ENV]?.trim();
  if (inline) return inline;
  const file = env[PUBLIC_KEY_FILE_ENV]?.trim();
  if (!file) return null;
  try {
    return readFileSync(file, 'utf8');
  } catch (error) {
    throw new ReleaseKeyError(`could not read ${PUBLIC_KEY_FILE_ENV} at ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export function publicKeyPemFor(privateKeyPem: string): string {
  return createPublicKey(privateKeyObject(privateKeyPem)).export({ type: 'spki', format: 'pem' }).toString();
}

export function signChecksums(checksums: string, privateKeyPem: string): string {
  return cryptoSign(null, Buffer.from(checksums, 'utf8'), privateKeyObject(privateKeyPem)).toString('base64');
}

export function verifyChecksums(checksums: string, signatureBase64: string, publicKeyPem: string): boolean {
  try {
    const signature = Buffer.from(signatureBase64.trim(), 'base64');
    if (signature.length === 0) return false;
    return cryptoVerify(null, Buffer.from(checksums, 'utf8'), publicKeyObject(publicKeyPem), signature);
  } catch {
    return false;
  }
}

/** The artifacts a release directory publishes: packages plus its SBOM. */
export async function collectReleaseArtifacts(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  return entries
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .filter((name) => /\.(tgz|deb|rpm)$/.test(name) || name === 'sbom.cdx.json')
    .sort();
}

export async function checksumsForDirectory(dir: string, artifacts?: string[]): Promise<{ checksums: string; artifacts: string[] }> {
  const names = artifacts ?? (await collectReleaseArtifacts(dir));
  if (names.length === 0) throw new Error(`no release artifacts in ${dir}`);
  const entries: ChecksumEntry[] = [];
  for (const name of names) {
    entries.push({ name, sha256: sha256Hex(await readFile(join(dir, name))) });
  }
  return { checksums: buildChecksums(entries), artifacts: names };
}

export interface SignOptions {
  privateKeyPem?: string;
  env?: NodeJS.ProcessEnv;
  artifacts?: string[];
}

export async function signReleaseDirectory(dir: string, options: SignOptions = {}): Promise<SignedRelease> {
  const privateKeyPem = options.privateKeyPem ?? readSigningKey(options.env);
  const { checksums, artifacts } = await checksumsForDirectory(dir, options.artifacts);
  const signature = signChecksums(checksums, privateKeyPem);
  const publicKey = publicKeyPemFor(privateKeyPem);
  await writeFile(join(dir, CHECKSUMS_FILE), checksums);
  await writeFile(join(dir, SIGNATURE_FILE), `${signature}\n`);
  await writeFile(join(dir, PUBLIC_KEY_FILE), publicKey);
  return { artifacts, checksums, signature, publicKey };
}

export interface VerifyOptions {
  publicKeyPem?: string;
  env?: NodeJS.ProcessEnv;
}

/**
 * Verify the signature and then every file the checksums name.
 *
 * A missing artifact is an error: a release that lists a file it does not ship
 * is as wrong as one whose bytes changed. An artifact in the directory that the
 * checksums do not name is a warning, because a file added after signing is not
 * covered by the signature.
 */
export async function verifyReleaseDirectory(dir: string, options: VerifyOptions = {}): Promise<CheckReport> {
  const findings: CheckFinding[] = [];
  const read = async (name: string): Promise<string | null> => {
    try {
      return await readFile(join(dir, name), 'utf8');
    } catch {
      return null;
    }
  };

  const checksums = await read(CHECKSUMS_FILE);
  const signature = await read(SIGNATURE_FILE);
  let publicKey: string | null = options.publicKeyPem ?? null;
  if (publicKey === null) {
    try {
      publicKey = readPublicKey(options.env) ?? (await read(PUBLIC_KEY_FILE));
    } catch (error) {
      if (!(error instanceof ReleaseKeyError)) throw error;
      findings.push({ rule: 'sign/public-key-unreadable', severity: 'error', message: error.message, file: PUBLIC_KEY_FILE });
    }
  }

  if (checksums === null) findings.push({ rule: 'sign/missing-checksums', severity: 'error', message: `${CHECKSUMS_FILE} is not in ${dir}`, file: CHECKSUMS_FILE });
  if (signature === null) findings.push({ rule: 'sign/missing-signature', severity: 'error', message: `${SIGNATURE_FILE} is not in ${dir}`, file: SIGNATURE_FILE });
  if (publicKey === null) findings.push({ rule: 'sign/missing-public-key', severity: 'error', message: `no public key in ${PUBLIC_KEY_ENV}, ${PUBLIC_KEY_FILE_ENV} or ${PUBLIC_KEY_FILE}`, file: PUBLIC_KEY_FILE });

  if (checksums !== null && signature !== null && publicKey !== null) {
    if (!verifyChecksums(checksums, signature, publicKey)) {
      findings.push({
        rule: 'sign/signature-invalid',
        severity: 'error',
        message: 'the signature does not verify over SHA256SUMS with this public key; the checksums or the signature changed after signing',
        file: SIGNATURE_FILE,
      });
    }
  }

  if (checksums !== null) {
    const parsed = parseChecksums(checksums);
    for (const error of parsed.errors) {
      findings.push({ rule: 'sign/checksums-malformed', severity: 'error', message: error, file: CHECKSUMS_FILE });
    }
    for (const entry of parsed.entries) {
      let data: Buffer;
      try {
        data = await readFile(join(dir, entry.name));
      } catch {
        findings.push({ rule: 'sign/artifact-missing', severity: 'error', message: `${entry.name} is listed in ${CHECKSUMS_FILE} but is not in ${dir}`, file: entry.name });
        continue;
      }
      const actual = sha256Hex(data);
      if (actual !== entry.sha256) {
        findings.push({
          rule: 'sign/artifact-hash-mismatch',
          severity: 'error',
          message: `${entry.name} hashes to ${actual}, but ${CHECKSUMS_FILE} says ${entry.sha256}`,
          file: entry.name,
        });
      }
    }
    const listed = new Set(parsed.entries.map((entry) => entry.name));
    for (const name of await collectReleaseArtifacts(dir)) {
      if (!listed.has(name)) {
        findings.push({
          rule: 'sign/artifact-unlisted',
          severity: 'warning',
          message: `${name} is in ${dir} but not covered by ${CHECKSUMS_FILE}`,
          file: name,
        });
      }
    }
  }

  return makeReport(findings);
}
