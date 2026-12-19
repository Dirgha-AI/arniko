/**
 * Ed25519 keys for a bundle, in the forms an operator actually has.
 *
 * A key is accepted as PEM text, a path to a PEM or hex file, or the 32-byte
 * seed in hex. The seed form is what an air-gapped build uses when the private
 * half lives in a hardware token that prints hex, and it is the form the tests
 * use. The PKCS#8 and SPKI prefixes below are the fixed RFC 8410 wrappers
 * around the raw 32-byte ed25519 values.
 *
 * A public key is a claim until the operator pins it. Nothing here decides
 * trust; `verify.ts` compares the signer's key against the list the caller
 * passed, and a bundle is untrusted when that list is empty.
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';

const PKCS8_PREFIX = '302e020100300506032b657004220420';
const SPKI_PREFIX = '302a300506032b6570032100';

function readSpec(spec: string): string {
  const trimmed = spec.trim();
  if (trimmed.includes('-----BEGIN')) return trimmed;
  if (existsSync(trimmed)) return readFileSync(trimmed, 'utf8').trim();
  return trimmed;
}

/** A private key from PEM, a path, or a 64-character hex seed. */
export function parsePrivateKey(spec: string): KeyObject {
  const text = readSpec(spec);
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    const der = Buffer.concat([Buffer.from(PKCS8_PREFIX, 'hex'), Buffer.from(text, 'hex')]);
    return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  }
  try {
    const key = createPrivateKey(text);
    if (key.asymmetricKeyType !== 'ed25519') throw new Error(`it is ${key.asymmetricKeyType}`);
    return key;
  } catch (error) {
    throw new Error(`the signing key could not be read as ed25519: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** A public key from PEM, a path, or 64 hex characters of raw ed25519 key. */
export function parsePublicKey(spec: string): KeyObject {
  const text = readSpec(spec);
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    const der = Buffer.concat([Buffer.from(SPKI_PREFIX, 'hex'), Buffer.from(text, 'hex')]);
    return createPublicKey({ key: der, format: 'der', type: 'spki' });
  }
  try {
    const key = createPublicKey(text);
    if (key.asymmetricKeyType !== 'ed25519') throw new Error(`it is ${key.asymmetricKeyType}`);
    return key;
  } catch (error) {
    throw new Error(`the trust key could not be read as ed25519: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** The raw 32-byte public key, hex, which is what an operator pins. */
export function publicKeyHex(key: KeyObject): string {
  const publicKey = key.type === 'public' ? key : createPublicKey(key);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

/** A short, stable name for a key, for an error message or a verification log. */
export function keyId(key: KeyObject): string {
  const hex = publicKeyHex(key);
  return `ed25519:${createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex').slice(0, 16)}`;
}

/** Sign exact bytes. The caller signs the manifest file as written, not a re-serialisation. */
export function signBytes(bytes: Buffer, privateKey: KeyObject): Buffer {
  return sign(null, bytes, privateKey);
}

/** Verify exact bytes against one public key. */
export function verifyBytes(bytes: Buffer, signature: Buffer, publicKey: KeyObject): boolean {
  try {
    return verify(null, bytes, publicKey, signature);
  } catch {
    return false;
  }
}

/** A fresh pair, in the forms the CLI writes: PEM for the private half, hex for the public. */
export function generateKeyPair(): { privateKeyPem: string; publicKeyHex: string } {
  const { privateKey } = generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    publicKeyHex: publicKeyHex(privateKey),
  };
}
