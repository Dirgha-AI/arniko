import crypto from 'node:crypto';

const KEY_LENGTH = 32;

function keyFrom(password: string, salt: Buffer): Buffer {
  // The key is derived slowly and the IV is random per message, so the same
  // plaintext never produces the same ciphertext twice.
  return crypto.scryptSync(password, salt, KEY_LENGTH, { N: 16384, r: 8, p: 1 });
}

export function seal(plaintext: string, password: string): string {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyFrom(password, salt), iv);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([salt, iv, cipher.getAuthTag(), body]).toString('base64');
}

export function open(ciphertext: string, password: string): string {
  const raw = Buffer.from(ciphertext, 'base64');
  const salt = raw.subarray(0, 16);
  const iv = raw.subarray(16, 28);
  const tag = raw.subarray(28, 44);
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyFrom(password, salt), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(raw.subarray(44)), decipher.final()]).toString('utf8');
}
