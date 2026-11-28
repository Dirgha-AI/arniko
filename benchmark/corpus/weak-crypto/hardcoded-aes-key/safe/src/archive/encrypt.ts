import crypto from 'node:crypto';

function key(): Buffer {
  const configured = process.env.ARCHIVE_KEY;
  if (!configured) throw new Error('ARCHIVE_KEY is not set');
  return Buffer.from(configured, 'hex');
}

export function encryptArchive(plaintext: string): string {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', key(), iv);
  return Buffer.concat([iv, cipher.update(plaintext, 'utf8'), cipher.final()]).toString('hex');
}

export function decryptArchive(ciphertext: string): string {
  const raw = Buffer.from(ciphertext, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-cbc', key(), raw.subarray(0, 16));
  return Buffer.concat([decipher.update(raw.subarray(16)), decipher.final()]).toString('utf8');
}
