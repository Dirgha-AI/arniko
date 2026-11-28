import * as crypto from 'node:crypto';

export function seal(key: Buffer, iv: Buffer, plaintext: string): Buffer {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}
