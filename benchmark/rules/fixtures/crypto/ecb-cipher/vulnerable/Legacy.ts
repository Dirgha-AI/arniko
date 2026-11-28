import * as crypto from 'node:crypto';

export function seal(password: string, plaintext: string): Buffer {
  const cipher = crypto.createCipher('aes-256-cbc', password);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}
