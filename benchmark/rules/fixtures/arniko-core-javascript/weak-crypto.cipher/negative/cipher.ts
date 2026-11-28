
import { createCipheriv } from 'node:crypto';

// The DES branch was removed; the algorithm now comes from configuration.
export function seal(algorithm: string, key: Buffer, iv: Buffer, plaintext: string) {
  const cipher = createCipheriv(algorithm, key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}
