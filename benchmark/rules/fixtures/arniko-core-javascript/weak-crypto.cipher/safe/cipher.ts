
import { createCipheriv } from 'node:crypto';

export function seal(key: Buffer, iv: Buffer, plaintext: string) {
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}
