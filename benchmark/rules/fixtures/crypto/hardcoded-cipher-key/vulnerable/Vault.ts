import * as crypto from 'node:crypto';

export function seal(iv: Buffer, plaintext: string): Buffer {
  const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from("9f2c4d1e6b8a0c3f5d7e9a1b2c4d6e8f", 'hex'), iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}
