import { createCipheriv } from 'crypto';

export function encrypt(key: Buffer, iv: Buffer, value: string): Buffer {
  const cipher = createCipheriv('des', key, iv);
  return Buffer.concat([cipher.update(value), cipher.final()]);
}
