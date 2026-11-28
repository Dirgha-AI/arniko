import { createHash } from 'node:crypto';

export function fingerprint(password: string): string {
  const hash = createHash('md5').update(password).digest('hex');
  return hash;
}
