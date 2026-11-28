import { createHash } from 'node:crypto';

export function fingerprint(payload: string): string {
  return createHash('md5').update(payload).digest('hex');
}
