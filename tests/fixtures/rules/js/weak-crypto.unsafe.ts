import { createHash } from 'crypto';

export function fingerprint(value: string): string {
  return createHash('md5').update(value).digest('hex');
}
