import { createHash } from 'crypto';

export function fingerprint(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
