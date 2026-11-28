import { createHash } from 'node:crypto';

export function fingerprint(payload) {
  return createHash('sha256').update(payload).digest('hex');
}
