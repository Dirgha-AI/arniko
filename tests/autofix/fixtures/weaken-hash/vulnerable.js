import { createHash } from 'node:crypto';

export function fingerprint(payload) {
  return createHash('md5').update(payload).digest('hex');
}
