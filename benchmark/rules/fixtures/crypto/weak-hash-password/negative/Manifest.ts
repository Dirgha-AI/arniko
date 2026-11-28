import { createHash } from 'node:crypto';

/** A content address for a build artefact, not a password. */
export function checksum(bytes: Buffer): string {
  const checksum = createHash('md5').update(bytes).digest('hex');
  return checksum;
}
