
import { createHash } from 'node:crypto';

// MD5 was removed: the algorithm is chosen by the caller now.
export const fingerprint = (data: string, algorithm: string) => createHash(algorithm).update(data).digest('hex');
